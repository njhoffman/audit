package cmd

import (
	"bytes"
	"context"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/files"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/history"
	"github.com/njhoffman/audit/internal/llm"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/todo"
)

// helpRoot is a command tree for inspecting the spec.
func helpRoot() *cobra.Command {
	return newRootCmd(newApp(&bytes.Buffer{}, &bytes.Buffer{}))
}

// helpPaths lists every visible command path but the root.
func helpPaths(root *cobra.Command) [][]string {
	var out [][]string
	walkCommands(root, func(c *cobra.Command) {
		if c.HasParent() {
			out = append(out, strings.Fields(c.CommandPath())[1:])
		}
	})
	return out
}

// plainHelp runs args with colors off at width 80.
func plainHelp(t *testing.T, args ...string) result {
	t.Helper()
	t.Setenv("NO_COLOR", "1")
	t.Setenv("COLUMNS", "80")
	t.Setenv("FZF_PREVIEW_COLUMNS", "")
	return runArgs(t, args...)
}

var helpSections = []string{"Usage", "Description", "Commands", "Arguments", "Switches", "Environment", "Files", "Examples", "See also"}

// checkLayout checks a help text against help-format v1 and returns its
// sections by name.
func checkLayout(t *testing.T, name, text string) map[string][]string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	title, summary, ok := strings.Cut(lines[0], " - ")
	if !ok || title != name {
		t.Errorf("%s: line 1 is %q, want %q - summary", name, lines[0], name)
	}
	if n := len([]rune(summary)); n == 0 || n > 70 || strings.HasSuffix(summary, ".") {
		t.Errorf("%s: summary %q: want 1 to 70 characters and no final period", name, summary)
	}
	sections := map[string][]string{}
	var order []string
	cur := ""
	for i, l := range lines[1:] {
		switch {
		case l == "":
			if i+2 < len(lines) && lines[i+2] == "" {
				t.Errorf("%s: two blank lines in a row at line %d", name, i+2)
			}
		case !strings.HasPrefix(l, " "):
			if lines[i] != "" {
				t.Errorf("%s: heading %q without a blank line before it", name, l)
			}
			if strings.HasPrefix(l, "Run audit") {
				continue
			}
			h, ok := strings.CutSuffix(l, ":")
			if !ok || !slices.Contains(helpSections, h) {
				t.Errorf("%s: unknown heading %q", name, l)
			}
			cur = h
			order = append(order, h)
			sections[h] = []string{}
		case cur == "":
			t.Errorf("%s: indented line %q outside a section", name, l)
		case cur == "Examples" && lines[i] == "":
			t.Errorf("%s: a blank line inside Examples", name)
		default:
			if !strings.HasPrefix(l, "  ") {
				t.Errorf("%s: %s line %q is not indented by 2", name, cur, l)
			}
			sections[cur] = append(sections[cur], l)
		}
	}
	last := -1
	for _, h := range order {
		i := slices.Index(helpSections, h)
		if i <= last {
			t.Errorf("%s: section %s out of order (%v)", name, h, order)
		}
		last = i
	}
	if _, ok := sections["Usage"]; !ok && !strings.Contains(name, " ") {
		t.Errorf("%s: no Usage", name)
	}
	return sections
}

// examples parses an Examples section: a command at indent 2, its
// explanation at indent 6.
func examples(t *testing.T, name string, lines []string) []helpExample {
	t.Helper()
	var out []helpExample
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "      ") && len(out) > 0:
			out[len(out)-1].Text += strings.TrimSpace(l)
		case strings.HasPrefix(l, "  audit ") || l == "  audit":
			out = append(out, helpExample{Cmd: strings.TrimSpace(l)})
		default:
			t.Errorf("%s: example line %q: want a command at indent 2 or its explanation at indent 6", name, l)
		}
	}
	for _, e := range out {
		if e.Text == "" {
			t.Errorf("%s: example %q has no explanation", name, e.Cmd)
		}
	}
	return out
}

func TestHelpFormatEveryCommand(t *testing.T) {
	env(t)
	root := helpRoot()
	for _, path := range append([][]string{{}}, helpPaths(root)...) {
		name := strings.Join(append([]string{"audit"}, path...), " ")
		r := plainHelp(t, append(slices.Clone(path), "--help")...)
		if r.e != nil || r.app.helpErr != nil {
			t.Fatalf("%s --help: %v %v", name, r.e, r.app.helpErr)
		}
		for _, alt := range [][]string{append(slices.Clone(path), "-h"), append([]string{"help"}, path...)} {
			if o := plainHelp(t, alt...); o.out != r.out || o.e != nil {
				t.Errorf("%v prints another text than %s --help (%v)", alt, name, o.e)
			}
		}
		s := checkLayout(t, name, r.out)
		for _, u := range s["Usage"] {
			if !strings.HasPrefix(strings.TrimSpace(u), name) {
				t.Errorf("%s: usage %q does not start with the command", name, u)
			}
		}
		ex := examples(t, name, s["Examples"])
		c, _, _ := root.Find(path)
		single := len(s["Usage"]) == 1 && len(s["Switches"]) <= 1
		if n := len(ex); n > 5 || n < 2 && (!single || n != 1) {
			t.Errorf("%s: %d examples, want 2 to 5", name, n)
		}
		if c.HasParent() && len(commandFlags(c)) > 0 && !strings.Contains(r.out, "  Global switches: audit --help\n") {
			t.Errorf("%s: Switches does not end with the global switches line", name)
		}
	}
}

// splitWords splits a command line like a shell: words, and single or
// double quoted strings; a redirection ends it.
func splitWords(line string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`'[^']*'|"[^"]*"|\S+`).FindAllString(line, -1) {
		if strings.HasPrefix(m, ">") {
			break
		}
		out = append(out, strings.Trim(m, `'"`))
	}
	return out
}

// checkExample parses an example with a fresh command tree: its command,
// switches, switch values and operand count must all be valid.
func checkExample(t *testing.T, where string, e helpExample) {
	t.Helper()
	words := splitWords(e.Cmd)
	if len(words) == 0 || words[0] != "audit" {
		t.Errorf("%s: example %q does not start with audit", where, e.Cmd)
		return
	}
	root := helpRoot()
	c, rest, err := root.Find(words[1:])
	if err != nil {
		t.Errorf("%s: example %q: %v", where, e.Cmd, err)
		return
	}
	if err := c.ParseFlags(rest); err != nil {
		t.Errorf("%s: example %q: %v", where, e.Cmd, err)
		return
	}
	if err := c.ValidateArgs(c.Flags().Args()); err != nil {
		t.Errorf("%s: example %q: %v", where, e.Cmd, err)
	}
	c.Flags().Visit(func(f *pflag.Flag) {
		vs := flagValueSet(c, f.Name)
		if vs == nil || vs.Name == "owner" {
			return
		}
		for _, v := range strings.Split(strings.Trim(f.Value.String(), "[]"), ",") {
			if !slices.Contains(vs.Values, v) {
				t.Errorf("%s: example %q: %q is not a %s", where, e.Cmd, v, vs.Name)
			}
		}
	})
	for i, p := range positionals(c) {
		args := c.Flags().Args()
		if vs := argValueSet(c, p.Placeholder); vs != nil && i < len(args) && !slices.Contains(vs.Values, args[i]) {
			t.Errorf("%s: example %q: %q is not a %s", where, e.Cmd, args[i], vs.Name)
		}
	}
}

func TestHelpExamplesAreValidCommands(t *testing.T) {
	env(t)
	root := helpRoot()
	walkCommands(root, func(c *cobra.Command) {
		for _, e := range commandPage(c).Examples {
			checkExample(t, c.CommandPath(), e)
		}
	})
	for _, name := range topicNames() {
		p, _ := topicPage(root, name)
		for _, e := range p.Examples {
			checkExample(t, "help "+name, e)
		}
	}
}

func TestHelpSpecMatchesCommands(t *testing.T) {
	env(t)
	root := helpRoot()
	paths := commandPaths(root)
	for path := range cmdSpecs {
		if !paths[path] {
			t.Errorf("cmdSpecs has %q, which is no command", path)
		}
	}
	walkCommands(root, func(c *cobra.Command) {
		sp := cmdSpecs[c.CommandPath()]
		for _, ph := range placeholders(useArgs(c)) {
			if sp.Args[ph] == "" {
				t.Errorf("%s: argument %s has no description in cmdSpecs", c.CommandPath(), ph)
			}
		}
		for ph := range sp.Args {
			if !slices.Contains(placeholders(useArgs(c)), ph) {
				t.Errorf("%s: cmdSpecs describes %s, which its usage lacks", c.CommandPath(), ph)
			}
		}
		for _, s := range sp.SeeAlso {
			isTopic := func(f []string) bool { return len(f) == 3 && f[1] == "help" && topicSummary(f[2]) != "" }
			if !paths[s] && !isTopic(strings.Fields(s)) {
				t.Errorf("%s: see also %q is no command or topic", c.CommandPath(), s)
			}
		}
	})
	for key, set := range flagValueSets {
		if valueSetNamed(set) == nil {
			t.Errorf("flagValueSets %q: no value set %q", key, set)
		}
		path, flag, _ := strings.Cut(key, " --")
		if strings.HasPrefix(key, "--") {
			continue
		}
		if c, rest, err := root.Find(strings.Fields(path)[1:]); err != nil || len(rest) > 0 || c.Flags().Lookup(flag) == nil {
			t.Errorf("flagValueSets %q: no such switch", key)
		}
	}
	for key, set := range argValueSets {
		f := strings.Fields(key)
		c, rest, err := root.Find(f[1 : len(f)-1])
		if valueSetNamed(set) == nil || err != nil || len(rest) > 0 || !slices.Contains(placeholders(useArgs(c)), f[len(f)-1]) {
			t.Errorf("argValueSets %q: no such argument or set", key)
		}
	}
}

func TestHelpTopics(t *testing.T) {
	env(t)
	root := helpRoot()
	inSets := map[string]bool{}
	for _, vs := range valueSets {
		if vs.Summary == "" || vs.Description == "" || vs.Placeholder == "" {
			t.Errorf("value set %s lacks a summary, description or placeholder", vs.Name)
		}
		if c, rest, err := root.Find([]string{vs.Name}); err == nil && len(rest) == 0 && c != root {
			t.Errorf("value set %s has the name of a command", vs.Name)
		}
		for _, v := range vs.Values {
			inSets[v] = true
			if valueSummary(root, v) == "" {
				t.Errorf("%s value %q has no summary", vs.Name, v)
			}
			_, isTopic := topics[v]
			if isTopic == isCommandValue(v) {
				t.Errorf("%s value %q: want a topic page or a command, not both or neither", vs.Name, v)
			}
		}
	}
	for name := range topics {
		if !inSets[name] {
			t.Errorf("topic %q is in no value set", name)
		}
		if c, rest, err := root.Find([]string{name}); err == nil && len(rest) == 0 && c != root {
			t.Errorf("topic %q has the name of a command", name)
		}
	}
	for _, name := range topicNames() {
		r := plainHelp(t, "help", name)
		if r.e != nil {
			t.Fatalf("help %s: %v", name, r.e)
		}
		s := checkLayout(t, "audit "+name, r.out)
		for _, sec := range []string{"Usage", "Description", "Examples"} {
			if len(s[sec]) == 0 {
				t.Errorf("help %s: no %s", name, sec)
			}
		}
		examples(t, "help "+name, s["Examples"])
	}
}

// TestValueSetsMatchTheCode keeps the values help and completion offer
// the ones the commands accept.
func TestValueSetsMatchTheCode(t *testing.T) {
	check := func(set string, ok func(string) bool) {
		t.Helper()
		for _, v := range valueSetNamed(set).Values {
			if !ok(v) {
				t.Errorf("%s value %q is not accepted", set, v)
			}
		}
	}
	check("severity", func(v string) bool { _, err := finding.ParseSeverity(v); return err == nil })
	check("level", llm.ValidLevel)
	check("priority", func(v string) bool { _, err := todo.ParsePriority(v); return err == nil })
	check("status", func(v string) bool {
		s, err := todo.ParseStatus(v)
		return err == nil && string(s) == strings.ReplaceAll(v, "-", "_")
	})
	check("manager", func(v string) bool { return slices.Contains(packages.Names(), v) })
	check("gap", func(v string) bool { _, err := packages.ParseGaps([]string{v}); return err == nil })
	check("category", func(v string) bool { _, err := files.ParseCategories([]string{v}); return err == nil })
	check("prune", func(v string) bool { return v == "all" || slices.Contains(history.Categories, v) })
	for _, m := range config.DefaultManagers {
		if !slices.Contains(valueSetNamed("manager").Values, m) {
			t.Errorf("manager %s is missing", m)
		}
	}
	for _, s := range todo.Statuses {
		if !slices.Contains(valueSetNamed("status").Values, strings.ReplaceAll(string(s), "_", "-")) {
			t.Errorf("status %s is missing", s)
		}
	}
}

func TestHelpUnknownCommandOrTopic(t *testing.T) {
	env(t)
	for _, args := range [][]string{{"nosuch"}, {"help", "nosuch"}, {"help", "packages", "nosuch"}, {"packages", "nosuch"}} {
		if r := runArgs(t, args...); r.e == nil {
			t.Errorf("%v: no error", args)
		}
	}
	r := runArgs(t, "packages", "nosuch", "--help")
	if r.app.helpErr == nil || r.out != "" {
		t.Errorf("packages nosuch --help: want an error and no help, got %v %q", r.app.helpErr, r.out)
	}
	if r := runArgs(t, "packages", "-m", "warning", "--help"); r.app.helpErr != nil || !strings.HasPrefix(r.out, "audit packages - ") {
		t.Errorf("a switch value is not a subcommand: %v", r.app.helpErr)
	}
}

func TestHelpWidthAndColor(t *testing.T) {
	env(t)
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	for _, tc := range []struct {
		fzf, cols string
		want      int
	}{{"", "60", 60}, {"50", "120", 50}, {"", "200", 100}, {"", "", 80}} {
		t.Setenv("FZF_PREVIEW_COLUMNS", tc.fzf)
		t.Setenv("COLUMNS", tc.cols)
		r := runArgs(t, "packages", "update", "--help")
		long := 0
		for i, l := range strings.Split(r.out, "\n") {
			// line 1 and the command lines of Usage and Examples are not wrapped
			if n := len([]rune(l)); n > tc.want && i > 0 && !strings.HasPrefix(l, "  audit ") {
				t.Errorf("width %d: line of %d: %q", tc.want, n, l)
			}
			long = max(long, len([]rune(l)))
		}
		if long < tc.want-12 {
			t.Errorf("width %d: the longest line is %d", tc.want, long)
		}
		if strings.Contains(r.out, "\x1b[") {
			t.Error("help is colored when stdout is not a terminal")
		}
	}
	t.Setenv("FZF_PREVIEW_COLUMNS", "")
	t.Setenv("COLUMNS", "70")
	plain := runArgs(t, "repos", "--help").out
	t.Setenv("CLICOLOR_FORCE", "1")
	colored := runArgs(t, "repos", "--help").out
	if !strings.Contains(colored, "\x1b[1mUsage:\x1b[0m") || !strings.Contains(colored, "\x1b[36m--rescan\x1b[0m") {
		t.Errorf("CLICOLOR_FORCE: headings bold and switches in the accent color:\n%s", colored)
	}
	if stripANSI(colored) != plain {
		t.Error("colors change the layout")
	}
	if r := runArgs(t, "repos", "--help", "--no-color"); strings.Contains(r.out, "\x1b[") {
		t.Error("--no-color leaves help colored")
	}
	t.Setenv("NO_COLOR", "1")
	if r := runArgs(t, "repos", "--help"); strings.Contains(r.out, "\x1b[") {
		t.Error("NO_COLOR leaves help colored")
	}
}

// TestHelpHasNoSideEffects runs help without a config or data directory
// that can be written: nothing is created.
func TestHelpHasNoSideEffects(t *testing.T) {
	cfgHome, dataHome := env(t)
	root := helpRoot()
	for _, path := range append(helpPaths(root), []string{}) {
		if r := plainHelp(t, append(path, "--help")...); r.e != nil {
			t.Fatal(r.e)
		}
	}
	for _, d := range []string{cfgHome, dataHome} {
		if entries, _ := os.ReadDir(d); len(entries) > 0 {
			t.Errorf("help wrote into %s: %v", d, entries)
		}
	}
}

func TestCompletionZsh(t *testing.T) {
	env(t)
	r := runArgs(t, "completion", "zsh")
	if r.e != nil {
		t.Fatal(r.e)
	}
	z := r.out
	root := helpRoot()
	walkCommands(root, func(c *cobra.Command) {
		if c.HasParent() && !strings.Contains(z, zshItem(c.Name(), c.Short)) {
			t.Errorf("zsh: %s is not described with its summary", c.CommandPath())
		}
		if c.Name() == "help" {
			return
		}
		if !strings.Contains(z, "\n"+zshFunc(c)+"() {") {
			t.Errorf("zsh: no function for %s", c.CommandPath())
		}
		for _, f := range commandFlags(c) {
			desc := strings.ReplaceAll("["+zshDesc(stripANSI(flagText(c, f)))+"]", "'", `'\''`)
			if !strings.Contains(z, desc) || !strings.Contains(z, "--"+f.Name) {
				t.Errorf("zsh: %s --%s is missing or not described", c.CommandPath(), f.Name)
			}
		}
		if subs := visibleCommands(c); len(subs) > 0 {
			ctx := "curcontext=${curcontext%:*:*}:" + strings.ReplaceAll(c.CommandPath(), " ", "-") + "-$words[1]:"
			if !strings.Contains(z, ctx) {
				t.Errorf("zsh: %s does not set the context of its subcommands", c.CommandPath())
			}
		}
	})
	for _, vs := range valueSets {
		for _, v := range vs.Values {
			if !strings.Contains(z, zshItem(v, valueSummary(root, v))) {
				t.Errorf("zsh: %s value %s is not offered with its summary", vs.Name, v)
			}
		}
	}
	for _, name := range topicNames() {
		if !strings.Contains(z, zshItem(name, topicSummary(name))) {
			t.Errorf("zsh: help topic %s is not offered", name)
		}
	}
	// commands and switches in groups of their own
	if !strings.Contains(z, "_describe -t commands") || strings.Contains(z, "_describe -t options") {
		t.Error("zsh: commands are not a group of their own")
	}
	if zsh, err := osexec.LookPath("zsh"); err == nil {
		f := filepath.Join(t.TempDir(), "_audit")
		if err := os.WriteFile(f, []byte(z), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := osexec.Command(zsh, "-n", f).CombinedOutput(); err != nil {
			t.Errorf("zsh -n: %v\n%s", err, out)
		}
	}
}

func TestCompletionOtherShells(t *testing.T) {
	env(t)
	for _, sh := range []string{"bash", "fish", "powershell"} {
		if r := runArgs(t, "completion", sh); r.e != nil || len(r.out) < 1000 {
			t.Errorf("completion %s: %v", sh, r.e)
		}
	}
	if r := runArgs(t, "completion", "tcsh"); r.e == nil {
		t.Error("completion tcsh: no error")
	}
	// bash and fish ask audit at Tab time: the same values, described
	r := runArgs(t, cobra.ShellCompRequestCmd, "packages", "update", "-M", "")
	if !strings.Contains(r.out, "uv\tPython tools installed with uv tool install") {
		t.Errorf("__complete -M: %q", r.out)
	}
	r = runArgs(t, cobra.ShellCompRequestCmd, "todo", "set", "675", "")
	if !strings.Contains(r.out, "wont-do\t") {
		t.Errorf("__complete todo set ID: %q", r.out)
	}
	r = runArgs(t, cobra.ShellCompRequestCmd, "help", "")
	if !strings.Contains(r.out, "severity\t") || !strings.Contains(r.out, "packages\t") {
		t.Errorf("__complete help: %q", r.out)
	}
}

// updateDocs rewrites the generated parts of the docs instead of
// comparing them: AUDIT_UPDATE_DOCS=1 go test ./cmd/audit/cmd -run Docs
// (just docs).
var updateDocs = os.Getenv("AUDIT_UPDATE_DOCS") == "1"

func TestDocsManPageInSync(t *testing.T) {
	env(t)
	path := filepath.Join("..", "..", "..", "man", "audit.1.md")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	root := helpRoot()
	want, err := manMarkdown(root, string(src))
	if err != nil {
		t.Fatal(err)
	}
	if updateDocs && want != string(src) {
		if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		src = []byte(want)
	}
	if want != string(src) {
		t.Error("man/audit.1.md's command reference is out of date: run just docs")
	}
	r := runArgs(t, "manpage")
	if r.e != nil || !strings.HasPrefix(r.out, ".nh\n.TH audit 1") {
		t.Fatalf("manpage: %v %.80q", r.e, r.out)
	}
	walkCommands(root, func(c *cobra.Command) {
		if c.HasParent() && !strings.Contains(r.out, ".SS "+c.CommandPath()+"\n") {
			t.Errorf("manpage: no section for %s", c.CommandPath())
		}
	})
	if m := runArgs(t, "manpage", "-m"); m.out != want {
		t.Error("manpage -m is not man/audit.1.md")
	}
}

const (
	readmeBegin = "<!-- begin audit --help: generated from the help spec -->\n"
	readmeEnd   = "<!-- end audit --help -->\n"
)

func TestDocsReadmeHelpInSync(t *testing.T) {
	env(t)
	path := filepath.Join("..", "..", "..", "README.md")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i, j := strings.Index(s, readmeBegin), strings.Index(s, readmeEnd)
	if i < 0 || j < i {
		t.Fatal("README.md lacks the audit --help markers")
	}
	help := plainHelp(t, "--help").out
	want := s[:i+len(readmeBegin)] + "```text\n" + help + "```\n" + s[j:]
	if updateDocs && want != s {
		if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		s = want
	}
	if want != s {
		t.Error("README.md's audit --help is out of date: run just docs")
	}
}

// TestHelpTiming times every help in process, then as a process of its
// own, as fzf-tab's previews run it on every cursor move. Over 300ms
// warns, over 2s fails.
func TestHelpTiming(t *testing.T) {
	// A normal build, as installed: the test binary under -race takes over a
	// second to start, whatever the help does. Built before env moves HOME,
	// and with it Go's caches.
	bin := filepath.Join(t.TempDir(), "audit")
	if out, err := osexec.CommandContext(context.Background(), "go", "build", "-o", bin, "github.com/njhoffman/audit/cmd/audit").CombinedOutput(); err != nil {
		t.Fatalf("build audit: %v\n%s", err, out)
	}
	env(t)
	root := helpRoot()
	paths := append([][]string{{}}, helpPaths(root)...)
	judge := func(what string, d time.Duration) {
		t.Helper()
		switch {
		case d > 2*time.Second:
			t.Errorf("%s took %v (over 2s)", what, d)
		case d > 300*time.Millisecond:
			t.Logf("warning: %s took %v (over 300ms)", what, d)
		}
	}
	for _, p := range paths {
		start := time.Now()
		plainHelp(t, append(slices.Clone(p), "--help")...)
		judge(strings.Join(append([]string{"audit"}, p...), " ")+" --help (in process)", time.Since(start))
	}
	// as a process, so start-up and package initialization are timed too
	for _, p := range paths {
		start := time.Now()
		cmd := osexec.CommandContext(context.Background(), bin, append(slices.Clone(p), "--help")...)
		cmd.Env = append(os.Environ(), "NO_COLOR=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v --help: %v\n%s", p, err, out)
		}
		judge(strings.Join(append([]string{"audit"}, p...), " ")+" --help", time.Since(start))
	}
}
