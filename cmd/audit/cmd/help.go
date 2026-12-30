package cmd

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

// The help of every command and topic follows one layout (help-format v1):
// line 1 "NAME [SUB] - summary", then Usage, Description, Commands,
// Arguments, Switches, Environment, Files, Examples and See also. The pages
// are built from the cobra tree and the spec in helpspec.go, and so are the
// man page's command reference and the zsh completion: one source.

// helpRow is one line of a two-column help table.
type helpRow struct{ Name, Text string }

// helpExample is a whole command line and what it does.
type helpExample struct{ Cmd, Text string }

// helpPage is one help text before it is laid out.
type helpPage struct {
	// Name is the command path ("audit packages update") or, for a topic,
	// "audit TOPIC".
	Name    string
	Summary string
	Usage   []string
	// Description is plain text: paragraphs separated by blank lines are
	// reflowed; lines that start with a space are kept as they are.
	Description string
	Commands    []helpRow
	Arguments   []helpRow
	Switches    []helpRow
	// Global ends the Switches section of a subcommand.
	Global      string
	Environment []helpRow
	Files       []helpRow
	Examples    []helpExample
	SeeAlso     []string
	// Footer is the top-level help's last line.
	Footer string
	// known holds every command path, to color the command words of
	// examples.
	known map[string]bool
}

const (
	helpMaxWidth     = 100
	helpDefaultWidth = 80
	// helpMaxNameCol caps the first column of a table; a longer name puts
	// its description on the next line, in the same column.
	helpMaxNameCol = 30
)

// helpWidth is the width help wraps to: fzf's preview, $COLUMNS, then the
// terminal's, at most helpMaxWidth; helpDefaultWidth when none is known.
func helpWidth(out io.Writer) int {
	for _, k := range []string{"FZF_PREVIEW_COLUMNS", "COLUMNS"} {
		if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
			return min(n, helpMaxWidth)
		}
	}
	if f, ok := out.(*os.File); ok {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 { // #nosec G115 -- fd fits in int
			return min(w, helpMaxWidth)
		}
	}
	return helpDefaultWidth
}

// helpColor reports whether help is colored: on a terminal or with
// CLICOLOR_FORCE, never with NO_COLOR or --no-color.
func helpColor(out io.Writer, c *cobra.Command) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if f := c.Flags().Lookup("no-color"); f != nil && f.Changed && f.Value.String() == "true" {
		return false
	}
	if v := os.Getenv("CLICOLOR_FORCE"); v != "" && v != "0" {
		return true
	}
	return isTerminal(out)
}

// installHelp replaces cobra's help with help-format v1: the help function
// behind -h and --help, the help command, and the completion and manpage
// commands that come from the same spec.
func installHelp(a *app, root *cobra.Command) {
	root.SetHelpFunc(func(c *cobra.Command, _ []string) {
		out := c.OutOrStdout()
		// A word left over on a command that only takes subcommands is
		// an unknown subcommand, help or not.
		if c.HasAvailableSubCommands() && c.Args != nil && len(c.Flags().Args()) > 0 {
			a.helpErr = unknownCommand(c, c.Flags().Args()[0])
			return
		}
		writeHelp(out, c, commandPage(c))
	})
	help := newHelpCmd(root)
	root.SetHelpCommand(help)
	root.AddCommand(help)
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(newCompletionCmd(root), newManpageCmd(root))
	registerCompletions(a, root)
}

func unknownCommand(c *cobra.Command, word string) error {
	return fmt.Errorf("unknown command %q for %q (%s --help lists them)", word, c.CommandPath(), c.CommandPath())
}

// writeHelp lays page out for out.
func writeHelp(out io.Writer, c *cobra.Command, page helpPage) {
	_, _ = io.WriteString(out, page.render(helpWidth(out), helpColor(out, c)))
}

func newHelpCmd(root *cobra.Command) *cobra.Command {
	return &cobra.Command{
		Use:   "help [COMMAND ... | TOPIC]",
		Short: "Show the help of a command, or of a value or setting",
		Long: `Print the help of a command, the same text as COMMAND --help, or the page
of a topic: a value that a switch or an argument takes (a severity, a
package manager, a task status...), or the list of the values of one kind.`,
		RunE: func(c *cobra.Command, args []string) error {
			out := c.OutOrStdout()
			if len(args) == 0 {
				writeHelp(out, c, commandPage(root))
				return nil
			}
			if target, rest, err := root.Find(args); err == nil && target != root && len(rest) == 0 {
				writeHelp(out, c, commandPage(target))
				return nil
			}
			if len(args) == 1 {
				if t, ok := topicPage(root, args[0]); ok {
					writeHelp(out, c, t)
					return nil
				}
			}
			return fmt.Errorf("unknown command or topic %q (audit help --help lists the topics)", strings.Join(args, " "))
		},
		ValidArgsFunction: func(_ *cobra.Command, args []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var out []cobra.Completion
			for _, s := range visibleCommands(root) {
				out = append(out, cobra.CompletionWithDesc(s.Name(), s.Short))
			}
			for _, name := range topicNames() {
				out = append(out, cobra.CompletionWithDesc(name, topicSummary(name)))
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
	}
}

// visibleCommands are c's subcommands that help lists.
func visibleCommands(c *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, s := range c.Commands() {
		if s.IsAvailableCommand() || s.Name() == "help" {
			out = append(out, s)
		}
	}
	return out
}

// walkCommands calls f for c and every visible command under it.
func walkCommands(c *cobra.Command, f func(*cobra.Command)) {
	f(c)
	for _, s := range visibleCommands(c) {
		walkCommands(s, f)
	}
}

// commandPage builds the help page of c from cobra and the spec.
func commandPage(c *cobra.Command) helpPage {
	path := c.CommandPath()
	sp := cmdSpecs[path]
	p := helpPage{Name: path, Summary: c.Short, Usage: usageLines(c), Examples: sp.Examples, SeeAlso: sp.SeeAlso,
		known: commandPaths(c.Root())}
	if c.HasParent() {
		p.Description = c.Long
		p.Environment, p.Files = sp.Environment, sp.Files
	} else {
		p.Footer = "Run audit COMMAND --help for details."
	}
	for _, s := range visibleCommands(c) {
		p.Commands = append(p.Commands, helpRow{s.Name(), s.Short})
	}
	p.Arguments = argumentRows(c)
	for _, f := range commandFlags(c) {
		p.Switches = append(p.Switches, helpRow{flagNames(c, f), flagText(c, f)})
	}
	if c.HasParent() {
		p.Global = "Global switches: audit --help"
	} else {
		p.Switches = append(p.Switches,
			helpRow{"-h, --help", "Show help; audit COMMAND --help for a command"},
			helpRow{"-V, --version", "Print the version"})
	}
	return p
}

// commandFlags are the switches c's help lists: its own, and at the top
// level the global ones too; -h and -V are added by commandPage.
func commandFlags(c *cobra.Command) []*pflag.Flag {
	var out []*pflag.Flag
	add := func(f *pflag.Flag) {
		if !f.Hidden && f.Name != "help" && f.Name != "version" {
			out = append(out, f)
		}
	}
	if c.HasParent() {
		c.LocalNonPersistentFlags().VisitAll(add)
		// persistent flags of a parent other than the root belong to it
		c.InheritedFlags().VisitAll(func(f *pflag.Flag) {
			if c.Root().PersistentFlags().Lookup(f.Name) == nil {
				add(f)
			}
		})
	} else {
		c.Flags().VisitAll(add)
	}
	slices.SortStableFunc(out, func(x, y *pflag.Flag) int { return strings.Compare(x.Name, y.Name) })
	return out
}

// useArgs is the operand part of c.Use in the help's spelling: UPPERCASE
// placeholders, "..." as its own word.
func useArgs(c *cobra.Command) string {
	_, rest, _ := strings.Cut(c.Use, " ")
	if rest == "" {
		return ""
	}
	rest = regexp.MustCompile(`<([a-z-]+)>`).ReplaceAllStringFunc(rest, func(m string) string {
		return strings.ToUpper(m[1 : len(m)-1])
	})
	rest = regexp.MustCompile(`[a-z][a-z-]*`).ReplaceAllStringFunc(rest, strings.ToUpper)
	return regexp.MustCompile(`([A-Z\]])\.\.\.`).ReplaceAllString(rest, "$1 ...")
}

// usageLines are c's Usage forms: the spec's, or one built from its Use.
func usageLines(c *cobra.Command) []string {
	if u := cmdSpecs[c.CommandPath()].Usage; len(u) > 0 {
		return u
	}
	var out []string
	path := c.CommandPath()
	if c.Runnable() {
		line := path
		if a := useArgs(c); a != "" {
			line += " " + a
		}
		out = append(out, line+" [switches]")
	}
	if c.HasAvailableSubCommands() {
		out = append(out, path+" COMMAND [switches]")
	}
	return out
}

// placeholders lists the UPPERCASE words of s, in order.
func placeholders(s string) []string {
	return regexp.MustCompile(`[A-Z][A-Z0-9_]*(?:[-/][A-Z][A-Z0-9_]*)*`).FindAllString(s, -1)
}

// argumentRows are c's Arguments: each placeholder of its Use with the
// spec's text, followed by the literal values it takes.
func argumentRows(c *cobra.Command) []helpRow {
	sp := cmdSpecs[c.CommandPath()]
	var out []helpRow
	for _, ph := range placeholders(useArgs(c)) {
		out = append(out, helpRow{ph, sp.Args[ph]})
		if vs := argValueSet(c, ph); vs != nil {
			for _, v := range vs.Values {
				out = append(out, helpRow{v, valueSummary(c.Root(), v)})
			}
		}
	}
	if c.Name() == "help" && c.HasParent() {
		for _, vs := range valueSets {
			out = append(out, helpRow{vs.Name, vs.Summary})
		}
	}
	return append(out, sp.ExtraArgs...)
}

// flagNames is a switch's first column: "-M, --manager=MANAGER".
func flagNames(c *cobra.Command, f *pflag.Flag) string {
	s := "--" + f.Name
	if f.Shorthand != "" {
		s = "-" + f.Shorthand + ", " + s
	}
	if ph := flagPlaceholder(c, f); ph != "" {
		s += "=" + ph
	}
	return s
}

// flagPlaceholder names the value a switch takes, "" for a bool switch.
func flagPlaceholder(c *cobra.Command, f *pflag.Flag) string {
	if f.Value.Type() == "bool" {
		return ""
	}
	if vs := flagValueSet(c, f.Name); vs != nil {
		return vs.Placeholder
	}
	if ph, ok := flagPlaceholders[f.Name]; ok {
		return ph
	}
	switch f.Value.Type() {
	case "int":
		return "N"
	case "duration":
		return "DURATION"
	}
	return strings.ToUpper(f.Name)
}

// flagDefault is a switch's default worth showing, "" for none.
func flagDefault(f *pflag.Flag) string {
	switch f.DefValue {
	case "", "false", "0", "0s", "[]":
		return ""
	}
	return strings.Trim(f.DefValue, "[]")
}

var (
	trailingParen = regexp.MustCompile(`\s*\(([^()]*)\)$`)
	// defaultNote is "default X" in a switch's note, spelled "default: X".
	defaultNote = regexp.MustCompile(`(^|; )default ([^:])`)
)

// flagText is a switch's description: its usage capitalized, with the
// values it takes and its default last, in parentheses.
func flagText(c *cobra.Command, f *pflag.Flag) string {
	text := capitalize(f.Usage)
	var notes []string
	if vs := flagValueSet(c, f.Name); vs != nil {
		notes = append(notes, strings.Join(vs.Values, ", "))
	}
	if m := trailingParen.FindStringSubmatch(text); m != nil {
		text = strings.TrimSuffix(text, m[0])
		notes = append(notes, defaultNote.ReplaceAllString(m[1], "${1}default: $2"))
	}
	if d := flagDefault(f); d != "" {
		notes = append(notes, "default: "+d)
	}
	if len(notes) > 0 {
		text += " (" + strings.Join(notes, "; ") + ")"
	}
	return text
}

func capitalize(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 || !unicode.IsLower(r) {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// ---- layout ----

// style is an SGR sequence; "" is none.
type style string

const (
	styleBold      style = "1"
	styleDim       style = "2"
	styleUnderline style = "4"
	styleAccent    style = "36"
	styleTitle     style = "1;36"
)

var ansiSeq = regexp.MustCompile("\x1b\\[[0-9;]*m")

// visibleLen is the number of columns s takes on screen.
func visibleLen(s string) int { return utf8.RuneCountInString(ansiSeq.ReplaceAllString(s, "")) }

// stripANSI removes color from s.
func stripANSI(s string) string { return ansiSeq.ReplaceAllString(s, "") }

// painter colors words when color is on.
type painter bool

func (p painter) paint(s string, st style) string {
	if !p || st == "" || s == "" {
		return s
	}
	return "\x1b[" + string(st) + "m" + s + "\x1b[0m"
}

var upperWord = regexp.MustCompile(`^[\[(]*([A-Z][A-Z0-9_]*(?:[-/:][A-Z][A-Z0-9_*]*)*)([\])|.,]*|\.\.\.)$`)

// placeholderWord reports whether w is an UPPERCASE placeholder, with
// brackets or a comma around it.
func placeholderWord(w string) bool {
	m := upperWord.FindStringSubmatch(w)
	return m != nil && (len(m[1]) > 1 || strings.ContainsAny(w, "[]") || w == m[1])
}

// commandLine colors a usage or example line: the command words and
// switches in the accent color, placeholders underlined.
func (p painter) commandLine(line string, words int) string {
	fields := strings.Split(line, " ")
	for i, w := range fields {
		switch {
		case i < words:
			fields[i] = p.paint(w, styleAccent)
		case strings.HasPrefix(w, "-") && len(w) > 1:
			fields[i] = p.switchName(w)
		case placeholderWord(w) && w != "[switches]":
			fields[i] = p.paint(w, styleUnderline)
		}
	}
	return strings.Join(fields, " ")
}

// switchName colors "-M," or "--manager=MANAGER".
func (p painter) switchName(w string) string {
	name, val, ok := strings.Cut(w, "=")
	trail := ""
	if !ok && strings.HasSuffix(name, ",") {
		name, trail = strings.TrimSuffix(name, ","), ","
	}
	out := p.paint(name, styleAccent) + trail
	if ok {
		out += "=" + p.paint(val, styleUnderline)
	}
	return out
}

// dimParens dims the parenthesized notes of a description, word by word,
// so the layout never depends on where a line wraps.
func (p painter) dimParens(s string) string {
	if !p {
		return s
	}
	words := strings.Split(s, " ")
	depth := 0
	for i, w := range words {
		start := depth > 0 || strings.HasPrefix(w, "(")
		depth += strings.Count(w, "(") - strings.Count(w, ")")
		if start {
			words[i] = p.paint(w, styleDim)
		}
		if depth < 0 {
			depth = 0
		}
	}
	return strings.Join(words, " ")
}

// wrap breaks s into lines of at most width columns (a longer word stands
// alone).
func wrap(s string, width int) []string {
	var lines []string
	line, n := "", 0
	for _, w := range strings.Fields(s) {
		wl := visibleLen(w)
		switch {
		case n == 0:
			line, n = w, wl
		case n+1+wl <= width:
			line, n = line+" "+w, n+1+wl
		default:
			lines = append(lines, line)
			line, n = w, wl
		}
	}
	if n > 0 {
		lines = append(lines, line)
	}
	return lines
}

// hangingIndent is the column where a preformatted line's text continues:
// after its first run of two or more spaces, else its own indentation.
func hangingIndent(line string) int {
	trimmed := strings.TrimLeft(line, " ")
	lead := len(line) - len(trimmed)
	if i := strings.Index(trimmed, "  "); i >= 0 {
		j := i
		for j < len(trimmed) && trimmed[j] == ' ' {
			j++
		}
		return lead + j
	}
	return lead
}

// render lays the page out width columns wide.
func (page helpPage) render(width int, color bool) string {
	p := painter(color)
	var b strings.Builder
	line := func(s string) { b.WriteString(strings.TrimRight(s, " ") + "\n") }
	section := func(name string) {
		line("")
		line(p.paint(name+":", styleBold))
	}
	nameWords := len(strings.Fields(page.Name))

	line(p.paint(page.Name, styleTitle) + " - " + page.Summary)

	if len(page.Usage) > 0 {
		section("Usage")
		for _, u := range page.Usage {
			line("  " + p.commandLine(u, nameWords))
		}
	}
	if page.Description != "" {
		section("Description")
		for _, l := range descriptionLines(page.Description, width-2) {
			line("  " + l)
		}
	}
	table := func(name string, rows []helpRow, first func(string) string, text func(string) string, extra string) {
		if len(rows) == 0 && extra == "" {
			return
		}
		section(name)
		col := 0
		for _, r := range rows {
			if l := utf8.RuneCountInString(r.Name); l <= helpMaxNameCol {
				col = max(col, l)
			}
		}
		col += 2 + 2 // indent and gap
		if col > width/2 {
			col = min(col, max(width/2, 12))
		}
		for _, r := range rows {
			name := "  " + first(r.Name)
			nameLen := 2 + utf8.RuneCountInString(r.Name)
			body := wrap(text(r.Text), max(width-col, 20))
			if nameLen+2 > col {
				line(name)
				name, nameLen = "", 0
			}
			for i, l := range body {
				if i == 0 {
					line(name + strings.Repeat(" ", col-nameLen) + l)
				} else {
					line(strings.Repeat(" ", col) + l)
				}
			}
			if len(body) == 0 && name != "" {
				line(name)
			}
		}
		if extra != "" {
			line("  " + extra)
		}
	}
	accent := func(s string) string { return p.paint(s, styleAccent) }
	plain := func(s string) string { return s }
	argName := func(s string) string {
		if placeholderWord(strings.Fields(s)[0]) {
			return p.commandLine(s, 0)
		}
		return p.commandLine(s, len(strings.Fields(s)))
	}
	switches := func(s string) string {
		fields := strings.Fields(s)
		for i, w := range fields {
			fields[i] = p.switchName(w)
		}
		return strings.Join(fields, " ")
	}
	table("Commands", page.Commands, accent, plain, "")
	table("Arguments", page.Arguments, argName, plain, "")
	global := ""
	if page.Global != "" {
		global = page.Global
		if len(page.Switches) == 0 {
			global = ""
		}
	}
	if len(page.Switches) > 0 || global != "" {
		g := global
		if g != "" {
			cmdPart := strings.TrimPrefix(g, "Global switches: ")
			g = "Global switches: " + p.commandLine(cmdPart, 1)
		}
		table("Switches", page.Switches, switches, p.dimParens, g)
	}
	table("Environment", page.Environment, accent, plain, "")
	table("Files", page.Files, plain, plain, "")
	if len(page.Examples) > 0 {
		section("Examples")
		for _, e := range page.Examples {
			line("  " + p.commandLine(e.Cmd, exampleWords(e.Cmd, page.known)))
			for _, l := range wrap(e.Text, width-6) {
				line("      " + l)
			}
		}
	}
	if len(page.SeeAlso) > 0 {
		section("See also")
		parts := make([]string, len(page.SeeAlso))
		for i, s := range page.SeeAlso {
			parts[i] = p.commandLine(s, len(strings.Fields(s)))
		}
		for _, l := range wrap(strings.Join(parts, ", "), width-2) {
			line("  " + l)
		}
	}
	if page.Footer != "" {
		line("")
		line(page.Footer)
	}
	return b.String()
}

// exampleWords counts the leading command words of an example: audit and
// the subcommand names after it.
func exampleWords(cmd string, known map[string]bool) int {
	fields := strings.Fields(cmd)
	n := 1
	for n < len(fields) && known[strings.Join(fields[:n+1], " ")] {
		n++
	}
	return n
}

// commandPaths holds the path of every visible command under root.
func commandPaths(root *cobra.Command) map[string]bool {
	out := map[string]bool{}
	walkCommands(root, func(c *cobra.Command) { out[c.CommandPath()] = true })
	return out
}

// topicSummary is the one-line summary of a topic or a value set.
func topicSummary(name string) string {
	if vs := valueSetNamed(name); vs != nil {
		return vs.Summary
	}
	return topics[name].Summary
}

// descriptionLines lays a Description out width columns wide.
func descriptionLines(text string, width int) []string {
	var out []string
	for i, para := range strings.Split(strings.TrimSpace(text), "\n\n") {
		if i > 0 {
			out = append(out, "")
		}
		lines := strings.Split(para, "\n")
		pre := false
		for _, l := range lines {
			if strings.HasPrefix(l, " ") {
				pre = true
			}
		}
		if !pre {
			out = append(out, wrap(strings.Join(lines, " "), width)...)
			continue
		}
		// a block with indented lines keeps its lines; one too long wraps
		// under its second column
		for _, l := range lines {
			if utf8.RuneCountInString(l) <= width {
				out = append(out, l)
				continue
			}
			ind := hangingIndent(l)
			if ind >= width/2 {
				ind = 4
			}
			head := l[:ind]
			for j, w := range wrap(l[ind:], width-ind) {
				if j == 0 {
					out = append(out, head+w)
				} else {
					out = append(out, strings.Repeat(" ", ind)+w)
				}
			}
		}
	}
	return out
}
