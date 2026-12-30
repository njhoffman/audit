package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/repos"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/scripts"
	"github.com/njhoffman/audit/internal/store"
	"github.com/njhoffman/audit/internal/todo"
)

// complete is what __complete offers: "value<TAB>summary" lines.
func complete(t *testing.T, args ...string) []string {
	t.Helper()
	r := runArgs(t, append([]string{cobra.ShellCompRequestCmd}, args...)...)
	if r.e != nil {
		t.Fatalf("__complete %q: %v", args, r.e)
	}
	var out []string
	for _, l := range strings.Split(r.out, "\n") {
		if strings.Contains(l, "\t") {
			out = append(out, l)
		}
	}
	return out
}

func values(lines []string) string {
	var out []string
	for _, l := range lines {
		v, _, _ := strings.Cut(l, "\t")
		out = append(out, v)
	}
	return strings.Join(out, " ")
}

// seedOperands saves one run of each command operands are read from, and
// tasks.
func seedOperands(t *testing.T) *store.Store {
	t.Helper()
	cfg, _, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	save := func(command string, data any) {
		t.Helper()
		b, err := json.Marshal(data)
		must(err)
		must(st.SaveRun(ctx, &run.Run{Command: command, Host: "h", StartedAt: testNow, FinishedAt: testNow, Data: b}))
	}
	save(packages.Command, packages.Data{Inventories: []packages.Inventory{
		{Manager: "uv", Available: true, Packages: []packages.Package{
			{Manager: "uv", Name: "ruff", Version: "0.9.0", Source: "pypi"},
			{Manager: "uv", Name: "same", Version: "1.0.0", Source: "pypi"},
			{Manager: "uv", Name: "mine", Version: "0.1", Source: "path:/src/mine"}}},
		{Manager: "cargo", Available: true, Packages: []packages.Package{
			{Manager: "cargo", Name: "same", Version: "1.0.0", Source: "crates.io"}}},
		{Manager: "bins", Available: true, Packages: []packages.Package{
			{Manager: "bins", Name: "bat"}, {Manager: "bins", Name: "loose"}}},
	}})
	must(st.SavePackageMeta(ctx, []packages.Meta{
		{Manager: "uv", ID: "ruff", Latest: "0.10.0", Description: "A linter\twith\ntabs", CheckedAt: testNow},
		{Manager: "uv", ID: "same", Latest: "1.0.0", CheckedAt: testNow}}))
	must(st.AddPackageTags(ctx, []packages.Tag{{Manager: "uv", ID: "ruff", Tag: "lint", Source: "user"}}))
	must(st.SaveTrackedBin(ctx, packages.TrackedBin{Name: "bat", Repo: "sharkdp/bat", Version: "v0.24.0"}))
	save(repos.Command, repos.Data{Repos: []repos.Repo{
		{Path: "/r/audit", Host: "github.com", Owner: "me", Name: "audit"},
		{Path: "/r/a/dot", Host: "github.com", Owner: "me", Name: "dot"},
		{Path: "/r/b/dot", Host: "github.com", Owner: "you", Name: "dot"},
		{Path: "/r/local"}}})
	must(st.SetRepoTags(ctx, "github.com/me/audit", []string{"cli"}, false))
	save(scripts.Command, scripts.Data{Scripts: []scripts.Script{
		{Path: "/s/up.sh", Name: "up.sh", Description: "Brings it up"},
		{Path: "/s/a/x", Name: "x", Lang: "bash"}, {Path: "/s/b/x", Name: "x"}}})
	must(st.SaveTodos(ctx, []todo.Todo{
		{Key: "a", Command: "files", Title: "low one", Priority: todo.Low, Status: todo.Open, Source: todo.Source("finding"), CreatedAt: testNow},
		{Key: "b", Command: "repos", Title: "urgent: now", Priority: todo.High, Status: todo.InProgress, Source: todo.Source("finding"), CreatedAt: testNow},
		{Key: "c", Command: "repos", Title: "closed", Priority: todo.High, Status: todo.Done, Source: todo.Source("finding"), CreatedAt: testNow},
		{Key: "manual:d", Command: "manual", Title: "by hand", Priority: todo.Medium, Status: todo.Open, Source: todo.Manual, CreatedAt: testNow}}))
	return st
}

func TestOperandCompletions(t *testing.T) {
	env(t)
	seedOperands(t)
	for _, c := range []struct{ args, want string }{
		{"todo explain", "2 4 1"},
		{"todo show", "2 4 1 3"},
		{"todo rm", "4"},
		{"packages info", "ruff uv:same mine cargo:same bat loose"},
		{"packages update", "ruff"},
		{"packages update ruff", ""},
		{"packages registry", "ruff uv:same cargo:same"},
		{"packages bins track", "loose"},
		{"packages bins untrack", "bat"},
		{"repos info", "audit me/dot you/dot /r/local"},
		{"repos sync audit", "me/dot you/dot /r/local"},
		{"repos tag audit --delete", "cli"},
		{"repos tag me/dot --delete", ""},
		{"scripts info", "up.sh /s/a/x /s/b/x"},
		{"history runs diff", "3 2 1"},
		{"history runs diff 1", ""},
		{"history runs diff nope", ""},
		{"packages tag ruff --delete", "lint"},
		{"packages tag uv:same --delete", ""},
	} {
		if got := values(complete(t, append(strings.Fields(c.args), "")...)); got != c.want {
			t.Errorf("%s: %q, want %q", c.args, got, c.want)
		}
	}
	// a typed manager: qualifies every name
	if got := values(complete(t, "packages", "info", "uv:")); !strings.Contains(got, "uv:ruff") {
		t.Errorf("packages info uv: %q", got)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"todo", "show", ""}, "2\trepos (high, in-progress): urgent: now"},
		{[]string{"packages", "update", ""}, "ruff\tuv 0.9.0 -> 0.10.0: A linter with tabs"},
		{[]string{"packages", "--tag", ""}, "lint\t1 package(s)"},
		{[]string{"packages", "list", "-t", ""}, "lint\t1 package(s)"},
		{[]string{"packages", "tag", "same", ""}, "lint\t1 package(s)"},
		{[]string{"repos", "-t", ""}, "cli\t1 repo(s)"},
		{[]string{"scripts", "describe", ""}, "up.sh\tBrings it up"},
		{[]string{"todo", "-C", ""}, "manual\tThe tasks added by hand with audit todo add"},
	} {
		if got := complete(t, c.args...); !slices.Contains(got, c.want) {
			t.Errorf("%q lacks %q: %q", c.args, c.want, got)
		}
	}
}

func TestBackupCompletion(t *testing.T) {
	env(t)
	seedOperands(t)
	hist := filepath.Join(os.Getenv("HOME"), ".zsh_history")
	bak := filepath.Join(filepath.Dir(hist), "..zsh_history.audit-backup-1")
	for _, f := range []string{hist, bak} {
		if err := os.WriteFile(f, []byte(": 1:0;ls\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "audit.yaml")
	if err := os.WriteFile(cfg, []byte("shell_history:\n  files: ["+hist+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := values(complete(t, "history", "backups", "restore", "")); got != bak {
		t.Errorf("restore offers %q, want %q", got, bak)
	}
}

// A Tab press writes nothing: no config, no database, no migration.
func TestOperandCompletionIsReadOnly(t *testing.T) {
	cfgHome, dataHome := env(t)
	if got := complete(t, "todo", "show", ""); len(got) != 0 {
		t.Errorf("without a database: %q", got)
	}
	for _, d := range []string{cfgHome, dataHome} {
		if entries, _ := os.ReadDir(d); len(entries) > 0 {
			t.Errorf("completion wrote into %s: %v", d, entries)
		}
	}
	st := seedOperands(t)
	cfg, _, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	ro, err := store.OpenReadOnly(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	if err := ro.SetSetting(context.Background(), "k", "v"); err == nil {
		t.Error("a read-only store accepted a write")
	}
	// A writer in the middle of its work does not hold a Tab press up.
	if err := st.SetSetting(context.Background(), "k", "v"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if len(complete(t, "todo", "show", "")) == 0 || time.Since(start) > operandTimeout {
		t.Errorf("completion beside an open writer took %v", time.Since(start))
	}
}

func TestOperandMapsMatchCommands(t *testing.T) {
	root := helpRoot()
	z := zshCompletion(root)
	find := func(path string) *cobra.Command {
		c, rest, err := root.Find(strings.Fields(path)[1:])
		if err != nil || len(rest) > 0 {
			t.Errorf("no command %q", path)
			return root
		}
		return c
	}
	for key, ops := range argOperands {
		i := strings.LastIndex(key, " ")
		c := find(key[:i])
		if !slices.Contains(placeholders(useArgs(c)), key[i+1:]) {
			t.Errorf("argOperands %q: no such argument", key)
		}
		if argValueSet(c, key[i+1:]) != nil {
			t.Errorf("argOperands %q: also a value set", key)
		}
		if !strings.Contains(z, "_audit_operands "+ops.Name+" ") {
			t.Errorf("zsh does not complete %s", key)
		}
	}
	for key := range flagOperands {
		path, flag, _ := strings.Cut(key, " --")
		if find(path).Flags().Lookup(flag) == nil {
			t.Errorf("flagOperands %q: no such switch", key)
		}
	}
	// every ID, REPO, SCRIPT... of the tree has a lookup
	walkCommands(root, func(c *cobra.Command) {
		for _, ph := range placeholders(useArgs(c)) {
			switch ph {
			case "ID", "PACKAGE", "REPO", "SCRIPT", "TAG", "BACKUP":
				if argOperands[c.CommandPath()+" "+ph] == nil {
					t.Errorf("%s %s completes nothing", c.CommandPath(), ph)
				}
			}
		}
	})
}

// The zsh function passes what is typed to __complete and hands its lines
// to _describe, colons escaped.
func TestZshOperandsFunc(t *testing.T) {
	zsh, err := osexec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}
	dir := t.TempDir()
	fake := "#!/bin/sh\nprintf '<%s>' \"$@\" >&3\nprintf 'uv:same\\tuv 1.0: same\\nplain\\tone\\n:36\\n'\n"
	if err := os.WriteFile(filepath.Join(dir, "audit"), []byte(fake), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	script := `exec 3>&1
_describe() { print -r -- " [$*]"; print -rl -- "${(@P)5}" }
_message() { print -r -- "message $*" }
` + zshOperandsFunc + `
words=(info --json 'a\ b' uv:) CURRENT=4 PREFIX=uv:
_audit_operands packages packages/info
words=(info '') CURRENT=2 PREFIX=
_audit_operands repos repos/info
words=(-t '') CURRENT=2 PREFIX=
_audit_operands package-tags packages/list --tag
`
	cmd := osexec.Command(zsh, "-f", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := `<__complete><packages><info><--json><a b><uv:> [-V -t packages packages items]
uv\:same:uv 1.0: same
plain:one
<__complete><repos><info><> [-V -t repos repos items]
uv\:same:uv 1.0: same
plain:one
<__complete><packages><list><--tag><> [-V -t package-tags package tags items]
uv\:same:uv 1.0: same
plain:one
`
	if string(out) != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
}

// The generated script completes operands in a real zsh, from Tab to the
// list: _arguments evaluates its actions, which a stub does not show.
func TestZshCompletesOperands(t *testing.T) {
	zsh, err := osexec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}
	dir := t.TempDir()
	// Answers every request with the words it was asked for.
	fake := "#!/bin/sh\nshift\nprintf 'zz1\\tasked %s\\nzz2\\tother\\n:36\\n' \"$*\"\n"
	if err := os.WriteFile(filepath.Join(dir, "audit"), []byte(fake), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "_audit"), []byte(zshCompletion(helpRoot())), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `zmodload zsh/zpty || exit 77
zpty z "PS1='> ' zsh -f"
read_until() { # text: what z prints until it shows, at most 20s
  local chunk seen= end=$(( SECONDS + 20 ))
  while (( SECONDS < end )); do
    if zpty -r -t z chunk; then seen+=$chunk; [[ $seen == *$1* ]] && break; else sleep 0.05; fi
  done
  print -r -- $seen
}
zpty -w z "autoload -Uz compinit; compinit -D -u; COLUMNS=100; source $DIR/_audit; print rea''dy"
read_until ready >/dev/null
for l in "audit repos info " "audit history runs diff 5 " "audit packages list -t "; do
  zpty -w -n z $'\x15'"$l"$'\t'$'\t'
  read_until 'zz2'
done
zpty -d z
`
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := osexec.CommandContext(ctx, zsh, "-f", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "DIR="+dir, "TERM=dumb",
		"SHELL_HISTORY=off", "HISTFILE=")
	out, err := cmd.CombinedOutput()
	var exit *osexec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 77 {
		t.Skip("zsh has no zpty module")
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"asked repos info", "asked history runs diff 5", "asked packages list --tag"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no completion %q:\n%q", want, out)
		}
	}
}
