package cmd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/njhoffman/audit/internal/configs"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/run"
)

// fzfRefs runs args and returns the refs of its lines, checking each has one
// tab, no header and a row.
func fzfRefs(t *testing.T, args ...string) string {
	t.Helper()
	r := runArgs(t, args...)
	if r.e != nil {
		t.Fatalf("%q: %v", args, r.e)
	}
	var refs []string
	for _, l := range strings.Split(strings.TrimRight(r.out, "\n"), "\n") {
		if l == "" {
			continue
		}
		ref, row, _ := strings.Cut(l, "\t")
		if ref == "" || strings.TrimSpace(row) == "" || strings.Contains(row, "\t") {
			t.Errorf("%q: line %q", args, l)
		}
		refs = append(refs, ref)
	}
	return strings.Join(refs, " ")
}

func TestFzfLines(t *testing.T) {
	env(t)
	st := seedOperands(t)
	fs := []finding.Finding{
		{Command: "system", Check: "disk.full", Severity: finding.Error, Kind: finding.Issue, Subject: "/", Message: "95% used\nsecond line"},
		{Command: "system", Check: "x.info", Severity: finding.Info, Kind: finding.Issue, Subject: "a\tb", Message: "tabbed\tmessage"},
	}
	if err := st.SaveRun(context.Background(), &run.Run{Command: "system", Host: "h", StartedAt: testNow, FinishedAt: testNow, Findings: fs}); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(configs.Data{Entries: []configs.Entry{{Path: "/c/orphan"}, {Path: "/c/git", Owner: "git"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRun(context.Background(), &run.Run{Command: "configs", Host: "h", StartedAt: testNow, FinishedAt: testNow, Data: data}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ args, want string }{
		{"packages -z", "uv:ruff uv:same uv:mine cargo:same bins:bat bins:loose"},
		{"packages -z -u", "uv:ruff"},
		{"packages -z -f nosuch", ""},
		{"packages -z -m error", ""}, // a finding filter asks for findings
		{"packages outdated --fzf", "uv:ruff"},
		{"packages list --fzf -u", "uv:ruff"},
		{"repos -z", "/r/audit /r/a/dot /r/b/dot /r/local"},
		{"repos -z -t cli", "/r/audit"},
		{"scripts -z", "/s/up.sh /s/a/x /s/b/x"},
		{"scripts -z -l -f brings", "/s/up.sh"},
		{"system -z -m error", "system:disk.full:/"},
		{"todo --fzf", "2 4 1"},
		{"packages tag -z", "uv bins cargo lint local"},
		{"history runs scripts -z", "3"},
		{"configs -O -z", "/c/orphan"},
		{"configs -z", ""}, // without --orphans: the findings
	} {
		if got := fzfRefs(t, strings.Fields(c.args)...); got != c.want {
			t.Errorf("%s: %q, want %q", c.args, got, c.want)
		}
	}
	if r := runArgs(t, "system", "-z"); strings.Count(r.out, "\n") != 2 || strings.Count(r.out, "\t") != 2 {
		t.Errorf("tabs in the data must not add fields: %q", r.out)
	}
	if r := runArgs(t, "packages", "tag", "ruff", "-z"); r.e == nil {
		t.Error("tag PACKAGE --fzf must fail")
	}
	// an output option: it never scans, and is one format at a time
	if r := runArgs(t, "files", "-z"); r.e == nil || !strings.Contains(r.e.Error(), "run `audit files --rescan`") {
		t.Errorf("without saved results: %v", r.e)
	}
	if r := runArgs(t, "packages", "-z", "-j"); r.e == nil {
		t.Error("--fzf with --json must fail")
	}
}

// The rows are colored through the pipe unless colors are off.
func TestFzfLinesColor(t *testing.T) {
	env(t)
	seedOperands(t)
	if r := runArgs(t, "packages", "-z"); strings.Contains(r.out, "\x1b[") {
		t.Errorf("NO_COLOR: %q", r.out)
	}
	t.Setenv("NO_COLOR", "")
	if r := runArgs(t, "packages", "-z", "-u"); !strings.HasPrefix(r.out, "uv:ruff\t\x1b[") {
		t.Errorf("not colored: %q", r.out)
	}
}

// The lists of what audit did and keeps: refs are what their follow-up
// commands take.
func TestFzfLinesOfActions(t *testing.T) {
	cfgHome, _ := env(t)
	hist := filepath.Join(t.TempDir(), ".zsh_history")
	backup := filepath.Join(filepath.Dir(hist), "..zsh_history.audit-backup-1")
	if err := os.WriteFile(filepath.Join(cfgHome, "audit.yaml"), []byte("shell_history: {files: ["+hist+"]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seedOperands(t)
	for _, p := range []string{hist, backup} {
		if err := os.WriteFile(p, []byte(": 1700000000:0;ls\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := fzfRefs(t, "history", "backups", "-z"); got != backup {
		t.Errorf("backups: %q, want %q", got, backup)
	}
	for _, id := range []string{"1", "2"} {
		if r := runArgs(t, "todo", "set", id, "done"); r.e != nil {
			t.Fatal(r.e)
		}
	}
	if got := fzfRefs(t, "history", "runs", "fixes", "-z"); got != "b a" && got != "a b" {
		t.Errorf("fixes: %q", got)
	}
	if got := fzfRefs(t, "history", "runs", "fixes", "-z", "-l", "1"); len(strings.Fields(got)) != 1 {
		t.Errorf("fixes -l 1: %q", got)
	}
}

func TestRuntimeRows(t *testing.T) {
	refs, rows := runtimeRows([]packages.RuntimeStatus{
		{Name: "python", Version: "3.14.1", Lines: []packages.RuntimeLine{{Name: "3.13", Version: "3.13.2"}, {Name: "3.14", Version: "3.14.1", Default: true}}},
		{Name: "go", Version: "1.27.5"}})
	if got := strings.Join(refs, " "); got != "python python python go" || len(rows) != len(refs) {
		t.Errorf("each line belongs to its runtime: %q, %d rows", got, len(rows))
	}
}
