package render

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/environment"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/store"
	"github.com/njhoffman/audit/internal/todo"
)

var now = time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)

var th = config.Thresholds{Warn: 24 * time.Hour, Old: 168 * time.Hour}

func printer(width int) (*Printer, *bytes.Buffer) {
	var b bytes.Buffer
	p := New(&b, true, width)
	p.Now = func() time.Time { return now }
	return p, &b
}

func sampleRun(age time.Duration) *run.Run {
	fin := now.Add(-age)
	return &run.Run{
		Command: "system", Host: "box", StartedAt: fin.Add(-2 * time.Second), FinishedAt: fin, Ignored: 2,
		Stats:  []run.Stat{{Group: "procs", Name: "total", Value: "412"}, {Name: "plain", Value: "x"}},
		Errors: []string{"logs dmesg: permission denied"},
		Findings: []finding.Finding{
			{Command: "system", Check: "logs.oom_kill", Severity: finding.Error, Kind: finding.Issue,
				Subject: "journal", Message: "OOM killer activated (3 hit(s))", Hint: "add swap",
				Details: []string{"a", "b", "c", "d", "e", "f", "g"}},
			{Command: "system", Check: "procs.high_cpu", Severity: finding.Notice, Kind: finding.Issue,
				Subject: "firefox", Message: "93% CPU"},
			{Command: "system", Check: "users.tidy", Severity: finding.Info, Kind: finding.Suggestion,
				Subject: "accounts", Message: "remove unused accounts"},
		},
	}
}

func TestBanner(t *testing.T) {
	p, _ := printer(80)
	if b := p.Banner(sampleRun(time.Hour), th, false, ""); b != "" {
		t.Errorf("fresh scan should have no banner: %q", b)
	}
	cases := []struct {
		age  time.Duration
		want []string
	}{
		{time.Hour, []string{"Saved results from 1h ago"}},
		{3 * 24 * time.Hour, []string{"! Saved results are 3d old", "Run `audit system -r` to rescan."}},
		{30 * 24 * time.Hour, []string{"OUTDATED", "4w old", "to rescan", "┏"}},
	}
	for _, c := range cases {
		b := ansi.Strip(p.Banner(sampleRun(c.age), th, true, "audit system -r"))
		for _, w := range c.want {
			if !strings.Contains(strings.Join(strings.Fields(b), " "), w) {
				t.Errorf("age %s: banner %q missing %q", c.age, b, w)
			}
		}
	}
}

func TestReport(t *testing.T) {
	p, b := printer(100)
	p.Report(sampleRun(3*24*time.Hour), ReportOptions{Thresholds: th, Saved: true})
	out := b.String()
	for _, w := range []string{
		"audit system", "box", "took 2s", "● 1 error  ◆ 1 notice  ○ 1 info  (2 ignored)",
		"Summary", "procs", "total  412", "Scan errors", "permission denied",
		"Issues", "ERROR    logs.oom_kill  journal", "OOM killer activated", "hint: add swap",
		"- e", "(+2 more; display.details sets how many show)", "key system:logs.oom_kill:journal",
		"Suggestions", "users.tidy", "! Saved results",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("report missing %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "- f") {
		t.Errorf("details beyond %d should be hidden", defaultDetails)
	}
	if strings.Index(out, "Issues") > strings.Index(out, "Suggestions") {
		t.Error("issues should come before suggestions")
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("no-color output contains escape codes")
	}
}

func TestReportAllDetailsAndFilter(t *testing.T) {
	p, b := printer(100)
	p.AllDetails = true
	p.Report(sampleRun(0), ReportOptions{Filter: finding.Filter{MinSeverity: finding.Warning}})
	out := b.String()
	if !strings.Contains(out, "- g") {
		t.Error("AllDetails should show every detail")
	}
	if strings.Contains(out, "procs.high_cpu") || !strings.Contains(out, "2 finding(s) hidden by filters") {
		t.Errorf("filter not applied:\n%s", out)
	}
	if strings.Contains(out, "Saved results") {
		t.Error("unsaved run should have no banner")
	}
}

func TestReportAnalysis(t *testing.T) {
	p, b := printer(80)
	r := sampleRun(0)
	r.Analysis = &run.Analysis{Text: "## Top issues\n\n- swap is off", Model: "m1", Level: "brief",
		Cached: true, CreatedAt: now.Add(-2 * time.Hour), CostUSD: 0.01}
	p.Report(r, ReportOptions{})
	out := b.String()
	for _, w := range []string{"AI review", "m1  brief  cached 2h ago  $0.0100", "Top issues", "swap is off"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q:\n%s", w, out)
		}
	}
}

func TestListTruncatesToWidth(t *testing.T) {
	p, b := printer(60)
	r := sampleRun(0)
	r.Findings[1].Message = strings.Repeat("long message ", 20)
	p.List(r, ReportOptions{})
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	var table []string
	for i, l := range lines {
		if strings.HasPrefix(l, "SEVERITY") {
			table = lines[i:]
		}
	}
	if len(table) != 4 {
		t.Fatalf("want header + 3 rows, got:\n%s", b.String())
	}
	for _, l := range table {
		if w := ansi.StringWidth(l); w > 60 {
			t.Errorf("line wider than 60 (%d): %q", w, l)
		}
	}
	if !strings.Contains(table[2], "…") || !strings.Contains(table[3], "(suggestion) accounts") {
		t.Errorf("rows:\n%s", strings.Join(table, "\n"))
	}
}

func TestListUnlimitedWidth(t *testing.T) {
	p, b := printer(0)
	r := sampleRun(0)
	r.Findings[1].Message = strings.Repeat("x", 300)
	p.List(r, ReportOptions{})
	if !strings.Contains(b.String(), strings.Repeat("x", 300)) {
		t.Error("width 0 should not truncate")
	}
}

func TestSummary(t *testing.T) {
	p, b := printer(120)
	p.Summary([]CommandStatus{
		{Command: "system", Thresholds: th, Latest: &store.RunInfo{FinishedAt: now.Add(-2 * time.Hour),
			Counts: finding.Counts{finding.Error: 2, finding.Info: 1}},
			Open: map[todo.Priority]int{todo.High: 2, todo.Low: 1}},
		{Command: "packages", Thresholds: th, Latest: &store.RunInfo{FinishedAt: now.Add(-10 * 24 * time.Hour)}},
		{Command: "repos", Thresholds: th},
	})
	out := b.String()
	for _, w := range []string{"COMMAND", "system", "2h", "● 2  ○ 1  │ ● 2  ◆ 1", "│ OPEN TASKS",
		"findings ● error  ○ info", "│ tasks ● high  ◆ low",
		"packages", "10d", "✓ none", "repos", "never"} {
		if !strings.Contains(out, w) {
			t.Errorf("summary missing %q:\n%s", w, out)
		}
	}
	if cols := separatorColumns(out); len(cols) != 1 {
		t.Errorf("the legend's separator lines up with the table's: columns %v\n%s", cols, out)
	}
}

func TestCountLegendSeparator(t *testing.T) {
	p, _ := printer(0)
	cc := NewCountColumns([]CommandStatus{{Command: "a", Latest: &store.RunInfo{Counts: finding.Counts{finding.Error: 1}},
		Open: map[todo.Priority]int{todo.High: 1}}})
	if l := plain(p.CountLegend(cc, 30)); !slices.Equal(separatorColumns(l), []int{30}) {
		t.Errorf("separator not at column 30: %q", l)
	}
	if l := plain(p.CountLegend(cc, 5)); !strings.Contains(l, "error  │ tasks") {
		t.Errorf("too narrow keeps two spaces: %q", l)
	}
}

func TestOpenCounts(t *testing.T) {
	got := OpenCounts([]todo.Todo{
		{Priority: todo.High, Status: todo.Open}, {Priority: todo.High, Status: todo.InProgress},
		{Priority: todo.Low, Status: todo.Done}, {Priority: todo.Low, Status: todo.WontDo},
	})
	if got[todo.High] != 2 || got[todo.Low] != 0 {
		t.Errorf("%v", got)
	}
}

func TestTodos(t *testing.T) {
	p, b := printer(80)
	p.Todos(nil)
	if !strings.Contains(b.String(), "No tasks match.") {
		t.Error("empty message")
	}
	b.Reset()
	ts := []todo.Todo{
		{ID: 3, Priority: todo.High, Status: todo.InProgress, Command: "system", Title: "Fix OOM"},
		{ID: 7, Priority: todo.Suggestion, Status: todo.WontDo, Command: "environment", Title: "Tidy PATH"},
	}
	p.Todos(ts)
	out := b.String()
	for _, w := range []string{"ID", "PRIORITY", "3   ● high", "in progress", "won't do", "Tidy PATH"} {
		if !strings.Contains(out, w) {
			t.Errorf("todos missing %q:\n%s", w, out)
		}
	}
	b.Reset()
	p.Todo(todo.Todo{ID: 3, Title: "Fix OOM", Priority: todo.High, Status: todo.Open, Key: "system:x:y",
		Note: "after reboot", Details: []string{"one"}, CreatedAt: now})
	out = b.String()
	for _, w := range []string{"#3 Fix OOM", "priority  high", "key       system:x:y", "note      after reboot",
		"- one", "created   2026-10-17"} {
		if !strings.Contains(out, w) {
			t.Errorf("todo missing %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "resolved") {
		t.Error("zero times should be omitted")
	}
	if strings.Contains(out, "vim -q") {
		t.Error("a task without file:line details has no editor line")
	}
	b.Reset()
	p.Todo(todo.Todo{ID: 9, Title: "Fix shellcheck errors in 1 script", Details: []string{"/bin/x:3: SC2086 quote"}})
	if !strings.Contains(b.String(), "editor    vim -q <(audit todo show 9 -l)") {
		t.Errorf("lint task should name the quickfix command:\n%s", b.String())
	}
}

func TestPackages(t *testing.T) {
	p, b := printer(140)
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	p.Now = func() time.Time { return now }
	p.Verbose = true
	invs := []packages.Inventory{
		{Manager: "cargo", Available: true, ManagerVersion: "1.90", Runtime: &packages.Runtime{Name: "rust", Version: "1.90"},
			Packages: []packages.Package{
				{Manager: "cargo", Name: "ripgrep", Version: "14.1.0", RuntimeVersion: "1.88", Source: "crates.io", Executables: []string{"rg"}},
				{Manager: "cargo", Name: "fd-find", Version: "9.0.0", Source: "crates.io"},
				{Manager: "cargo", Name: "mine", Version: "0.1.0", Source: "path:/src/mine"},
			}},
		{Manager: "gh"},
		{Manager: "uv", Available: true, Error: "boom"},
	}
	metas := map[string]packages.Meta{
		"cargo:ripgrep": {Latest: "15.0.0", LatestAt: now.Add(-72 * time.Hour), CheckedAt: now.Add(-3 * time.Hour), Archived: true},
	}
	p.Packages(packages.Annotate(invs, metas, map[string][]string{"cargo:ripgrep": {"search"}}, ""))
	out := b.String()
	for _, w := range []string{"cargo  1.90  rust 1.90  3 package(s)", "registry checked 3 hours ago (1 unchecked)",
		"ripgrep", "14.1.0", "15.0.0 (archived)", "3 days ago", "cargo search", "crates.io", "rg", "unchecked",
		"EXECUTABLES", "gh  not installed", "uv  error: boom", "GAP", "major", "1 behind"} {
		if !strings.Contains(out, w) {
			t.Errorf("packages missing %q:\n%s", w, out)
		}
	}
}

func TestEnvironment(t *testing.T) {
	p, b := printer(100)
	p.Environment(environment.Data{
		EnvSource: "zsh tty",
		Captures: []environment.Capture{
			{Shell: "zsh", Mode: "tty", Duration: 450 * time.Millisecond, Output: []string{"oops"}},
			{Shell: "bash", Mode: "notty", TimedOut: true},
		},
		Scripts: []environment.Script{
			{Path: "/h/.zshrc", Dialect: "zsh", Startup: true, LoadedBy: []string{"zsh"}},
			{Path: "/h/notes.sh", Dialect: "sh"},
			{Path: "/h/bin/tool", Dialect: "bash", Executable: true},
		},
		Syntax: []environment.SyntaxResult{{Path: "/h/notes.sh"}},
		Traced: []string{"/h/.zshrc"},
	})
	out := b.String()
	for _, w := range []string{"zsh    tty    450ms", "timed out", "analyzed env: zsh tty", "startup",
		"not loaded  syntax error  /h/notes.sh", "executable"} {
		if !strings.Contains(out, w) {
			t.Errorf("environment missing %q:\n%s", w, out)
		}
	}
}

func TestWrappedHintHasNoTrailingPadding(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf, true, 40)
	p.findings([]finding.Finding{{Command: "c", Check: "k", Severity: finding.Error, Subject: "s", Message: "m",
		Hint: "Add /a/very/long/path/that/cannot/be/broken/at/spaces/anywhere to PATH"}})
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.HasSuffix(l, " ") {
			t.Errorf("trailing space in %q", l)
		}
	}
}

func TestTrimPadding(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain   \nnext", "plain\nnext"},
		{"\x1b[1mbold\x1b[0m \x1b[0m  ", "\x1b[1mbold\x1b[0m"},
		{"  indented", "  indented"},
		{"", ""},
	}
	for _, c := range cases {
		if got := trimPadding(c.in); got != c.want {
			t.Errorf("trimPadding(%q) = %q want %q", c.in, got, c.want)
		}
	}
}

func TestPackageInfoAndTable(t *testing.T) {
	p, b := printer(120)
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	p.Now = func() time.Time { return now }
	it := packages.Item{
		Package: packages.Package{Manager: "cargo", Name: "ripgrep", Version: "14.1.0", Source: "crates.io",
			Executables: []string{"rg"}},
		Meta: &packages.Meta{Latest: "15.0.0", LatestAt: now.Add(-72 * time.Hour), CheckedAt: now.Add(-time.Hour),
			Installed: "14.1.0", InstalledAt: now.Add(-400 * 24 * time.Hour),
			Description: "line-oriented search", Repo: "https://github.com/BurntSushi/ripgrep", License: "MIT",
			Keywords: []string{"grep", "regex"}, Archived: true, Error: "HTTP 502"},
		Gap:  packages.GapMajor,
		Tags: []string{"cargo", "search"},
	}
	p.PackageInfo(it, []packages.Tag{{Manager: "cargo", ID: "ripgrep", Tag: "search", Source: packages.TagAI}})
	out := b.String()
	if !strings.Contains(out, "14.1.0; released 1 year ago") || strings.Contains(out, "yours") {
		t.Errorf("the installed version is dated once, on its own line:\n%s", out)
	}
	for _, w := range []string{"ripgrep", "14.1.0", "15.0.0", "major", "3 days ago", "1 hour ago", "line-oriented search",
		"https://github.com/BurntSushi/ripgrep", "MIT", "grep, regex", "archived", "HTTP 502", "search (ai)", "cargo (auto)", "rg"} {
		if !strings.Contains(out, w) {
			t.Errorf("info missing %q:\n%s", w, out)
		}
	}

	b.Reset()
	p.PackageInfo(packages.Item{Package: packages.Package{Manager: "uv", Name: "x", Version: "1", Source: "pypi"}}, nil)
	if !strings.Contains(b.String(), "unchecked") || strings.Contains(b.String(), "description") {
		t.Errorf("unchecked package:\n%s", b)
	}

	b.Reset()
	p.Table([]string{"TAG", "PACKAGES"}, [][]string{{"cli", "3"}, {"search", "1"}})
	if out := b.String(); !strings.Contains(out, "TAG") || !strings.Contains(out, "cli") || !strings.Contains(out, "search") {
		t.Errorf("table:\n%s", out)
	}
	b.Reset()
	p.Table([]string{"", ""}, [][]string{{"k", "v"}})
	if out := b.String(); strings.Contains(strings.SplitN(out, "\n", 2)[0], "  \n") || !strings.HasPrefix(strings.TrimSpace(out), "k") {
		t.Errorf("empty titles should print no header:\n%q", out)
	}
}

func TestStatsLayout(t *testing.T) {
	p, b := printer(0)
	p.Home = "/home/u"
	stats := []run.Stat{
		{Group: "scripts", Name: "startup scripts", Value: "791", Note: "bash 352, zsh 193"},
		{Group: "scripts", Name: "syntax failures", Value: "1"},
		{Group: "startup", Name: "zsh notty", Value: "0.45s", Note: "7 unexpected line(s)"},
		{Group: "startup", Name: "bash tty", Value: "0.22s", Extra: true},
		{Group: "zsh", Name: "config", Value: "/home/u/.zshrc", Note: "read"},
	}
	p.stats(stats)
	want := `  scripts
    startup scripts    791  bash 352, zsh 193
    syntax failures      1
  startup
    zsh notty        0.45s  7 unexpected line(s)
    bash tty         0.22s
  zsh
    config           ~/.zshrc  read
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	p.Collapsed, p.Width = true, 44
	p.stats(append([]run.Stat{{Name: "ungrouped", Value: "7"}}, stats...))
	want = `           7 ungrouped
  scripts  791 startup scripts
           1 syntax failures
  startup  0.45s zsh notty
  zsh      config ~/.zshrc
`
	if b.String() != want {
		t.Errorf("collapsed got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestStatsUpdates(t *testing.T) {
	stats := []run.Stat{
		{Group: "managers", Name: "uv", Value: "83", Updates: &run.UpdateCounts{Total: 24, Major: 2, Minor: 15, Patch: 7}},
		{Group: "managers", Name: "gh", Value: "23"},
		{Group: "managers", Name: "cargo", Value: "83", Updates: &run.UpdateCounts{Total: 9, Patch: 1, NewCommits: 8}},
		{Group: "managers", Name: "apt", Value: "1495", Note: "not rescanned", Updates: &run.UpdateCounts{Total: 79}},
		{Group: "updates", Name: "major", Value: "2"},
	}
	p, b := printer(0)
	p.stats(stats)
	want := `  managers
    uv       83  24 updates  2 major  15 minor  7 patch
    gh       23
    cargo    83   9 updates                     1 patch  8 new commits
    apt    1495  79 updates  not rescanned
  updates
    major     2
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	NewProfile(b, colorprofile.ANSI256, 0).stats(stats)
	codes := map[string]bool{}
	for _, m := range regexp.MustCompile(`38;5;(\d+)m *\d+ (?:major|minor|patch)`).FindAllStringSubmatch(b.String(), -1) {
		codes[m[1]] = true
	}
	if len(codes) != 3 {
		t.Errorf("256 colors: the levels share a color: %v in %q", codes, b.String())
	}
	b.Reset()
	NewProfile(b, colorprofile.TrueColor, 0).stats(stats)
	for name, sgr := range map[string]string{"major": "38;2;77;255;184m2 major", "minor": "38;2;47;196;144m15 minor",
		"patch": "38;2;31;138;107m7 patch", "updates group": "38;2;77;255;184m"} {
		if !strings.Contains(b.String(), sgr) {
			t.Errorf("%s: no %q in %q", name, sgr, b.String())
		}
	}
}

func TestTilde(t *testing.T) {
	for in, want := range map[string]string{
		"/home/u":                      "~",
		"in /home/u/.zshrc: line 2":    "in ~/.zshrc: line 2",
		"/home/u/a:/home/u/b":          "~/a:~/b",
		"/home/u2/x /mnt/home/u/x":     "/home/u2/x /mnt/home/u/x",
		"`shellcheck /home/u/x` fixes": "`shellcheck ~/x` fixes",
		"no paths":                     "no paths",
	} {
		if got := Tilde(in, "/home/u/"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if Tilde("/a", "") != "/a" || Tilde("/a", "/") != "/a" {
		t.Error("empty or root home changes nothing")
	}
}

func TestReportCollapsed(t *testing.T) {
	p, b := printer(60)
	p.Collapsed = true
	p.Home = "/home/u"
	r := sampleRun(0)
	r.Findings = append(r.Findings, finding.Finding{Command: "environment", Check: "shell.shellcheck", Severity: finding.Error,
		Subject: "/home/u/x", Message: "shellcheck reports 5 problems in /home/u/.shell/scripts/ui-widgets/yad/yadcomposite",
		Hint: "Run shellcheck", Details: []string{"line 1"}})
	p.Report(r, ReportOptions{})
	out := b.String()
	if !strings.Contains(out, "  ● shell.shellcheck  ~/x  shellcheck reports 5 problems in…") {
		t.Errorf("collapsed line missing or not cut to the width:\n%s", out)
	}
	for _, gone := range []string{"hint:", "- line 1", "key "} {
		if strings.Contains(out, gone) {
			t.Errorf("collapsed report shows %q:\n%s", gone, out)
		}
	}
}

func TestCollapsedLineNamesSubject(t *testing.T) {
	p, _ := printer(0)
	p.Home = "/home/u"
	for _, c := range []struct{ subject, message, want string }{
		{"apt:chrome", "158.0-1 -> 159.0-1 (major)", "apt:chrome  158.0-1 -> 159.0-1 (major)"},
		{"uv:ruff", "0.1 -> 0.2 (minor)\nmore", "uv:ruff  0.1 -> 0.2 (minor)"},
		{"pnpm:tsc", "tsc is deprecated", "pnpm:tsc  tsc is deprecated"},
		{"gh:ok", "okay (patch)", "gh:ok  okay (patch)"},
		{"system/x.service", "failed: Result=exit-code", "system/x.service  failed: Result=exit-code"},
		{"bash ll", "bash alias ll runs eza", "bash alias ll runs eza"},
		{"/home/u/.cache/x", "~/.cache/x takes 2 GB", "~/.cache/x takes 2 GB"},
		{"/home/u/bin/a.sh", "a.sh: not executable", "a.sh: not executable"},
		{"/home/u/bin/a.sh", "not executable", "~/bin/a.sh  not executable"},
		{"", "nothing to name", "nothing to name"},
		{"only", "", "only"},
	} {
		got := plain(p.findingLine(finding.Finding{Check: "c.d", Severity: finding.Info, Subject: c.subject, Message: c.message}))
		if want := "  ○ c.d  " + c.want; got != want {
			t.Errorf("%q, %q:\n got %q\nwant %q", c.subject, c.message, got, want)
		}
	}
}

func TestCountColumnsAlign(t *testing.T) {
	p, _ := printer(0)
	rows := []CommandStatus{
		{Command: "a", Latest: &store.RunInfo{Counts: finding.Counts{finding.Error: 8, finding.Warning: 88, finding.Info: 54}},
			Open: map[todo.Priority]int{todo.High: 3, todo.Low: 5}},
		{Command: "b", Latest: &store.RunInfo{Counts: finding.Counts{finding.Warning: 4}}, Open: map[todo.Priority]int{todo.Low: 12}},
		{Command: "c", Latest: &store.RunInfo{}},
		{Command: "d"},
	}
	cc := NewCountColumns(rows)
	var got []string
	for _, r := range rows {
		got = append(got, plain(p.RunCounts(cc, r))+" | "+plain(p.TaskCounts(cc, r.Open)))
	}
	want := []string{
		"● 8  ▲ 88  ○ 54 | ● 3  ◆  5",
		"     ▲  4 |      ◆ 12",
		"✓ none | ",
		" | ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if l := plain(p.CountLegend(cc, 0)); l != "findings ● error  ▲ warning  ○ info  │ tasks ● high  ◆ low" {
		t.Errorf("legend %q", l)
	}
	if l := plain(p.CountLegend(NewCountColumns(nil), 0)); l != "" {
		t.Errorf("no counts, no legend: %q", l)
	}
	// Each priority marker is its mapped severity's, and the unmapped
	// ones differ from every severity marker.
	for _, g := range []Glyphs{UnicodeGlyphs, NerdGlyphs} {
		if g.Priority[todo.High] != g.Severity[finding.Error] || g.Priority[todo.Medium] != g.Severity[finding.Warning] ||
			g.Priority[todo.Low] != g.Severity[finding.Notice] {
			t.Errorf("nerd=%v: priorities do not share their severities' markers", g.Nerd)
		}
		for _, m := range g.Severity {
			if m == g.Priority[todo.Suggestion] {
				t.Errorf("nerd=%v: the suggestion marker is a severity's", g.Nerd)
			}
		}
	}
}

func TestNerdGlyphs(t *testing.T) {
	p, b := printer(0)
	p.Glyphs = GlyphsFor(true)
	p.Report(sampleRun(0), ReportOptions{})
	out := b.String()
	for _, w := range []string{"\uf108 audit system", "\uf188 Issues", "\uf057 ERROR", "\uf057 1 error"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q:\n%s", w, out)
		}
	}
	if GlyphsFor(false).Icon("system") != "" || GlyphsFor(true).Icon("nothing") != "" {
		t.Error("Unicode markers have no icons, and an unknown name has none")
	}
}

func TestFixOutcome(t *testing.T) {
	for _, c := range []struct {
		t    todo.Todo
		want string
	}{
		{todo.Todo{ID: 1, Status: todo.Resolved, Source: todo.FromFinding}, "#1 resolved"},
		{todo.Todo{ID: 2, Status: todo.Open, Source: todo.FromAggregate, Command: "configs"}, "#2 is still open: configs still reports it"},
		{todo.Todo{ID: 3, Status: todo.InProgress, Source: todo.Manual}, "#3 was added by hand"},
		{todo.Todo{ID: 4, Status: todo.Open, Source: todo.FromAI}, "#4 is an AI suggestion"},
	} {
		if got := FixOutcome(c.t); !strings.HasPrefix(got, c.want) {
			t.Errorf("%+v: got %q want prefix %q", c.t, got, c.want)
		}
	}
}

func TestPackagesCarriedHeader(t *testing.T) {
	p, b := printer(140)
	now := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	p.Now = func() time.Time { return now }
	invs := []packages.Inventory{{Manager: "apt", Available: true, CarriedFrom: now.Add(-72 * time.Hour),
		Duration: time.Second, Packages: []packages.Package{{Manager: "apt", Name: "vim", Version: "1.0"}}}}
	p.Packages(packages.Annotate(invs, packages.LocalMeta(invs, nil, now), nil, ""))
	out := b.String()
	if !strings.Contains(out, "not rescanned; checked 3 days ago") || strings.Contains(out, "registry checked") {
		t.Errorf("carried header:\n%s", out)
	}
}

func TestRunCountsDelta(t *testing.T) {
	p, _ := printer(0)
	rows := []CommandStatus{
		{Command: "a", Latest: &store.RunInfo{Counts: finding.Counts{finding.Warning: 4}}, Delta: &Delta{Added: 3, Resolved: 5}},
		{Command: "b", Latest: &store.RunInfo{Counts: finding.Counts{finding.Warning: 2}}, Delta: &Delta{Resolved: 1}},
		{Command: "c", Latest: &store.RunInfo{Counts: finding.Counts{finding.Warning: 2}}, Delta: &Delta{}},
		{Command: "d", Latest: &store.RunInfo{Counts: finding.Counts{finding.Warning: 2}}},
	}
	cc := NewCountColumns(rows)
	// The resolved count keeps its column when a row has nothing added.
	for i, want := range []string{"▲ 4  +3 -5", "▲ 2     -1", "▲ 2", "▲ 2"} {
		if got := plain(p.RunCounts(cc, rows[i])); got != want {
			t.Errorf("%s: %q, want %q", rows[i].Command, got, want)
		}
	}
	// Columns are as wide as the widest delta and start where the counts
	// end on every row, whichever severities a row has.
	rows = []CommandStatus{
		{Command: "a", Latest: &store.RunInfo{Counts: finding.Counts{finding.Error: 1, finding.Warning: 12}}, Delta: &Delta{Added: 12}},
		{Command: "b", Latest: &store.RunInfo{Counts: finding.Counts{finding.Error: 3}}, Delta: &Delta{Added: 1, Resolved: 2}},
		{Command: "c", Latest: &store.RunInfo{Counts: finding.Counts{finding.Warning: 1}}, Delta: &Delta{Resolved: 10}},
	}
	cc = NewCountColumns(rows)
	if l := plain(p.CountLegend(cc, 0)); strings.Contains(l, "new") || strings.Contains(l, "resolved") {
		t.Errorf("the deltas are not in the legend: %q", l)
	}
	for i, want := range []string{"● 1  ▲ 12  +12", "● 3         +1  -2", "     ▲  1      -10"} {
		if got := plain(p.RunCounts(cc, rows[i])); got != want {
			t.Errorf("%s: %q, want %q", rows[i].Command, got, want)
		}
	}
}

// separatorColumns are the distinct display columns of the count
// separator over the lines of out that have one.
func separatorColumns(out string) []int {
	seen := map[int]bool{}
	var cols []int
	for _, line := range strings.Split(ansi.Strip(out), "\n") {
		i := strings.Index(line, "│")
		if i < 0 {
			continue
		}
		if c := ansi.StringWidth(line[:i]); !seen[c] {
			seen[c] = true
			cols = append(cols, c)
		}
	}
	return cols
}

// plain is s without escape codes: the Printer's strings are in full color,
// reduced to the profile only as they are written.
func plain(s string) string { return ansi.Strip(s) }

func TestPrinterProfiles(t *testing.T) {
	out := func(profile colorprofile.Profile) string {
		var b strings.Builder
		p := NewProfile(&b, profile, 60)
		p.println(p.heading("Issues") + p.label().Render(" x"))
		p.table([]column{{title: "A"}, {title: "B"}, {title: "C"}}, [][]string{{"1", "2", ""}, {"", "", ""}},
			func(int, int) lipgloss.Style { return p.fg("9").Underline(true) })
		return b.String()
	}
	if got := out(colorprofile.NoTTY); got != "Issues x\nA  B  C\n1  2\n\n" {
		t.Errorf("no color writes no escape codes or trailing spaces: %q", got)
	}
	if got := out(colorprofile.ANSI256); !strings.Contains(got, "38;5;248") {
		t.Errorf("256 colors are kept: %q", got)
	}
	if got := out(colorprofile.ANSI); strings.Contains(got, "38;5") || !strings.Contains(got, "\x1b[") {
		t.Errorf("256 colors become basic ones: %q", got)
	}
}

func TestBannerFitsWidth(t *testing.T) {
	p, _ := printer(60)
	r := sampleRun(0)
	r.FinishedAt = p.Now().Add(-90 * 24 * time.Hour)
	box := p.Banner(r, config.Thresholds{Warn: time.Hour, Old: 2 * time.Hour}, true, "audit system --rescan")
	lines := strings.Split(plain(box), "\n")
	for _, l := range lines {
		if w := ansi.StringWidth(l); w != 60 {
			t.Errorf("banner line is %d wide, want 60: %q", w, l)
		}
	}
	if len(lines) < 4 {
		t.Errorf("want a wrapped box:\n%s", box)
	}
}
