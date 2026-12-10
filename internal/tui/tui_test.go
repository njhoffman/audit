package tui

import (
	"context"
	"errors"
	"fmt"
	osexec "os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	bkey "charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/njhoffman/audit/internal/aiusage"
	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/keys"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/store"
	"github.com/njhoffman/audit/internal/todo"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type fake struct {
	rows     []render.CommandStatus
	tasks    []todo.Todo
	rescans  []string
	askFor   string
	answers  []string
	reports  []string
	setCalls []todo.Status
	notes    []string
	failSet  bool
	explains []string
	failAI   bool
	report   string // report text; empty means "report of <command>"
	expanded []bool // the expanded argument of each Report
	fixes    []int64
	resolve  int64 // the task a rescan of its command resolves
	stale    []string
	failScan string // the command whose rescan fails
	pkgs     []packages.Annotated
	updates  [][]string
	actions  []string
	usage    *aiusage.Reading
}

func (f *fake) AIUsage() (*aiusage.Reading, float64) { return f.usage, 90 }

func (f *fake) Packages(context.Context) ([]packages.Annotated, error) { return f.pkgs, nil }

func (f *fake) Fixes(_ context.Context, width int) (string, error) {
	if f.failAI {
		return "", errors.New("store gone")
	}
	return fmt.Sprintf("Tasks fixed (resolved or done):\nsystem 3 at width %d", width), nil
}

// Action: system's action rescans itself, environment's does not, the rest
// have none.

func (f *fake) Action(c string) (string, bool) {
	switch c {
	case "system":
		return "update", true
	case "environment":
		return "clean", false
	}
	return "", false
}

func (f *fake) ActionSession(_ context.Context, c string) (*osexec.Cmd, error) {
	f.actions = append(f.actions, c)
	return osexec.Command("true"), nil
}

func (f *fake) UpdateSession(_ context.Context, refs []string) (*osexec.Cmd, error) {
	f.updates = append(f.updates, refs)
	return osexec.Command("true"), nil
}

func (f *fake) StaleCommands(context.Context) ([]string, error) { return f.stale, nil }

func (f *fake) FixSession(_ context.Context, id int64) (*osexec.Cmd, error) {
	f.fixes = append(f.fixes, id)
	for _, t := range f.tasks {
		if t.ID == id && t.Status.Closed() {
			return nil, fmt.Errorf("#%d is %s", id, t.Status.Label())
		}
	}
	return osexec.Command("true"), nil
}

func (f *fake) Explain(_ context.Context, id int64, _ int, refresh bool) (string, error) {
	f.explains = append(f.explains, fmt.Sprintf("%d:%v", id, refresh))
	if f.failAI {
		return "", errors.New("claude not found")
	}
	return fmt.Sprintf("why #%d happens", id), nil
}

func (f *fake) Statuses(context.Context) ([]render.CommandStatus, error) { return f.rows, nil }

func (f *fake) Report(_ context.Context, c string, _ int, expanded bool) (string, bool, error) {
	f.reports = append(f.reports, c)
	f.expanded = append(f.expanded, expanded)
	if c == "packages" {
		return "", false, nil
	}
	if f.report != "" {
		return f.report, true, nil
	}
	return "report of " + c, true, nil
}

func (f *fake) RescanQuestion(c string) string {
	if c == f.askFor {
		return "Include more?"
	}
	return ""
}

func (f *fake) AnswerRescan(c string, yes bool) {
	f.answers = append(f.answers, fmt.Sprintf("%s=%t", c, yes))
}

func (f *fake) Rescan(_ context.Context, c string) (int, error) {
	f.rescans = append(f.rescans, c)
	if c == f.failScan {
		return 0, errors.New("boom")
	}
	for i := range f.tasks {
		if f.tasks[i].ID == f.resolve && f.tasks[i].Command == c {
			f.tasks[i].Status = todo.Resolved
		}
	}
	return 3, nil
}

func (f *fake) Todos(context.Context) ([]todo.Todo, error) {
	return append([]todo.Todo(nil), f.tasks...), nil
}

func (f *fake) SetStatus(_ context.Context, id int64, s todo.Status) (todo.Todo, error) {
	if f.failSet {
		return todo.Todo{}, errors.New("db locked")
	}
	f.setCalls = append(f.setCalls, s)
	for i := range f.tasks {
		if f.tasks[i].ID == id {
			f.tasks[i].Status = s
			return f.tasks[i], nil
		}
	}
	return todo.Todo{}, errors.New("no task")
}

func (f *fake) SetNote(_ context.Context, id int64, note string) (todo.Todo, error) {
	f.notes = append(f.notes, note)
	for i := range f.tasks {
		if f.tasks[i].ID == id {
			f.tasks[i].Note = note
			return f.tasks[i], nil
		}
	}
	return todo.Todo{}, errors.New("no task")
}

func newFake() *fake {
	th := config.Thresholds{Warn: 24 * time.Hour, Old: 7 * 24 * time.Hour}
	return &fake{
		rows: []render.CommandStatus{
			{Command: "system", Thresholds: th, Latest: &store.RunInfo{FinishedAt: now.Add(-time.Hour),
				Counts: finding.Counts{finding.Error: 2}}, Open: map[todo.Priority]int{todo.High: 2}},
			{Command: "environment", Thresholds: th, Latest: &store.RunInfo{FinishedAt: now.Add(-10 * 24 * time.Hour)}},
			{Command: "packages", Thresholds: th},
		},
		tasks: []todo.Todo{
			{ID: 1, Command: "system", Title: "fix sshd", Priority: todo.High, Status: todo.Open, Hint: "edit sshd_config", Source: todo.FromFinding},
			{ID: 2, Command: "packages", Title: "remove orphan", Priority: todo.Low, Status: todo.Open, Source: todo.FromFinding},
			{ID: 3, Command: "system", Title: "old thing", Priority: todo.Medium, Status: todo.Done, Source: todo.FromFinding},
		},
	}
}

// drive runs cmd and feeds every message it produces back into the model,
// following batches, until nothing is left. Spinner ticks are dropped so
// the loop ends.
func drive(t *testing.T, m *Model, cmd tea.Cmd) {
	t.Helper()
	queue := []tea.Cmd{cmd}
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 100 {
			t.Fatal("message loop did not settle")
		}
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		msg := c()
		switch msg := msg.(type) {
		case tea.BatchMsg:
			queue = append(queue, msg...)
			continue
		case tea.QuitMsg, nil:
			continue
		}
		if name := fmt.Sprintf("%T", msg); strings.HasPrefix(name, "spinner.") || strings.HasPrefix(name, "cursor.") {
			continue
		}
		_, next := m.Update(msg)
		queue = append(queue, next)
	}
}

// view is the screen without its colors.
func view(m *Model) string { return ansi.Strip(m.view()) }

func key(t *testing.T, m *Model, k string) {
	t.Helper()
	var msg tea.KeyPressMsg
	switch k {
	case "enter":
		msg.Code = tea.KeyEnter
	case "esc":
		msg.Code = tea.KeyEsc
	case "down":
		msg.Code = tea.KeyDown
	default:
		msg.Code, _ = utf8.DecodeRuneInString(k)
		msg.Text = k
	}
	_, cmd := m.Update(msg)
	drive(t, m, cmd)
}

func start(t *testing.T, f *fake, opts ...Option) *Model {
	t.Helper()
	m := New(context.Background(), f, append([]Option{WithClock(func() time.Time { return now })}, opts...)...)
	drive(t, m, m.Init())
	_, cmd := m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	drive(t, m, cmd)
	return m
}

func TestDashboardShowsCommandsAndAges(t *testing.T) {
	m := start(t, newFake())
	v := view(m)
	for _, s := range []string{"system", "environment", "packages", "1h", "10d", "never", "● 2       │ ● 2", "│ OPEN TASKS", "findings ● error", "│ tasks ● high", "✓ none"} {
		if !strings.Contains(v, s) {
			t.Errorf("dashboard missing %q:\n%s", s, v)
		}
	}
	// Every separator, the legend's included, sits in one column.
	cols := map[int]bool{}
	for _, line := range strings.Split(ansi.Strip(v), "\n") {
		if i := strings.Index(line, "│"); i >= 0 {
			cols[ansi.StringWidth(line[:i])] = true
		}
	}
	if len(cols) != 1 {
		t.Errorf("separators in columns %v:\n%s", cols, v)
	}
}

func TestDashboardDescribesSelectedCommand(t *testing.T) {
	m := start(t, newFake(), WithDescriptions(map[string]string{"system": "Scan processes", "environment": "Check the shell"}))
	if v := view(m); !strings.Contains(v, "Scan processes") || strings.Contains(v, "Check the shell") {
		t.Errorf("the first row's description:\n%s", v)
	}
	key(t, m, "j")
	if v := view(m); !strings.Contains(v, "Check the shell") || strings.Contains(v, "Scan processes") {
		t.Errorf("the description follows the cursor:\n%s", v)
	}
	key(t, m, "j") // packages: no description, no line
	if v := view(m); strings.Contains(v, "Check the shell") || strings.Contains(v, "Scan processes") {
		t.Errorf("no description for packages:\n%s", v)
	}
}

func TestDashboardOpensReport(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "j")
	key(t, m, "enter")
	if m.screen != screenReport || m.reportCmd != "environment" {
		t.Fatalf("screen=%v cmd=%q", m.screen, m.reportCmd)
	}
	if !strings.Contains(view(m), "report of environment") {
		t.Errorf("report not shown:\n%s", view(m))
	}
	key(t, m, "esc")
	if m.screen != screenDashboard {
		t.Error("esc should return to the dashboard")
	}
}

func TestNeverRunReportOffersScan(t *testing.T) {
	m := start(t, newFake())
	key(t, m, "j")
	key(t, m, "j")
	key(t, m, "j") // stays on the last row
	key(t, m, "enter")
	if m.reportCmd != "packages" || !strings.Contains(view(m), "never run") {
		t.Errorf("want never-run notice for packages:\n%s", view(m))
	}
}

func TestRescanFromDashboard(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "r")
	if len(f.rescans) != 1 || f.rescans[0] != "system" {
		t.Fatalf("rescans %v", f.rescans)
	}
	if m.busy != "" || !strings.Contains(view(m), "system scanned; 3 task(s) updated") {
		t.Errorf("want completion status:\n%s", view(m))
	}
}

func TestRescanFromReportReloadsIt(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "enter")
	key(t, m, "r")
	if len(f.rescans) != 1 || len(f.reports) < 2 {
		t.Errorf("rescans=%v reports=%v", f.rescans, f.reports)
	}
}

func TestTodosChangeStatusAndNote(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "t")
	if m.screen != screenTodos || len(m.tasks) != 2 {
		t.Fatalf("screen=%v tasks=%d", m.screen, len(m.tasks))
	}
	if !strings.Contains(view(m), "edit sshd_config") {
		t.Errorf("selected task's hint should show:\n%s", view(m))
	}
	key(t, m, "i")
	if len(f.setCalls) != 1 || f.setCalls[0] != todo.InProgress {
		t.Fatalf("set calls %v", f.setCalls)
	}
	key(t, m, "d")
	if len(m.tasks) != 1 {
		t.Errorf("done task should drop out of the open list, have %d", len(m.tasks))
	}
	key(t, m, "a")
	if len(m.tasks) != 3 {
		t.Errorf("a should show closed tasks, have %d", len(m.tasks))
	}

	key(t, m, "n")
	if m.input != inputNote {
		t.Fatal("n should open the note field")
	}
	for _, r := range "later" {
		key(t, m, string(r))
	}
	key(t, m, "q") // typed into the field, not quit
	key(t, m, "enter")
	if len(f.notes) != 1 || f.notes[0] != "laterq" {
		t.Errorf("notes %v", f.notes)
	}
}

func TestTodosSearchAndCommandFilter(t *testing.T) {
	m := start(t, newFake())
	key(t, m, "t")
	key(t, m, "/")
	for _, r := range "orphan" {
		key(t, m, string(r))
	}
	if len(m.tasks) != 1 || m.tasks[0].ID != 2 {
		t.Errorf("search should narrow live: %v", m.tasks)
	}
	key(t, m, "esc")
	if len(m.tasks) != 2 {
		t.Errorf("esc should clear the search, have %d", len(m.tasks))
	}
	key(t, m, "c")
	if m.filter.Command != "system" || len(m.tasks) != 1 {
		t.Errorf("c should filter to the first command: %q %d", m.filter.Command, len(m.tasks))
	}
	key(t, m, "c")
	key(t, m, "c")
	if m.filter.Command != "" {
		t.Errorf("c should cycle back to all, got %q", m.filter.Command)
	}
}

func TestSetStatusErrorShows(t *testing.T) {
	f := newFake()
	f.failSet = true
	m := start(t, f)
	key(t, m, "t")
	key(t, m, "d")
	if !strings.Contains(view(m), "db locked") {
		t.Errorf("error not shown:\n%s", view(m))
	}
}

func TestStandaloneTodosQuitOnEsc(t *testing.T) {
	m := start(t, newFake(), StartInTodos(todo.Filter{Command: "packages"}))
	if m.screen != screenTodos || len(m.tasks) != 1 {
		t.Fatalf("screen=%v tasks=%d", m.screen, len(m.tasks))
	}
	_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	if cmd == nil {
		t.Fatal("esc should quit")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Error("esc should quit a standalone task list")
	}
}

func TestEmptyTodos(t *testing.T) {
	f := newFake()
	f.tasks = nil
	m := start(t, f)
	key(t, m, "t")
	key(t, m, "d")
	key(t, m, "n")
	if m.input != inputNone || !strings.Contains(view(m), "No tasks match") {
		t.Errorf("empty list should ignore edits:\n%s", view(m))
	}
}

func TestTodosExplain(t *testing.T) {
	f := newFake()
	m := start(t, f, StartInTodos(todo.Filter{}))
	key(t, m, "e")
	if m.screen != screenExplain || !strings.Contains(view(m), "why #1 happens") ||
		!strings.Contains(view(m), "audit todo explain 1") || !strings.Contains(view(m), "r ask again") {
		t.Fatalf("explain screen:\n%s", view(m))
	}
	key(t, m, "r")
	if strings.Join(f.explains, ",") != "1:false,1:true" {
		t.Errorf("r asks again without the cache: %v", f.explains)
	}
	key(t, m, "esc")
	if m.screen != screenTodos {
		t.Errorf("esc goes back to the tasks, not out: %v", m.screen)
	}

	f.failAI = true
	key(t, m, "down")
	key(t, m, "e")
	if !strings.Contains(view(m), "claude not found") || !strings.Contains(view(m), "could not answer") {
		t.Errorf("an AI failure shows:\n%s", view(m))
	}
}

func TestTaskDetailScreen(t *testing.T) {
	f := newFake()
	f.tasks[0].Details = []string{"/etc/ssh/sshd_config:12: PermitRootLogin yes", "/etc/ssh/sshd_config:40: PasswordAuthentication yes"}
	m := start(t, f, StartInTodos(todo.Filter{}))
	key(t, m, "enter")
	v := view(m)
	if m.screen != screenTask || !strings.Contains(v, "audit todo show 1") || !strings.Contains(v, "edit sshd_config") ||
		!strings.Contains(v, "/etc/ssh/sshd_config:40: PasswordAuthentication yes") || !strings.Contains(v, "2 file location(s)") {
		t.Fatalf("detail screen:\n%s", v)
	}
	t.Setenv("VISUAL", "true")
	if cmd := m.edit(m.shown); cmd == nil {
		t.Error("a task with locations should open the editor")
	}
	key(t, m, "d")
	if m.screen != screenTask {
		t.Errorf("status keys on the detail screen must not leave it: %v", m.screen)
	}
	key(t, m, "esc")
	if m.screen != screenTodos {
		t.Fatalf("esc returns to the tasks: %v", m.screen)
	}
	key(t, m, "down")
	key(t, m, "v")
	if !m.statusErr || !strings.Contains(m.status, "names no file:line locations") {
		t.Errorf("v without locations: %q", m.status)
	}
}

func TestCustomKeys(t *testing.T) {
	f := newFake()
	m := start(t, f, WithKeys(keys.Map{keys.StatusDone: {"x", "ctrl+x"}, keys.Down: {"n"}, keys.ShowTasks: {"T"},
		keys.Note: {"N"}, keys.CycleCommand: {}}))
	key(t, m, "t")
	if m.screen != screenDashboard {
		t.Fatal("t is no longer bound to tasks")
	}
	key(t, m, "n")
	if m.cursor != 1 {
		t.Errorf("n moves down, cursor=%d", m.cursor)
	}
	key(t, m, "T")
	if m.screen != screenTodos {
		t.Fatalf("T opens tasks, screen=%v", m.screen)
	}
	key(t, m, "d")
	if len(f.setCalls) != 0 {
		t.Errorf("d is unbound: %v", f.setCalls)
	}
	key(t, m, "x")
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'x', Mod: tea.ModCtrl})
	drive(t, m, cmd)
	if len(f.setCalls) != 2 || f.setCalls[0] != todo.Done || f.setCalls[1] != todo.Done {
		t.Errorf("x and ctrl+x both mark done: %v", f.setCalls)
	}
	key(t, m, "c")
	if m.filter.Command != "" {
		t.Errorf("cycle_command is unbound: %q", m.filter.Command)
	}
	h := m.help()
	for _, want := range []string{"x done", "n/k move", "N note"} {
		if !strings.Contains(h, want) {
			t.Errorf("help %q missing %q", h, want)
		}
	}
	if strings.Contains(h, "command") || strings.Contains(h, "d done") {
		t.Errorf("help shows unbound or replaced keys: %q", h)
	}
}

func TestScrollKeys(t *testing.T) {
	f := newFake()
	f.report = strings.Repeat("line\n", 200)
	m := start(t, f)
	key(t, m, "enter")
	key(t, m, "G")
	if !m.report.AtBottom() {
		t.Error("G goes to the bottom")
	}
	key(t, m, "g")
	if !m.report.AtTop() {
		t.Error("g goes to the top")
	}
	key(t, m, " ")
	if m.report.YOffset() == 0 {
		t.Error("space pages down")
	}
	before := m.report.View()
	key(t, m, "l")
	if m.screen != screenReport || m.report.View() != before {
		t.Error("l neither leaves the report nor scrolls sideways")
	}
}

func TestToggleDetails(t *testing.T) {
	f := newFake()
	f.report = strings.Repeat("line\n", 200)
	m := start(t, f)
	key(t, m, "enter")
	key(t, m, "G")
	key(t, m, "x")
	if !reflect.DeepEqual(f.expanded, []bool{false, true}) {
		t.Errorf("reports start collapsed and x expands them: %v", f.expanded)
	}
	if !m.report.AtBottom() {
		t.Error("the toggled report keeps its scroll position")
	}
	key(t, m, "x")
	if f.expanded[len(f.expanded)-1] {
		t.Error("x collapses them again")
	}
	if !strings.Contains(m.help(), "x details") {
		t.Errorf("help: %s", m.help())
	}
}

func TestTaskListMarkersAndColumns(t *testing.T) {
	m := start(t, newFake(), StartInTodos(todo.Filter{ShowClosed: true}))
	v := view(m)
	for _, s := range []string{"PRIORITY", "● high", "◆ low", "▲ medium", "done", "fix sshd", "F fix"} {
		if !strings.Contains(v, s) {
			t.Errorf("task list missing %q:\n%s", s, v)
		}
	}
	nerd := start(t, newFake(), StartInTodos(todo.Filter{}), WithGlyphs(render.NerdGlyphs))
	if v := view(nerd); !strings.Contains(v, render.NerdGlyphs.Icons["system"]+" system") ||
		!strings.Contains(v, render.NerdGlyphs.Priority[todo.High]+" high") {
		t.Errorf("nerd icons missing:\n%s", v)
	}
}

func TestTaskListShowsSectionFirst(t *testing.T) {
	f := newFake()
	f.tasks = append(f.tasks, todo.Todo{ID: 4, Command: "system", Title: "rotate logs", Priority: todo.Low, Status: todo.Open})
	m := start(t, f)
	key(t, m, "j")
	key(t, m, "j") // packages
	key(t, m, "t")
	if ids := taskIDs(m.tasks); ids != "2,1,4" {
		t.Errorf("packages' tasks first, then the rest in order: %s", ids)
	}
	if sel := m.selected(); sel == nil || sel.ID != 2 {
		t.Errorf("cursor starts on the section's first task: %+v", sel)
	}
	if !strings.Contains(view(m), "other commands") {
		t.Errorf("divider missing:\n%s", view(m))
	}
	key(t, m, "c")
	if strings.Contains(view(m), "other commands") || taskIDs(m.tasks) != "1,4" {
		t.Errorf("a command filter drops the section split: %s\n%s", taskIDs(m.tasks), view(m))
	}
	key(t, m, "c")
	key(t, m, "c")
	key(t, m, "esc")

	key(t, m, "k")
	key(t, m, "k")
	key(t, m, "enter") // system's report
	key(t, m, "t")
	if ids := taskIDs(m.tasks); ids != "1,4,2" {
		t.Errorf("from a report its command's tasks come first: %s", ids)
	}
	key(t, m, "esc")
	m.rows = nil
	key(t, m, "t")
	if ids := taskIDs(m.tasks); ids != "1,2,4" || strings.Contains(view(m), "other commands") {
		t.Errorf("no section without a dashboard row: %s", ids)
	}
}

func taskIDs(ts []todo.Todo) string {
	ids := make([]string, len(ts))
	for i, t := range ts {
		ids[i] = fmt.Sprint(t.ID)
	}
	return strings.Join(ids, ",")
}

func TestTaskListScrolls(t *testing.T) {
	f := newFake()
	f.tasks = nil
	for i := 1; i <= 40; i++ {
		f.tasks = append(f.tasks, todo.Todo{ID: int64(i), Command: "system", Title: fmt.Sprintf("task %02d", i), Priority: todo.Medium, Status: todo.Open})
	}
	m := start(t, f, StartInTodos(todo.Filter{}))
	if strings.Contains(view(m), "task 40") {
		t.Fatal("40 rows do not fit in 30 lines")
	}
	key(t, m, "G")
	if sel := m.selected(); sel == nil || sel.ID != 40 || !strings.Contains(view(m), "task 40") {
		t.Errorf("G selects and shows the last task:\n%s", view(m))
	}
	key(t, m, "g")
	if sel := m.selected(); sel.ID != 1 || !strings.Contains(view(m), "task 01") {
		t.Errorf("g goes back to the top")
	}
	key(t, m, " ")
	if sel := m.selected(); sel.ID == 1 {
		t.Error("space pages down")
	}
	if lines := strings.Count(view(m), "\n"); lines >= 30 {
		t.Errorf("view is %d lines, taller than the window", lines)
	}
}

func TestTaskTableKeepsDividerAndCursorVisible(t *testing.T) {
	tt := taskTable{height: 3}
	ts := make([]todo.Todo, 6)
	tt.setRows(ts, 2) // lines: 0 1 divider 3 4 5 6
	if tt.lines() != 7 {
		t.Fatalf("lines %d", tt.lines())
	}
	tt.move(2) // row 2, line 3
	if tt.offset != 1 {
		t.Errorf("row 2 sits under the divider, which should show: offset %d", tt.offset)
	}
	tt.bottom()
	if tt.cursor != 5 || tt.offset != 4 {
		t.Errorf("bottom: cursor %d offset %d", tt.cursor, tt.offset)
	}
	tt.move(-100)
	if tt.cursor != 0 || tt.offset != 0 {
		t.Errorf("top clamps: cursor %d offset %d", tt.cursor, tt.offset)
	}
	tt.setRows(nil, 0)
	if tt.selected() != nil || tt.view(80, render.UnicodeGlyphs, "", cursorStyle) == "" {
		t.Error("an empty table selects nothing but still has a header")
	}
}

func TestFixTask(t *testing.T) {
	f := newFake()
	f.resolve = 1
	m := start(t, f, StartInTodos(todo.Filter{}))
	key(t, m, "F")
	if len(f.fixes) != 1 || f.fixes[0] != 1 {
		t.Fatalf("F starts a session for the selected task: %v", f.fixes)
	}
	// tea.ExecProcess runs audit todo fix, which rescans; deliver its end
	// with the task it resolved.
	f.tasks[0].Status = todo.Resolved
	_, cmd := m.Update(fixMsg{task: f.tasks[0]})
	drive(t, m, cmd)
	if len(f.rescans) != 0 || !strings.Contains(m.status, "#1 resolved") {
		t.Errorf("the tasks reload and the outcome shows, without a second rescan: %v %q", f.rescans, m.status)
	}

	f.resolve = 0
	_, cmd = m.Update(fixMsg{task: f.tasks[1]})
	drive(t, m, cmd)
	if !strings.Contains(m.status, "#2 is still open: packages still reports it") {
		t.Errorf("unresolved: %q", m.status)
	}

	manual := todo.Todo{ID: 9, Command: "system", Title: "by hand", Status: todo.Open, Source: todo.Manual}
	f.tasks = append(f.tasks, manual)
	n := len(f.rescans)
	_, cmd = m.Update(fixMsg{task: manual})
	drive(t, m, cmd)
	if len(f.rescans) != n || !strings.Contains(m.status, "added by hand") {
		t.Errorf("a manual task is not rescanned: %v %q", f.rescans, m.status)
	}

	_, cmd = m.Update(fixMsg{task: manual, err: errors.New("exit status 1")})
	drive(t, m, cmd)
	if !m.statusErr || !strings.Contains(m.status, "fix: exit status 1") {
		t.Errorf("a failed session shows: %q", m.status)
	}

	key(t, m, "a")
	for m.selected() != nil && !m.selected().Status.Closed() {
		key(t, m, "j")
	}
	key(t, m, "F")
	if !m.statusErr || !strings.Contains(m.status, "is resolved") && !strings.Contains(m.status, "is done") {
		t.Errorf("a closed task is refused: %q", m.status)
	}
}

func TestRescanQuestion(t *testing.T) {
	f := newFake()
	f.askFor = "system"
	m := start(t, f)
	key(t, m, "r")
	if len(f.rescans) != 0 || !strings.Contains(view(m), "Include more? [y/n, esc cancels]") {
		t.Fatalf("waits for an answer: %v\n%s", f.rescans, view(m))
	}
	key(t, m, "j")
	if len(f.rescans) != 0 || m.cursor != 0 {
		t.Errorf("other keys wait: %v %d", f.rescans, m.cursor)
	}
	key(t, m, "esc")
	if len(f.rescans) != 0 || len(f.answers) != 0 || strings.Contains(view(m), "Include more?") {
		t.Errorf("esc cancels: %v %v\n%s", f.rescans, f.answers, view(m))
	}
	key(t, m, "r")
	key(t, m, "n")
	if !reflect.DeepEqual(f.answers, []string{"system=false"}) || len(f.rescans) != 1 {
		t.Errorf("no still scans: %v %v", f.answers, f.rescans)
	}
	key(t, m, "r")
	key(t, m, "y")
	if !reflect.DeepEqual(f.answers, []string{"system=false", "system=true"}) || len(f.rescans) != 2 {
		t.Errorf("yes: %v %v", f.answers, f.rescans)
	}
}

func TestRescanStaleSweepsInOrder(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "R")
	if len(f.rescans) != 0 || !strings.Contains(view(m), "every command is fresh") {
		t.Fatalf("nothing stale: %v\n%s", f.rescans, view(m))
	}
	f.stale = []string{"environment", "packages", "system"}
	key(t, m, "R")
	if !reflect.DeepEqual(f.rescans, f.stale) {
		t.Fatalf("rescans %v", f.rescans)
	}
	if m.busy != "" || m.sweep != nil || !strings.Contains(view(m), "3 of 3 scanned; 9 task(s) updated") {
		t.Errorf("want the sweep summary:\n%s", view(m))
	}
}

func TestRescanStaleAsksOnceAndReportsFailures(t *testing.T) {
	f := newFake()
	f.stale, f.askFor, f.failScan = []string{"system", "packages", "environment"}, "packages", "system"
	m := start(t, f)
	key(t, m, "R")
	if len(f.rescans) != 0 || !strings.Contains(view(m), "Include more? [y/n, esc cancels]") {
		t.Fatalf("asks before the sweep: %v\n%s", f.rescans, view(m))
	}
	key(t, m, "esc")
	if len(f.rescans) != 0 || m.askSweep != nil {
		t.Fatalf("esc cancels the sweep: %v", f.rescans)
	}
	key(t, m, "R")
	key(t, m, "y")
	if !reflect.DeepEqual(f.answers, []string{"packages=true"}) || !reflect.DeepEqual(f.rescans, f.stale) {
		t.Fatalf("answers %v rescans %v", f.answers, f.rescans)
	}
	v := view(m)
	if !m.statusErr || !strings.Contains(v, "2 of 3 scanned; 6 task(s) updated; failed: system: boom") {
		t.Errorf("a failure does not stop the sweep and is reported:\n%s", v)
	}
}

func TestRescanStaleMarksQueuedRows(t *testing.T) {
	f := newFake()
	m := start(t, f)
	m.sweep = &sweep{queue: []string{"packages"}, total: 2}
	m.busy = "environment"
	lines := strings.Split(view(m), "\n")
	for _, l := range lines {
		if strings.Contains(l, "packages") && strings.Contains(l, "never") && !strings.Contains(l, "·") {
			t.Errorf("a queued row is marked: %q", l)
		}
		if strings.Contains(l, "system") && strings.Contains(l, "·") {
			t.Errorf("a row outside the sweep is not: %q", l)
		}
	}
	key(t, m, "R")
	if !strings.Contains(view(m), "wait for environment to finish") {
		t.Errorf("a second sweep waits:\n%s", view(m))
	}
}

func pkgFixture() []packages.Annotated {
	item := func(m, n, v, latest string, gap packages.Gap) packages.Item {
		return packages.Item{Package: packages.Package{Manager: m, Name: n, Version: v, Source: "pypi"},
			Meta: &packages.Meta{Latest: latest, CheckedAt: now}, Gap: gap}
	}
	return []packages.Annotated{
		{Inventory: packages.Inventory{Manager: "uv"}, Items: []packages.Item{
			item("uv", "ruff", "0.8.0", "0.9.0", packages.GapMinor), item("uv", "black", "24.1", "24.1", packages.GapCurrent)}},
		{Inventory: packages.Inventory{Manager: "cargo"}, Items: []packages.Item{item("cargo", "bat", "0.24.0", "0.25.0", packages.GapMinor)}},
	}
}

func TestPackagesScreen(t *testing.T) {
	f := newFake()
	f.pkgs = pkgFixture()
	m := start(t, f)
	key(t, m, "p")
	v := view(m)
	if m.screen != screenPackages || !strings.Contains(v, "2 outdated of 3") || !strings.Contains(v, "ruff") ||
		!strings.Contains(v, "bat") || strings.Contains(v, "black") {
		t.Fatalf("outdated packages, manager order:\n%s", v)
	}
	if strings.Index(v, "bat") > strings.Index(v, "ruff") {
		t.Errorf("cargo sorts before uv:\n%s", v)
	}
	key(t, m, "a")
	if v := view(m); !strings.Contains(v, "all 3") || !strings.Contains(v, "black") {
		t.Errorf("a lists them all:\n%s", v)
	}
	key(t, m, "a")

	// U with nothing marked updates the package under the cursor.
	key(t, m, "U")
	if len(f.updates) != 1 || !reflect.DeepEqual(f.updates[0], []string{"cargo:bat"}) {
		t.Fatalf("updates %v", f.updates)
	}
	// m marks and moves down; U then runs every marked package.
	key(t, m, "m")
	key(t, m, "m")
	if v := view(m); !strings.Contains(v, "2 marked") || !strings.Contains(v, "* cargo") {
		t.Errorf("marked rows:\n%s", v)
	}
	key(t, m, "U")
	if len(f.updates) != 2 || !reflect.DeepEqual(f.updates[1], []string{"cargo:bat", "uv:ruff"}) {
		t.Fatalf("updates %v", f.updates)
	}
	// When the update exits, packages is rescanned, the marks are cleared
	// and the list reloads.
	_, cmd := m.Update(updateMsg{})
	drive(t, m, cmd)
	if f.rescans[len(f.rescans)-1] != "packages" || len(m.pkg.marked) != 0 || m.screen != screenPackages {
		t.Errorf("after the update: rescans %v marked %v", f.rescans, m.pkg.marked)
	}
	key(t, m, "esc")
	if m.screen != screenDashboard {
		t.Errorf("esc goes back to the dashboard: %v", m.screen)
	}
}

func TestPackagesScreenEmpty(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "p")
	if v := view(m); !strings.Contains(v, "No saved packages run.") {
		t.Errorf("never scanned:\n%s", v)
	}
	key(t, m, "U")
	if len(f.updates) != 0 {
		t.Errorf("nothing to update: %v", f.updates)
	}
	f.pkgs = pkgFixture()[:1]
	f.pkgs[0].Items = f.pkgs[0].Items[1:]
	key(t, m, "esc")
	key(t, m, "p")
	if v := view(m); !strings.Contains(v, "Every package is up to date.") {
		t.Errorf("all current:\n%s", v)
	}
}

func TestTasksNewFilter(t *testing.T) {
	f := newFake()
	f.tasks[0].CreatedAt, f.tasks[0].LastSeenAt = now, now
	f.tasks[1].CreatedAt, f.tasks[1].LastSeenAt = now.Add(-time.Hour), now
	m := start(t, f)
	key(t, m, "t")
	if len(m.tasks) != 2 {
		t.Fatalf("open tasks: %d", len(m.tasks))
	}
	key(t, m, "N")
	if v := view(m); len(m.tasks) != 1 || m.tasks[0].ID != 1 || !strings.Contains(v, "new in the last scan") {
		t.Errorf("only #1 is new:\n%s", v)
	}
	key(t, m, "N")
	if len(m.tasks) != 2 {
		t.Errorf("N again shows them all: %d", len(m.tasks))
	}
}

func TestRunAction(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "a")
	if !reflect.DeepEqual(f.actions, []string{"system"}) {
		t.Fatalf("a runs the selected command's action: %v", f.actions)
	}
	_, cmd := m.Update(actionMsg{command: "system"})
	drive(t, m, cmd)
	if len(f.rescans) != 0 || !strings.Contains(m.status, "system update finished") {
		t.Errorf("an action that rescans itself is not rescanned again: %v %q", f.rescans, m.status)
	}
	_, cmd = m.Update(actionMsg{command: "environment"})
	drive(t, m, cmd)
	if !reflect.DeepEqual(f.rescans, []string{"environment"}) {
		t.Errorf("one that does not is rescanned: %v", f.rescans)
	}
	_, cmd = m.Update(actionMsg{command: "environment", err: errors.New("exit status 1")})
	drive(t, m, cmd)
	if !m.statusErr || len(f.rescans) != 1 {
		t.Errorf("a failed action shows and is not rescanned: %q %v", m.status, f.rescans)
	}
	key(t, m, "j")
	key(t, m, "j")
	key(t, m, "a")
	if len(f.actions) != 1 || !strings.Contains(m.status, "packages has no action") {
		t.Errorf("no action: %v %q", f.actions, m.status)
	}
	// On a report, the hint names the action.
	key(t, m, "k")
	key(t, m, "k")
	key(t, m, "enter")
	if v := view(m); !strings.Contains(v, "a update") {
		t.Errorf("report hint:\n%s", v)
	}
	key(t, m, "a")
	if len(f.actions) != 2 {
		t.Errorf("a on a report: %v", f.actions)
	}
}

func TestFixesScreen(t *testing.T) {
	f := newFake()
	m := start(t, f)
	if !strings.Contains(view(m), "fixes") {
		t.Errorf("the dashboard's help names the fixes log:\n%s", view(m))
	}
	key(t, m, "L")
	v := view(m)
	if !strings.Contains(v, "audit history runs fixes") || !strings.Contains(v, "system 3 at width 120") {
		t.Fatalf("fixes screen:\n%s", v)
	}
	// A resize renders it again at the new width.
	_, cmd := m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	drive(t, m, cmd)
	if v := view(m); !strings.Contains(v, "system 3 at width 90") {
		t.Errorf("after a resize:\n%s", v)
	}
	key(t, m, "esc")
	if !strings.Contains(view(m), "dashboard") {
		t.Errorf("esc goes back to the dashboard:\n%s", view(m))
	}
	f.failAI = true
	key(t, m, "L")
	if v := view(m); !strings.Contains(v, "store gone") {
		t.Errorf("a failed load says why:\n%s", v)
	}
}

func TestDashboardShowsAIUsage(t *testing.T) {
	f := newFake()
	if v := view(start(t, f)); strings.Contains(v, "AI ") {
		t.Errorf("no reading, no line:\n%s", v)
	}
	f.usage = &aiusage.Reading{Provider: "claude", At: now, Windows: []aiusage.Window{{Name: "week", Used: 70}}}
	if v := view(start(t, f)); !strings.Contains(v, "\n  AI claude  week 70% used\n") {
		t.Errorf("usage missing:\n%s", v)
	}
}

func TestPasteGoesToTheField(t *testing.T) {
	m := start(t, newFake(), StartInTodos(todo.Filter{}))
	m.Update(tea.PasteMsg{Content: "ignored"})
	if m.field.Value() != "" {
		t.Errorf("a paste outside a field is dropped: %q", m.field.Value())
	}
	key(t, m, "/")
	m.Update(tea.PasteMsg{Content: "no such task"})
	if m.field.Value() != "no such task" || len(m.tasks) != 0 {
		t.Errorf("a pasted search filters: %q, %d task(s)", m.field.Value(), len(m.tasks))
	}
}

func TestSpaceBar(t *testing.T) {
	m := start(t, newFake(), WithKeys(keys.Map{keys.PageDown: {" "}}))
	space := tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	if !m.is(space, keys.PageDown) || !bkey.Matches(space, m.report.KeyMap.PageDown) {
		t.Errorf("the space bar matches a binding of %q; bubbletea calls it %q", " ", space.String())
	}
}

func TestViewIsFullScreen(t *testing.T) {
	if v := start(t, newFake()).View(); !v.AltScreen || v.Content == "" {
		t.Errorf("want content on the alternate screen: %+v", v)
	}
}
