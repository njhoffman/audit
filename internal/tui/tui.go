// Package tui is the interactive dashboard: an overview of every command's
// saved results, a scrollable report per command, rescans with a spinner and
// a task editor.
package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	bkey "charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/njhoffman/audit/internal/aiusage"
	"github.com/njhoffman/audit/internal/keys"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/todo"
)

// Backend is what the UI needs from the application.
type Backend interface {
	Statuses(ctx context.Context) ([]render.CommandStatus, error)
	// AIUsage is how much of the AI provider's usage windows is spent, nil
	// when unknown, and the percent at which automatic reviews stop.
	AIUsage() (*aiusage.Reading, float64)
	// Report renders the saved run of command at width, with every finding
	// in full when expanded or one line each; ok is false when the command
	// has never run.
	Report(ctx context.Context, command string, width int, expanded bool) (text string, ok bool, err error)
	// Rescan scans command and returns how many tasks changed.
	Rescan(ctx context.Context, command string) (int, error)
	// RescanQuestion is what to ask before rescanning command, "" for nothing.
	RescanQuestion(command string) string
	// AnswerRescan gives the answer for the next Rescan of command.
	AnswerRescan(command string, yes bool)
	// StaleCommands are the commands whose saved run is stale or missing,
	// in the order to scan them (what audit -r scans).
	StaleCommands(ctx context.Context) ([]string, error)
	Todos(ctx context.Context) ([]todo.Todo, error)
	SetStatus(ctx context.Context, id int64, s todo.Status) (todo.Todo, error)
	SetNote(ctx context.Context, id int64, note string) (todo.Todo, error)
	// Explain asks the AI about task id and renders the answer at width;
	// refresh skips the cache.
	Explain(ctx context.Context, id int64, width int, refresh bool) (string, error)
	// FixSession fixes task id on the terminal: an interactive AI session,
	// then a rescan of its command and the offer to commit what it changed
	// (audit todo fix).
	FixSession(ctx context.Context, id int64) (*osexec.Cmd, error)
	// Packages is the saved package inventory with registry data, none when
	// packages has never run.
	Packages(ctx context.Context) ([]packages.Annotated, error)
	// UpdateSession is audit packages update for refs (manager:name), to run
	// on the terminal with its own plan, question and sudo prompt.
	UpdateSession(ctx context.Context, refs []string) (*osexec.Cmd, error)
	// Action names command's built-in action (update, prune, clean, sync),
	// "" for none, and whether it rescans the command itself.
	Action(command string) (label string, rescans bool)
	// ActionSession is that action on the terminal: it previews, asks and
	// reports failures and backups itself.
	ActionSession(ctx context.Context, command string) (*osexec.Cmd, error)
	// Fixes renders the fixes log at width: its totals and newest entries.
	Fixes(ctx context.Context, width int) (string, error)
}

type fixesMsg struct {
	text string
	err  error
}

// loadFixes renders the fixes log at the current width.
func (m *Model) loadFixes() tea.Cmd {
	width := m.width
	return func() tea.Msg {
		text, err := m.b.Fixes(m.ctx, width)
		return fixesMsg{text, err}
	}
}

type actionMsg struct {
	command string
	err     error
}

// runAction hands the terminal to command's action; when it exits the
// command is rescanned unless the action did so itself.
func (m *Model) runAction(command string) tea.Cmd {
	if m.busy != "" {
		m.setStatus("wait for "+m.busy+" to finish", true)
		return nil
	}
	label, _ := m.b.Action(command)
	if label == "" {
		m.setStatus(command+" has no action; its report says what to do", true)
		return nil
	}
	c, err := m.b.ActionSession(m.ctx, command)
	if err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	return tea.ExecProcess(c, func(err error) tea.Msg { return actionMsg{command, err} })
}

type screen int

const (
	screenDashboard screen = iota
	screenReport
	screenTodos
	// screenExplain shows an AI explanation of a task; esc returns to the
	// task list.
	screenExplain
	// screenTask shows every field and detail line of one task; esc returns
	// to the task list.
	screenTask
	// screenPackages lists the package inventory; esc returns to the
	// dashboard.
	screenPackages
	// screenFixes shows the fixes log (audit history runs fixes); esc
	// returns to the dashboard.
	screenFixes
)

// input is what the text field at the bottom of the task list is editing.
type input int

const (
	inputNone input = iota
	inputNote
	inputSearch
)

// Model is the Bubble Tea model.
type Model struct {
	ctx  context.Context
	b    Backend
	now  func() time.Time
	keys keys.Map

	// showKeys covers the screen with its keys until one is pressed.
	showKeys bool
	// askRescan is the command whose rescan waits on a yes or no.
	askRescan string
	// askSweep, when set, is the sweep that starts once askRescan is
	// answered, instead of a rescan of askRescan alone.
	askSweep []string
	// sweep is the rescan of every stale command in progress, nil when
	// none is.
	sweep *sweep

	screen        screen
	standalone    bool // started on the task list; leaving it quits
	width, height int
	status        string
	statusErr     bool

	rows   []render.CommandStatus
	cursor int
	// usage is the AI provider's, as of when rows were loaded.
	usage      *aiusage.Reading
	usageLimit float64

	report       viewport.Model
	reportCmd    string
	reportLoaded bool

	busy    string // command being rescanned, "" when idle
	pkg     pkgScreen
	spinner spinner.Model

	explainID int64     // task shown on screenExplain
	fixing    int64     // task whose AI fix is being checked, 0 when none
	shown     todo.Todo // task shown on screenTask

	tasks  []todo.Todo // after filtering
	all    []todo.Todo
	filter todo.Filter
	// first is the command whose tasks the list shows above the rest: the
	// dashboard row or report the list was opened from.
	first   string
	table   taskTable
	input   input
	field   textinput.Model
	editing int64
	// home is shown as ~ in paths.
	home string
	// glyphs are the markers and icons.
	glyphs render.Glyphs
	// descriptions say what each dashboard command scans for.
	descriptions map[string]string
	// expanded shows reports' findings in full; keepScroll restores the
	// scroll position, as a fraction, once the toggled report arrives.
	expanded   bool
	keepScroll float64
	noColor    bool
}

// Option configures a Model.
type Option func(*Model)

// WithClock sets the clock used for ages.
func WithClock(now func() time.Time) Option { return func(m *Model) { m.now = now } }

// WithKeys binds actions to keys; actions missing from km keep their default
// keys. km is expected to have passed keys.Validate.
func WithKeys(km keys.Map) Option {
	return func(m *Model) {
		for name, ks := range km {
			m.keys[name] = ks
		}
	}
}

// WithDescriptions sets the line shown under the dashboard for the command
// the cursor is on, by command name (cobra's Short, so the two agree).
func WithDescriptions(d map[string]string) Option { return func(m *Model) { m.descriptions = d } }

// WithGlyphs sets the markers and icons (render.UnicodeGlyphs by default).
func WithGlyphs(g render.Glyphs) Option { return func(m *Model) { m.glyphs = g } }

// WithoutColor draws without color.
func WithoutColor() Option { return func(m *Model) { m.noColor = true } }

// WithHome shows paths under home as ~/...
func WithHome(home string) Option { return func(m *Model) { m.home = home } }

// StartInTodos opens the task list first, filtered by f.
func StartInTodos(f todo.Filter) Option {
	return func(m *Model) { m.screen, m.filter, m.standalone = screenTodos, f, true }
}

// New returns a Model over b.
func New(ctx context.Context, b Backend, opts ...Option) *Model {
	m := &Model{ctx: ctx, b: b, now: time.Now, keys: keys.Defaults(), width: 80, height: 24, keepScroll: -1,
		glyphs:  render.UnicodeGlyphs,
		spinner: spinner.New(spinner.WithSpinner(spinner.Dot))}
	m.field = textinput.New()
	m.field.CharLimit = 500
	st := m.field.Styles()
	st.Focused, st.Blurred = textinput.StyleState{}, textinput.StyleState{}
	st.Cursor.Blink = false
	m.field.SetStyles(st)
	m.report = viewport.New()
	for _, o := range opts {
		o(m)
	}
	m.report.KeyMap = viewport.KeyMap{
		Up: m.binding(keys.Up), Down: m.binding(keys.Down),
		PageUp: m.binding(keys.PageUp), PageDown: m.binding(keys.PageDown),
		HalfPageUp: m.binding(keys.HalfPageUp), HalfPageDown: m.binding(keys.HalfPageDown),
		// Reports are wrapped to the window, and h/left go back.
		Left: bkey.NewBinding(bkey.WithDisabled()), Right: bkey.NewBinding(bkey.WithDisabled()),
	}
	m.layout()
	return m
}

// binding is action as a bubbles key binding; an unbound action never matches.
func (m *Model) binding(action string) bkey.Binding {
	ks := m.keys[action]
	if len(ks) == 0 {
		return bkey.NewBinding(bkey.WithDisabled())
	}
	ks = slices.Clone(ks)
	for i, k := range ks {
		if k == " " {
			ks[i] = "space" // what the viewport calls it
		}
	}
	return bkey.NewBinding(bkey.WithKeys(ks...))
}

// keyName is k as key bindings spell it: the space bar is " ".
func keyName(k tea.KeyPressMsg) string {
	if s := k.String(); s != "space" {
		return s
	}
	return " "
}

// is reports whether k is bound to action.
func (m *Model) is(k tea.KeyPressMsg, action string) bool {
	return slices.Contains(m.keys[action], keyName(k))
}

// Run starts the program on the terminal.
func Run(ctx context.Context, b Backend, opts ...Option) error {
	m := New(ctx, b, opts...)
	po := []tea.ProgramOption{tea.WithContext(ctx)}
	if m.noColor {
		po = append(po, tea.WithColorProfile(colorprofile.ASCII))
	}
	_, err := tea.NewProgram(m, po...).Run()
	return err
}

type statusesMsg struct {
	rows  []render.CommandStatus
	err   error
	usage *aiusage.Reading
	limit float64
}

type reportMsg struct {
	command string
	text    string
	ok      bool
	err     error
}

type rescanMsg struct {
	command string
	changed int
	err     error
}

type staleMsg struct {
	commands []string
	err      error
}

// sweep rescans several commands one after another; the dashboard row of
// each shows the spinner while it runs and the queued ones are marked.
type sweep struct {
	queue   []string // still to scan, in order
	total   int
	done    int
	changed int
	failed  []string // "command: error"
}

type explainMsg struct {
	id   int64
	text string
	err  error
}

type editorMsg struct{ err error }

type fixMsg struct {
	task todo.Todo
	err  error
}

type todosMsg struct {
	tasks []todo.Todo
	err   error
}

type taskMsg struct {
	task todo.Todo
	err  error
}

func (m *Model) loadStatuses() tea.Cmd {
	return func() tea.Msg {
		rows, err := m.b.Statuses(m.ctx)
		usage, limit := m.b.AIUsage()
		return statusesMsg{rows, err, usage, limit}
	}
}

func (m *Model) loadReport(command string) tea.Cmd {
	width, expanded := m.width, m.expanded
	return func() tea.Msg {
		text, ok, err := m.b.Report(m.ctx, command, width, expanded)
		return reportMsg{command, text, ok, err}
	}
}

func (m *Model) loadTodos() tea.Cmd {
	return func() tea.Msg {
		ts, err := m.b.Todos(m.ctx)
		return todosMsg{ts, err}
	}
}

func (m *Model) explain(id int64, refresh bool) tea.Cmd {
	m.screen, m.explainID, m.busy = screenExplain, id, "explain"
	m.reportLoaded = false
	m.report.SetContent("")
	m.report.GotoTop()
	m.layout()
	m.setStatus(fmt.Sprintf("asking the AI about #%d...", id), false)
	width := m.width
	return tea.Batch(m.spinner.Tick, func() tea.Msg {
		text, err := m.b.Explain(m.ctx, id, width, refresh)
		return explainMsg{id, text, err}
	})
}

// requestRescan starts a rescan of command, or asks the backend's question
// first; rescanKey handles the answer.
func (m *Model) requestRescan(command string) (tea.Model, tea.Cmd) {
	if q := m.b.RescanQuestion(command); q != "" {
		m.askRescan = command
		m.setStatus(q+" [y/n, esc cancels]", false)
		return m, nil
	}
	return m, m.rescan(command)
}

// rescanKey answers the pending rescan question; other keys wait for one.
func (m *Model) rescanKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	command, sweep := m.askRescan, m.askSweep
	switch k.String() {
	case "y", "Y", "n", "N":
		m.askRescan, m.askSweep = "", nil
		m.b.AnswerRescan(command, strings.EqualFold(k.String(), "y"))
		if sweep != nil {
			return m, m.startSweep(sweep)
		}
		return m, m.rescan(command)
	case "esc":
		m.askRescan, m.askSweep = "", nil
		m.setStatus("", false)
	}
	return m, nil
}

func (m *Model) loadStale() tea.Cmd {
	return func() tea.Msg {
		cs, err := m.b.StaleCommands(m.ctx)
		return staleMsg{cs, err}
	}
}

// requestSweep rescans commands one at a time, asking first when one of
// them has a question (packages and the system managers): the answer
// stands for the whole sweep.
func (m *Model) requestSweep(commands []string) (tea.Model, tea.Cmd) {
	for _, c := range commands {
		if q := m.b.RescanQuestion(c); q != "" {
			m.askRescan, m.askSweep = c, commands
			m.setStatus(q+" [y/n, esc cancels]", false)
			return m, nil
		}
	}
	return m, m.startSweep(commands)
}

func (m *Model) startSweep(commands []string) tea.Cmd {
	m.sweep = &sweep{queue: commands[1:], total: len(commands)}
	return m.rescan(commands[0])
}

// sweepStep records the scan that finished and starts the next one, or
// reports the whole sweep once the queue is empty.
func (m *Model) sweepStep(msg rescanMsg) tea.Cmd {
	sw := m.sweep
	sw.done++
	if msg.err != nil {
		sw.failed = append(sw.failed, msg.command+": "+msg.err.Error())
	} else {
		sw.changed += msg.changed
	}
	if len(sw.queue) > 0 && m.ctx.Err() == nil {
		next := sw.queue[0]
		sw.queue = sw.queue[1:]
		return m.rescan(next)
	}
	m.sweep = nil
	summary := fmt.Sprintf("%d of %d scanned; %d task(s) updated", sw.done-len(sw.failed), sw.total, sw.changed)
	if len(sw.failed) > 0 {
		m.setStatus(summary+"; failed: "+strings.Join(sw.failed, "; "), true)
	} else {
		m.setStatus(summary, false)
	}
	return nil
}

func (m *Model) rescan(command string) tea.Cmd {
	m.busy = command
	if m.sweep != nil {
		m.setStatus(fmt.Sprintf("scanning %s (%d of %d)...", command, m.sweep.done+1, m.sweep.total), false)
	} else {
		m.setStatus("scanning "+command+"...", false)
	}
	return tea.Batch(m.spinner.Tick, func() tea.Msg {
		n, err := m.b.Rescan(m.ctx, command)
		return rescanMsg{command, n, err}
	})
}

// Init loads the first screen's data.
func (m *Model) Init() tea.Cmd {
	if m.screen == screenTodos {
		return m.loadTodos()
	}
	return m.loadStatuses()
}

func (m *Model) setStatus(s string, isErr bool) { m.status, m.statusErr = s, isErr }

// Update handles one message.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.layout()
		if m.screen == screenReport && m.reportCmd != "" {
			return m, m.loadReport(m.reportCmd)
		}
		if m.screen == screenFixes {
			return m, m.loadFixes()
		}
		return m, nil
	case spinner.TickMsg:
		if m.busy == "" {
			return m, nil
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	case statusesMsg:
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
			return m, nil
		}
		m.rows, m.usage, m.usageLimit = msg.rows, msg.usage, msg.limit
		if m.cursor >= len(m.rows) {
			m.cursor = max(0, len(m.rows)-1)
		}
		return m, nil
	case fixesMsg:
		if m.screen != screenFixes {
			return m, nil
		}
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
			msg.text = "\n  " + msg.err.Error()
		}
		m.report.SetContent(msg.text)
		m.reportLoaded = true
		return m, nil
	case reportMsg:
		if m.screen != screenReport || msg.command != m.reportCmd {
			return m, nil
		}
		switch {
		case msg.err != nil:
			m.setStatus(msg.err.Error(), true)
		case !msg.ok:
			m.report.SetContent(fmt.Sprintf("\n  %s has never run.%s", msg.command, m.press(keys.Rescan, "scan now")))
		default:
			m.report.SetContent(msg.text)
		}
		if m.keepScroll >= 0 {
			m.report.SetYOffset(int(m.keepScroll * float64(max(0, m.report.TotalLineCount()-m.report.Height()))))
			m.keepScroll = -1
		}
		m.reportLoaded = true
		return m, nil
	case rescanMsg:
		m.busy = ""
		cmds := []tea.Cmd{m.loadStatuses(), m.loadTodos()}
		if m.screen == screenPackages && msg.command == "packages" {
			cmds = append(cmds, m.loadPackages())
		}
		switch {
		case m.sweep != nil:
			if next := m.sweepStep(msg); next != nil {
				cmds = append(cmds, next)
			}
		case msg.err != nil:
			m.fixing = 0
			m.setStatus(msg.command+": "+msg.err.Error(), true)
		default:
			m.setStatus(fmt.Sprintf("%s scanned; %d task(s) updated", msg.command, msg.changed), false)
		}
		if m.screen == screenReport && m.reportCmd == msg.command {
			cmds = append(cmds, m.loadReport(msg.command))
		}
		return m, tea.Batch(cmds...)
	case staleMsg:
		switch {
		case msg.err != nil:
			m.setStatus(msg.err.Error(), true)
		case len(msg.commands) == 0:
			m.setStatus("every command is fresh", false)
		case m.busy == "":
			return m.requestSweep(msg.commands)
		}
		return m, nil
	case fixMsg:
		if msg.err != nil {
			m.setStatus("fix: "+msg.err.Error(), true)
			return m, m.loadTodos()
		}
		// The session ran audit todo fix, which rescanned the task's command
		// and offered a commit itself; reload what it changed.
		m.fixing = msg.task.ID
		return m, tea.Batch(m.loadTodos(), m.loadStatuses())
	case editorMsg:
		if msg.err != nil {
			m.setStatus("editor: "+msg.err.Error(), true)
		}
		return m, nil
	case explainMsg:
		m.busy = ""
		if m.screen != screenExplain || msg.id != m.explainID {
			return m, nil
		}
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
			m.report.SetContent("\n  The AI could not answer." + m.press(keys.Reask, "try again") + m.press(keys.Back, "go back"))
		} else {
			m.setStatus("", false)
			m.report.SetContent(msg.text)
		}
		m.reportLoaded = true
		return m, nil
	case todosMsg:
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
			return m, nil
		}
		m.all = msg.tasks
		m.applyFilter()
		m.reportFix()
		return m, nil
	case taskMsg:
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
			return m, nil
		}
		for i := range m.all {
			if m.all[i].ID == msg.task.ID {
				m.all[i] = msg.task
			}
		}
		if m.screen == screenTask && m.shown.ID == msg.task.ID {
			m.showTask(msg.task)
		}
		m.setStatus(fmt.Sprintf("#%d %s", msg.task.ID, msg.task.Status.Label()), false)
		m.applyFilter()
		return m, m.loadStatuses()
	case packagesMsg:
		m.pkg.loaded = true
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
			return m, nil
		}
		m.pkg.all = msg.items
		m.filterPackages()
		return m, nil
	case actionMsg:
		label, rescans := m.b.Action(msg.command)
		if msg.err != nil {
			m.setStatus(msg.command+" "+label+": "+msg.err.Error(), true)
		} else {
			m.setStatus(msg.command+" "+label+" finished", false)
		}
		if !rescans && msg.err == nil && m.busy == "" {
			return m, m.rescan(msg.command)
		}
		cmds := []tea.Cmd{m.loadStatuses(), m.loadTodos()}
		if m.screen == screenReport && m.reportCmd == msg.command {
			cmds = append(cmds, m.loadReport(msg.command))
		}
		return m, tea.Batch(cmds...)
	case updateMsg:
		if msg.err != nil {
			m.setStatus("update: "+msg.err.Error(), true)
		}
		clear(m.pkg.marked)
		if m.busy == "" {
			return m, m.rescan("packages")
		}
		return m, m.loadPackages()
	case tea.KeyPressMsg:
		return m.key(msg)
	case tea.PasteMsg:
		if m.input == inputNone || m.askRescan != "" {
			return m, nil
		}
		return m, m.edited(msg)
	}
	return m, nil
}

func (m *Model) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if k.String() == "ctrl+c" {
		return m, tea.Quit
	}
	if m.askRescan != "" {
		return m.rescanKey(k)
	}
	if m.showKeys {
		m.showKeys = false
		return m, nil
	}
	if m.input != inputNone {
		return m.inputKey(k)
	}
	switch {
	case m.is(k, keys.Help):
		m.showKeys = true
		return m, nil
	case m.is(k, keys.Quit):
		return m, tea.Quit
	case m.is(k, keys.ShowTasks) && m.screen != screenTodos:
		switch m.screen {
		case screenDashboard:
			m.first = ""
			if len(m.rows) > 0 {
				m.first = m.rows[m.cursor].Command
			}
			m.table.reset()
		case screenReport:
			m.first = m.reportCmd
			m.table.reset()
		}
		m.screen, m.standalone = screenTodos, false
		m.layout()
		return m, m.loadTodos()
	case m.is(k, keys.Back):
		if m.screen == screenTodos && m.standalone {
			return m, tea.Quit
		}
		if m.screen == screenExplain || m.screen == screenTask {
			m.screen = screenTodos
			m.layout()
			return m, nil
		}
		if m.screen != screenDashboard {
			m.screen = screenDashboard
			return m, m.loadStatuses()
		}
	}
	switch m.screen {
	case screenDashboard:
		return m.dashboardKey(k)
	case screenReport:
		return m.reportKey(k)
	case screenPackages:
		return m.packagesKey(k)
	case screenTask:
		switch {
		case m.is(k, keys.Editor):
			return m, m.edit(m.shown)
		case m.is(k, keys.FixTask):
			return m, m.fix(m.shown)
		case m.is(k, keys.ExplainTask):
			if m.busy == "" {
				return m, m.explain(m.shown.ID, false)
			}
			return m, nil
		}
		return m, m.scroll(k)
	case screenFixes:
		return m, m.scroll(k)
	case screenExplain:
		if m.is(k, keys.Reask) {
			if m.busy == "" {
				return m, m.explain(m.explainID, true)
			}
			return m, nil
		}
		return m, m.scroll(k)
	default:
		return m.todosKey(k)
	}
}

// scroll passes k to the viewport, which has no keys of its own for the top
// and bottom.
func (m *Model) scroll(k tea.KeyPressMsg) tea.Cmd {
	switch {
	case m.is(k, keys.Top):
		m.report.GotoTop()
		return nil
	case m.is(k, keys.Bottom):
		m.report.GotoBottom()
		return nil
	}
	var cmd tea.Cmd
	m.report, cmd = m.report.Update(k)
	return cmd
}

func (m *Model) dashboardKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch {
	case m.is(k, keys.Up):
		if m.cursor > 0 {
			m.cursor--
		}
	case m.is(k, keys.Down):
		if m.cursor < len(m.rows)-1 {
			m.cursor++
		}
	case m.is(k, keys.Open):
		if len(m.rows) == 0 {
			return m, nil
		}
		m.screen = screenReport
		m.reportCmd = m.rows[m.cursor].Command
		m.reportLoaded = false
		m.report.SetContent("")
		m.report.GotoTop()
		m.layout()
		return m, m.loadReport(m.reportCmd)
	case m.is(k, keys.Rescan):
		if len(m.rows) > 0 && m.busy == "" {
			return m.requestRescan(m.rows[m.cursor].Command)
		}
	case m.is(k, keys.ShowPackages):
		return m, m.openPackages()
	case m.is(k, keys.ShowFixes):
		m.screen, m.reportLoaded = screenFixes, false
		m.report.GotoTop()
		return m, m.loadFixes()
	case m.is(k, keys.RunAction):
		if len(m.rows) > 0 {
			return m, m.runAction(m.rows[m.cursor].Command)
		}
	case m.is(k, keys.RescanStale):
		if m.busy != "" {
			m.setStatus("wait for "+m.busy+" to finish", true)
			return m, nil
		}
		return m, m.loadStale()
	}
	return m, nil
}

func (m *Model) reportKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch {
	case m.is(k, keys.Rescan):
		if m.busy == "" {
			return m.requestRescan(m.reportCmd)
		}
		return m, nil
	case m.is(k, keys.RunAction):
		return m, m.runAction(m.reportCmd)
	case m.is(k, keys.Details):
		m.expanded = !m.expanded
		m.keepScroll = m.report.ScrollPercent()
		return m, m.loadReport(m.reportCmd)
	}
	return m, m.scroll(k)
}

// statusActions maps actions to the status they set in the task list.
var statusActions = []struct {
	action string
	status todo.Status
}{{keys.StatusOpen, todo.Open}, {keys.StatusDoing, todo.InProgress}, {keys.StatusDone, todo.Done}, {keys.StatusWontDo, todo.WontDo}}

func (m *Model) todosKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	sel := m.selected()
	for _, sa := range statusActions {
		if !m.is(k, sa.action) {
			continue
		}
		if sel == nil {
			return m, nil
		}
		id, st := sel.ID, sa.status
		return m, func() tea.Msg {
			t, err := m.b.SetStatus(m.ctx, id, st)
			return taskMsg{t, err}
		}
	}
	switch {
	case m.is(k, keys.Note):
		if sel != nil {
			m.input, m.editing = inputNote, sel.ID
			m.field.Prompt = fmt.Sprintf("note #%d: ", sel.ID)
			m.field.SetValue(sel.Note)
			m.field.CursorEnd()
			return m, m.field.Focus()
		}
		return m, nil
	case m.is(k, keys.ExplainTask):
		if sel != nil && m.busy == "" {
			return m, m.explain(sel.ID, false)
		}
		return m, nil
	case m.is(k, keys.Open):
		if sel != nil {
			m.showTask(*sel)
		}
		return m, nil
	case m.is(k, keys.Editor):
		if sel != nil {
			return m, m.edit(*sel)
		}
		return m, nil
	case m.is(k, keys.FixTask):
		if sel != nil {
			return m, m.fix(*sel)
		}
		return m, nil
	case m.is(k, keys.Search):
		m.input = inputSearch
		m.field.Prompt = "find: "
		m.field.SetValue(m.filter.Search)
		m.field.CursorEnd()
		return m, m.field.Focus()
	case m.is(k, keys.ToggleClosed):
		m.filter.ShowClosed = !m.filter.ShowClosed
		m.applyFilter()
		return m, nil
	case m.is(k, keys.ToggleNew):
		m.filter.New = !m.filter.New
		m.applyFilter()
		return m, nil
	case m.is(k, keys.CycleCommand):
		m.filter.Command = m.nextCommand(m.filter.Command)
		m.applyFilter()
		return m, nil
	}
	return m, m.moveTasks(k)
}

// moveTasks moves the task list's cursor for the movement keys.
func (m *Model) moveTasks(k tea.KeyPressMsg) tea.Cmd {
	half := max(1, m.table.height/2)
	switch {
	case m.is(k, keys.Up):
		m.table.move(-1)
	case m.is(k, keys.Down):
		m.table.move(1)
	case m.is(k, keys.PageUp):
		m.table.move(-m.table.height)
	case m.is(k, keys.PageDown):
		m.table.move(m.table.height)
	case m.is(k, keys.HalfPageUp):
		m.table.move(-half)
	case m.is(k, keys.HalfPageDown):
		m.table.move(half)
	case m.is(k, keys.Top):
		m.table.top()
	case m.is(k, keys.Bottom):
		m.table.bottom()
	}
	return nil
}

// nextCommand cycles the task list's command filter through every command
// that has tasks, then back to all.
func (m *Model) nextCommand(cur string) string {
	var cmds []string
	seen := map[string]bool{}
	for _, t := range m.all {
		if !seen[t.Command] {
			seen[t.Command] = true
			cmds = append(cmds, t.Command)
		}
	}
	if cur == "" {
		if len(cmds) > 0 {
			return cmds[0]
		}
		return ""
	}
	for i, c := range cmds {
		if c == cur && i+1 < len(cmds) {
			return cmds[i+1]
		}
	}
	return ""
}

func (m *Model) inputKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc":
		if m.input == inputSearch {
			m.filter.Search = ""
			m.applyFilter()
		}
		m.input = inputNone
		m.field.Blur()
		return m, nil
	case "enter":
		which, val, id := m.input, m.field.Value(), m.editing
		m.input = inputNone
		m.field.Blur()
		if which == inputSearch {
			m.filter.Search = strings.TrimSpace(val)
			m.applyFilter()
			return m, nil
		}
		return m, func() tea.Msg {
			t, err := m.b.SetNote(m.ctx, id, val)
			return taskMsg{t, err}
		}
	}
	return m, m.edited(k)
}

// edited passes a key or paste to the text field; a search filters as it
// changes.
func (m *Model) edited(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	m.field, cmd = m.field.Update(msg)
	if m.input == inputSearch {
		m.filter.Search = strings.TrimSpace(m.field.Value())
		m.applyFilter()
	}
	return cmd
}

func (m *Model) selected() *todo.Todo { return m.table.selected() }

// applyFilter filters and sorts the tasks. Without a command filter, the
// tasks of m.first come first, in the same order, above a divider.
func (m *Model) applyFilter() {
	ts := m.filter.Apply(m.all)
	todo.Sort(ts)
	split := 0
	if m.first != "" && m.filter.Command == "" {
		var mine, rest []todo.Todo
		for _, t := range ts {
			if t.Command == m.first {
				mine = append(mine, t)
			} else {
				rest = append(rest, t)
			}
		}
		ts, split = slices.Concat(mine, rest), len(mine)
	}
	m.tasks = ts
	m.table.setRows(ts, split)
}

// chrome is the number of lines the title, footer and status use.
const chrome = 4

func (m *Model) layout() {
	body := max(3, m.height-chrome)
	m.report.SetWidth(m.width)
	m.report.SetHeight(body)
	// The table's header takes two lines and the detail pane under it three.
	m.table.setHeight(body - 5)
	// The packages table has its header line under the title.
	m.pkg.height = max(1, body-2)
	m.pkg.follow()
	m.field.SetWidth(max(10, m.width-20))
}

var (
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	faintStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	errStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	okStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	staleStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	oldStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	cursorStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("12"))
)

// cursorStyle marks the selected row; without color only reverse video
// shows.
func (m *Model) cursorStyle() lipgloss.Style {
	if m.noColor {
		return lipgloss.NewStyle().Reverse(true)
	}
	return cursorStyle
}

// View draws the current screen over the whole terminal.
func (m *Model) View() tea.View {
	v := tea.NewView(m.view())
	v.AltScreen = true
	return v
}

func (m *Model) view() string {
	var b strings.Builder
	if m.showKeys {
		b.WriteString(m.keysView() + "\n" + m.statusLine() + "\n" + faintStyle.Render("any key closes"))
		return fit(b.String(), m.height)
	}
	switch m.screen {
	case screenDashboard:
		b.WriteString(titleStyle.Render("audit") + faintStyle.Render("  dashboard") + "\n\n")
		b.WriteString(m.dashboardView())
	case screenReport, screenExplain, screenTask, screenFixes:
		title := "audit " + m.reportCmd
		switch m.screen {
		case screenFixes:
			title = "audit history runs fixes"
		case screenExplain:
			title = fmt.Sprintf("audit todo explain %d", m.explainID)
		case screenTask:
			title = fmt.Sprintf("audit todo show %d", m.shown.ID)
		}
		b.WriteString(titleStyle.Render(title) + faintStyle.Render(fmt.Sprintf("  %3.f%%", m.report.ScrollPercent()*100)) + "\n")
		switch {
		case m.reportLoaded:
			b.WriteString(m.report.View())
		case m.screen == screenExplain:
			b.WriteString("\n  " + m.spinner.View() + " asking the AI...")
		default:
			b.WriteString("\n  loading...")
		}
	case screenPackages:
		b.WriteString(titleStyle.Render("audit packages") + faintStyle.Render("  "+m.packagesLabel()) + "\n")
		b.WriteString(m.packagesView())
	default:
		b.WriteString(titleStyle.Render("audit todo") + faintStyle.Render("  "+m.filterLabel()) + "\n")
		b.WriteString(m.todosView())
	}
	b.WriteString("\n")
	b.WriteString(m.statusLine() + "\n")
	b.WriteString(faintStyle.Render(m.help()))
	return fit(b.String(), m.height)
}

// fit drops lines above the status and help, the last two, when the screen
// is taller than the terminal, which would cut those off.
func fit(s string, height int) string {
	lines := strings.Split(s, "\n")
	if len(lines) <= height || height < 3 {
		return s
	}
	return strings.Join(slices.Concat(lines[:height-2], lines[len(lines)-2:]), "\n")
}

func (m *Model) dashboardView() string {
	if len(m.rows) == 0 {
		return faintStyle.Render("  loading...")
	}
	now := m.now()
	p := render.NewProfile(io.Discard, colorprofile.TrueColor, 0)
	p.Glyphs, p.Now = m.glyphs, m.now
	cc := render.NewCountColumns(m.rows)
	type line struct{ name, last, age, findings, tasks string }
	lines := make([]line, len(m.rows))
	nameW, findW := len("COMMAND"), len("FINDINGS")
	for i, r := range m.rows {
		l := line{name: m.glyphs.Icon(r.Command) + r.Command, last: faintStyle.Render("never"), age: faintStyle.Render("-"),
			findings: p.RunCounts(cc, r), tasks: faintStyle.Render(render.CountSeparator) + p.TaskCounts(cc, r.Open)}
		if r.Latest != nil {
			d := now.Sub(r.Latest.FinishedAt)
			l.last = r.Latest.FinishedAt.Local().Format("2006-01-02 15:04")
			ageStyle := okStyle
			switch run.FreshnessOf(d, r.Thresholds.Warn, r.Thresholds.Old) {
			case run.Old:
				ageStyle = oldStyle
			case run.Stale:
				ageStyle = staleStyle
			}
			l.age = ageStyle.Render(run.HumanAge(d))
		}
		nameW = max(nameW, ansi.StringWidth(l.name))
		findW = max(findW, ansi.StringWidth(l.findings))
		lines[i] = l
	}
	pad := func(s string, w int) string { return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s))) }
	var b strings.Builder
	header := "  " + pad("COMMAND", nameW) + "  " + pad("LAST RUN", 16) + "  " + pad("AGE", 8) + "  " + pad("FINDINGS", findW) +
		"  " + render.CountSeparator + m.glyphs.Icon("tasks") + "OPEN TASKS"
	b.WriteString(lipgloss.NewStyle().Bold(true).Render(header) + "\n")
	// What fits between the title and the status, help and the blank line
	// over them. The description goes first, then the usage, then the legend;
	// after those the rows scroll.
	legend, usage, desc := "", "", ""
	if l := p.CountLegend(cc, nameW+2+16+2+8+2+findW+2); l != "" {
		// The legend starts two columns in, like the rows past their marker,
		// so its separator lines up with theirs.
		legend = "\n  " + l + "\n"
	}
	if u := p.AIUsage(m.usage, m.usageLimit); u != "" {
		usage = "  " + clip(u, m.width-2) + "\n"
	}
	if m.cursor < len(m.rows) {
		if d := m.descriptions[m.rows[m.cursor].Command]; d != "" {
			desc = "\n  " + faintStyle.Render(d) + "\n"
		}
	}
	avail := m.height - 6 // title, blank, table header; blank, status, help
	room := func() int { return avail - strings.Count(legend+usage+desc, "\n") }
	for _, extra := range []*string{&desc, &usage, &legend} {
		if room() < len(lines) {
			*extra = ""
		}
	}
	first, n := 0, min(len(lines), max(1, room()))
	if n < len(lines) {
		first = max(0, min(m.cursor-n/2, len(lines)-n))
	}
	for i := first; i < first+n; i++ {
		l := lines[i]
		marker := "  "
		switch {
		case m.busy == m.rows[i].Command:
			marker = m.spinner.View() + " "
		case m.sweep != nil && slices.Contains(m.sweep.queue, m.rows[i].Command):
			marker = faintStyle.Render("·") + " "
		}
		name := pad(l.name, nameW)
		if i == m.cursor {
			name = m.cursorStyle().Render(name)
		} else {
			name = titleStyle.Render(name)
		}
		b.WriteString(marker + name + "  " + pad(l.last, 16) + "  " + pad(l.age, 8) + "  " + pad(l.findings, findW) + "  " + l.tasks + "\n")
	}
	b.WriteString(legend + usage + desc)
	return b.String()
}

func (m *Model) filterLabel() string {
	var parts []string
	if m.filter.Command != "" {
		parts = append(parts, "command "+m.filter.Command)
	}
	if m.filter.Search != "" {
		parts = append(parts, fmt.Sprintf("matching %q", m.filter.Search))
	}
	if m.filter.New {
		parts = append(parts, "new in the last scan")
	}
	if m.filter.ShowClosed {
		parts = append(parts, "including closed")
	} else {
		parts = append(parts, "open only")
	}
	return fmt.Sprintf("%d task(s), %s", len(m.tasks), strings.Join(parts, ", "))
}

func (m *Model) todosView() string {
	var b strings.Builder
	if len(m.tasks) == 0 {
		b.WriteString(faintStyle.Render("\n  No tasks match.\n\n\n"))
	} else {
		b.WriteString(m.table.view(m.width, m.glyphs, m.home, m.cursorStyle()))
		sel := m.selected()
		var hint, note string
		if sel != nil {
			hint, note = render.Tilde(sel.Hint, m.home), sel.Note
		}
		b.WriteString(clip(faintStyle.Render("hint: ")+hint, m.width) + "\n")
		b.WriteString(clip(faintStyle.Render("note: ")+note, m.width) + "\n")
	}
	if m.input != inputNone {
		b.WriteString(m.field.View())
	}
	return b.String()
}

func clip(s string, width int) string {
	return lipgloss.NewStyle().MaxWidth(width).Render(s)
}

func (m *Model) statusLine() string {
	// One line: a longer one would push the help off the screen.
	status := ansi.Truncate(strings.Join(strings.Fields(m.status), " "), max(1, m.width-2), "…")
	switch {
	case status == "":
		return ""
	case m.statusErr:
		return errStyle.Render(status)
	case m.busy != "":
		return m.spinner.View() + " " + status
	}
	return okStyle.Render(status)
}

func (m *Model) help() string {
	var hints [][]string
	switch {
	case m.input == inputNote:
		return "enter save  esc cancel"
	case m.input == inputSearch:
		return "enter keep  esc clear"
	case m.screen == screenDashboard:
		hints = [][]string{{"keys", keys.Help}, {"move", keys.Down, keys.Up}, {"report", keys.Open}, {"rescan", keys.Rescan},
			{"rescan stale", keys.RescanStale}, {"action", keys.RunAction}, {"packages", keys.ShowPackages}, {"fixes", keys.ShowFixes}, {"tasks", keys.ShowTasks}, {"quit", keys.Quit}}
	case m.screen == screenPackages:
		hints = [][]string{{"keys", keys.Help}, {"move", keys.Down, keys.Up}, {"mark", keys.Mark}, {"update", keys.Update},
			{"all/outdated", keys.ToggleAll}, {"back", keys.Back}, {"quit", keys.Quit}}
	case m.screen == screenReport:
		hints = [][]string{{"keys", keys.Help}, {"scroll", keys.Down, keys.Up}, {"page", keys.PageUp, keys.PageDown},
			{"details", keys.Details}, {"rescan", keys.Rescan}}
		if label, _ := m.b.Action(m.reportCmd); label != "" {
			hints = append(hints, []string{label, keys.RunAction})
		}
		hints = append(hints, [][]string{{"back", keys.Back}, {"tasks", keys.ShowTasks}, {"quit", keys.Quit}}...)
	case m.screen == screenFixes:
		hints = [][]string{{"keys", keys.Help}, {"scroll", keys.Down, keys.Up}, {"page", keys.PageUp, keys.PageDown}, {"back", keys.Back}, {"quit", keys.Quit}}
	case m.screen == screenExplain:
		hints = [][]string{{"keys", keys.Help}, {"scroll", keys.Down, keys.Up}, {"page", keys.PageUp, keys.PageDown},
			{"ask again", keys.Reask}, {"back to tasks", keys.Back}, {"quit", keys.Quit}}
	case m.screen == screenTask:
		hints = [][]string{{"keys", keys.Help}, {"scroll", keys.Down, keys.Up}, {"page", keys.PageUp, keys.PageDown},
			{"open in editor", keys.Editor}, {"explain", keys.ExplainTask}, {"fix with AI", keys.FixTask}, {"back to tasks", keys.Back}, {"quit", keys.Quit}}
	default:
		hints = [][]string{{"keys", keys.Help}, {"move", keys.Down, keys.Up}, {"details", keys.Open}, {"editor", keys.Editor},
			{"open", keys.StatusOpen}, {"in progress", keys.StatusDoing}, {"done", keys.StatusDone},
			{"won't do", keys.StatusWontDo}, {"note", keys.Note}, {"explain", keys.ExplainTask}, {"fix", keys.FixTask}, {"find", keys.Search},
			{"command", keys.CycleCommand}, {"closed", keys.ToggleClosed}, {"new", keys.ToggleNew}, {"back", keys.Back}, {"quit", keys.Quit}}
	}
	parts := make([]string, 0, len(hints))
	for _, h := range hints {
		var ks []string
		for _, a := range h[1:] {
			if k := m.keys.First(a); k != "" {
				ks = append(ks, k)
			}
		}
		if len(ks) > 0 {
			parts = append(parts, strings.Join(ks, "/")+" "+h[0])
		}
	}
	return strings.Join(parts, "  ")
}

// press is " Press <key> to <what>." for the first key of action, or ""
// when the action is unbound.
func (m *Model) press(action, what string) string {
	if k := m.keys.First(action); k != "" {
		return fmt.Sprintf(" Press %s to %s.", k, what)
	}
	return ""
}

// showTask switches to the detail screen of t.
func (m *Model) showTask(t todo.Todo) {
	var b bytes.Buffer
	p := render.New(&b, false, m.width)
	p.Now, p.Home = m.now, m.home
	p.Todo(t)
	if locs := todo.Locations(t); len(locs) > 0 {
		fmt.Fprintf(&b, "\n%s\n", faintStyle.Render(fmt.Sprintf("%d file location(s).%s", len(locs), m.press(keys.Editor, "open them in $EDITOR"))))
	}
	m.screen, m.shown, m.reportLoaded = screenTask, t, true
	m.report.SetContent(b.String())
	m.report.GotoTop()
	m.layout()
}

// edit opens the file locations of t in the editor (see EditorCommand).
func (m *Model) edit(t todo.Todo) tea.Cmd {
	c, cleanup, err := EditorCommand(t)
	if err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	return tea.ExecProcess(c, func(err error) tea.Msg {
		cleanup()
		return editorMsg{err}
	})
}

// EditorCommand opens the file locations of t in $VISUAL or $EDITOR: vim
// and neovim get every location as a quickfix list, other editors the first
// file at its line. cleanup removes the quickfix file once the editor exits.
func EditorCommand(t todo.Todo) (c *osexec.Cmd, cleanup func(), err error) {
	locs := todo.Locations(t)
	if len(locs) == 0 {
		return nil, nil, fmt.Errorf("#%d names no file:line locations", t.ID)
	}
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
	}
	args := strings.Fields(editor)
	cleanup = func() {}
	switch filepath.Base(args[0]) {
	case "vim", "nvim", "vi", "gvim", "nvi":
		f, err := os.CreateTemp("", "audit-quickfix-*.txt")
		if err != nil {
			return nil, nil, err
		}
		_, werr := f.WriteString(strings.Join(t.Details, "\n") + "\n")
		if err := f.Close(); werr != nil || err != nil {
			_ = os.Remove(f.Name())
			return nil, nil, fmt.Errorf("write quickfix file: %w", errors.Join(werr, err))
		}
		cleanup = func() { _ = os.Remove(f.Name()) }
		args = append(args, "-q", f.Name())
	default:
		args = append(args, "+"+strconv.Itoa(locs[0].Line), locs[0].Path)
	}
	return osexec.Command(args[0], args[1:]...), cleanup, nil // #nosec G204 G702 -- the user's own $EDITOR on paths from their tasks
}

// fix hands the terminal to an interactive AI session that fixes t (see
// Backend.FixSession). When it exits, a scanned task's command is rescanned
// and the status line says whether the task closed.
func (m *Model) fix(t todo.Todo) tea.Cmd {
	if m.busy != "" {
		m.setStatus("wait for "+m.busy+" to finish", true)
		return nil
	}
	c, err := m.b.FixSession(m.ctx, t.ID)
	if err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	return tea.ExecProcess(c, func(err error) tea.Msg { return fixMsg{t, err} })
}

// reportFix shows what became of the task being fixed once the tasks are
// reloaded after its rescan.
func (m *Model) reportFix() {
	if m.fixing == 0 {
		return
	}
	id := m.fixing
	m.fixing = 0
	for _, t := range m.all {
		if t.ID != id {
			continue
		}
		m.setStatus(render.FixOutcome(t), false)
		if m.screen == screenTask && m.shown.ID == id {
			m.showTask(t)
		}
		return
	}
}
