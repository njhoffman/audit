package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/charmbracelet/colorprofile"

	"github.com/njhoffman/audit/internal/aiusage"
	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/progress"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/todo"
	"github.com/njhoffman/audit/internal/tui"
)

// tuiBackend adapts the app to the dashboard. forceColor renders in color
// although stdout is not a terminal (fzf previews and pagers).
type tuiBackend struct {
	a          *app
	forceColor bool
}

func runDashboard(ctx context.Context, a *app, root *cobra.Command) error {
	a.uiRuns.Store(true)
	defer a.uiRuns.Store(false)
	return tui.Run(ctx, tuiBackend{a: a}, append(a.tuiOptions(), tui.WithDescriptions(commandShorts(root)))...)
}

// commandShorts maps each subcommand's name to its one-line description.
func commandShorts(root *cobra.Command) map[string]string {
	out := map[string]string{}
	for _, c := range root.Commands() {
		out[c.Name()] = c.Short
	}
	return out
}

func runTodoEditor(ctx context.Context, a *app, f todo.Filter) error {
	if !a.interactive() {
		return fmt.Errorf("--interactive needs a terminal")
	}
	a.uiRuns.Store(true)
	defer a.uiRuns.Store(false)
	return tui.Run(ctx, tuiBackend{a: a}, append(a.tuiOptions(), tui.StartInTodos(f))...)
}

func (a *app) tuiOptions() []tui.Option {
	opts := []tui.Option{tui.WithClock(timeNow), tui.WithKeys(a.cfg.TUI.Keys), tui.WithHome(a.env.Home),
		tui.WithGlyphs(render.GlyphsFor(a.cfg.Display.NerdFonts))}
	if a.noColorTUI() {
		opts = append(opts, tui.WithoutColor())
	}
	return opts
}

func (b tuiBackend) Statuses(ctx context.Context) ([]render.CommandStatus, error) {
	return b.a.statuses(ctx)
}

// AIUsage implements tui.Backend.
func (b tuiBackend) AIUsage() (*aiusage.Reading, float64) {
	return b.a.aiUsage(), b.a.cfg.AI.UsageLimit
}

func (b tuiBackend) Report(ctx context.Context, command string, width int, expanded bool) (string, bool, error) {
	r, err := b.a.engine.Saved(ctx, command, "")
	if err != nil || r == nil {
		return "", false, err
	}
	var buf bytes.Buffer
	p := b.printer(&buf, width)
	p.Collapsed, p.AllDetails = !expanded, expanded
	p.Report(r, render.ReportOptions{Thresholds: b.a.cfg.Stale.For(command), Saved: true,
		RescanHint: core.RescanHint(command, r.Scope)})
	return buf.String(), true, nil
}

func (b tuiBackend) Rescan(ctx context.Context, command string) (int, error) {
	s, err := b.a.defaultScanner(ctx, command)
	if err != nil {
		return 0, err
	}
	res, err := b.a.engine.Execute(ctx, s, progress.Nop)
	if err != nil {
		return 0, err
	}
	return res.TaskChanges, nil
}

// RescanQuestion implements tui.Backend: packages asks about the system
// managers before each scan under packages.system_managers: ask.
func (b tuiBackend) RescanQuestion(command string) string {
	if command == packages.Command && b.a.cfg.Packages.SystemManagers == config.SystemAsk {
		return systemQuestion
	}
	return ""
}

// AnswerRescan implements tui.Backend.
func (b tuiBackend) AnswerRescan(_ string, yes bool) { b.a.setSystemAnswer(yes) }

// StaleCommands implements tui.Backend with audit -r's targets.
func (b tuiBackend) StaleCommands(ctx context.Context) ([]string, error) {
	return b.a.rescanTargets(ctx, rescanFlags{})
}

func (b tuiBackend) Todos(ctx context.Context) ([]todo.Todo, error) {
	return b.a.store.Todos(ctx, "")
}

func (b tuiBackend) SetStatus(ctx context.Context, id int64, s todo.Status) (todo.Todo, error) {
	return b.a.store.SetTodoStatus(ctx, id, s, nil, timeNow())
}

func (b tuiBackend) SetNote(ctx context.Context, id int64, note string) (todo.Todo, error) {
	return b.a.store.SetTodoNote(ctx, id, note, timeNow())
}

func (b tuiBackend) Explain(ctx context.Context, id int64, width int, refresh bool) (string, error) {
	t, resp, err := b.a.explainTask(ctx, id, refresh, "", false)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	p := b.printer(&buf, width)
	p.AI(fmt.Sprintf("#%d %s", t.ID, t.Title), resp.Model, resp.Cached, resp.CreatedAt, resp.CostUSD, resp.Text)
	return buf.String(), nil
}

// self is this binary run again with args, under the same config file, AI
// provider and color choice.
func (a *app) self(args ...string) *osexec.Cmd {
	return osexec.Command(selfCommand(), append(a.selfArgs(), args...)...) // #nosec G204 -- this binary
}

func selfCommand() string {
	if packages.SelfCommand == "" {
		return "audit"
	}
	return packages.SelfCommand
}

// selfArgs are the global flags this run was given that decide what a
// second one acts on.
func (a *app) selfArgs() []string {
	var out []string
	if cfg := a.flags.config; cfg != "" {
		if abs, err := filepath.Abs(cfg); err == nil {
			cfg = abs
		}
		out = append(out, "-c", cfg)
	}
	if a.flags.aiProvider != "" {
		out = append(out, "-I", a.flags.aiProvider)
	}
	if a.flags.noColor {
		out = append(out, "-n")
	}
	return out
}

// FixSession implements tui.Backend with audit todo fix ID, so the session,
// the rescan and the commit question run on the terminal as from the
// command line. A closed task is refused before the terminal is handed over.
func (b tuiBackend) FixSession(ctx context.Context, id int64) (*osexec.Cmd, error) {
	if _, err := b.a.fixSession(ctx, id); err != nil {
		return nil, err
	}
	return b.a.self("todo", "fix", strconv.FormatInt(id, 10)), nil
}

// printer renders into buf at width in the backend's color profile.
func (b tuiBackend) printer(buf *bytes.Buffer, width int) *render.Printer {
	p := render.NewProfile(buf, b.profile(), width)
	p.Now = timeNow
	p.Verbose = b.a.flags.verbose
	if b.a.cfg != nil {
		p.Details = b.a.cfg.Display.Details
		p.Glyphs = render.GlyphsFor(b.a.cfg.Display.NerdFonts)
	}
	if b.a.env != nil {
		p.Home = b.a.env.Home
	}
	return p
}

func (b tuiBackend) profile() colorprofile.Profile {
	switch {
	case b.a.flags.noColor || b.a.cfg.NoColor || os.Getenv("NO_COLOR") != "":
		return colorprofile.NoTTY
	case b.forceColor:
		return colorprofile.ANSI256
	case b.a.noColorTUI():
		return colorprofile.NoTTY
	}
	return render.DetectProfile(os.Stdout)
}

// noColorTUI is noColor without the redirected-stdout rule, which never
// applies inside the full-screen UI.
func (a *app) noColorTUI() bool {
	return a.flags.noColor || a.cfg.NoColor || render.DetectProfile(os.Stdout) == colorprofile.NoTTY
}

// Packages implements tui.Backend with the saved full packages run, as
// audit packages -l lists it; none when packages has never run.
func (b tuiBackend) Packages(ctx context.Context) ([]packages.Annotated, error) {
	r, err := b.a.engine.Saved(ctx, packages.Command, "")
	if err != nil || r == nil {
		return nil, err
	}
	return b.a.annotated(ctx, r, packages.Query{})
}

// fixesShown is how many fixes log entries the dashboard's fixes screen
// lists under the totals.
const fixesShown = 50

// Fixes implements tui.Backend with the fixes log as audit history runs
// fixes prints it.
func (b tuiBackend) Fixes(ctx context.Context, width int) (string, error) {
	as, err := b.a.store.Activities(ctx, time.Time{}, 0)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	b.printer(&buf, width).Fixes(as, fixesShown)
	return buf.String(), nil
}

// Action implements tui.Backend from core.Actions.
func (b tuiBackend) Action(command string) (string, bool) {
	act := core.Actions[command]
	return act.Label, act.Rescans
}

// ActionSession implements tui.Backend: this binary running the action.
func (b tuiBackend) ActionSession(_ context.Context, command string) (*osexec.Cmd, error) {
	act, ok := core.Actions[command]
	if !ok {
		return nil, fmt.Errorf("%s has no action", command)
	}
	return b.a.self(act.Args...), nil
}

// UpdateSession implements tui.Backend: this binary's packages update for
// refs, on the terminal, so it plans, asks and prompts for sudo itself.
func (b tuiBackend) UpdateSession(_ context.Context, refs []string) (*osexec.Cmd, error) {
	if len(refs) == 0 {
		return nil, errors.New("no packages to update")
	}
	return b.a.self(append([]string{"packages", "update"}, refs...)...), nil
}
