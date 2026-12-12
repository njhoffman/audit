package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	clog "charm.land/log/v2"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/export"
	"github.com/njhoffman/audit/internal/files"
	"github.com/njhoffman/audit/internal/htmlreport"
	"github.com/njhoffman/audit/internal/log"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/progress"
	"github.com/njhoffman/audit/internal/registry"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/repos"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/store"
	"github.com/njhoffman/audit/internal/todo"
)

// globalFlags are the persistent flags on the root command.
type globalFlags struct {
	config  string
	noColor bool
	width   int
	verbose bool
	debug   bool
	quiet   bool
	// aiProvider overrides ai.provider.
	aiProvider string
	// nerdFonts overrides display.nerd_fonts when nerdFontsFlag was given.
	nerdFonts     bool
	nerdFontsFlag *pflag.Flag
}

// app is the state every subcommand shares. It is built lazily so that
// --help and --version never touch the config or the database.
type app struct {
	// helper marks fzf's callbacks, which run on every keypress: they skip
	// startup warnings that would land in fzf's preview.
	helper bool
	// helpErr is an unknown subcommand --help was asked of.
	helpErr error
	flags   globalFlags
	out     io.Writer
	errOut  io.Writer
	cfg     *config.Config
	cfgPath string
	store   *store.Store
	engine  *core.Engine
	log     *clog.Logger
	env     *exec.Env
	// opener opens a file in the desktop's default application.
	opener func(path string) error
	// interactive reports whether stdin and stdout are terminals.
	interactive func() bool
	// interrupted is closed by Ctrl-C or SIGTERM; a prompt waiting for an
	// answer ends then. nil never is.
	interrupted <-chan struct{}
	// uiRuns is set while the dashboard or fzf is up: a Ctrl-C then belongs
	// to the program it handed the terminal to.
	uiRuns atomic.Bool
	typed  *lineReader
	// scanner builds a command's scanner with its configured scope.
	scanner func(ctx context.Context, command string) (core.Scanner, error)
	// systemAnswer is whether this run's package scans include apt, snap and
	// flatpak, once --system or a prompt has settled it.
	systemAnswer *bool
	// in answers confirmation prompts.
	in io.Reader
	// runner and looker replace the command runner and the registry client
	// when set (tests).
	runner   exec.Runner
	looker   registry.Looker
	rtLooker registry.RuntimeLooker
	// changes is the store's write count after load; close exports when it
	// moved.
	changes int64
}

func newApp(out, errOut io.Writer) *app {
	a := &app{out: out, errOut: errOut, in: os.Stdin, opener: xdgOpen, interactive: func() bool {
		return isTerminal(out) && term.IsTerminal(int(os.Stdin.Fd())) // #nosec G115 -- fd fits in int
	}}
	a.scanner = a.defaultScanner
	return a
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) // #nosec G115 -- fd fits in int
}

// load reads the config and opens the store.
func (a *app) load() error {
	if a.engine != nil {
		return nil
	}
	a.log = log.New(log.Options{Level: log.LevelFromFlags(a.flags.verbose, a.flags.debug, a.flags.quiet), Out: a.errOut})
	if err := a.ensureConfig(); err != nil {
		return err
	}
	cfg, path, err := config.Load(a.flags.config)
	if err != nil {
		return err
	}
	a.cfg, a.cfgPath = cfg, path
	if f := a.flags.nerdFontsFlag; f != nil && f.Changed {
		a.cfg.Display.NerdFonts = a.flags.nerdFonts
	}
	if err := checkProvider(a.flags.aiProvider); err != nil {
		return err
	}
	if path != "" {
		a.log.Debug("config", "path", path)
	}
	if len(cfg.Unknown) > 0 && !a.helper {
		a.log.Warn("unknown config keys are ignored (check for typos; audit config lists the valid ones)", "path", path, "keys", strings.Join(cfg.UnknownDescribed(), ", "))
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	a.store = st
	// Before the change baseline, so pruning the cache alone does not count
	// as a change to export.
	if age := cfg.AI.CacheMaxAge; age > 0 {
		if n, err := st.PruneCache(context.Background(), time.Now().Add(-age)); err != nil {
			a.log.Warn("prune the AI cache", "err", err)
		} else if n > 0 {
			a.log.Debug("pruned AI cache", "entries", n, "older_than", age)
		}
	}
	if a.changes, err = st.Changes(context.Background()); err != nil {
		a.log.Warn("read the database change count", "err", err)
	}
	// After the baseline: deleted tasks change tasks.html and the export.
	if age := cfg.Todo.ClosedMaxAge; age > 0 {
		if n, err := st.PruneClosedTodos(context.Background(), timeNow().Add(-age)); err != nil {
			a.log.Warn("prune closed tasks", "err", err)
		} else if n > 0 {
			a.log.Debug("pruned closed tasks", "tasks", n, "closed_before", age)
		}
	}
	host, _ := os.Hostname()
	a.env = exec.FromOS()
	if a.runner != nil {
		a.env.Runner = a.runner
	}
	a.engine = &core.Engine{Store: st, Config: cfg, Host: host, LockDir: filepath.Join(cfg.DataDir, "locks")}
	a.engine.Usage = a.aiUsage
	packages.SelfArgs = a.selfArgs()
	for _, c := range cfg.AI.ReviewOnScan {
		if !slices.Contains(core.Commands, c) {
			return fmt.Errorf("ai.review_on_scan: unknown command %q (want %s)", c, strings.Join(core.Commands, ", "))
		}
	}
	if len(cfg.AI.ReviewOnScan) > 0 {
		a.engine.Reviewer = a.aiClient("")
	}
	return nil
}

// ensureConfig creates the default config file on first run. An explicit
// --config is never created: a missing one is an error from config.Load.
func (a *app) ensureConfig() error {
	if a.flags.config != "" {
		return nil
	}
	path, created, err := config.EnsureDefault()
	if err != nil {
		return fmt.Errorf("create config: %w", err)
	}
	if created && !a.flags.quiet {
		say(a.errOut, "audit: created %s with the default settings\n", path)
	}
	return nil
}

// close rewrites the export snapshots and an existing tasks page when this
// invocation saved anything, then releases the store. It runs after errors too, and a second call does
// nothing.
func (a *app) close() {
	if a.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	if n, err := a.store.Changes(ctx); err == nil && n != a.changes {
		if a.cfg.Export.Enabled {
			if err := a.export(ctx, a.cfg.ExportDir()); err != nil {
				a.log.Warn("export snapshots", "dir", a.cfg.ExportDir(), "err", err)
			}
		}
		// A tasks page written earlier is kept current, so it never shows
		// statuses older than the database.
		if a.tasksLink() != "" {
			if _, err := a.writeTasksPage(ctx); err != nil {
				a.log.Warn("refresh tasks page", "err", err)
			}
		}
	}
	cancel()
	_ = a.store.Close()
	a.store, a.engine = nil, nil
}

// export writes the JSON snapshots of the saved results into dir.
func (a *app) export(ctx context.Context, dir string) error {
	in := export.Input{Host: a.engine.Host, Now: timeNow(), Commands: core.Commands,
		Runs: map[string]*run.Run{}, Thresholds: map[string]config.Thresholds{},
		Usage: a.aiUsage(), UsageLimit: a.cfg.AI.UsageLimit}
	for _, c := range core.Commands {
		in.Thresholds[c] = a.cfg.Stale.For(c)
		r, err := a.engine.Saved(ctx, c, "")
		if err != nil {
			return err
		}
		if r == nil {
			continue
		}
		in.Runs[c] = r
		if c == packages.Command {
			if in.Packages, err = a.annotated(ctx, r, packages.Query{}); err != nil {
				return err
			}
			var d packages.Data
			if err := json.Unmarshal(r.Data, &d); err == nil {
				in.Runtimes = d.Runtimes
			}
		}
		if c == files.Command {
			var fd files.Data
			if err := json.Unmarshal(r.Data, &fd); err == nil {
				in.Files = fd
			}
		}
		if c == repos.Command {
			if in.Repos, err = a.repoItems(ctx, r, repos.Query{}); err != nil {
				return err
			}
		}
	}
	var err error
	if in.Todos, err = a.store.Todos(ctx, ""); err != nil {
		return err
	}
	if in.Updates, err = a.store.Updates(ctx, a.cfg.History); err != nil {
		return err
	}
	return export.Write(dir, export.Build(in))
}

func (a *app) noColor() bool {
	if a.flags.noColor || os.Getenv("NO_COLOR") != "" || !isTerminal(a.out) {
		return true
	}
	return a.cfg != nil && a.cfg.NoColor
}

// printer writes to stdout, wrapping to the terminal width (unlimited when
// output is redirected, unless --width is given).
func (a *app) printer() *render.Printer {
	width := a.flags.width
	if width == 0 {
		if f, ok := a.out.(*os.File); ok && term.IsTerminal(int(f.Fd())) { // #nosec G115 -- fd fits in int
			if w, _, err := term.GetSize(int(f.Fd())); err == nil { // #nosec G115 -- fd fits in int
				width = w
			}
		}
	}
	p := render.New(a.out, a.noColor(), width)
	p.Verbose = a.flags.verbose
	p.Now = timeNow
	if a.env != nil {
		p.Home = a.env.Home
	}
	if a.cfg != nil {
		p.Details = a.cfg.Display.Details
		p.Glyphs = render.GlyphsFor(a.cfg.Display.NerdFonts)
	}
	return p
}

func (a *app) progress(enabled bool) progress.Reporter {
	return progress.New(enabled && !a.flags.quiet)
}

func (a *app) writeJSON(v any) error {
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// writeReport saves the HTML report of r and refreshes the index page. It
// returns the report's path.
func (a *app) writeReport(ctx context.Context, r *run.Run) (string, error) {
	todos, err := a.store.Todos(ctx, r.Command)
	if err != nil {
		return "", err
	}
	o := htmlreport.Options{Thresholds: a.cfg.Stale.For(r.Command), Todos: todos, RescanHint: core.RescanHint(r.Command, r.Scope)}
	if r.Command == packages.Command {
		if o.Packages, err = a.annotated(ctx, r, packages.Query{}); err != nil {
			return "", err
		}
	}
	path := filepath.Join(a.cfg.ReportDir(), htmlreport.FileName(r.Command))
	err = htmlreport.Save(path, func(w io.Writer) error {
		return htmlreport.Write(w, r, o)
	})
	if err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}
	if _, err := a.writeIndex(ctx); err != nil {
		return "", err
	}
	return path, nil
}

// writeIndex writes the overview page linking every command's report.
func (a *app) writeIndex(ctx context.Context) (string, error) {
	statuses, err := a.statuses(ctx)
	if err != nil {
		return "", err
	}
	rows := make([]htmlreport.IndexRow, len(statuses))
	for i, s := range statuses {
		rows[i] = htmlreport.IndexRow{Command: s.Command, Latest: s.Latest, Thresholds: s.Thresholds, Open: s.Open}
		hist, err := a.store.History(ctx, s.Command, a.cfg.History)
		if err != nil {
			return "", err
		}
		for _, h := range hist {
			if h.Scope == "" {
				rows[i].History = append(rows[i].History, h)
			}
		}
		if _, err := os.Stat(filepath.Join(a.cfg.ReportDir(), htmlreport.FileName(s.Command))); err == nil {
			rows[i].Link = htmlreport.FileName(s.Command)
		}
	}
	path := filepath.Join(a.cfg.ReportDir(), "index.html")
	err = htmlreport.Save(path, func(w io.Writer) error { return htmlreport.WriteIndex(w, rows, a.tasksLink(), timeNow()) })
	if err != nil {
		return "", fmt.Errorf("write index: %w", err)
	}
	return path, nil
}

// statuses collects the dashboard rows: last run and open tasks per command.
func (a *app) statuses(ctx context.Context) ([]render.CommandStatus, error) {
	latest, err := a.store.LatestPerCommand(ctx)
	if err != nil {
		return nil, err
	}
	all, err := a.store.Todos(ctx, "")
	if err != nil {
		return nil, err
	}
	byCmd := map[string][]todo.Todo{}
	for _, t := range all {
		byCmd[t.Command] = append(byCmd[t.Command], t)
	}
	out := make([]render.CommandStatus, len(core.Commands))
	for i, c := range core.Commands {
		out[i] = render.CommandStatus{Command: c, Thresholds: a.cfg.Stale.For(c), Open: render.OpenCounts(byCmd[c])}
		if ri, ok := latest[c]; ok {
			out[i].Latest = &ri
			added, resolved, ok, err := a.store.RunDelta(ctx, ri.ID)
			if err != nil {
				return nil, err
			}
			if ok {
				out[i].Delta = &render.Delta{Added: added, Resolved: resolved}
			}
		}
	}
	return out, nil
}

func xdgOpen(path string) error {
	c := osexec.Command("xdg-open", path) // #nosec G204 -- path is a report file audit wrote
	c.Stdout, c.Stderr = nil, nil
	if err := c.Start(); err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	return c.Process.Release()
}

// say and sayln write user-facing messages; a failed write to the terminal
// has nowhere better to be reported.
func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

func sayln(w io.Writer, args ...any) { _, _ = fmt.Fprintln(w, args...) }
