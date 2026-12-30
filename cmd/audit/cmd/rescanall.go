package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/progress"
	"github.com/njhoffman/audit/internal/run"
)

// rescanFlags are bare audit's --rescan options.
type rescanFlags struct {
	rescan bool
	all    bool
	only   []string
	// ai adds an AI review of each command it rescans (cached per result
	// set, like --ai on one command).
	ai bool
}

// lockWait is how long an unattended scan waits for another audit process
// to finish with a command before it skips it.
var lockWait = 2 * time.Minute

// rescanTargets are the commands of f.only (every command when empty), in
// core.Commands order, that are stale or never ran; with f.all, all of
// them. Staleness is that of the unscoped run, which is what gets scanned.
func (a *app) rescanTargets(ctx context.Context, f rescanFlags) ([]string, error) {
	only := splitList(f.only)
	for _, c := range only {
		if !slices.Contains(core.Commands, c) {
			return nil, fmt.Errorf("--only: unknown command %q (want %s)", c, strings.Join(core.Commands, ", "))
		}
	}
	var out []string
	for _, c := range core.Commands {
		if len(only) > 0 && !slices.Contains(only, c) {
			continue
		}
		if !f.all {
			r, err := a.engine.Saved(ctx, c, "")
			if err != nil {
				return nil, err
			}
			th := a.cfg.Stale.For(c)
			if r != nil && run.FreshnessOf(r.Age(timeNow()), th.Warn, th.Old) == run.Fresh {
				continue
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// scanDisplay shows the progress of several scans: a board on a terminal,
// a line as each one starts and ends otherwise, nothing with --quiet.
type scanDisplay struct {
	board *progress.Board
	// lines takes the lines; the scans' log messages go through it too.
	lines io.Writer
	a     *app
}

// lockedWriter lets concurrent scans write to w, a whole message at a time.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func (a *app) newScanDisplay(cmds []string) *scanDisplay {
	d := &scanDisplay{a: a}
	if a.flags.quiet {
		return d
	}
	fd := int(os.Stderr.Fd()) // #nosec G115 -- fd fits in int
	if a.errOut != os.Stderr || !term.IsTerminal(fd) {
		d.lines = &lockedWriter{w: a.errOut}
		a.log.SetOutput(d.lines)
		return d
	}
	d.board = progress.NewBoard(a.errOut, func() int {
		if w, _, err := term.GetSize(fd); err == nil {
			return w
		}
		return 80
	}, cmds)
	d.board.Start()
	a.log.SetOutput(d.board.Writer())
	return d
}

func (d *scanDisplay) reporter(command string) progress.Reporter {
	if d.board != nil {
		return d.board.Task(command)
	}
	if d.lines != nil {
		say(d.lines, "%s: scanning\n", command)
	}
	return progress.Nop
}

func (d *scanDisplay) finish(command, result string, failed bool) {
	switch {
	case d.board != nil:
		d.board.Finish(command, result, failed)
	case d.lines != nil:
		say(d.lines, "%s: %s\n", command, result)
	}
}

func (d *scanDisplay) stop() {
	if d.board != nil {
		d.board.Stop()
	}
	if d.board != nil || d.lines != nil {
		d.a.log.SetOutput(d.a.errOut)
	}
}

// rescanAll scans the targets of f: packages first, since configs reads
// its saved inventory, then the rest scan.concurrency at a time. A failed
// scan does not stop the others; the error lists every one that failed.
func (a *app) rescanAll(ctx context.Context, f rescanFlags) error {
	cmds, err := a.rescanTargets(ctx, f)
	if err != nil {
		return err
	}
	if len(cmds) == 0 {
		if !a.flags.quiet {
			sayln(a.errOut, "Every command is fresh; -a rescans them anyway.")
		}
		return nil
	}
	if slices.Contains(cmds, packages.Command) {
		if err := a.askSystem(false); err != nil {
			return err
		}
	}
	if !a.interactive() {
		// An action's prompt someone left open holds its lock.
		a.engine.LockWait = lockWait
	}
	d := a.newScanDisplay(cmds)
	var (
		mu     sync.Mutex
		failed []string
	)
	review := f.ai
	if review {
		a.engine.AI = a.aiClient("")
		// Unattended (schedule.ai), nobody is there to decide.
		if note := a.engine.OverUsage(); note != "" && !a.interactive() {
			a.log.Warn("ai reviews skipped", "reason", note)
			review = false
		}
	}
	var openBefore map[int64]bool
	if a.cfg.Notify.Enabled {
		openBefore = a.openTaskIDs(ctx)
	}
	scan := func(c string) {
		start := time.Now()
		changes, err := a.scanOne(ctx, c, d.reporter(c), review)
		took := time.Since(start).Round(100 * time.Millisecond)
		if errors.Is(err, core.ErrLocked) {
			d.finish(c, "skipped: "+err.Error(), false)
			a.log.Warn("skipped", "command", c, "reason", err)
			return
		}
		if err != nil {
			d.finish(c, err.Error(), true)
			mu.Lock()
			failed = append(failed, c+": "+err.Error())
			mu.Unlock()
			return
		}
		d.finish(c, fmt.Sprintf("%s, %d task(s) updated", took, changes), false)
	}
	rest := cmds
	if slices.Contains(cmds, packages.Command) {
		scan(packages.Command)
		rest = slices.DeleteFunc(slices.Clone(cmds), func(c string) bool { return c == packages.Command })
	}
	sem := make(chan struct{}, a.cfg.Scan.Concurrency)
	var wg sync.WaitGroup
	for _, c := range rest {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				d.finish(c, "canceled", true)
				return
			}
			defer func() { <-sem }()
			scan(c)
		}()
	}
	wg.Wait()
	d.stop()
	a.notifyNewTasks(context.WithoutCancel(ctx), openBefore)
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		return fmt.Errorf("%d of %d scans failed:\n  %s", len(failed), len(cmds), strings.Join(failed, "\n  "))
	}
	return nil
}

// scanOne scans command with its default scope and saves the run; with
// review, an AI review of the run follows. A failed review is a warning:
// the scan itself is saved.
func (a *app) scanOne(ctx context.Context, command string, rep progress.Reporter, review bool) (int, error) {
	s, err := a.scanner(ctx, command)
	if err != nil {
		return 0, err
	}
	res, err := a.engine.Execute(ctx, s, rep)
	if err != nil {
		return 0, err
	}
	if review {
		if err := a.engine.Analyze(ctx, res.Run, false); err != nil && ctx.Err() == nil {
			a.log.Warn("ai review failed", "command", command, "err", err)
		}
	}
	return res.TaskChanges, nil
}
