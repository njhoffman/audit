package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/progress"
)

type updateFlags struct {
	managers    []string
	system      bool
	dryRun      bool
	yes         bool
	major       bool
	stopOnError bool
	last        bool
	json        bool
	explain     bool
	// gaps limits the plan to these levels; all plans majors too; pick
	// chooses the packages in fzf.
	gaps []string
	all  bool
	pick bool
}

func newPackagesUpdateCmd(a *app) *cobra.Command {
	var f updateFlags
	c := &cobra.Command{
		Use:   "update [package...]",
		Short: "Update outdated packages with their own managers",
		Long: `Update packages behind their latest release, one at a time, with each
manager's own command (uv tool upgrade, pnpm add -g NAME@latest, cargo
install --locked, go install PKG@latest, gem update --user-install, gh
extension upgrade).

The inventory is scanned and the registry cache refreshed first, then the
plan is printed and confirmed; --dry-run stops after the plan and --yes
skips the question (required when stdin is not a terminal). Without
packages, every outdated package is planned except major releases (pass
--major), packages.update.exclude entries and packages installed from git
or a path. Named packages are always listed, with the reason when one is
skipped.

A package counts as updated only when a fresh inventory shows a new
version, so a command that exits 0 without changing anything is a failure.
Failures are itemized with the tail of their output and saved; --last
shows the last update again. The inventory is rescanned afterwards so
tasks follow, and a failed attempt is noted on the package's outdated task.`,
		RunE: func(c *cobra.Command, args []string) error {
			if err := a.load(); err != nil {
				return err
			}
			if f.last {
				if len(args) > 0 || f.dryRun || f.yes {
					return errors.New("--last takes no packages, --dry-run or --yes")
				}
				return a.lastUpdate(c.Context(), f.json, f.explain, packages.KindPackage)
			}
			refs := parseRefs(args)
			if f.pick {
				if len(args) > 0 || f.json {
					return errors.New("--pick chooses the packages itself; it takes no packages or --json")
				}
				q, err := listFlags{managers: f.managers, gaps: f.gaps, outdated: true}.query()
				if err != nil {
					return err
				}
				items, err := a.listItems(c.Context(), q)
				if err != nil {
					return err
				}
				if refs, err = a.pickPackages(c.Context(), items); err != nil {
					return err
				}
				if len(refs) == 0 {
					sayln(a.out, "Nothing chosen.")
					return nil
				}
			}
			if f.all {
				f.major = true
			}
			if len(splitList(f.managers)) == 0 && !a.systemFlag(c, f.system) {
				if err := a.settleSystemForUpdate(refs, f); err != nil {
					return err
				}
			}
			unlock, err := a.lockAction(c, packages.Command)
			if err != nil {
				return err
			}
			defer unlock()
			return a.update(c.Context(), refs, f)
		},
	}
	fl := c.Flags()
	fl.StringSliceVarP(&f.managers, "manager", "M", nil, "update only these managers: "+strings.Join(packages.Names(), ", "))
	fl.BoolVarP(&f.system, "system", "S", false, "include apt, snap and flatpak (--system=false leaves them out; default packages.system_managers)")
	fl.BoolVarP(&f.dryRun, "dry-run", "N", false, "print the plan and the commands it would run, then stop")
	fl.BoolVarP(&f.yes, "yes", "y", false, "update without asking")
	fl.BoolVarP(&f.major, "major", "m", false, "also update across major releases")
	fl.BoolVarP(&f.stopOnError, "stop-on-error", "x", false, "skip the remaining updates after the first failure")
	fl.BoolVarP(&f.last, "last", "L", false, "show the last update and its errors; update nothing")
	fl.BoolVarP(&f.json, "json", "j", false, "print the plan (with --dry-run) or the update as JSON")
	fl.BoolVarP(&f.explain, "explain", "e", false, "ask the AI why the failed updates failed (with --last, the last update's)")
	fl.StringSliceVarP(&f.gaps, "gap", "g", nil, "update only packages this far behind: patch, minor, major, update or all (major implies --major)")
	fl.BoolVarP(&f.all, "all", "a", false, "update every package the filters match, major releases included")
	fl.BoolVarP(&f.pick, "pick", "p", false, "choose the packages to update in fzf from the outdated list (filtered by --manager and --gap)")
	c.MarkFlagsMutuallyExclusive("pick", "last")
	c.MarkFlagsMutuallyExclusive("all", "last")
	c.MarkFlagsMutuallyExclusive("explain", "json")
	return c
}

// settleSystemForUpdate decides on the system managers from the packages
// named: naming one of theirs includes them, naming only other managers' needs
// no question, and anything else asks.
func (a *app) settleSystemForUpdate(refs []packages.Ref, f updateFlags) error {
	qualified := len(refs) > 0
	for _, r := range refs {
		if packages.IsSystem(r.Manager) {
			a.setSystemAnswer(true)
			return nil
		}
		qualified = qualified && r.Manager != ""
	}
	if qualified {
		a.setSystemAnswer(false)
		return nil
	}
	return a.askSystem(f.json || f.yes)
}

func (a *app) update(ctx context.Context, refs []packages.Ref, f updateFlags) error {
	show := !f.json && !a.flags.quiet
	s, err := a.packagesScanner(splitList(f.managers))
	if err != nil {
		return err
	}
	s.Refresh = a.registryRefresh(refs, false)
	var stopSudo func()
	defer func() {
		if stopSudo != nil {
			stopSudo()
		}
	}()
	if !f.dryRun && refreshesApt(s, refs) && a.env.Which("apt-get") != "" {
		if stop, err := a.sudoSession(ctx, a.env, "refreshing apt's package lists and system package updates"); err != nil {
			a.log.Warn("not refreshing apt's package lists", "err", err)
		} else {
			stopSudo = stop
			a.refreshApt(ctx, a.env, !f.json)
		}
	}
	res, err := a.engine.Execute(ctx, s, a.progress(!f.json))
	if err != nil {
		return err
	}
	var d packages.Data
	if err := json.Unmarshal(res.Run.Data, &d); err != nil {
		return fmt.Errorf("read packages inventory: %w", err)
	}
	gaps, err := packages.ParseGaps(splitList(f.gaps))
	if err != nil {
		return err
	}
	plan, err := s.UpdatePlan(ctx, d, packages.PlanOptions{
		Refs: refs, Major: f.major, Exclude: parseRefs(a.cfg.Packages.Update.Exclude), Gaps: gaps})
	if err != nil {
		return err
	}
	if len(plan.Unmatched) > 0 {
		return fmt.Errorf("no installed package matches %s", strings.Join(plan.Unmatched, ", "))
	}
	if !f.dryRun && plan.NeedsRoot() && stopSudo == nil && !a.interactive() {
		// No terminal to ask for a password on: find out now, so the plan
		// shows which items cannot run.
		if stop, err := a.sudoSession(ctx, s.ScanEnv, "apt, snap and system flatpak updates"); err != nil {
			plan = skipRoot(plan, "needs sudo: "+err.Error())
		} else {
			stopSudo = stop
		}
	}
	runnable := len(plan.Runnable())
	switch {
	case f.json && f.dryRun:
		return a.writeJSON(plan)
	case !f.json:
		a.printPlan(plan, f.dryRun)
	}
	if runnable == 0 || f.dryRun {
		if runnable == 0 && !f.json {
			sayln(a.out, "Nothing to update.")
		}
		return nil
	}
	if !f.yes {
		ok, err := a.confirm(fmt.Sprintf("Update %d package(s)?", runnable))
		if err != nil || !ok {
			return err
		}
	}
	if plan.NeedsRoot() && stopSudo == nil {
		stop, err := a.sudoSession(ctx, s.ScanEnv, "apt, snap and system flatpak updates")
		if err != nil {
			plan = skipRoot(plan, "needs sudo: "+err.Error())
		} else {
			stopSudo = stop
		}
	}

	u := a.runUpdates(ctx, s, plan, f, show)
	if err := a.store.SaveUpdate(context.WithoutCancel(ctx), u); err != nil {
		return fmt.Errorf("save update: %w", err)
	}
	if err := a.store.PruneUpdates(context.WithoutCancel(ctx), a.cfg.History); err != nil {
		a.log.Warn("prune updates", "err", err)
	}
	if err := ctx.Err(); err != nil {
		a.printUpdate(u, false)
		return err
	}

	if attempted := u.Attempted(); len(attempted) > 0 {
		// Every manager is rescanned (only the attempted packages are looked
		// up again), so the full results the saved views read show the
		// update even when --manager narrowed it; system managers the scan
		// leaves out keep their last results.
		if slices.ContainsFunc(attempted, func(r packages.Ref) bool { return slices.Contains(packages.SystemNames(), r.Manager) }) {
			a.setSystemAnswer(true)
		}
		s2, err := a.packagesScanner(nil)
		if err != nil {
			return err
		}
		s2.Refresh = a.registryRefresh(attempted, false)
		res, err := a.engine.Execute(ctx, s2, a.progress(!f.json))
		if err != nil {
			return fmt.Errorf("rescan after the update: %w", err)
		}
		if show && res.TaskChanges > 0 {
			say(a.errOut, "%d task(s) updated; see `audit todo --cmd %s`.\n", res.TaskChanges, packages.Command)
		}
	}
	if f.json {
		if err := a.writeJSON(u); err != nil {
			return err
		}
	} else {
		a.printUpdate(u, false)
	}
	if _, failed, _ := u.Counts(); failed > 0 {
		if f.explain {
			if err := a.explainUpdate(ctx, u, aiFlags{}); err != nil {
				a.log.Warn("explain the failures", "err", err)
			}
		}
		return fmt.Errorf("%d package update(s) failed", failed)
	}
	return nil
}

// runUpdates runs the plan with a progress bar and one status line per
// package, then checks the results against a fresh inventory of the
// managers that changed.
func (a *app) runUpdates(ctx context.Context, s *core.PackagesScanner, plan packages.Plan, f updateFlags, show bool) *packages.Update {
	u := &packages.Update{Host: a.engine.Host, StartedAt: timeNow()}
	rep := a.progress(!f.json)
	u.Items = a.execPlan(ctx, s.ScanEnv, plan, "updating packages", f.stopOnError, !f.json, show)
	if ctx.Err() == nil {
		var touched []packages.Manager
		for _, m := range s.Managers {
			if slices.ContainsFunc(u.Items, func(r packages.UpdateResult) bool {
				return r.Manager == m.Name() && r.Status == packages.UpdateOK
			}) {
				touched = append(touched, m)
			}
		}
		if len(touched) > 0 {
			rep.Phase("checking the new versions", len(touched))
			invs := packages.CollectAll(ctx, s.ScanEnv, touched, func(inv packages.Inventory) { rep.Step(inv.Manager) })
			rep.Done()
			if ctx.Err() == nil {
				packages.Verify(u.Items, invs)
			}
		}
	}
	u.FinishedAt = timeNow()
	return u
}

// refreshesApt reports whether an update covers apt: apt is among the
// scanned managers and either no package is named or one is named apt:NAME.
func refreshesApt(s *core.PackagesScanner, refs []packages.Ref) bool {
	has := false
	for _, m := range s.Managers {
		has = has || m.Name() == "apt"
	}
	if !has || len(refs) == 0 {
		return has
	}
	for _, r := range refs {
		if r.Manager == "apt" {
			return true
		}
	}
	return false
}

// skipRoot skips every runnable item that runs through sudo.
func skipRoot(plan packages.Plan, reason string) packages.Plan {
	for i, it := range plan.Items {
		if it.Skip == "" && len(it.Command) > 0 && it.Command[0] == "sudo" {
			plan.Items[i].Skip = reason
		}
	}
	return plan
}

// execPlan runs the plan's commands behind a progress bar with one status
// line per item.
func (a *app) execPlan(ctx context.Context, env *exec.Env, plan packages.Plan, phase string, stopOnError, bar, show bool) []packages.UpdateResult {
	rep := a.progress(bar)
	lines := a.errOut
	if !show {
		lines = io.Discard
	}
	rep.Phase(phase, len(plan.Runnable()))
	defer rep.Done()
	return packages.RunUpdates(ctx, env, plan, packages.RunOptions{
		Timeout:     a.cfg.Packages.Update.Timeout,
		StopOnError: stopOnError,
		OnStart: func(it packages.Planned) {
			progress.Status(rep, fmt.Sprintf("%s:%s %s -> %s", it.Manager, it.Name, it.Version, it.Latest))
		},
		OnDone: func(it packages.Planned, r packages.UpdateResult) {
			rep.Step(it.Manager + ":" + it.Name)
			status := "ok"
			if r.Status == packages.UpdateFailed {
				status = "FAILED"
			}
			line := fmt.Sprintf("%-6s  %s:%s %s -> %s  (%s)", status, it.Manager, it.Name, it.Version, it.Latest, r.Duration.Round(100*time.Millisecond))
			if r.Status == packages.UpdateFailed {
				line += "  " + r.Reason
			}
			progress.Println(rep, lines, line)
		},
	})
}

// confirm asks a yes/no question on the terminal; without one it refuses.
func (a *app) confirm(question string) (bool, error) {
	if !a.interactive() {
		return false, errors.New("refusing to update without --yes: not running in a terminal")
	}
	return a.askYesNo(question)
}

// askYesNo prompts on the terminal; anything but yes, or end of input, is
// no, and Ctrl-C is an error.
func (a *app) askYesNo(question string) (bool, error) {
	say(a.errOut, "%s [y/N] ", question)
	if a.typed == nil || a.typed.from != a.in {
		a.typed = &lineReader{from: a.in}
	}
	line, ok := a.typed.line(a.interrupted)
	if !ok {
		sayln(a.errOut)
		return false, context.Canceled
	}
	if line == "" {
		sayln(a.errOut)
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// lineReader reads one line at a time, a byte at a time, so later prompts
// and the programs audit runs see the rest of the input.
type lineReader struct {
	from io.Reader
	// pending is a read an interrupt left waiting.
	pending chan string
}

// line is the next line with its newline, "" at the end of input; ok is
// false when stop closed first.
func (r *lineReader) line(stop <-chan struct{}) (s string, ok bool) {
	if r.pending == nil {
		ch := make(chan string, 1)
		r.pending = ch
		go func() {
			var line strings.Builder
			buf := make([]byte, 1)
			for {
				n, err := r.from.Read(buf)
				if n > 0 {
					line.WriteByte(buf[0])
				}
				if n > 0 && buf[0] == '\n' || err != nil {
					ch <- line.String()
					return
				}
			}
		}()
	}
	select {
	case s = <-r.pending:
		r.pending = nil
		return s, true
	case <-stop:
		return "", false
	}
}

// printPlan lists what an update would do; dryRun shows the commands.
func (a *app) printPlan(plan packages.Plan, dryRun bool) {
	p := a.printer()
	if len(plan.Items) > 0 {
		head := "ACTION"
		if dryRun {
			head = "COMMAND"
		}
		rows := make([][]string, len(plan.Items))
		shown := map[string]bool{}
		for i, it := range plan.Items {
			action := "update"
			switch {
			case it.Skip != "":
				action = "skip: " + it.Skip
			case dryRun && it.Batch != "" && shown[it.Batch]:
				action = "(in the " + it.Batch + " command above)"
			case dryRun:
				shown[it.Batch] = it.Batch != ""
				action = strings.Join(it.Command, " ")
			case it.Gap != packages.GapUnknown:
				action += " (" + string(it.Gap) + ")"
			}
			rows[i] = []string{it.Manager + ":" + it.Name, it.VersionKey(), it.Latest, action}
		}
		first, from, to := "PACKAGE", "INSTALLED", "LATEST"
		only := func(kind string) bool {
			return !slices.ContainsFunc(plan.Items, func(it packages.Planned) bool { return it.Kind != kind })
		}
		switch {
		case only(packages.KindMigration):
			from, to = "RUNS ON", "MOVES TO"
		case only("sync"):
			first, from, to = "STEP", "FROM", "TO"
		case only("clean"):
			first, from, to = "STEP", "SIZE", "RESULT"
		}
		p.Table([]string{first, from, to, head}, rows)
	}
	runnable := len(plan.Runnable())
	verb := "to update"
	if len(plan.Items) > 0 && (plan.Items[0].Kind == "clean" || plan.Items[0].Kind == "sync") {
		verb = "to run"
	}
	msg := fmt.Sprintf("%d %s, %d skipped.", runnable, verb, len(plan.Items)-runnable)
	if plan.NotFromRegistry > 0 {
		msg += fmt.Sprintf(" %d package(s) installed from git or a path are not updated.", plan.NotFromRegistry)
	}
	if len(plan.Items) > 0 || plan.NotFromRegistry > 0 {
		sayln(a.out, msg)
	}
}

// printUpdate summarizes an update and itemizes its failures; table also
// lists every result.
func (a *app) printUpdate(u *packages.Update, table bool) {
	p := a.printer()
	if table {
		rows := make([][]string, len(u.Items))
		for i, it := range u.Items {
			to := it.To
			if to == "" {
				to = it.Latest
			}
			status := it.Status
			if it.Reason != "" && it.Status == packages.UpdateSkipped {
				status += ": " + it.Reason
			}
			rows[i] = []string{it.Manager + ":" + it.Name, it.From, to, status, it.Duration.Round(100 * time.Millisecond).String()}
		}
		p.Table([]string{"PACKAGE", "FROM", "TO", "STATUS", "TIME"}, rows)
	}
	say(a.out, "Update %s on %s: %s.\n", u.FinishedAt.Local().Format("2006-01-02 15:04"), u.Host, u.Summary())
	limit := a.cfg.Display.Details
	for _, it := range u.Items {
		if it.Status != packages.UpdateFailed {
			continue
		}
		say(a.out, "\nFAILED %s:%s %s -> %s: %s\n", it.Manager, it.Name, it.From, it.Latest, it.Reason)
		if it.Command != "" {
			say(a.out, "  $ %s\n", it.Command)
		}
		lines := strings.Split(it.Output, "\n")
		if !a.flags.verbose && len(lines) > limit {
			lines = lines[len(lines)-limit:]
		}
		for _, l := range lines {
			if strings.TrimSpace(l) != "" {
				say(a.out, "  | %s\n", l)
			}
		}
	}
}

// showLastUpdate prints the newest saved update.
func (a *app) lastUpdate(ctx context.Context, asJSON, explain bool, kinds ...string) error {
	u, err := a.store.LastUpdateOf(ctx, kinds...)
	if err != nil {
		return err
	}
	if asJSON {
		return a.writeJSON(u)
	}
	if u == nil {
		sayln(a.out, "Nothing has been updated yet.")
		return nil
	}
	a.printUpdate(u, true)
	if explain {
		return a.explainUpdate(ctx, u, aiFlags{})
	}
	return nil
}
