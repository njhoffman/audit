package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/internal/configs"
	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/files"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/run"
)

func newConfigsCmd(a *app) *cobra.Command {
	var orphansOnly bool
	c, f := scanCommand(a, "configs", "Check config files and find configs of uninstalled programs",
		`Parse the json, jsonc, yaml, toml, ini and xml files under configs.roots
(~/.config by default) for syntax errors, run the read-only checks
programs offer for their own configs (git config --list, ssh -G,
systemd-analyze --user verify, i3 -C, sway -C, fish -n, tmux source-file
-n when a tmux server runs), and report files holding credential-looking
values that other users can read (the key name only, never the value).

Each ~/.config entry and home dotfile is matched to the program it belongs
to: package inventories, apt packages (executables traced with dpkg -S),
flatpaks, snaps and PATH executables. Entries matching nothing are
config.orphaned, with an uninstalled apt package of the same name when
apt-cache knows one. --list shows every entry with its owner; --orphans
only the orphans. audit configs clean moves orphans to the trash.`,
		func(ctx context.Context) (core.Scanner, error) { return a.configsScanner(ctx), nil },
		func(_ context.Context, p *render.Printer, r *run.Run) error {
			var d configs.Data
			if err := json.Unmarshal(r.Data, &d); err != nil {
				return fmt.Errorf("read configs data: %w", err)
			}
			_, rows := configRows(d.Entries, orphansOnly, a.env.Home)
			p.Table(configTitles, rows)
			say(a.out, "%d config file(s) parsed.\n", d.Parsed)
			return nil
		})
	c.Flags().BoolVarP(&orphansOnly, "orphans", "O", false, "list only configs that belong to no installed program (implies --list)")
	f.impliesList = func() bool { return orphansOnly }
	f.fzfWhen = f.impliesList
	f.fzfItems = func(_ context.Context, r *run.Run) (fzfItems, error) {
		var d configs.Data
		if err := json.Unmarshal(r.Data, &d); err != nil {
			return fzfItems{}, fmt.Errorf("read configs data: %w", err)
		}
		refs, rows := configRows(d.Entries, orphansOnly, a.env.Home)
		return fzfItems{refs: refs, draw: func(p *render.Printer) { p.Table(configTitles, rows) }}, nil
	}
	f.jsonExtra = func(_ context.Context, r *run.Run) (any, error) {
		var d configs.Data
		err := json.Unmarshal(r.Data, &d)
		return d, err
	}
	c.AddCommand(newConfigsCleanCmd(a))
	return c
}

func shortPath(p, home string) string {
	if rest, ok := strings.CutPrefix(p, home); ok {
		return "~" + rest
	}
	return p
}

// configsScanner builds the scanner with the saved package inventories.
func (a *app) configsScanner(ctx context.Context) *core.ConfigsScanner {
	var invs []packages.Inventory
	if _, saved, err := a.savedInventory(ctx); err == nil {
		invs = saved
	}
	return core.NewConfigs(a.cfg, a.env, invs)
}

func newConfigsCleanCmd(a *app) *cobra.Command {
	var f cleanFlags
	c := &cobra.Command{
		Use:   "clean [path...]",
		Short: "Move configs of uninstalled programs to the trash",
		Long: `Plan moving the orphaned configs of the saved configs results to the trash
(gio trash), each one confirmed in the plan like a package update (--yes,
--dry-run). Only those named like an uninstalled apt package are planned;
the others may be in use, so name their paths to remove them. Paths limit
the plan to those entries. An entry must still exist and lie in home; ignore false matches with configs:config.orphaned:PATH so they are
never planned. --last shows the last cleanup (files or configs).`,
		RunE: func(c *cobra.Command, args []string) error {
			if err := a.load(); err != nil {
				return err
			}
			if f.last {
				return a.lastUpdate(c.Context(), f.json, f.explain, files.KindClean)
			}
			unlock, err := a.lockAction(c, configs.Command)
			if err != nil {
				return err
			}
			defer unlock()
			return a.cleanConfigs(c.Context(), args, f)
		},
	}
	fl := c.Flags()
	fl.BoolVarP(&f.dryRun, "dry-run", "N", false, "print the plan and the commands it would run, then stop")
	fl.BoolVarP(&f.yes, "yes", "y", false, "clean without asking")
	fl.BoolVarP(&f.stopOnError, "stop-on-error", "x", false, "skip the remaining steps after the first failure")
	fl.BoolVarP(&f.last, "last", "L", false, "show the last cleanup; change nothing")
	fl.BoolVarP(&f.json, "json", "j", false, "print the plan (with --dry-run) or the cleanup as JSON")
	fl.BoolVarP(&f.explain, "explain", "e", false, "ask the AI why the failed steps failed")
	c.MarkFlagsMutuallyExclusive("explain", "json")
	return c
}

func (a *app) cleanConfigs(ctx context.Context, paths []string, f cleanFlags) error {
	r, err := a.engine.Saved(ctx, configs.Command, "")
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("no saved configs results; run `audit configs -r` first")
	}
	var d configs.Data
	if err := json.Unmarshal(r.Data, &d); err != nil {
		return fmt.Errorf("read configs data: %w", err)
	}
	// Orphans the user ignored stay out: the saved findings already have
	// the ignore rules applied.
	reported := map[string]bool{}
	for _, fd := range r.Findings {
		if fd.Check == "config.orphaned" {
			reported[fd.Subject] = true
		}
	}
	opts := files.CleanOptions{Home: a.env.Home, Roots: []string{a.env.Home}}
	var plan packages.Plan
	weak := 0
	for _, e := range d.Entries {
		if e.Owner != "" || !reported[e.Path] || !named(e.Path, paths, a) {
			continue
		}
		// Matching no program is weak evidence on its own: those are only
		// planned when named.
		if e.Guess == "" && len(paths) == 0 {
			weak++
			continue
		}
		it := packages.Planned{Kind: files.KindClean, Package: packages.Package{Manager: "config", Name: e.Path, Ident: e.Path,
			Version: files.Human(e.Bytes)}, Latest: "in the trash", Command: []string{"gio", "trash", "--", e.Path}}
		if !opts.Safe(e.Path) {
			it.Skip = "gone, or outside home"
		}
		plan.Items = append(plan.Items, it)
	}
	if weak > 0 && !f.json {
		say(a.errOut, "%d more match no program but may be in use: audit configs --orphans lists them; name the ones to remove.\n", weak)
	}
	ok, err := a.planGate(plan, runtimeFlags{dryRun: f.dryRun, yes: f.yes, json: f.json}, "Move %d config(s) to the trash?", "Nothing to clean.")
	if !ok || err != nil {
		return err
	}
	u := &packages.Update{Host: a.engine.Host, StartedAt: timeNow()}
	u.Items = a.execPlan(ctx, a.env, plan, "cleaning configs", f.stopOnError, !f.json, !f.json && !a.flags.quiet)
	files.VerifyClean(u.Items)
	if err := a.finishUpdate(ctx, u, f.json); err != nil {
		return err
	}
	return a.failedErr(ctx, u, "cleanup step", f.explain)
}

func named(p string, paths []string, a *app) bool {
	if len(paths) == 0 {
		return true
	}
	for _, n := range paths {
		abs, err := filepath.Abs(a.env.Expand(n))
		if err == nil && (p == abs || strings.HasPrefix(p, abs+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}

var configTitles = []string{"CONFIG", "SIZE", "OWNER"}

// configRows are the config entries, or only the orphaned ones, and their
// paths.
func configRows(es []configs.Entry, orphansOnly bool, home string) (refs []string, rows [][]string) {
	for _, e := range es {
		owner := e.Owner
		if owner == "" {
			owner = "orphaned"
			if e.Guess != "" {
				owner += " (" + e.Guess + "?)"
			}
		} else if orphansOnly {
			continue
		}
		refs = append(refs, e.Path)
		rows = append(rows, []string{shortPath(e.Path, home), files.Human(e.Bytes), owner})
	}
	return refs, rows
}
