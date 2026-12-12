// Package cmd wires the audit command line.
package cmd

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/version"
)

// timeNow is the clock; tests replace it.
var timeNow = time.Now

// Execute runs the root command and returns the process exit code.
func Execute() int {
	if exe, err := os.Executable(); err == nil {
		packages.SelfCommand = exe
	}
	a := newApp(os.Stdout, os.Stderr)
	ctx, stop := a.signalContext(context.Background())
	defer stop()
	root := newRootCmd(a)
	err := root.ExecuteContext(ctx)
	a.close()
	if err == nil {
		err = a.helpErr
	}
	if err != nil {
		sayln(os.Stderr, "audit: "+err.Error())
		return 1
	}
	return 0
}

// signalContext is canceled by Ctrl-C or SIGTERM. While the dashboard or
// fzf is up Ctrl-C only reaches the program that has the terminal: it goes
// to the whole process group, and must not close the interface too.
func (a *app) signalContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	a.interrupted = ctx.Done()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		for {
			select {
			case sig := <-ch:
				if sig == os.Interrupt && a.uiRuns.Load() {
					continue
				}
				cancel()
			case <-ctx.Done():
				return
			}
		}
	}()
	return ctx, func() {
		signal.Stop(ch)
		cancel()
	}
}

func newRootCmd(a *app) *cobra.Command {
	var summary, html, open, useFzf bool
	var rf rescanFlags
	root := &cobra.Command{
		Use:   "audit",
		Short: "Audit system health, shell environment and installed packages",
		Long: `audit scans this machine and keeps the results: system health (processes,
services, accounts, logs, program configs), the shell environment and its
startup scripts, and user-level packages. Every issue and suggestion becomes
a prioritized task you can track with "audit todo".

Scans are saved. Viewing a command again shows the saved results while they
are fresh and says how old they are; --rescan scans again.

Run without a command in a terminal for the interactive dashboard, or with
--summary for the same overview as text. --rescan scans every stale command
(-a every command, -O some), several at once, then prints the summary.`,
		Version:       version.String(),
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPostRun: func(_ *cobra.Command, _ []string) {
			a.close()
		},
		RunE: func(c *cobra.Command, _ []string) error {
			if err := a.load(); err != nil {
				return err
			}
			ctx := c.Context()
			if rf.all || len(rf.only) > 0 {
				rf.rescan = true
			}
			if rf.ai && !rf.rescan {
				return errors.New("--ai reviews what --rescan scans; add -r")
			}
			if rf.rescan {
				if err := a.rescanAll(ctx, rf); err != nil {
					return err
				}
				if !html && !open {
					summary = true
				}
			}
			if html || open {
				path, err := a.writeAllReports(ctx)
				if err != nil {
					return err
				}
				if open {
					if err := a.opener(path); err != nil {
						return err
					}
				}
				sayln(a.errOut, "report: "+path)
				if !summary {
					return nil
				}
			}
			if !summary && a.interactive() {
				if a.useFzf(c) {
					return runFzfDashboard(ctx, a)
				}
				return runDashboard(ctx, a, c.Root())
			}
			st, err := a.statuses(ctx)
			if err != nil {
				return err
			}
			p := a.printer()
			p.Summary(st)
			if u := p.AIUsage(a.aiUsage(), a.cfg.AI.UsageLimit); u != "" {
				p.Line("")
				p.Line(u)
			}
			return nil
		},
	}
	root.SetOut(a.out)
	root.SetErr(a.errOut)
	root.SetVersionTemplate("audit {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVarP(&a.flags.config, "config", "c", "", "config file (default $XDG_CONFIG_HOME/audit.yaml)")
	pf.BoolVarP(&a.flags.noColor, "no-color", "n", false, "disable colors (also NO_COLOR or a redirected stdout)")
	pf.IntVarP(&a.flags.width, "width", "W", 0, "wrap output at this many columns (default terminal width)")
	pf.BoolVarP(&a.flags.verbose, "verbose", "v", false, "show info logs (and package sources and executables in audit packages)")
	pf.BoolVarP(&a.flags.debug, "debug", "D", false, "show debug logs")
	pf.BoolVarP(&a.flags.quiet, "quiet", "q", false, "only errors; no progress bars or notices")
	pf.StringVarP(&a.flags.aiProvider, "ai-provider", "I", "", "AI CLI for this run (default ai.provider)")
	pf.BoolVarP(&a.flags.nerdFonts, "nerd-fonts", "G", false, "use Nerd Font icons (default display.nerd_fonts; --nerd-fonts=false for Unicode markers)")
	a.flags.nerdFontsFlag = pf.Lookup("nerd-fonts")
	root.MarkFlagsMutuallyExclusive("verbose", "quiet")
	root.MarkFlagsMutuallyExclusive("debug", "quiet")
	root.Flags().BoolP("version", "V", false, "print the version")

	fl := root.Flags()
	fl.BoolVarP(&summary, "summary", "s", false, "print the overview of saved results and open tasks")
	fl.BoolVarP(&html, "html", "H", false, "write the HTML index and every command's latest report")
	fl.BoolVarP(&open, "open", "o", false, "like --html, then open the index")
	fl.BoolVarP(&useFzf, "fzf", "F", false, "open the dashboard in fzf (default tui.interface; --fzf=false for the TUI)")
	fl.BoolVarP(&rf.rescan, "rescan", "r", false, "rescan every stale or never-run command, then print the summary")
	fl.BoolVarP(&rf.all, "all", "a", false, "with --rescan: rescan every command, fresh or not (implies --rescan)")
	fl.StringSliceVarP(&rf.only, "only", "O", nil, "with --rescan: only these commands, comma-separated (implies --rescan)")
	fl.BoolVarP(&rf.ai, "ai", "A", false, "with --rescan: add an AI review of each rescanned command (ai.provider; cached per result set)")
	root.MarkFlagsMutuallyExclusive("rescan", "fzf")
	root.MarkFlagsMutuallyExclusive("all", "fzf")
	root.MarkFlagsMutuallyExclusive("only", "fzf")
	root.MarkFlagsMutuallyExclusive("ai", "fzf")

	root.AddCommand(scanCommands(a)...)
	root.AddCommand(newTodoCmd(a), newConfigCmd(a), newExportCmd(a), newAnalyzeCmd(a), newScheduleCmd(a), newFzfHelperCmd(a))
	installHelp(a, root)
	return root
}

// writeAllReports rewrites the HTML report of every command's latest run,
// the tasks page and the index, returning the index path.
func (a *app) writeAllReports(ctx context.Context) (string, error) {
	for _, c := range core.Commands {
		r, err := a.engine.Saved(ctx, c, "")
		if err != nil {
			return "", err
		}
		if r == nil {
			continue
		}
		if _, err := a.writeReport(ctx, r); err != nil {
			return "", err
		}
	}
	if _, err := a.writeTasksPage(ctx); err != nil {
		return "", err
	}
	return a.writeIndex(ctx)
}
