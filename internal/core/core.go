// Package core runs an audit command end to end: scan, drop ignored findings,
// save the run, reconcile tasks, and optionally attach an AI review. It also
// decides when saved results can stand in for a new scan.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/njhoffman/audit/internal/aiusage"
	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/llm"
	"github.com/njhoffman/audit/internal/plain"
	"github.com/njhoffman/audit/internal/progress"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/todo"
)

// Outcome is what a scanner produced, before ignore rules apply.
type Outcome struct {
	Findings []finding.Finding
	Stats    []run.Stat
	Errors   []string
	Data     json.RawMessage
	// Gaps are what the scan could not look at; tasks there stay as they
	// are instead of counting as fixed.
	Gaps []Gap
}

// Gap is a part of a scan that failed: the checks whose id starts with Check
// ("" for all), about Subject and what it names (PATH, "manager:package"),
// or about anything when Subject is "".
type Gap struct{ Check, Subject string }

func (g Gap) covers(t todo.Todo) bool {
	if !strings.HasPrefix(t.Check, g.Check) {
		return false
	}
	if g.Subject == "" || t.Source == todo.FromAggregate {
		return true
	}
	rest, ok := strings.CutPrefix(t.Key, t.Command+":"+t.Check+":"+g.Subject)
	return ok && (rest == "" || rest[0] == ':')
}

// outsideGaps drops the stored tasks a failed part of the scan would have
// reported, unless it did.
func outsideGaps(gaps []Gap, existing, derived []todo.Todo) []todo.Todo {
	seen := map[string]bool{}
	for _, d := range derived {
		seen[d.Key] = true
	}
	return slices.DeleteFunc(existing, func(t todo.Todo) bool {
		return !seen[t.Key] && slices.ContainsFunc(gaps, func(g Gap) bool { return g.covers(t) })
	})
}

// Scanner is one command's scan.
type Scanner interface {
	Command() string
	// Scope names the subset scanned; "" means everything. Saved results are
	// only reused for a matching scope.
	Scope() string
	Scan(ctx context.Context, rep progress.Reporter) (*Outcome, error)
}

// Owner is implemented by scanners whose scoped runs cover a known set of
// checks. A scoped run of a scanner that is not an Owner never resolves
// tasks, because a missing finding may just be out of scope.
type Owner interface {
	Owns(check string) bool
}

// Mode says whether saved results may be used.
type Mode int

const (
	// Auto reuses saved results younger than the warn threshold and scans
	// otherwise.
	Auto Mode = iota
	// Rescan always scans.
	Rescan
	// SavedOnly never scans.
	SavedOnly
)

// ErrNoSavedRun is returned in SavedOnly mode when nothing was saved yet.
var ErrNoSavedRun = errors.New("no saved results")

// Engine ties the scanners to the store.
type Engine struct {
	Store  RunStore
	Config *config.Config
	Host   string
	Now    func() time.Time
	// AI is nil unless --ai was given.
	AI *llm.Client
	// Reviewer, when set, reviews full scans of ai.review_on_scan commands.
	Reviewer *llm.Client
	// Usage, when set, reads the AI provider's usage windows, nil when
	// unknown. At ai.usage_limit, Reviewer is not asked.
	Usage func() *aiusage.Reading
	// LockDir, when set, holds a lock per command that Execute takes, so
	// two audit processes never scan one command at once; "" takes none.
	LockDir string
	// LockWait is how long to wait for such a lock; 0 waits until it is
	// free.
	LockWait time.Duration

	// reviewing lets one new review run at a time, so each sees what the
	// ones before it spent.
	reviewing sync.Mutex
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// RunStore keeps the runs and tasks the engine saves and reads
// (implemented by *store.Store).
type RunStore interface {
	LatestRun(ctx context.Context, command, scope string) (*run.Run, error)
	SaveRun(ctx context.Context, r *run.Run) error
	UpdateAnalysis(ctx context.Context, runID int64, a *run.Analysis) error
	Prune(ctx context.Context, command string, keep int) error
	Todos(ctx context.Context, command string) ([]todo.Todo, error)
	SaveTodos(ctx context.Context, todos []todo.Todo) error
	AICostSince(ctx context.Context, t time.Time) (float64, error)
	AIUnpricedSince(ctx context.Context, t time.Time) (int, error)
}

// Result is a run plus how it was obtained.
type Result struct {
	Run *run.Run
	// Saved is true when the run was read back rather than just scanned.
	Saved bool
	// TaskChanges counts tasks created, updated or resolved by this scan.
	TaskChanges int
}

// Resolve returns results for s according to mode, scanning when needed.
func (e *Engine) Resolve(ctx context.Context, s Scanner, mode Mode, rep progress.Reporter) (*Result, error) {
	if mode != Rescan {
		r, err := e.Saved(ctx, s.Command(), s.Scope())
		if err != nil {
			return nil, err
		}
		if mode == SavedOnly {
			if r == nil {
				return nil, fmt.Errorf("%w for audit %s%s", ErrNoSavedRun, s.Command(), scopeSuffix(s.Scope()))
			}
			return &Result{Run: r, Saved: true}, nil
		}
		th := e.Config.Stale.For(s.Command())
		if r != nil && run.FreshnessOf(r.Age(e.now()), th.Warn, th.Old) == run.Fresh {
			return &Result{Run: r, Saved: true}, nil
		}
	}
	return e.Execute(ctx, s, rep)
}

func scopeSuffix(scope string) string {
	if scope == "" {
		return ""
	}
	return " (scope " + scope + ")"
}

// Saved loads the newest saved run of command and scope with the current
// ignore rules applied, or nil when there is none.
func (e *Engine) Saved(ctx context.Context, command, scope string) (*run.Run, error) {
	r, err := e.Store.LatestRun(ctx, command, scope)
	if err != nil || r == nil {
		return nil, err
	}
	kept, ignored := finding.NewIgnorer(e.Config.Ignore).Split(r.Findings)
	r.Findings = kept
	r.Ignored += len(ignored)
	return r, nil
}

// Execute scans, saves the run, prunes history and reconciles tasks.
func (e *Engine) Execute(ctx context.Context, s Scanner, rep progress.Reporter) (*Result, error) {
	if rep == nil {
		rep = progress.Nop
	}
	if e.LockDir != "" && !held(ctx, s.Command()) {
		unlock, err := lockCommand(ctx, e.LockDir, s.Command(), e.LockWait, rep)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	start := e.now()
	out, err := s.Scan(ctx, rep)
	if err != nil {
		return nil, err
	}
	clean(out)
	if e.Reviewer != nil && s.Scope() == "" && slices.Contains(e.Config.AI.ReviewOnScan, s.Command()) {
		rep.Phase("asking the AI for a review", 0)
		add, note := e.review(ctx, s.Command(), out)
		out.Findings = append(out.Findings, add...)
		if note != "" {
			out.Errors = append(out.Errors, note)
			out.Gaps = append(out.Gaps, Gap{Check: llm.CheckAIReview})
		}
	}
	kept, ignored := finding.NewIgnorer(e.Config.Ignore).Split(out.Findings)
	if kept == nil {
		kept = []finding.Finding{}
	}
	finding.Sort(kept)
	r := &run.Run{
		Command: s.Command(), Scope: s.Scope(), Host: e.Host, StartedAt: start, FinishedAt: e.now(),
		Findings: kept, Ignored: len(ignored), Stats: out.Stats, Errors: out.Errors, Data: out.Data,
	}
	if err := e.Store.SaveRun(ctx, r); err != nil {
		return nil, fmt.Errorf("save run: %w", err)
	}
	if err := e.Store.Prune(ctx, r.Command, e.Config.History); err != nil {
		return nil, fmt.Errorf("prune history: %w", err)
	}
	n, err := e.reconcile(ctx, s, r, out.Gaps)
	if err != nil {
		return nil, err
	}
	return &Result{Run: r, TaskChanges: n}, nil
}

// clean strips terminal control codes from what a scan found: file names,
// log lines and package descriptions may hold any.
func clean(out *Outcome) {
	for i := range out.Findings {
		f := &out.Findings[i]
		f.Subject, f.Message, f.Hint = plain.Line(f.Subject), plain.Text(f.Message), plain.Text(f.Hint)
		f.Details = plain.Lines(f.Details)
	}
	for i := range out.Stats {
		st := &out.Stats[i]
		st.Name, st.Value, st.Note = plain.Line(st.Name), plain.Line(st.Value), plain.Line(st.Note)
	}
	for i, e := range out.Errors {
		out.Errors[i] = plain.Text(e)
	}
}

func (e *Engine) reconcile(ctx context.Context, s Scanner, r *run.Run, gaps []Gap) (int, error) {
	existing, err := e.Store.Todos(ctx, r.Command)
	if err != nil {
		return 0, fmt.Errorf("load tasks: %w", err)
	}
	derived := todo.Derive(r.Findings)
	if r.Scope != "" {
		existing = inScope(s, existing, derived)
	}
	if len(gaps) > 0 {
		existing = outsideGaps(gaps, existing, derived)
	}
	writes, changes := todo.Reconcile(r.Command, existing, derived, r.FinishedAt)
	if len(writes) == 0 {
		return 0, nil
	}
	if err := e.Store.SaveTodos(ctx, writes); err != nil {
		return 0, fmt.Errorf("save tasks: %w", err)
	}
	return changes, nil
}

// inScope keeps the stored tasks a scoped run may touch: those of checks the
// scanner owns, or, for scanners that do not say, only those the run saw.
func inScope(s Scanner, existing, derived []todo.Todo) []todo.Todo {
	owner, _ := s.(Owner)
	seen := map[string]bool{}
	for _, d := range derived {
		seen[d.Key] = true
	}
	var out []todo.Todo
	for _, t := range existing {
		if seen[t.Key] || (owner != nil && owner.Owns(t.Check)) {
			out = append(out, t)
		}
	}
	return out
}

// review asks Reviewer what the scan's checks missed. A cached answer is
// used whatever the budget; a new call waits until tomorrow once today's AI
// spend reached ai.review_daily_usd (or its calls without a price, codex's,
// ai.review_daily_calls), and until the provider's usage window
// resets once it reached ai.usage_limit. Failures become a note for the run's
// errors, never a failed scan.
func (e *Engine) review(ctx context.Context, command string, out *Outcome) ([]finding.Finding, string) {
	req := llm.ReviewRequest(command, out.Findings, out.Stats, e.Config.AI.MaxDetails)
	hit, err := e.Reviewer.Cached(ctx, req)
	if err != nil {
		return nil, "ai review: " + err.Error()
	}
	if hit == nil {
		e.reviewing.Lock()
		defer e.reviewing.Unlock()
		if note := e.OverUsage(); note != "" {
			return nil, "ai review skipped: " + note
		}
		now := e.now()
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		if budget := e.Config.AI.ReviewDailyUSD; budget > 0 {
			spent, err := e.Store.AICostSince(ctx, today)
			if err != nil {
				return nil, "ai review: " + err.Error()
			}
			if spent >= budget {
				return nil, fmt.Sprintf("ai review skipped: today's AI spend $%.2f reached ai.review_daily_usd ($%.2f)", spent, budget)
			}
		}
		if limit := e.Config.AI.ReviewDailyCalls; limit > 0 {
			n, err := e.Store.AIUnpricedSince(ctx, today)
			if err != nil {
				return nil, "ai review: " + err.Error()
			}
			if n >= limit {
				return nil, fmt.Sprintf("ai review skipped: today's %d AI call(s) without a price reached ai.review_daily_calls (%d)", n, limit)
			}
		}
	}
	var rv llm.Review
	if _, err := e.Reviewer.AskJSON(ctx, req, false, &rv); err != nil {
		if ctx.Err() != nil {
			return nil, ""
		}
		return nil, "ai review: " + err.Error()
	}
	return llm.ReviewFindings(command, rv, out.Findings), ""
}

// OverUsage says which usage window of the AI provider has reached
// ai.usage_limit, "" when none has or usage is unknown.
func (e *Engine) OverUsage() string {
	limit := e.Config.AI.UsageLimit
	if e.Usage == nil || limit <= 0 {
		return ""
	}
	r := e.Usage()
	w, ok := r.Over(limit, e.now())
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s's %s usage is at %.0f%% (ai.usage_limit %g%%)", r.Provider, w.Name, w.Used, limit)
}

// Analyze attaches an AI review to r and saves it. refresh skips the cache.
func (e *Engine) Analyze(ctx context.Context, r *run.Run, refresh bool) error {
	if e.AI == nil {
		return errors.New("ai review is not enabled")
	}
	level := llm.NormalizeLevel(e.Config.AI.AnalysisLevel)
	resp, err := e.AI.Ask(ctx, llm.AnalysisRequest(r, level, e.Config.AI.MaxDetails), refresh)
	if resp == nil {
		return err
	}
	r.Analysis = &run.Analysis{Text: resp.Text, Model: resp.Model, Level: level, CostUSD: resp.CostUSD,
		Cached: resp.Cached, CreatedAt: resp.CreatedAt}
	if r.ID != 0 {
		if uerr := e.Store.UpdateAnalysis(ctx, r.ID, r.Analysis); uerr != nil && err == nil {
			err = fmt.Errorf("save ai review: %w", uerr)
		}
	}
	return err
}
