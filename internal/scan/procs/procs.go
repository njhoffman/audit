// Package procs scans running processes and produces a digest plus derived findings.
package procs

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/njhoffman/audit/internal/scan"
)

// Process is a flattened, marshalable view of a single process.
type Process struct {
	PID        int32     `json:"pid"`
	PPID       int32     `json:"ppid"`
	Name       string    `json:"name"`
	User       string    `json:"user"`
	Status     []string  `json:"status"`
	CPUPct     float64   `json:"cpu_pct"`
	MemPct     float32   `json:"mem_pct"`
	RSSMB      uint64    `json:"rss_mb"`
	NumThreads int32     `json:"num_threads"`
	Started    time.Time `json:"started"`
}

// Options tunes the scan.
type Options struct {
	TopN            int     // how many top CPU/Mem processes to report
	HighCPUPct      float64 // flag procs using >= this percent CPU
	HighMemPct      float32 // flag procs using >= this percent memory
	HighThreadCount int32   // flag procs with >= this many threads
}

func DefaultOptions() Options {
	return Options{
		TopN:            10,
		HighCPUPct:      80.0,
		HighMemPct:      25.0,
		HighThreadCount: 1000,
	}
}

// Scan walks /proc and returns a scan.Result with a digest and findings.
func Scan(ctx context.Context, opts Options) (*scan.Result, error) {
	if opts.TopN <= 0 {
		opts = DefaultOptions()
	}
	started := time.Now()

	collected, err := listProcesses(ctx)
	if err != nil {
		return nil, err
	}
	byStatus := map[string]int{}
	zombies := []Process{}
	for _, flat := range collected {
		for _, s := range flat.Status {
			byStatus[s]++
			if s == process.Zombie {
				zombies = append(zombies, flat)
			}
		}
	}

	topCPU := topBy(collected, func(a, b Process) bool { return a.CPUPct > b.CPUPct }, opts.TopN)
	topMem := topBy(collected, func(a, b Process) bool { return a.MemPct > b.MemPct }, opts.TopN)

	findings := deriveFindings(collected, zombies, opts)

	hi, _ := host.InfoWithContext(ctx)

	res := &scan.Result{
		Kind:       "procs",
		StartedAt:  started,
		FinishedAt: time.Now(),
		Summary: map[string]any{
			"host":      hi,
			"total":     len(collected),
			"by_status": byStatus,
			"top_cpu":   topCPU,
			"top_mem":   topMem,
			"zombies":   zombies,
		},
		Findings: findings,
	}
	return res, nil
}

// sampleFor is how long CPU use is measured.
const sampleFor = time.Second

// listProcesses snapshots every process; tests replace it.
var listProcesses = func(ctx context.Context) ([]Process, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	// The first call only starts the interval the second one measures: what
	// a process uses now, not its average since it started.
	for _, p := range procs {
		_, _ = p.PercentWithContext(ctx, 0)
	}
	select {
	case <-time.After(sampleFor):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	out := make([]Process, 0, len(procs))
	for _, p := range procs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cpu, err := p.PercentWithContext(ctx, 0)
		flat := snapshot(ctx, p)
		if err == nil {
			flat.CPUPct = cpu
		}
		if flat.Name == "" {
			continue // ended while being measured
		}
		out = append(out, flat)
	}
	return out, nil
}

func snapshot(ctx context.Context, p *process.Process) Process {
	flat := Process{PID: p.Pid}
	if v, err := p.PpidWithContext(ctx); err == nil {
		flat.PPID = v
	}
	if v, err := p.NameWithContext(ctx); err == nil {
		flat.Name = v
	}
	if v, err := p.UsernameWithContext(ctx); err == nil {
		flat.User = v
	}
	if v, err := p.StatusWithContext(ctx); err == nil {
		flat.Status = v
	}
	if v, err := p.MemoryPercentWithContext(ctx); err == nil {
		flat.MemPct = v
	}
	if mi, err := p.MemoryInfoWithContext(ctx); err == nil && mi != nil {
		flat.RSSMB = mi.RSS / (1024 * 1024)
	}
	if v, err := p.NumThreadsWithContext(ctx); err == nil {
		flat.NumThreads = v
	}
	if ms, err := p.CreateTimeWithContext(ctx); err == nil {
		flat.Started = time.UnixMilli(ms)
	}
	return flat
}

func topBy(in []Process, less func(a, b Process) bool, n int) []Process {
	cp := make([]Process, len(in))
	copy(cp, in)
	sort.Slice(cp, func(i, j int) bool { return less(cp[i], cp[j]) })
	if n > len(cp) {
		n = len(cp)
	}
	return cp[:n]
}

func deriveFindings(all, zombies []Process, opts Options) []scan.Finding {
	out := []scan.Finding{}
	if len(zombies) > 0 {
		names := make([]string, 0, len(zombies))
		for _, z := range zombies {
			names = append(names, fmt.Sprintf("%s(%d)", z.Name, z.PID))
		}
		out = append(out, scan.Finding{
			Check:    "zombies",
			Severity: scan.SeverityWarning,
			Subject:  "zombie processes",
			Detail:   fmt.Sprintf("%d zombie process(es); a parent is not reaping its children. Offenders: %s", len(zombies), joinShort(names, 10)),
		})
	}
	mine := ownTree(all)
	for _, p := range all {
		if p.CPUPct >= opts.HighCPUPct && !mine[p.PID] {
			out = append(out, scan.Finding{
				Severity: scan.SeverityNotice,
				Check:    "high_cpu",
				Subject:  p.Name,
				Detail:   fmt.Sprintf("%.1f%% CPU (pid %d, user %s)", p.CPUPct, p.PID, p.User),
			})
		}
		if p.MemPct >= opts.HighMemPct {
			out = append(out, scan.Finding{
				Severity: scan.SeverityNotice,
				Check:    "high_memory",
				Subject:  p.Name,
				Detail:   fmt.Sprintf("%.1f%% memory, %d MiB RSS (pid %d, user %s)", p.MemPct, p.RSSMB, p.PID, p.User),
			})
		}
		if opts.HighThreadCount > 0 && p.NumThreads >= opts.HighThreadCount {
			out = append(out, scan.Finding{
				Severity: scan.SeverityNotice,
				Check:    "high_threads",
				Subject:  p.Name,
				Detail:   fmt.Sprintf("%d threads (pid %d, user %s)", p.NumThreads, p.PID, p.User),
			})
		}
	}
	return out
}

func joinShort(names []string, max int) string {
	if len(names) <= max {
		return fmt.Sprintf("%v", names)
	}
	return fmt.Sprintf("%v ...(+%d more)", names[:max], len(names)-max)
}

// ownTree is this process and everything it started: the linters and
// package managers a scan runs are busy because of it.
func ownTree(all []Process) map[int32]bool {
	mine := map[int32]bool{int32(os.Getpid()): true} // #nosec G115 -- a pid fits in int32
	for grew := true; grew; {
		grew = false
		for _, p := range all {
			if !mine[p.PID] && mine[p.PPID] {
				mine[p.PID], grew = true, true
			}
		}
	}
	return mine
}
