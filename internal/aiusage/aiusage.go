// Package aiusage reads how much of an AI subscription's usage windows is
// spent, from files its tools already keep on this machine: ccstatusline's
// cache for Claude, Codex's own session logs for Codex. It makes no network
// calls and reads no credentials.
package aiusage

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/llm"
)

// Window is one usage limit, such as Claude's five-hour session.
type Window struct {
	Name     string // session, week, or a length such as 24h
	Used     float64
	ResetsAt time.Time // zero when the source does not say
}

// Known reports whether Used still holds at now: a window that has reset
// since it was read is unknown.
func (w Window) Known(now time.Time) bool { return w.ResetsAt.IsZero() || now.Before(w.ResetsAt) }

// Reading is what a source last recorded.
type Reading struct {
	Provider string
	At       time.Time
	Windows  []Window
}

// Over returns the fullest window known at now to have reached limit
// percent; ok is false when none has, or limit is 0 (off).
func (r *Reading) Over(limit float64, now time.Time) (w Window, ok bool) {
	if r == nil || limit <= 0 {
		return w, false
	}
	for _, c := range r.Windows {
		if c.Known(now) && c.Used >= limit && (!ok || c.Used > w.Used) {
			w, ok = c, true
		}
	}
	return w, ok
}

// Read returns provider's last reading, or nil when no tool recorded one.
// The files are other programs' own, so one that is missing or not in the
// expected form is no reading rather than an error.
func Read(env *exec.Env, provider string) *Reading {
	if env == nil || env.Home == "" {
		return nil
	}
	var r *Reading
	if provider == llm.Codex {
		r = readCodex(env)
	} else {
		r = readClaude(env)
	}
	if r == nil || len(r.Windows) == 0 {
		return nil
	}
	r.Provider = provider
	return r
}

// readClaude reads the cache ccstatusline (the Claude Code status line)
// keeps per Claude config directory.
func readClaude(env *exec.Env) *Reading {
	dir := env.Vars["CLAUDE_CONFIG_DIR"]
	if dir == "" {
		dir = filepath.Join(env.Home, ".claude")
	}
	sum := sha256.Sum256([]byte(filepath.Clean(dir)))
	path := filepath.Join(env.Home, ".cache", "ccstatusline", "usage-"+hex.EncodeToString(sum[:])[:16]+".json")
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- fixed path under home
	if err != nil {
		return nil
	}
	var c struct {
		Session  *float64  `json:"sessionUsage"`
		SessionR time.Time `json:"sessionResetAt"`
		Week     *float64  `json:"weeklyUsage"`
		WeekR    time.Time `json:"weeklyResetAt"`
	}
	if json.Unmarshal(b, &c) != nil {
		return nil
	}
	r := &Reading{At: fi.ModTime()}
	if c.Session != nil {
		r.Windows = append(r.Windows, Window{"session", *c.Session, c.SessionR})
	}
	if c.Week != nil {
		r.Windows = append(r.Windows, Window{"week", *c.Week, c.WeekR})
	}
	return r
}

const (
	// codexFiles is how many of the newest Codex sessions are searched for
	// a reading; a session that never reached the API has none.
	codexFiles = 5
	// codexTail is how much of the end of each is read: logs run to many
	// megabytes, and the last reading is near the end.
	codexTail = 1 << 20
)

// readCodex reads the rate limits Codex logs after each response.
func readCodex(env *exec.Env) *Reading {
	home := env.Vars["CODEX_HOME"]
	if home == "" {
		home = filepath.Join(env.Home, ".codex")
	}
	// sessions/YYYY/MM/DD/rollout-*.jsonl; a resumed session keeps its first
	// day's path, so the newest is by modification time.
	paths, _ := filepath.Glob(filepath.Join(home, "sessions", "*", "*", "*", "*.jsonl"))
	type file struct {
		path string
		mod  time.Time
	}
	var fs []file
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			fs = append(fs, file{p, fi.ModTime()})
		}
	}
	slices.SortFunc(fs, func(a, b file) int { return cmp.Compare(b.mod.UnixNano(), a.mod.UnixNano()) })
	var newest *Reading
	for _, f := range fs[:min(len(fs), codexFiles)] {
		if r := codexReading(tail(f.path, codexTail)); r != nil && (newest == nil || r.At.After(newest.At)) {
			newest = r
		}
	}
	return newest
}

// codexReading is the last usable reading in log, the end of a session log.
func codexReading(log []byte) *Reading {
	type window struct {
		Used    float64 `json:"used_percent"`
		Minutes int64   `json:"window_minutes"`
		Resets  int64   `json:"resets_at"`
	}
	lines := bytes.Split(log, []byte("\n"))
	for _, line := range slices.Backward(lines) {
		if !bytes.Contains(line, []byte(`"rate_limits"`)) {
			continue
		}
		var rec struct {
			Timestamp time.Time `json:"timestamp"`
			Payload   struct {
				Type   string `json:"type"`
				Limits *struct {
					Primary   *window `json:"primary"`
					Secondary *window `json:"secondary"`
				} `json:"rate_limits"`
			} `json:"payload"`
		}
		// A conversation can quote such a record; only Codex's own count.
		if json.Unmarshal(line, &rec) != nil || rec.Payload.Type != "token_count" || rec.Payload.Limits == nil {
			continue
		}
		r := &Reading{At: rec.Timestamp}
		for _, w := range []*window{rec.Payload.Limits.Primary, rec.Payload.Limits.Secondary} {
			if w == nil {
				continue
			}
			out := Window{Name: windowName(w.Minutes), Used: w.Used}
			if w.Resets > 0 {
				out.ResetsAt = time.Unix(w.Resets, 0)
			}
			r.Windows = append(r.Windows, out)
		}
		if len(r.Windows) > 0 {
			return r
		}
	}
	return nil
}

func windowName(minutes int64) string {
	switch minutes {
	case 300:
		return "session"
	case 7 * 24 * 60:
		return "week"
	}
	return fmt.Sprintf("%dh", minutes/60)
}

// tail is the last n bytes of the file at path, nil when unreadable.
func tail(path string, n int64) []byte {
	f, err := os.Open(path) // #nosec G304 -- a Codex session log
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && fi.Size() > n {
		if _, err := f.Seek(-n, io.SeekEnd); err != nil {
			return nil
		}
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return b
}
