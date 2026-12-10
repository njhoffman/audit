package aiusage

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/llm"
)

var now = time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)

func write(t *testing.T, path, text string, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func cachePath(home, configDir string) string {
	return filepath.Join(home, ".cache/ccstatusline", fmt.Sprintf("usage-%x", sha256.Sum256([]byte(configDir)))[:22]+".json")
}

func TestReadClaude(t *testing.T) {
	home := t.TempDir()
	env := &exec.Env{Home: home, Vars: map[string]string{}}
	if r := Read(env, llm.Claude); r != nil {
		t.Errorf("no cache, no reading: %+v", r)
	}
	write(t, cachePath(home, home+"/.claude"), `{"sessionUsage":45,"sessionResetAt":"2026-12-10T18:59:59.9+00:00",
		"weeklyUsage":70,"weeklyResetAt":"2026-12-12T06:00:00Z","tokenHash":"x"}`, now)
	r := Read(env, llm.Claude)
	if r == nil || r.Provider != llm.Claude || !r.At.Equal(now) || len(r.Windows) != 2 ||
		r.Windows[0].Name != "session" || r.Windows[0].Used != 45 || r.Windows[0].ResetsAt.Hour() != 18 ||
		r.Windows[1].Name != "week" || r.Windows[1].Used != 70 {
		t.Fatalf("reading %+v", r)
	}
	env.Vars["CLAUDE_CONFIG_DIR"] = home + "/other/"
	if r := Read(env, llm.Claude); r != nil {
		t.Errorf("another config directory has its own cache: %+v", r)
	}
	for _, text := range []string{`{"error":"timeout"}`, `not json`, ``, `{"sessionUsage":"high"}`} {
		write(t, cachePath(home, home+"/other"), text, now)
		if r := Read(env, llm.Claude); r != nil {
			t.Errorf("%q is no reading: %+v", text, r)
		}
	}
}

func limits(at string, pct int) string {
	return fmt.Sprintf(`{"timestamp":%q,"type":"event_msg","payload":{"type":"token_count","rate_limits":{"primary":{"used_percent":%d,"window_minutes":300,"resets_at":1796947200},"secondary":{"used_percent":17.5,"window_minutes":10080,"resets_at":0}}}}`, at, pct)
}

func TestReadCodex(t *testing.T) {
	home := t.TempDir()
	env := &exec.Env{Home: home, Vars: map[string]string{}}
	if r := Read(env, llm.Codex); r != nil {
		t.Errorf("no sessions, no reading: %+v", r)
	}
	log := func(name string) string { return filepath.Join(home, ".codex/sessions/2026/12", name) }
	// The newest file has no reading of its own: only a quoted one and an
	// empty one.
	write(t, log("10/c.jsonl"), `{"payload":{"type":"message","text":"\"rate_limits\""}}
{"payload":{"type":"token_count","rate_limits":null}}
{"payload":{"type":"token_count","rate_limits":{"primary":null}}}
{"cut off "rate_limits"`, now)
	write(t, log("01/resumed.jsonl"), limits("2026-12-10T14:00:00Z", 10)+"\n"+limits("2026-12-10T15:00:00Z", 93)+"\n", now.Add(-time.Hour))
	write(t, log("09/a.jsonl"), strings.Repeat("x", codexTail)+"\n"+limits("2026-12-09T12:00:00Z", 50), now.Add(-30*time.Hour))
	r := Read(env, llm.Codex)
	if r == nil || r.Provider != llm.Codex || r.At.Hour() != 15 || len(r.Windows) != 2 || r.Windows[0].Used != 93 ||
		r.Windows[0].ResetsAt.Unix() != 1796947200 || r.Windows[1].Name != "week" || !r.Windows[1].ResetsAt.IsZero() {
		t.Fatalf("reading %+v", r)
	}
	if err := os.Remove(log("01/resumed.jsonl")); err != nil {
		t.Fatal(err)
	}
	if r := Read(env, llm.Codex); r == nil || r.Windows[0].Used != 50 {
		t.Errorf("only the end of a large log is read: %+v", r)
	}
	env.Vars["CODEX_HOME"] = filepath.Join(home, "elsewhere")
	if r := Read(env, llm.Codex); r != nil {
		t.Errorf("CODEX_HOME moves the sessions: %+v", r)
	}
}

func TestOver(t *testing.T) {
	r := &Reading{Windows: []Window{
		{"session", 99, now.Add(-time.Minute)}, {"week", 91, now.Add(time.Hour)}, {"24h", 95, time.Time{}},
	}}
	if w, ok := r.Over(90, now); !ok || w.Name != "24h" {
		t.Errorf("the fullest window that has not reset: %+v %v", w, ok)
	}
	for _, limit := range []float64{0, 96} {
		if w, ok := r.Over(limit, now); ok {
			t.Errorf("limit %g: %+v", limit, w)
		}
	}
	if _, ok := (*Reading)(nil).Over(1, now); ok {
		t.Error("no reading is never over")
	}
	if Read(nil, llm.Claude) != nil || windowName(1440) != "24h" {
		t.Error("nil env or window name")
	}
}
