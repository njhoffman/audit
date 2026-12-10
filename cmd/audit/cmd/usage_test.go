package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/njhoffman/audit/internal/aiusage"
	"github.com/njhoffman/audit/internal/exec"
)

func init() { readUsage = func(*exec.Env, string) *aiusage.Reading { return nil } }

// withUsage gives every provider's week at used percent.
func withUsage(t *testing.T, used float64) {
	t.Helper()
	old := readUsage
	t.Cleanup(func() { readUsage = old })
	readUsage = func(_ *exec.Env, provider string) *aiusage.Reading {
		return &aiusage.Reading{Provider: provider, At: time.Now(), Windows: []aiusage.Window{{Name: "week", Used: used}}}
	}
}

func TestUsageBeforeAI(t *testing.T) {
	cfgHome, _ := env(t)
	claude, _, _ := fakeAI(t, "claude", claudeJSON(t, map[string]any{"subtype": "success", "result": "because"}))
	writeConfig(t, cfgHome, "ai: {claude: {command: "+claude+"}}\n")
	seedScan(t)
	withUsage(t, 95)
	r := runArgs(t, "todo", "explain", "1")
	if r.e != nil || !strings.Contains(r.err, "AI claude  week 95% used") || strings.Contains(r.out, "week 95%") {
		t.Errorf("usage goes to stderr, and a high one refuses nothing: %v\n%s\n%s", r.e, r.out, r.err)
	}
	for _, args := range [][]string{{"todo", "explain", "1"}, {"todo", "explain", "1", "-A", "-j"}, {"todo", "explain", "1", "-A", "-q"}} {
		if r := runArgs(t, args...); r.e != nil || strings.Contains(r.err, "AI claude") {
			t.Errorf("%v: a cached answer, JSON and -q show no usage: %v\n%s", args, r.e, r.err)
		}
	}
}

func TestUsageLimitStopsUnattendedReviews(t *testing.T) {
	cfgHome, _ := env(t)
	claude, stdin, _ := fakeAI(t, "claude", claudeJSON(t, map[string]any{"subtype": "success", "result": "fine"}))
	writeConfig(t, cfgHome, "ai: {claude: {command: "+claude+"}}\n")
	f := &fakeScans{}
	withUsage(t, 95)
	r := runArgsWith(t, f.setup, "-r", "-a", "-A", "-O", "system")
	if _, err := os.Stat(stdin); r.e != nil || err == nil || !strings.Contains(r.err, "ai reviews skipped") {
		t.Errorf("unattended: %v, asked %t\n%s", r.e, err == nil, r.err)
	}
	r = runArgsWith(t, func(a *app) { f.setup(a); a.interactive = func() bool { return true } }, "-r", "-a", "-A", "-O", "system")
	if _, err := os.Stat(stdin); r.e != nil || err != nil {
		t.Errorf("asked for at a terminal, the review runs: %v %v\n%s", r.e, err, r.err)
	}
}
