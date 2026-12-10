package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/progress"
)

type tipScanner struct{}

func (tipScanner) Command() string { return "system" }
func (tipScanner) Scope() string   { return "" }
func (tipScanner) Scan(context.Context, progress.Reporter) (*core.Outcome, error) {
	return &core.Outcome{Findings: []finding.Finding{
		{Command: "system", Check: "a.bad", Severity: finding.Error, Kind: finding.Issue, Subject: "x", Message: "it broke"},
		{Command: "system", Check: "a.meh", Severity: finding.Notice, Kind: finding.Issue, Subject: "y", Message: "look"},
		{Command: "system", Check: "tip.z", Severity: finding.Info, Kind: finding.Tip, Subject: "z", Message: "try this"},
	}}, nil
}

func TestTipsAndJSONFilters(t *testing.T) {
	env(t)
	r := runArgsWith(t, func(a *app) {
		if err := a.load(); err != nil {
			t.Fatal(err)
		}
		if _, err := a.engine.Execute(context.Background(), tipScanner{}, progress.Nop); err != nil {
			t.Fatal(err)
		}
	}, "system", "-R")
	if r.e != nil || !strings.Contains(r.out, "Tips") || !strings.Contains(r.out, "try this") || strings.Contains(r.out, "1 info") {
		t.Errorf("report: %v\n%s", r.e, r.out)
	}
	if r := runArgs(t, "todo"); strings.Contains(r.out, "try this") || !strings.Contains(r.out, "it broke") {
		t.Errorf("tips make no tasks:\n%s", r.out)
	}
	if r := runArgs(t, "-s"); strings.Contains(r.out, "info") {
		t.Errorf("tips are not counted:\n%s", r.out)
	}
	for _, args := range [][]string{{"-m", "error"}, {"-k", "a.bad"}} {
		r := runArgs(t, append([]string{"system", "-j"}, args...)...)
		var got struct {
			Run struct{ Findings []finding.Finding }
		}
		if err := json.Unmarshal([]byte(r.out), &got); err != nil || len(got.Run.Findings) != 1 || got.Run.Findings[0].Check != "a.bad" {
			t.Errorf("%v: %v\n%s", args, err, r.out)
		}
	}
	for want, args := range map[string][]string{"add --ai": {"system", "-L", "deep"}, "unknown level": {"system", "-a", "-L", "depe"}} {
		if r := runArgs(t, args...); r.e == nil || !strings.Contains(r.e.Error(), want) {
			t.Errorf("%v: %v", args, r.e)
		}
	}
	withUsage(t, 42)
	if r := runArgs(t, "-s"); r.e != nil || !strings.Contains(r.out, "AI claude  week 42% used") {
		t.Errorf("summary: %v\n%s", r.e, r.out)
	}
}
