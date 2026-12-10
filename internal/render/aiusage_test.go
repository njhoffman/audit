package render

import (
	"testing"
	"time"

	"github.com/njhoffman/audit/internal/aiusage"
)

func TestAIUsage(t *testing.T) {
	p, _ := printer(0)
	if got := p.AIUsage(nil, 90); got != "" {
		t.Errorf("no reading: %q", got)
	}
	r := &aiusage.Reading{Provider: "claude", At: now, Windows: []aiusage.Window{
		{Name: "session", Used: 45.4, ResetsAt: now.Add(3*time.Hour - time.Second)},
		{Name: "week", Used: 92, ResetsAt: now.Add(36 * time.Hour)},
		{Name: "24h", Used: 5},
	}}
	for _, c := range []struct {
		after time.Duration
		want  string
	}{
		{0, "AI claude  session 45% used (resets 15:00)  week 92% used (resets Mon 00:00)  24h 5% used"},
		{5 * time.Hour, "AI claude  session unknown (reset since)  week 92% used (resets Mon 00:00)  24h 5% used  read 5h ago"},
	} {
		p.Now = func() time.Time { return now.Add(c.after) }
		if got := plain(p.AIUsage(r, 90)); got != c.want {
			t.Errorf("after %s:\n got %q\nwant %q", c.after, got, c.want)
		}
	}
	p.Now = func() time.Time { return now.Add(48 * time.Hour) }
	r.Windows = r.Windows[:2]
	if got := plain(p.AIUsage(r, 90)); got != "AI claude  session unknown (reset since)  week unknown (reset since)  read 2d ago" {
		t.Errorf("every window reset: %q", got)
	}
}
