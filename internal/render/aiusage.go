package render

import (
	"fmt"
	"strings"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/njhoffman/audit/internal/aiusage"
	"github.com/njhoffman/audit/internal/run"
)

// usageWarn is the percent of a usage window from which it shows yellow.
const usageWarn = 75

// usageStale is how old a reading may be before its age is shown.
const usageStale = 15 * time.Minute

// AIUsage is one line on how much of the AI provider's usage windows is
// spent: "AI claude  session 45% used (resets 18:59)  week ...". Windows at
// limit percent (ai.usage_limit, 0 for none) are red. "" without a reading.
func (p *Printer) AIUsage(r *aiusage.Reading, limit float64) string {
	if r == nil {
		return ""
	}
	now := p.Now()
	parts := []string{p.faint().Render("AI ") + r.Provider}
	known := false
	for _, w := range r.Windows {
		if !w.Known(now) {
			parts = append(parts, p.faint().Render(w.Name+" unknown (reset since)"))
			continue
		}
		known = true
		var st lipgloss.Style
		switch {
		case limit > 0 && w.Used >= limit:
			st = p.fg("9").Bold(true)
		case w.Used >= usageWarn:
			st = p.fg("11")
		default:
			st = p.fg("10")
		}
		part := w.Name + " " + st.Render(fmt.Sprintf("%.0f%%", w.Used)) + " used"
		if !w.ResetsAt.IsZero() {
			part += p.faint().Render(" (resets " + resetTime(w.ResetsAt, now) + ")")
		}
		parts = append(parts, part)
	}
	if age := now.Sub(r.At); !known || age >= usageStale {
		parts = append(parts, p.faint().Render("read "+run.Ago(age)))
	}
	return strings.Join(parts, "  ")
}

// resetTime is at as a clock time, with the weekday when not today.
func resetTime(at, now time.Time) string {
	at, now = at.Round(time.Minute).In(now.Location()), now.In(now.Location())
	if at.YearDay() == now.YearDay() && at.Year() == now.Year() {
		return at.Format("15:04")
	}
	return at.Format("Mon 15:04")
}
