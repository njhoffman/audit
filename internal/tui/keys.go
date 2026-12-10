package tui

import (
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/njhoffman/audit/internal/keys"
)

// keyScreens names each screen as the key bindings do.
var keyScreens = map[screen]keys.Screen{screenDashboard: keys.Dashboard, screenReport: keys.Report, screenTodos: keys.Tasks,
	screenExplain: keys.Explain, screenTask: keys.Task, screenPackages: keys.Packages, screenFixes: keys.Fixes}

// keysView lists every key of the current screen, in as many columns as
// fit.
func (m *Model) keysView() string {
	sc := keyScreens[m.screen]
	type row struct{ keys, help string }
	var rows []row
	keyW, helpW := 0, 0
	for _, a := range keys.Actions {
		if !slices.Contains(a.Screens, sc) || len(m.keys[a.Name]) == 0 {
			continue
		}
		var ks []string
		for _, k := range m.keys[a.Name] {
			ks = append(ks, keys.Label(k))
		}
		r := row{strings.Join(ks, " "), a.Help}
		rows = append(rows, r)
		keyW, helpW = max(keyW, ansi.StringWidth(r.keys)), max(helpW, ansi.StringWidth(r.help))
	}
	rows = append(rows, row{keys.Reserved, "quit at once"})
	keyW = max(keyW, len(keys.Reserved))
	cols := max(1, m.width/(keyW+helpW+6))
	lines := (len(rows) + cols - 1) / cols
	pad := func(s string, w int) string { return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s))) }
	var b strings.Builder
	b.WriteString(titleStyle.Render("audit") + faintStyle.Render("  keys of the "+string(sc)+" screen") + "\n\n")
	for i := range lines {
		for c := range cols {
			if n := c*lines + i; n < len(rows) {
				b.WriteString("  " + titleStyle.Render(pad(rows[n].keys, keyW)) + "  " + pad(rows[n].help, helpW+2))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}
