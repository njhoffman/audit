package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/todo"
)

func TestShortTerminalKeepsHelp(t *testing.T) {
	m := New(context.Background(), nil, WithDescriptions(map[string]string{"c11": "what c11 does"}))
	for i := range 12 {
		m.rows = append(m.rows, render.CommandStatus{Command: fmt.Sprintf("c%d", i)})
	}
	m.cursor = 11
	for h := 4; h < 40; h++ {
		m.Update(tea.WindowSizeMsg{Width: 60, Height: h})
		m.setStatus("rescan the system too?\n"+strings.Repeat("long ", 40), false)
		lines := strings.Split(m.view(), "\n")
		if len(lines) > h || !strings.Contains(lines[len(lines)-1], "move") || !strings.Contains(lines[len(lines)-2], "rescan the system") {
			t.Fatalf("height %d: %d lines, last two %q", h, len(lines), lines[len(lines)-2:])
		}
		if h >= 8 && !strings.Contains(m.view(), "c11") {
			t.Errorf("height %d: the selected row is not shown", h)
		}
	}
	if !strings.Contains(m.view(), "what c11 does") || !strings.Contains(m.view(), "c0 ") {
		t.Errorf("a tall terminal shows everything:\n%s", m.view())
	}
}

func TestCursorStaysOnItsTask(t *testing.T) {
	var tt taskTable
	tt.setHeight(10)
	ts := func(ids ...int64) (out []todo.Todo) {
		for _, id := range ids {
			out = append(out, todo.Todo{ID: id})
		}
		return out
	}
	tt.setRows(ts(1, 2, 3, 4), 0)
	tt.move(2)
	tt.setRows(ts(3, 1, 2, 4), 0)
	if got := tt.selected().ID; got != 3 {
		t.Errorf("after a re-sort the cursor is on %d", got)
	}
	tt.move(1)
	tt.setRows(ts(3, 2, 4), 0)
	if got := tt.selected().ID; got != 2 {
		t.Errorf("after its task is gone the cursor is on %d, want the row's next", got)
	}
	tt.reset()
	tt.setRows(ts(4, 3), 0)
	if got := tt.selected().ID; got != 4 {
		t.Errorf("after a reset the cursor is on %d", got)
	}
}

func TestLateAnswersStayOffOtherScreens(t *testing.T) {
	f := newFake()
	m := start(t, f)
	key(t, m, "enter")
	before := m.report.View()
	m.explainID = 1
	m.Update(explainMsg{1, "why", nil})
	if m.screen != screenReport || m.report.View() != before {
		t.Errorf("an explanation after esc replaces the report:\n%s", view(m))
	}
	m.screen = screenExplain
	m.report.SetContent("why")
	m.Update(reportMsg{command: m.reportCmd, text: "the report", ok: true})
	if strings.Contains(m.report.View(), "the report") {
		t.Error("a late report replaces the explanation")
	}
}

func TestCursorShowsWithoutColor(t *testing.T) {
	m := start(t, newFake(), WithoutColor())
	if !strings.Contains(m.view(), "\x1b[7m") {
		t.Error("dashboard: the selected row is in reverse video")
	}
	key(t, m, "t")
	if m.screen != screenTodos || !strings.Contains(m.view(), "\x1b[7m") {
		t.Errorf("tasks: the selected row is in reverse video: %q", m.view())
	}
}

func TestKeyOverlay(t *testing.T) {
	m := start(t, newFake())
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	for s := range keyScreens {
		m.screen = s
		key(t, m, "?")
		v := m.view()
		lines := strings.Split(v, "\n")
		if !m.showKeys || !strings.Contains(v, "all keys") || !strings.Contains(v, "ctrl+c") || !strings.Contains(lines[len(lines)-1], "any key closes") {
			t.Errorf("%s:\n%s", keyScreens[s], v)
		}
		if len(lines) > 24 {
			t.Errorf("%s: %d lines", keyScreens[s], len(lines))
		}
		for _, l := range lines {
			if ansi.StringWidth(l) > 80 {
				t.Errorf("%s: too wide: %q", keyScreens[s], l)
			}
		}
		key(t, m, "q")
		if m.showKeys || m.screen != s {
			t.Errorf("%s: any key closes it and does nothing else", keyScreens[s])
		}
	}
	m.screen = screenTodos
	key(t, m, "?")
	if !strings.Contains(m.view(), "new") {
		t.Errorf("the last keys of the task list show:\n%s", m.view())
	}
}
