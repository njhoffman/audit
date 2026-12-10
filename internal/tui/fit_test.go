package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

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
