package cmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/colorprofile"

	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/todo"
)

// fzfItems are the line items of a list: what each one is acted on by, and
// the table that shows them, one row per ref under a header.
type fzfItems struct {
	refs []string
	draw func(p *render.Printer)
}

// coloredPrinter prints into buf, colored even though it ends up in a pipe
// (fzf reads it with --ansi), unless colors are off by flag, NO_COLOR or
// no_color.
func (a *app) coloredPrinter(buf *bytes.Buffer) *render.Printer {
	profile := colorprofile.ANSI256
	if a.flags.noColor || os.Getenv("NO_COLOR") != "" || (a.cfg != nil && a.cfg.NoColor) {
		profile = colorprofile.NoTTY
	}
	p := render.NewProfile(buf, profile, 0)
	p.Now = timeNow
	if a.env != nil {
		p.Home = a.env.Home
	}
	p.Glyphs = render.GlyphsFor(a.cfg != nil && a.cfg.Display.NerdFonts)
	return p
}

// tableRows are the first n rows of the table draw prints, its header left
// out.
func (a *app) tableRows(n int, draw func(p *render.Printer)) ([]string, error) {
	if n == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	draw(a.coloredPrinter(&buf))
	rows := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(rows) < n+1 {
		return nil, fmt.Errorf("format %d lines: the table has %d", n, len(rows)-1)
	}
	return rows[1 : n+1], nil
}

// writeFzf prints items for fzf: the ref, a tab, then the row as the list
// shows it, colored and aligned across the lines.
func (a *app) writeFzf(items fzfItems) error {
	rows, err := a.tableRows(len(items.refs), items.draw)
	if err != nil {
		return err
	}
	lines := make([]string, len(rows))
	for i, row := range rows {
		lines[i] = strings.ReplaceAll(items.refs[i], "\t", " ") + "\t" + strings.ReplaceAll(row, "\t", " ")
	}
	return writeLines(a.out, lines)
}

// fzfRun prints r's line items for --fzf: the command's inventory where it
// has one, as --list shows it, else (or with a finding filter) its findings.
func (a *app) fzfRun(ctx context.Context, r *run.Run, f *scanFlags, flt finding.Filter) error {
	if f.fzfItems != nil && (f.fzfWhen == nil || f.fzfWhen()) && f.minSeverity == "" && f.check == "" {
		items, err := f.fzfItems(ctx, r)
		if err != nil {
			return err
		}
		return a.writeFzf(items)
	}
	fs := flt.Apply(r.Findings)
	items := fzfItems{draw: func(p *render.Printer) { p.FindingTable(fs) }}
	for _, x := range fs {
		items.refs = append(items.refs, x.Key())
	}
	return a.writeFzf(items)
}

// writeFzfRows prints a table's rows for fzf, one per ref.
func (a *app) writeFzfRows(refs, titles []string, rows [][]string) error {
	return a.writeFzf(fzfItems{refs: refs, draw: func(p *render.Printer) { p.Table(titles, rows) }})
}

// writeFzfTasks prints tasks for fzf by ID.
func (a *app) writeFzfTasks(ts []todo.Todo) error {
	items := fzfItems{draw: func(p *render.Printer) { p.Todos(ts) }}
	for _, t := range ts {
		items.refs = append(items.refs, fmt.Sprint(t.ID))
	}
	return a.writeFzf(items)
}
