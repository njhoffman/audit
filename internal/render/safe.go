package render

import (
	"io"

	"github.com/charmbracelet/x/ansi"
)

// safeWriter passes on text, newlines, tabs and the color and style codes
// the Printer writes; every other control code, which can only come from
// scanned text, is dropped: it could set the clipboard or the window title.
type safeWriter struct{ to io.Writer }

func (w safeWriter) Write(b []byte) (int, error) {
	parser := ansi.GetParser()
	defer ansi.PutParser(parser)
	out := make([]byte, 0, len(b))
	var state byte
	for rest := b; len(rest) > 0; {
		parser.Reset()
		seq, width, n, next := ansi.DecodeSequence(rest, state, parser)
		switch {
		case width > 0:
			out = append(out, seq...)
		case ansi.HasCsiPrefix(seq):
			if parser.Command() == 'm' {
				out = append(out, seq...)
			}
		case len(seq) == 1 && (seq[0] == '\n' || seq[0] == '\t'):
			out = append(out, seq...)
		case seq[0] >= 0x20 && seq[0] != 0x7f && (seq[0] < 0x80 || seq[0] >= 0xa0):
			out = append(out, seq...) // a lone combining mark
		}
		rest, state = rest[n:], next
	}
	if _, err := w.to.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}
