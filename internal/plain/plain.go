// Package plain strips terminal control codes from text audit did not write:
// file names, log lines, package descriptions, AI answers.
package plain

import (
	"strings"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

// Text is s without escape sequences, control characters other than tab
// and newline, and the invisible marks that reorder text.
func Text(s string) string {
	if strings.ContainsFunc(s, unsafe) {
		s = strings.Map(func(r rune) rune {
			if unsafe(r) {
				return -1
			}
			return r
		}, ansi.Strip(s))
	}
	return s
}

// Line is Text on one line.
func Line(s string) string {
	s = Text(s)
	if strings.ContainsAny(s, "\n\t") {
		s = strings.NewReplacer("\n", " ", "\t", " ").Replace(s)
	}
	return s
}

// Lines is Line for each of ss.
func Lines(ss []string) []string {
	for i, s := range ss {
		if c := Line(s); c != s {
			out := append([]string(nil), ss...)
			for j := i; j < len(out); j++ {
				out[j] = Line(out[j])
			}
			return out
		}
	}
	return ss
}

func unsafe(r rune) bool {
	switch {
	case r == '\n', r == '\t':
		return false
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return unicode.IsControl(r)
}
