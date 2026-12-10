package plain

import (
	"reflect"
	"testing"
)

func TestTextAndLine(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                            "plain",
		"two\nlines\tand a tab":            "two\nlines\tand a tab",
		"\x1b]52;c;ZXZpbA==\x07clip":       "clip",
		"\x1b]0;title\x1b\\after":          "after",
		"\x1b[31mred\x1b[0m\x1b[2J":        "red",
		"over\rwritten\b\x00":              "overwritten",
		"gpj.\u202egnp.exe":                "gpj.gnp.exe",
		"accents \u00e9 and \u2192 arrows": "accents \u00e9 and \u2192 arrows",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Line("a\nb\tc\x1b[1md"); got != "a b cd" {
		t.Errorf("Line: %q", got)
	}
	in := []string{"a", "b\x07", "c\nd"}
	if got := Lines(in); !reflect.DeepEqual(got, []string{"a", "b", "c d"}) || in[1] != "b\x07" {
		t.Errorf("Lines: %q (from %q)", got, in)
	}
}
