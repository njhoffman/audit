package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/colorprofile"

	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/run"
)

func TestPrinterDropsScannedControlCodes(t *testing.T) {
	for _, profile := range []colorprofile.Profile{colorprofile.NoTTY, colorprofile.TrueColor} {
		var buf bytes.Buffer
		p := NewProfile(&buf, profile, 0)
		p.Report(&run.Run{Command: "files", FinishedAt: time.Now(), Findings: []finding.Finding{{Command: "files", Check: "c",
			Severity: finding.Warning, Subject: "/tmp/\x1b]52;c;ZXZpbA==\x07x", Message: "caf\u00e9 \u2192 \U0001F4C1\x1b[2Jdone\b\r\x1b]0;t\x1b\\"}}}, ReportOptions{})
		out := buf.String()
		for _, bad := range []string{"\x1b]", "\x07", "\x1b[2J", "\b", "\r", "ZXZpbA"} {
			if strings.Contains(out, bad) {
				t.Errorf("%v: %q in %q", profile, bad, out)
			}
		}
		if !strings.Contains(out, "caf\u00e9 \u2192 \U0001F4C1done") {
			t.Errorf("%v: text is kept: %q", profile, out)
		}
		if strings.Contains(out, "\x1b[") != (profile == colorprofile.TrueColor) {
			t.Errorf("%v: its own colors: %q", profile, out)
		}
	}
}
