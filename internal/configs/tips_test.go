package configs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/finding"
)

func TestGitTip(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), nil, 0o700); err != nil { // #nosec G306 -- executable on purpose
		t.Fatal(err)
	}
	tip := func(out string) []finding.Finding {
		f := &exec.Fake{}
		f.AddOutput(out, "git", "config", "--global", "--includes")
		return gitTip(context.Background(), &exec.Env{Vars: map[string]string{"PATH": bin}, Runner: f})
	}
	fs := tip("user.name\nfetch.prune\nmerge.conflictStyle\n")
	if len(fs) != 1 || !fs[0].IsTip() || len(fs[0].Details) != len(gitOptions)-2 || strings.Contains(strings.Join(fs[0].Details, " "), "conflictstyle") {
		t.Errorf("%+v", fs)
	}
	var all []string
	for _, o := range gitOptions {
		all = append(all, o.key)
	}
	if fs := tip(strings.Join(all, "\n")); len(fs) != 0 {
		t.Errorf("all set: %+v", fs)
	}
}
