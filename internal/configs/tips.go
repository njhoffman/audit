package configs

import (
	"context"
	"fmt"
	"strings"

	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/finding"
)

// gitOptions are git settings newer or lesser known than most configs, that
// suit most people.
var gitOptions = []struct{ key, value, why string }{
	{"fetch.prune", "true", "drop remote branches deleted on the remote"},
	{"push.autosetupremote", "true", "the first push of a branch sets its upstream"},
	{"rerere.enabled", "true", "remember how a conflict was resolved"},
	{"merge.conflictstyle", "zdiff3", "show the common ancestor in conflicts"},
	{"diff.algorithm", "histogram", "more readable diffs"},
	{"branch.sort", "-committerdate", "list recent branches first"},
}

// gitTip suggests git options that are not set globally.
func gitTip(ctx context.Context, env *exec.Env) []finding.Finding {
	if env.Which("git") == "" {
		return nil
	}
	r := quick(ctx, env, "git", "config", "--global", "--includes", "--name-only", "--list")
	if !r.OK() {
		return nil
	}
	set := map[string]bool{}
	for _, k := range strings.Fields(r.Stdout) {
		set[strings.ToLower(k)] = true
	}
	var details []string
	for _, o := range gitOptions {
		if !set[o.key] {
			details = append(details, fmt.Sprintf("git config --global %s %s  # %s", o.key, o.value, o.why))
		}
	}
	if len(details) == 0 {
		return nil
	}
	return []finding.Finding{{Command: Command, Check: "tip.git_options", Kind: finding.Tip, Severity: finding.Info, Subject: "git",
		Message: fmt.Sprintf("%d git option(s) worth a look are not set", len(details)), Details: details,
		Hint: "Set those you like."}}
}
