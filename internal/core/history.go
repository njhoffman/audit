package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/history"
	"github.com/njhoffman/audit/internal/progress"
	"github.com/njhoffman/audit/internal/run"
)

// HistoryScanner checks shell histories without saving command text.
type HistoryScanner struct{ Options history.Options }

// NewHistory expands configured paths using the scan environment.
func NewHistory(cfg *config.Config, env *exec.Env) *HistoryScanner {
	h := cfg.ShellHistory
	paths := make([]string, 0, len(h.Files))
	for _, path := range h.Files {
		paths = append(paths, historyPath(env, path))
	}
	formats := map[string]string{}
	for _, f := range h.Formats {
		formats[historyPath(env, f.Path)] = f.Format
	}
	patterns, names := make([]string, len(h.Patterns)), make([]string, len(h.Patterns))
	for i, p := range h.Patterns {
		patterns[i], names[i] = p.Match, p.Name
	}
	return &HistoryScanner{Options: history.Options{Files: paths, HistDB: historyPath(env, h.HistDB), Session: sessionID(env),
		Patterns: patterns, PatternNames: names, MaxLines: h.MaxLines, MaxBytes: h.MaxMB << 20, Formats: formats}}
}

// historyPath makes a configured history path absolute: ~ and $VAR or
// ${VAR} are expanded, an unset XDG_* variable takes its default under the
// home directory, and a relative path is taken from the home directory
// (where audit runs commands), so it matches prune's absolute arguments.
func historyPath(env *exec.Env, p string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = env.Expand(p[:1]) + p[1:]
	}
	p = os.Expand(p, func(k string) string {
		if strings.HasPrefix(k, "XDG_") && strings.HasSuffix(k, "_HOME") {
			return env.XDG(k)
		}
		if k == "HOME" {
			return env.Home
		}
		return env.Get(k)
	})
	if !filepath.IsAbs(p) {
		p = filepath.Join(env.Home, p)
	}
	return filepath.Clean(p)
}

func sessionID(env *exec.Env) int { n, _ := strconv.Atoi(env.Get("SESSION")); return n }

func (*HistoryScanner) Command() string { return "history" }
func (*HistoryScanner) Scope() string   { return "" }

func (s *HistoryScanner) Scan(ctx context.Context, rep progress.Reporter) (*Outcome, error) {
	defer rep.Done()
	rep.Phase("checking shell history", 0)
	fs, files, entries, errs, err := history.Scan(ctx, s.Options)
	if err != nil {
		return nil, err
	}
	stats := []run.Stat{
		{Group: "history", Name: "files", Value: fmt.Sprint(files)},
		{Group: "history", Name: "entries", Value: fmt.Sprint(entries)},
	}
	// Which format each file was read as, so a misdetected one shows.
	for _, path := range s.Options.Files {
		f, configured, err := history.FormatOf(s.Options, path)
		if err != nil {
			continue
		}
		how := "detected"
		if configured {
			how = "shell_history.formats"
		}
		stats = append(stats, run.Stat{Group: "history", Name: "format " + path, Value: f, Note: how})
	}
	host := HistDBHost(s.Options)
	if total, onHost, onSession, e := history.HistDBCounts(ctx, s.Options.HistDB, host, s.Options.Session); e == nil {
		stats = append(stats, run.Stat{Group: "history", Name: "histdb total entries", Value: fmt.Sprint(total)}, run.Stat{Group: "history", Name: "histdb this host", Value: fmt.Sprint(onHost)})
		if s.Options.Session != 0 {
			stats = append(stats, run.Stat{Group: "history", Name: "histdb this session", Value: fmt.Sprint(onSession)})
		} else {
			stats = append(stats, run.Stat{Group: "history", Name: "histdb this session", Value: "unavailable (SESSION is not set)"})
		}
		// A few commands histdb was told to ignore are normal; a good part
		// of a week's missing means its hook is not running.
		if recent, missing, e := history.Unrecorded(ctx, s.Options, time.Now()); e != nil {
			errs = append(errs, fmt.Sprintf("histdb: %v", e))
		} else {
			stats = append(stats, run.Stat{Group: "history", Name: "new this week", Value: fmt.Sprint(recent), Note: fmt.Sprintf("distinct commands; %d not in histdb", missing)})
			if missing >= 5 && missing*4 >= recent {
				fs = append(fs, finding.Finding{Command: "history", Check: "history.histdb_behind", Subject: "histdb", Kind: finding.Issue, Severity: finding.Warning, Message: "histdb is not recording: the history files have commands from this week that it lacks", Hint: "Check that your shell loads histdb's hooks (add-zsh-hook zshaddhistory _histdb-addhistory)."})
			}
		}
	} else if !os.IsNotExist(e) {
		errs = append(errs, fmt.Sprintf("histdb: %v", e))
	}
	var gaps []Gap
	for _, p := range s.Options.Files {
		p = filepath.Clean(p)
		if slices.ContainsFunc(errs, func(e string) bool { return strings.HasPrefix(e, p+": ") }) {
			gaps = append(gaps, Gap{Subject: p})
		}
	}
	return &Outcome{Findings: fs, Errors: errs, Stats: stats, Gaps: gaps}, nil
}

// HistDBHost is this machine's name in histdb.
func HistDBHost(o history.Options) string {
	if o.Host != "" {
		return o.Host
	}
	host, _ := os.Hostname()
	return host
}
