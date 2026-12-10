package core

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"time"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/configs"
	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/progress"
)

// ConfigsScanner checks user configuration.
type ConfigsScanner struct {
	Options configs.Options
}

// NewConfigs builds the configs scanner; invs are the saved package
// inventories used to name config owners.
func NewConfigs(cfg *config.Config, env *exec.Env, invs []packages.Inventory) *ConfigsScanner {
	cc := cfg.Configs
	roots := make([]string, len(cc.Roots))
	for i, r := range cc.Roots {
		roots[i] = env.Expand(r)
	}
	used := slices.Concat(env.Path(), filepath.SplitList(env.Get("FPATH")), filepath.SplitList(env.Get("fpath")))
	for _, p := range append([]string{cfg.ShellHistory.HistDB, cfg.DataDir}, cfg.ShellHistory.Files...) {
		if p != "" {
			used = append(used, env.Expand(p))
		}
	}
	for _, v := range []string{"ZDOTDIR", "HISTFILE", "VIRTUAL_ENV", "NVM_DIR", "PYENV_ROOT", "SDKMAN_DIR"} {
		if p := env.Get(v); p != "" {
			used = append(used, p)
		}
	}
	// The files a shell reads by itself, whatever the config lists.
	startup := slices.Concat(cfg.Environment.StartupFiles, cfg.Environment.StartupDirs, []string{"~/.profile", "~/.xinitrc",
		"~/.xprofile", "~/.bashrc", "~/.bash_profile", "~/.zshrc", "~/.zshenv", "~/.gitconfig"})
	return &ConfigsScanner{Options: configs.Options{Env: env, Roots: roots, MaxDepth: cc.MaxDepth, Exclude: cc.Exclude,
		MaxBytes: cc.MaxKB << 10, Inventories: invs, Used: used, StartupFiles: startup, Recent: 30 * 24 * time.Hour}}
}

// Command implements Scanner.
func (*ConfigsScanner) Command() string { return configs.Command }

// Scope implements Scanner.
func (*ConfigsScanner) Scope() string { return "" }

// Scan implements Scanner.
func (s *ConfigsScanner) Scan(ctx context.Context, rep progress.Reporter) (*Outcome, error) {
	defer rep.Done()
	d, fs, stats, errs, err := configs.Scan(ctx, s.Options, rep)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return &Outcome{Findings: fs, Stats: stats, Data: data, Errors: errs}, nil
}
