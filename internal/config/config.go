// Package config loads audit's YAML configuration.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"

	"github.com/njhoffman/audit/internal/keys"
)

// Config is the merged view of defaults, the YAML file and AUDIT_* variables.
// Command-line flags are applied on top by the cmd package.
type Config struct {
	// Unknown lists the keys in the file (or AUDIT_* variables bound to
	// them) that match no setting, usually typos; they are otherwise ignored.
	Unknown []string `mapstructure:"-" yaml:"-"`
	DataDir string   `mapstructure:"data_dir" yaml:"data_dir"`
	History int      `mapstructure:"history" yaml:"history"`
	NoColor bool     `mapstructure:"no_color" yaml:"no_color"`
	// GitHubUser is the login whose repositories are tagged "mine"; empty
	// means ask gh once and remember the answer.
	GitHubUser   string             `mapstructure:"github_user" yaml:"github_user"`
	Stale        StaleConfig        `mapstructure:"stale" yaml:"stale"`
	Ignore       []string           `mapstructure:"ignore" yaml:"ignore"`
	Scan         ScanConfig         `mapstructure:"scan" yaml:"scan"`
	Display      DisplayConfig      `mapstructure:"display" yaml:"display"`
	TUI          TUIConfig          `mapstructure:"tui" yaml:"tui"`
	AI           AIConfig           `mapstructure:"ai" yaml:"ai"`
	System       SystemConfig       `mapstructure:"system" yaml:"system"`
	Packages     PackagesConfig     `mapstructure:"packages" yaml:"packages"`
	Environment  EnvironmentConfig  `mapstructure:"environment" yaml:"environment"`
	Export       ExportConfig       `mapstructure:"export" yaml:"export"`
	Repos        ReposConfig        `mapstructure:"repos" yaml:"repos"`
	Files        FilesConfig        `mapstructure:"files" yaml:"files"`
	Configs      ConfigsConfig      `mapstructure:"configs" yaml:"configs"`
	Scripts      ScriptsConfig      `mapstructure:"scripts" yaml:"scripts"`
	ShellHistory ShellHistoryConfig `mapstructure:"shell_history" yaml:"shell_history"`
	Todo         TodoConfig         `mapstructure:"todo" yaml:"todo"`
	Schedule     ScheduleConfig     `mapstructure:"schedule" yaml:"schedule"`
	Notify       NotifyConfig       `mapstructure:"notify" yaml:"notify"`
	Backups      BackupsConfig      `mapstructure:"backups" yaml:"backups"`
	Containers   ContainersConfig   `mapstructure:"containers" yaml:"containers"`
}

// ContainersConfig configures audit containers.
type ContainersConfig struct {
	// Engines are asked when installed: docker, podman.
	Engines []string `mapstructure:"engines" yaml:"engines"`
	// StoppedAfter is how long a stopped container may sit before it is
	// reported.
	StoppedAfter time.Duration `mapstructure:"stopped_after" yaml:"stopped_after"`
	// CheckTags asks each tagged image's registry whether the tag now
	// points at a newer image (network; off by default).
	CheckTags bool `mapstructure:"check_tags" yaml:"check_tags"`
}

// BackupsConfig configures audit backups.
type BackupsConfig struct {
	// DejaDup reads Deja Dup's settings when it is installed.
	DejaDup bool `mapstructure:"deja_dup" yaml:"deja_dup"`
	// Sources are other backups, each a command printing its last backup's
	// finish time and the paths it covers.
	Sources []BackupSource `mapstructure:"sources" yaml:"sources"`
	// Paths should each be covered by some backup.
	Paths []string `mapstructure:"paths" yaml:"paths"`
	// MaxAge is how old the last backup may be before it is stale.
	MaxAge time.Duration `mapstructure:"max_age" yaml:"max_age"`
}

// BackupSource is one backups.sources entry.
type BackupSource struct {
	Name    string   `mapstructure:"name" yaml:"name"`
	Command string   `mapstructure:"command" yaml:"command"`
	Covers  []string `mapstructure:"covers" yaml:"covers"`
}

// NotifyConfig controls the desktop notification after an unattended
// audit -r (the schedule timer, or any run without a terminal).
type NotifyConfig struct {
	Enabled bool `mapstructure:"enabled" yaml:"enabled"`
	// MinPriority is the least urgent priority a new task needs to count.
	MinPriority string `mapstructure:"min_priority" yaml:"min_priority"`
}

// ScheduleConfig is the unattended run audit schedule install sets up.
type ScheduleConfig struct {
	// Calendar is the systemd OnCalendar spec.
	Calendar string `mapstructure:"calendar" yaml:"calendar"`
	// Commands are rescanned when stale; empty means every command.
	Commands []string `mapstructure:"commands" yaml:"commands"`
	// AI adds an AI review of each rescanned command, which costs money per
	// run unless the result set is unchanged and cached.
	AI bool `mapstructure:"ai" yaml:"ai"`
}

// TodoConfig controls the task list.
type TodoConfig struct {
	// ClosedMaxAge is how long a done or resolved task is kept after it
	// closed; 0 keeps them all. Won't-do tasks are always kept, since they
	// stop the task from being created again.
	ClosedMaxAge time.Duration `mapstructure:"closed_max_age" yaml:"closed_max_age"`
}

// ShellHistoryConfig controls read-only shell history checks. History above
// remains the number of saved audit runs to retain.
type ShellHistoryConfig struct {
	Files    []string         `mapstructure:"files" yaml:"files"`
	HistDB   string           `mapstructure:"histdb" yaml:"histdb"`
	Patterns []HistoryPattern `mapstructure:"patterns" yaml:"patterns"`
	MaxLines int              `mapstructure:"max_lines" yaml:"max_lines"`
	MaxMB    int64            `mapstructure:"max_mb" yaml:"max_mb"`
	// Formats name the format of files whose name and content do not tell
	// (a plain zsh history at a custom path reads as bash).
	Formats []HistoryFormat `mapstructure:"formats" yaml:"formats"`
	// BackupMaxAge and BackupKeep, when set, remove older prune, sync and
	// restore backups after each of those commands; 0 leaves them to
	// audit history backups clean.
	BackupMaxAge time.Duration `mapstructure:"backup_max_age" yaml:"backup_max_age"`
	BackupKeep   int           `mapstructure:"backup_keep" yaml:"backup_keep"`
}

// ai.commit_fixes values.
const (
	CommitAsk   = "ask"
	CommitNever = "never"
)

// HistoryPattern is one shell_history.patterns entry: a literal substring
// to Match, written either as a plain string (known by its position,
// pattern-N) or as {name, match}. A named pattern's findings, tasks and
// ignore rules use PATH:NAME, so they survive reordering the list.
type HistoryPattern struct {
	Name  string `mapstructure:"name" yaml:"name"`
	Match string `mapstructure:"match" yaml:"match"`
}

// MarshalYAML writes an unnamed pattern back as a plain string.
func (p HistoryPattern) MarshalYAML() (any, error) {
	if p.Name == "" {
		return p.Match, nil
	}
	type plain HistoryPattern
	return plain(p), nil
}

// patternNameRE is what a pattern name may contain: it becomes part of a
// finding subject (PATH:NAME) and of ignore rules.
var patternNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// stringToHistoryPattern decodes a plain string entry as an unnamed pattern.
func stringToHistoryPattern(from, to reflect.Type, data any) (any, error) {
	if to == reflect.TypeFor[HistoryPattern]() && from.Kind() == reflect.String {
		return HistoryPattern{Match: data.(string)}, nil
	}
	return data, nil
}

// HistoryFormat says how one history file is written: zsh, bash or fish.
type HistoryFormat struct {
	Path   string `mapstructure:"path" yaml:"path"`
	Format string `mapstructure:"format" yaml:"format"`
}

// HistoryFormats are the values shell_history.formats accepts.
var HistoryFormats = []string{"zsh", "bash", "fish"}

// ScriptsConfig configures the scripts scanner.
type ScriptsConfig struct {
	// Roots are script directories; globs are expanded.
	Roots    []string `mapstructure:"roots" yaml:"roots"`
	MaxDepth int      `mapstructure:"max_depth" yaml:"max_depth"`
	Exclude  []string `mapstructure:"exclude" yaml:"exclude"`
	MaxKB    int64    `mapstructure:"max_kb" yaml:"max_kb"`
	// StaleAfter is how long a broken script goes unchanged before it is
	// reported as dead.
	StaleAfter time.Duration `mapstructure:"stale_after" yaml:"stale_after"`
}

// ConfigsConfig configures the configs scanner.
type ConfigsConfig struct {
	// Roots are walked for structured config files.
	Roots    []string `mapstructure:"roots" yaml:"roots"`
	MaxDepth int      `mapstructure:"max_depth" yaml:"max_depth"`
	// Exclude are directory names never descended into.
	Exclude []string `mapstructure:"exclude" yaml:"exclude"`
	// MaxKB skips larger files.
	MaxKB int64 `mapstructure:"max_kb" yaml:"max_kb"`
}

// FilesConfig configures the files scanner.
type FilesConfig struct {
	// Roots are measured without crossing into other filesystems.
	Roots   []string `mapstructure:"roots" yaml:"roots"`
	Exclude []string `mapstructure:"exclude" yaml:"exclude"`
	// Downloads is checked for files older than OldDownloads.
	Downloads   string `mapstructure:"downloads" yaml:"downloads"`
	LargeMB     int64  `mapstructure:"large_mb" yaml:"large_mb"`
	DupMinMB    int64  `mapstructure:"dup_min_mb" yaml:"dup_min_mb"`
	CacheMinMB  int64  `mapstructure:"cache_min_mb" yaml:"cache_min_mb"`
	BuildMinMB  int64  `mapstructure:"build_min_mb" yaml:"build_min_mb"`
	OrphanMinMB int64  `mapstructure:"orphan_min_mb" yaml:"orphan_min_mb"`
	// DownloadsMinMB is how much old downloads must add up to be reported.
	DownloadsMinMB int64         `mapstructure:"downloads_min_mb" yaml:"downloads_min_mb"`
	StaleAfter     time.Duration `mapstructure:"stale_after" yaml:"stale_after"`
	OldDownloads   time.Duration `mapstructure:"old_downloads" yaml:"old_downloads"`
	HashLimitGB    int64         `mapstructure:"hash_limit_gb" yaml:"hash_limit_gb"`
	Top            int           `mapstructure:"top" yaml:"top"`
}

// ReposConfig configures the repos scanner.
type ReposConfig struct {
	// Roots are walked for repositories up to MaxDepth levels deep.
	Roots    []string `mapstructure:"roots" yaml:"roots"`
	MaxDepth int      `mapstructure:"max_depth" yaml:"max_depth"`
	// Exclude are directories never descended into: paths, or **/NAME for
	// any directory called NAME.
	Exclude []string `mapstructure:"exclude" yaml:"exclude"`
	// LinkDirs hold symlinks to repos (like ~/git); broken ones are reported.
	LinkDirs []string `mapstructure:"link_dirs" yaml:"link_dirs"`
	// GhqRoot is where ghq keeps host/owner/name clones; empty asks git
	// config ghq.root and falls back to ~/ghq.
	GhqRoot      string        `mapstructure:"ghq_root" yaml:"ghq_root"`
	Concurrency  int           `mapstructure:"concurrency" yaml:"concurrency"`
	FetchTimeout time.Duration `mapstructure:"fetch_timeout" yaml:"fetch_timeout"`
	// StaleFetch is how old a last fetch may be before it is reported.
	StaleFetch time.Duration `mapstructure:"stale_fetch" yaml:"stale_fetch"`
	// MetaMaxAge is how long cached GitHub data is reused.
	MetaMaxAge time.Duration `mapstructure:"meta_max_age" yaml:"meta_max_age"`
}

// ExportConfig configures the JSON snapshots written for other programs.
type ExportConfig struct {
	// Enabled rewrites the snapshots whenever a command saves something.
	Enabled bool `mapstructure:"enabled" yaml:"enabled"`
	// Dir is where they go; empty means <data_dir>/export.
	Dir string `mapstructure:"dir" yaml:"dir"`
}

// Thresholds says when saved results count as stale (Warn) and old (Old).
type Thresholds struct {
	Warn time.Duration `mapstructure:"warn" yaml:"warn"`
	Old  time.Duration `mapstructure:"old" yaml:"old"`
}

// StaleConfig holds the default thresholds and per-command overrides.
type StaleConfig struct {
	Thresholds `mapstructure:",squash" yaml:",inline"`
	Commands   map[string]Thresholds `mapstructure:"commands" yaml:"commands"`
}

// For returns the thresholds that apply to command.
func (s StaleConfig) For(command string) Thresholds {
	t := s.Thresholds
	if o, ok := s.Commands[command]; ok {
		if o.Warn > 0 {
			t.Warn = o.Warn
		}
		if o.Old > 0 {
			t.Old = o.Old
		}
	}
	return t
}

// AIConfig configures the opt-in LLM review (the claude CLI in print mode).
type AIConfig struct {
	// Provider picks the CLI that answers: claude or codex.
	Provider      string         `mapstructure:"provider" yaml:"provider"`
	Claude        ProviderConfig `mapstructure:"claude" yaml:"claude"`
	Codex         ProviderConfig `mapstructure:"codex" yaml:"codex"`
	AnalysisLevel string         `mapstructure:"analysis_level" yaml:"analysis_level"`
	Timeout       time.Duration  `mapstructure:"timeout" yaml:"timeout"`
	MaxDetails    int            `mapstructure:"max_details" yaml:"max_details"`
	// InstructionLimitKB is the CLAUDE.md/AGENTS.md size `audit ai` reports
	// as large.
	InstructionLimitKB int64 `mapstructure:"instruction_limit_kb" yaml:"instruction_limit_kb"`
	// CacheMaxAge is how long a cached AI answer is kept; 0 keeps them all.
	CacheMaxAge time.Duration `mapstructure:"cache_max_age" yaml:"cache_max_age"`
	// CommitFixes is what audit todo fix does with the files a session
	// changed in a git work tree once the task closes: ask (offer a commit
	// of only those files) or never.
	CommitFixes string `mapstructure:"commit_fixes" yaml:"commit_fixes"`
	// ReviewOnScan lists the commands whose every full scan gets an AI
	// review whose points become ai.review suggestions; empty is off.
	ReviewOnScan []string `mapstructure:"review_on_scan" yaml:"review_on_scan"`
	// ReviewDailyUSD caps what those reviews may spend per day, counted
	// over every AI call; a cached answer costs nothing. 0 means no cap.
	ReviewDailyUSD float64 `mapstructure:"review_daily_usd" yaml:"review_daily_usd"`
	// ReviewDailyCalls caps them by the day's calls that reported no cost,
	// as codex's do; 0 means no cap.
	ReviewDailyCalls int `mapstructure:"review_daily_calls" yaml:"review_daily_calls"`
	// UsageLimit is the percent of a provider usage window (the session or
	// the week) from which automatic reviews stop; 0 never stops them.
	UsageLimit float64 `mapstructure:"usage_limit" yaml:"usage_limit"`
}

// ProviderConfig is one AI CLI.
type ProviderConfig struct {
	Command string `mapstructure:"command" yaml:"command"`
	// Model is passed with --model; empty uses the CLI's own default.
	Model string `mapstructure:"model" yaml:"model"`
}

// AI providers.
const (
	ProviderClaude = "claude"
	ProviderCodex  = "codex"
)

// Providers lists the accepted ai.provider values.
var Providers = []string{ProviderClaude, ProviderCodex}

// For returns the settings of provider ("" means ai.provider).
func (c AIConfig) For(provider string) (string, ProviderConfig) {
	if provider == "" {
		provider = c.Provider
	}
	if provider == ProviderCodex {
		return provider, c.Codex
	}
	return ProviderClaude, c.Claude
}

// DisplayConfig configures terminal output.
type DisplayConfig struct {
	// Details is how many detail lines a finding shows in a printed report.
	Details int `mapstructure:"details" yaml:"details"`
	// NerdFonts uses Nerd Font icons instead of Unicode markers.
	NerdFonts bool `mapstructure:"nerd_fonts" yaml:"nerd_fonts"`
}

// ScanConfig configures audit -r, which rescans several commands.
type ScanConfig struct {
	// Concurrency is how many commands scan at once after packages.
	Concurrency int `mapstructure:"concurrency" yaml:"concurrency"`
}

// TUIConfig configures the interactive dashboard.
type TUIConfig struct {
	// Interface is what bare audit and audit todo -i open: InterfaceTUI or
	// InterfaceFzf.
	Interface string `mapstructure:"interface" yaml:"interface"`
	// Keys binds each action (see keys.Actions) to a list of keys.
	Keys keys.Map `mapstructure:"keys" yaml:"keys"`
	// FzfKeys binds the actions of the fzf interface, in fzf key names.
	FzfKeys keys.Map `mapstructure:"fzf_keys" yaml:"fzf_keys"`
}

// Interfaces of the dashboard and task editor.
const (
	InterfaceTUI = "tui"
	InterfaceFzf = "fzf"
)

// SystemConfig configures `audit system`.
type SystemConfig struct {
	Journal     string         `mapstructure:"journal" yaml:"journal"`
	Logs        []string       `mapstructure:"logs" yaml:"logs"`
	LogMaxLines int            `mapstructure:"log_max_lines" yaml:"log_max_lines"`
	LogPatterns int            `mapstructure:"log_patterns" yaml:"log_patterns"`
	Programs    []string       `mapstructure:"programs" yaml:"programs"`
	Procs       ProcsConfig    `mapstructure:"procs" yaml:"procs"`
	Services    ServicesConfig `mapstructure:"services" yaml:"services"`
	Storage     StorageConfig  `mapstructure:"storage" yaml:"storage"`
	// KeepKernels is how many installed kernels are normal.
	KeepKernels int `mapstructure:"keep_kernels" yaml:"keep_kernels"`
}

// StorageConfig sets the filesystem checks of `audit system`.
type StorageConfig struct {
	// WarnPct and ErrorPct are the space and inode fullness thresholds.
	WarnPct  float64 `mapstructure:"warn_pct" yaml:"warn_pct"`
	ErrorPct float64 `mapstructure:"error_pct" yaml:"error_pct"`
	// SMART runs smartctl and btrfs device stats through sudo -n.
	SMART bool `mapstructure:"smart" yaml:"smart"`
}

// ProcsConfig sets the process thresholds of `audit system`.
type ProcsConfig struct {
	Top         int     `mapstructure:"top" yaml:"top"`
	HighCPU     float64 `mapstructure:"high_cpu" yaml:"high_cpu"`
	HighMem     float64 `mapstructure:"high_mem" yaml:"high_mem"`
	HighThreads int     `mapstructure:"high_threads" yaml:"high_threads"`
}

// ServicesConfig configures the systemd unit checks of `audit system`.
type ServicesConfig struct {
	UserUnits     bool `mapstructure:"user_units" yaml:"user_units"`
	HighRestarts  int  `mapstructure:"high_restarts" yaml:"high_restarts"`
	UnitFilePerms bool `mapstructure:"unit_file_perms" yaml:"unit_file_perms"`
}

// Sources of the packages scan environment.
const (
	EnvLogin   = "login"
	EnvProcess = "process"
)

// Values of packages.system_managers.
const (
	SystemAsk    = "ask"
	SystemAlways = "always"
	SystemNever  = "never"
)

// PackagesConfig configures `audit packages`.
type PackagesConfig struct {
	// Env is where the scan's PATH and variables come from: "login" (a fresh
	// login shell, the first of environment.shells) or "process" (audit's own).
	Env string `mapstructure:"env" yaml:"env"`
	// Managers lists the user-level managers. apt, snap and flatpak are
	// governed by SystemManagers wherever they are listed.
	Managers []string `mapstructure:"managers" yaml:"managers"`
	// SystemManagers says whether scans include apt, snap and flatpak:
	// SystemAsk, SystemAlways or SystemNever.
	SystemManagers string         `mapstructure:"system_managers" yaml:"system_managers"`
	ScanDirs       []string       `mapstructure:"scan_dirs" yaml:"scan_dirs"`
	Registry       RegistryConfig `mapstructure:"registry" yaml:"registry"`
	Update         UpdateConfig   `mapstructure:"update" yaml:"update"`
	// Tags is the vocabulary AI tagging chooses from.
	Tags []string `mapstructure:"tags" yaml:"tags"`
}

// RegistryConfig configures `audit packages registry`.
type RegistryConfig struct {
	// MaxAge is how old cached versions may be before they are fetched again.
	MaxAge time.Duration `mapstructure:"max_age" yaml:"max_age"`
	// MetadataMaxAge is the same for descriptions, where they cost extra
	// requests (crates.io API, GitHub).
	MetadataMaxAge time.Duration `mapstructure:"metadata_max_age" yaml:"metadata_max_age"`
	Concurrency    int           `mapstructure:"concurrency" yaml:"concurrency"`
	Timeout        time.Duration `mapstructure:"timeout" yaml:"timeout"`
	// UnmaintainedAfter flags packages with no release for this long; 0
	// disables the check.
	UnmaintainedAfter time.Duration `mapstructure:"unmaintained_after" yaml:"unmaintained_after"`
	// RefreshOnScan makes every packages scan (audit packages -r, the
	// dashboard, audit -r) look up the entries older than MaxAge.
	RefreshOnScan bool `mapstructure:"refresh_on_scan" yaml:"refresh_on_scan"`
}

// UpdateConfig configures `audit packages update`.
type UpdateConfig struct {
	// Timeout bounds one package's update command.
	Timeout time.Duration `mapstructure:"timeout" yaml:"timeout"`
	// Exclude lists packages (name or manager:name) never updated.
	Exclude []string `mapstructure:"exclude" yaml:"exclude"`
}

// EnvironmentConfig configures `audit environment`.
type EnvironmentConfig struct {
	Shells         []string         `mapstructure:"shells" yaml:"shells"`
	StartupFiles   []string         `mapstructure:"startup_files" yaml:"startup_files"`
	StartupDirs    []string         `mapstructure:"startup_dirs" yaml:"startup_dirs"`
	KnownOutput    []string         `mapstructure:"known_output" yaml:"known_output"`
	StartupTimeout time.Duration    `mapstructure:"startup_timeout" yaml:"startup_timeout"`
	SlowStartup    time.Duration    `mapstructure:"slow_startup" yaml:"slow_startup"`
	Shellcheck     ShellcheckConfig `mapstructure:"shellcheck" yaml:"shellcheck"`
}

// ShellcheckConfig configures the shellcheck pass over startup scripts.
type ShellcheckConfig struct {
	Severity string   `mapstructure:"severity" yaml:"severity"`
	Exclude  []string `mapstructure:"exclude" yaml:"exclude"`
}

// Defaults.
const (
	DefaultJournalFlags  = "-p 4 -b -n 500 --no-pager"
	DefaultModel         = "claude-sonnet-5-5"
	DefaultAnalysisLevel = "standard"
	DefaultHistory       = 20
)

var (
	DefaultLogs     = []string{"boot", "dmesg", "journal"}
	DefaultPrograms = []string{"sshd", "nginx", "postgres", "apache", "docker", "cron"}
	DefaultManagers = []string{"uv", "pnpm", "cargo", "go", "gem", "gh", "bins"}
	DefaultScanDirs = []string{"~/.local/bin"}
	// DefaultReposExclude skips checkouts other tools manage and dependency
	// trees.
	DefaultReposExclude = []string{"~/.zinit", "~/.cache", "~/.local/share", "~/.local/state", "~/.cargo", "~/.rustup",
		"~/go/pkg", "~/.npm", "~/snap", "~/.vscode", "**/node_modules", "**/vendor"}
	DefaultTags = []string{
		"cli", "tui", "gui", "library", "lsp", "formatter", "linter", "compiler", "build", "testing", "debugging",
		"profiling", "docs", "git", "github", "http", "network", "database", "cloud", "container", "kubernetes",
		"security", "crypto", "shell", "terminal", "editor", "files", "search", "text", "json", "yaml", "markdown",
		"monitoring", "system", "package-manager", "version-manager", "ai", "media", "image", "audio", "video",
		"productivity",
	}
	DefaultShells       = []string{"zsh", "bash"}
	DefaultStartupFiles = []string{
		"~/.profile", "~/.bash_profile", "~/.bash_login", "~/.bashrc", "~/.bash_aliases",
		"~/.zshenv", "~/.zprofile", "~/.zshrc", "~/.zlogin",
	}
	DefaultStartupDirs = []string{"~/.shell"}
	// DefaultKnownOutput matches startup output that is intentional, such as
	// a timing banner. Lines matching any of these are not reported.
	DefaultKnownOutput = []string{`^\s*--\s+[0-9.]+s\s+::`}
)

func defaults(v *viper.Viper) {
	v.SetDefault("data_dir", "")
	v.SetDefault("history", DefaultHistory)
	v.SetDefault("no_color", false)
	v.SetDefault("github_user", "")
	v.SetDefault("stale.warn", 24*time.Hour)
	v.SetDefault("stale.old", 7*24*time.Hour)
	v.SetDefault("stale.commands", map[string]any{
		"files": map[string]any{"warn": "168h", "old": "720h"},
	})
	v.SetDefault("ignore", []string{})
	v.SetDefault("scan.concurrency", 3)
	v.SetDefault("display.details", 5)
	v.SetDefault("display.nerd_fonts", false)
	v.SetDefault("tui.interface", InterfaceTUI)
	for _, a := range keys.Actions {
		v.SetDefault("tui.keys."+a.Name, a.Default)
	}
	for name, ks := range keys.FzfDefaults() {
		v.SetDefault("tui.fzf_keys."+name, ks)
	}
	v.SetDefault("ai.provider", ProviderClaude)
	v.SetDefault("ai.claude.command", "claude")
	v.SetDefault("ai.claude.model", DefaultModel)
	v.SetDefault("ai.codex.command", "codex")
	v.SetDefault("ai.codex.model", "")
	v.SetDefault("ai.analysis_level", DefaultAnalysisLevel)
	v.SetDefault("ai.timeout", 5*time.Minute)
	v.SetDefault("ai.max_details", 10)
	v.SetDefault("ai.instruction_limit_kb", 40)
	v.SetDefault("ai.cache_max_age", 90*24*time.Hour)
	v.SetDefault("ai.commit_fixes", CommitAsk)
	v.SetDefault("ai.review_on_scan", []string{})
	v.SetDefault("ai.review_daily_usd", 1.0)
	v.SetDefault("ai.review_daily_calls", 20)
	v.SetDefault("ai.usage_limit", 90.0)
	v.SetDefault("todo.closed_max_age", 90*24*time.Hour)
	v.SetDefault("schedule.calendar", "daily")
	// packages reaches the registries; the others stay local by default.
	v.SetDefault("schedule.commands", []string{"system", "environment", "repos", "files", "backups", "containers", "configs", "scripts", "history", "ai"})
	v.SetDefault("schedule.ai", false)
	v.SetDefault("containers.engines", []string{"docker", "podman"})
	v.SetDefault("containers.stopped_after", 30*24*time.Hour)
	v.SetDefault("containers.check_tags", false)
	v.SetDefault("backups.deja_dup", true)
	v.SetDefault("backups.sources", []BackupSource{})
	v.SetDefault("backups.paths", []string{"~"})
	v.SetDefault("backups.max_age", 7*24*time.Hour)
	v.SetDefault("notify.enabled", false)
	v.SetDefault("notify.min_priority", "high")
	v.SetDefault("system.journal", DefaultJournalFlags)
	v.SetDefault("system.logs", DefaultLogs)
	v.SetDefault("system.log_max_lines", 5000)
	v.SetDefault("system.log_patterns", 10)
	v.SetDefault("system.programs", DefaultPrograms)
	v.SetDefault("system.procs.top", 10)
	v.SetDefault("system.procs.high_cpu", 80.0)
	v.SetDefault("system.procs.high_mem", 25.0)
	v.SetDefault("system.procs.high_threads", 1000)
	v.SetDefault("system.services.user_units", true)
	v.SetDefault("system.services.high_restarts", 5)
	v.SetDefault("system.services.unit_file_perms", true)
	v.SetDefault("system.storage.warn_pct", 90.0)
	v.SetDefault("system.storage.error_pct", 97.0)
	v.SetDefault("system.storage.smart", false)
	v.SetDefault("system.keep_kernels", 3)
	v.SetDefault("packages.env", EnvLogin)
	v.SetDefault("packages.managers", DefaultManagers)
	v.SetDefault("packages.system_managers", SystemAsk)
	v.SetDefault("packages.scan_dirs", DefaultScanDirs)
	v.SetDefault("packages.registry.max_age", 24*time.Hour)
	v.SetDefault("packages.registry.metadata_max_age", 7*24*time.Hour)
	v.SetDefault("packages.registry.concurrency", 8)
	v.SetDefault("packages.registry.timeout", 10*time.Second)
	v.SetDefault("packages.registry.unmaintained_after", 3*365*24*time.Hour)
	v.SetDefault("packages.registry.refresh_on_scan", true)
	v.SetDefault("packages.update.timeout", 15*time.Minute)
	v.SetDefault("packages.update.exclude", []string{})
	v.SetDefault("packages.tags", DefaultTags)
	v.SetDefault("environment.shells", DefaultShells)
	v.SetDefault("environment.startup_files", DefaultStartupFiles)
	v.SetDefault("environment.startup_dirs", DefaultStartupDirs)
	v.SetDefault("environment.known_output", DefaultKnownOutput)
	v.SetDefault("environment.startup_timeout", 15*time.Second)
	v.SetDefault("environment.slow_startup", 500*time.Millisecond)
	v.SetDefault("environment.shellcheck.severity", "warning")
	v.SetDefault("environment.shellcheck.exclude", []string{"SC2034"})
	v.SetDefault("export.enabled", true)
	v.SetDefault("export.dir", "")
	v.SetDefault("scripts.roots", []string{"~/bin", "~/.local/bin", "~/.config/*/scripts"})
	v.SetDefault("scripts.max_depth", 2)
	v.SetDefault("scripts.exclude", []string{".git", "node_modules", "__pycache__", "venv", ".venv"})
	v.SetDefault("scripts.max_kb", 512)
	v.SetDefault("shell_history.files", []string{"~/.zsh_history", "~/.bash_history", "$XDG_DATA_HOME/fish/fish_history"})
	v.SetDefault("shell_history.histdb", "~/.histdb/zsh-history.db")
	v.SetDefault("shell_history.patterns", []HistoryPattern{})
	v.SetDefault("shell_history.backup_max_age", time.Duration(0))
	v.SetDefault("shell_history.backup_keep", 0)
	v.SetDefault("shell_history.max_lines", 10)
	v.SetDefault("shell_history.max_mb", 32)
	v.SetDefault("shell_history.formats", []HistoryFormat{})
	v.SetDefault("scripts.stale_after", 2*365*24*time.Hour)
	v.SetDefault("configs.roots", []string{"~/.config"})
	v.SetDefault("configs.max_depth", 4)
	v.SetDefault("configs.exclude", []string{".git", "node_modules", "plugins", "plugged", "pack", "site-packages", "__pycache__"})
	v.SetDefault("configs.max_kb", 1024)
	v.SetDefault("files.roots", []string{"~"})
	v.SetDefault("files.exclude", []string{})
	v.SetDefault("files.downloads", "~/Downloads")
	v.SetDefault("files.large_mb", 1024)
	v.SetDefault("files.dup_min_mb", 50)
	v.SetDefault("files.cache_min_mb", 200)
	v.SetDefault("files.build_min_mb", 50)
	v.SetDefault("files.orphan_min_mb", 50)
	v.SetDefault("files.downloads_min_mb", 100)
	v.SetDefault("files.stale_after", 90*24*time.Hour)
	v.SetDefault("files.old_downloads", 180*24*time.Hour)
	v.SetDefault("files.hash_limit_gb", 10)
	v.SetDefault("files.top", 20)
	v.SetDefault("repos.roots", []string{"~/ghq", "~"})
	v.SetDefault("repos.max_depth", 4)
	v.SetDefault("repos.exclude", DefaultReposExclude)
	v.SetDefault("repos.link_dirs", []string{"~/git"})
	v.SetDefault("repos.ghq_root", "")
	v.SetDefault("repos.concurrency", 8)
	v.SetDefault("repos.fetch_timeout", 2*time.Minute)
	v.SetDefault("repos.stale_fetch", 30*24*time.Hour)
	v.SetDefault("repos.meta_max_age", 7*24*time.Hour)
}

// renamed maps keys earlier versions read to where the setting lives now.
var renamed = map[string]string{
	"ai.command": "ai.claude.command",
	"ai.model":   "ai.claude.model",
}

// UnknownDescribed lists Unknown, naming the current key of a renamed one
// ("ai.model (now ai.claude.model)").
func (c *Config) UnknownDescribed() []string {
	out := make([]string, len(c.Unknown))
	for i, k := range c.Unknown {
		out[i] = k
		if to, ok := renamed[k]; ok {
			out[i] += " (now " + to + ")"
		}
	}
	return out
}

// Load reads the config. explicit, when non-empty, must exist; otherwise the
// default path is used if present. It returns the config and the path it read
// ("" when no file was found). Load never writes; see EnsureDefault.
func Load(explicit string) (*Config, string, error) {
	v := viper.New()
	v.SetConfigType("yaml")
	v.SetEnvPrefix("AUDIT")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	defaults(v)

	path := explicit
	if path == "" {
		p, err := Path()
		if err != nil {
			return nil, "", err
		}
		path = p
	}
	used := ""
	if _, err := os.Stat(path); err == nil {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, "", fmt.Errorf("read config %s: %w", path, err)
		}
		used = path
	} else if explicit != "" || !errors.Is(err, fs.ErrNotExist) {
		return nil, "", fmt.Errorf("config %s: %w", path, err)
	}

	cfg := &Config{}
	var md mapstructure.Metadata
	if err := v.Unmarshal(cfg, func(dc *mapstructure.DecoderConfig) {
		dc.Metadata = &md
		dc.DecodeHook = mapstructure.ComposeDecodeHookFunc(dc.DecodeHook, stringToHistoryPattern)
	}); err != nil {
		return nil, "", fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Unknown = slices.Sorted(slices.Values(md.Unused))
	// ~ and $VARS are expanded like a shell would; a relative path is
	// rejected by validate, since it would name a different database in
	// each working directory.
	cfg.DataDir = expandHome(os.ExpandEnv(cfg.DataDir))
	if err := cfg.validate(); err != nil {
		return nil, "", fmt.Errorf("config %s: %w", path, err)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = defaultDataDir()
	}
	return cfg, used, nil
}

func (c *Config) validate() error {
	if c.DataDir != "" && !filepath.IsAbs(c.DataDir) {
		return fmt.Errorf("data_dir must be an absolute path (or start with ~/), not %q", c.DataDir)
	}
	if c.ShellHistory.BackupMaxAge < 0 || c.ShellHistory.BackupKeep < 0 {
		return errors.New("shell_history.backup_max_age and backup_keep must be 0 (keep all) or more")
	}
	if c.ShellHistory.MaxMB > 1024 {
		return errors.New("shell_history.max_mb must be at most 1024")
	}
	for _, f := range c.ShellHistory.Formats {
		if f.Path == "" || !slices.Contains(HistoryFormats, f.Format) {
			return fmt.Errorf("shell_history.formats entries need a path and a format of %s, got %+v", strings.Join(HistoryFormats, ", "), f)
		}
	}
	names := map[string]bool{}
	for i, p := range c.ShellHistory.Patterns {
		if p.Match == "" {
			return fmt.Errorf("shell_history.patterns item %d has nothing to match", i+1)
		}
		if p.Name == "" {
			continue
		}
		if !patternNameRE.MatchString(p.Name) || strings.HasPrefix(p.Name, "pattern-") {
			return fmt.Errorf("shell_history.patterns name %q must be letters, digits, '.', '_' or '-' and not start with pattern-", p.Name)
		}
		if names[p.Name] {
			return fmt.Errorf("shell_history.patterns name %q is used twice", p.Name)
		}
		names[p.Name] = true
	}
	if c.History < 1 {
		return fmt.Errorf("history must be at least 1, got %d", c.History)
	}
	if !slices.Contains(Providers, c.AI.Provider) {
		return fmt.Errorf("ai.provider must be one of %s, got %q", strings.Join(Providers, ", "), c.AI.Provider)
	}
	if c.Stale.Warn <= 0 || c.Stale.Old < c.Stale.Warn {
		return fmt.Errorf("stale thresholds must satisfy 0 < warn <= old (got warn=%s old=%s)", c.Stale.Warn, c.Stale.Old)
	}
	positive := []struct {
		key string
		n   float64
	}{
		{"scan.concurrency", float64(c.Scan.Concurrency)},
		{"display.details", float64(c.Display.Details)},
		{"ai.max_details", float64(c.AI.MaxDetails)},
		{"system.log_max_lines", float64(c.System.LogMaxLines)},
		{"system.log_patterns", float64(c.System.LogPatterns)},
		{"system.procs.top", float64(c.System.Procs.Top)},
		{"system.procs.high_cpu", c.System.Procs.HighCPU},
		{"system.procs.high_mem", c.System.Procs.HighMem},
		{"system.procs.high_threads", float64(c.System.Procs.HighThreads)},
		{"packages.registry.max_age", float64(c.Packages.Registry.MaxAge)},
		{"packages.registry.metadata_max_age", float64(c.Packages.Registry.MetadataMaxAge)},
		{"packages.registry.concurrency", float64(c.Packages.Registry.Concurrency)},
		{"packages.registry.timeout", float64(c.Packages.Registry.Timeout)},
		{"packages.update.timeout", float64(c.Packages.Update.Timeout)},
		{"repos.max_depth", float64(c.Repos.MaxDepth)},
		{"files.large_mb", float64(c.Files.LargeMB)},
		{"configs.max_depth", float64(c.Configs.MaxDepth)},
		{"scripts.max_depth", float64(c.Scripts.MaxDepth)},
		{"scripts.max_kb", float64(c.Scripts.MaxKB)},
		{"shell_history.max_lines", float64(c.ShellHistory.MaxLines)},
		{"shell_history.max_mb", float64(c.ShellHistory.MaxMB)},
		{"configs.max_kb", float64(c.Configs.MaxKB)},
		{"files.dup_min_mb", float64(c.Files.DupMinMB)},
		{"files.hash_limit_gb", float64(c.Files.HashLimitGB)},
		{"files.top", float64(c.Files.Top)},
		{"system.storage.warn_pct", c.System.Storage.WarnPct},
		{"system.keep_kernels", float64(c.System.KeepKernels)},
		{"repos.concurrency", float64(c.Repos.Concurrency)},
		{"repos.fetch_timeout", float64(c.Repos.FetchTimeout)},
		{"repos.meta_max_age", float64(c.Repos.MetaMaxAge)},
	}
	for _, p := range positive {
		if p.n <= 0 {
			return fmt.Errorf("%s must be greater than 0, got %v", p.key, p.n)
		}
	}
	if c.System.Services.HighRestarts < 0 {
		return fmt.Errorf("system.services.high_restarts must be 0 (off) or more, got %d", c.System.Services.HighRestarts)
	}
	if !slices.Contains([]string{"high", "medium", "low", "suggestion"}, c.Notify.MinPriority) {
		return fmt.Errorf("notify.min_priority must be high, medium, low or suggestion, got %q", c.Notify.MinPriority)
	}
	if strings.TrimSpace(c.Schedule.Calendar) == "" || strings.ContainsAny(c.Schedule.Calendar, "\n\r") {
		return fmt.Errorf("schedule.calendar must be a systemd OnCalendar spec on one line, got %q", c.Schedule.Calendar)
	}
	sourceNames := map[string]bool{}
	for _, s := range c.Backups.Sources {
		if s.Name == "" || s.Command == "" || sourceNames[s.Name] {
			return fmt.Errorf("backups.sources entries need a unique name and a command, got %+v", s)
		}
		sourceNames[s.Name] = true
	}
	for _, e := range c.Containers.Engines {
		if e != "docker" && e != "podman" {
			return fmt.Errorf("containers.engines: unknown engine %q (want docker or podman)", e)
		}
	}
	if c.Containers.StoppedAfter < 0 {
		return fmt.Errorf("containers.stopped_after must be 0 (never) or more, got %s", c.Containers.StoppedAfter)
	}
	if c.Backups.MaxAge < 0 {
		return fmt.Errorf("backups.max_age must be 0 (never stale) or more, got %s", c.Backups.MaxAge)
	}
	if c.Todo.ClosedMaxAge < 0 {
		return fmt.Errorf("todo.closed_max_age must be 0 (keep all) or more, got %s", c.Todo.ClosedMaxAge)
	}
	if !slices.Contains([]string{CommitAsk, CommitNever}, c.AI.CommitFixes) {
		return fmt.Errorf("ai.commit_fixes must be %s or %s, got %q", CommitAsk, CommitNever, c.AI.CommitFixes)
	}
	if c.AI.ReviewDailyUSD < 0 {
		return fmt.Errorf("ai.review_daily_usd must be 0 (no cap) or more, got %g", c.AI.ReviewDailyUSD)
	}
	if c.AI.ReviewDailyCalls < 0 {
		return fmt.Errorf("ai.review_daily_calls must be 0 (no cap) or more, got %d", c.AI.ReviewDailyCalls)
	}
	if c.AI.UsageLimit < 0 || c.AI.UsageLimit > 100 {
		return fmt.Errorf("ai.usage_limit must be 0 (off) to 100, got %g", c.AI.UsageLimit)
	}
	if !slices.Contains([]string{"brief", "standard", "deep"}, c.AI.AnalysisLevel) {
		return fmt.Errorf("ai.analysis_level must be brief, standard or deep, got %q", c.AI.AnalysisLevel)
	}
	if c.AI.Timeout <= 0 {
		return fmt.Errorf("ai.timeout must be more than 0, got %s", c.AI.Timeout)
	}
	if c.AI.CacheMaxAge < 0 {
		return fmt.Errorf("ai.cache_max_age must be 0 (keep all) or more, got %s", c.AI.CacheMaxAge)
	}
	if c.Packages.Registry.UnmaintainedAfter < 0 {
		return fmt.Errorf("packages.registry.unmaintained_after must be 0 (off) or more, got %s", c.Packages.Registry.UnmaintainedAfter)
	}
	for _, e := range c.Packages.Update.Exclude {
		if strings.TrimSpace(e) == "" {
			return errors.New("packages.update.exclude: entries must name a package")
		}
	}
	for _, t := range c.Packages.Tags {
		if t == "" || strings.Join(strings.Fields(strings.ToLower(t)), "-") != t {
			return fmt.Errorf("packages.tags: %q must be lowercase words joined by dashes", t)
		}
	}
	switch c.Packages.SystemManagers {
	case SystemAsk, SystemAlways, SystemNever:
	default:
		return fmt.Errorf("packages.system_managers: %q is not %s, %s or %s", c.Packages.SystemManagers, SystemAsk, SystemAlways, SystemNever)
	}
	if c.Packages.Env != EnvLogin && c.Packages.Env != EnvProcess {
		return fmt.Errorf("packages.env: %q is not %s or %s", c.Packages.Env, EnvLogin, EnvProcess)
	}
	switch c.Environment.Shellcheck.Severity {
	case "error", "warning", "info", "style":
	default:
		return fmt.Errorf("environment.shellcheck.severity: %q is not error, warning, info or style", c.Environment.Shellcheck.Severity)
	}
	if c.TUI.Interface != InterfaceTUI && c.TUI.Interface != InterfaceFzf {
		return fmt.Errorf("tui.interface: %q is not %s or %s", c.TUI.Interface, InterfaceTUI, InterfaceFzf)
	}
	keys.Normalize(c.TUI.Keys)
	if err := keys.Validate(c.TUI.Keys); err != nil {
		return fmt.Errorf("tui.keys: %w", err)
	}
	if err := keys.ValidateFzf(c.TUI.FzfKeys); err != nil {
		return fmt.Errorf("tui.fzf_keys: %w", err)
	}
	for _, s := range c.Environment.Shells {
		if s != "zsh" && s != "bash" {
			return fmt.Errorf("environment.shells: unsupported shell %q (want zsh or bash)", s)
		}
	}
	return nil
}

// Path returns the default config file path.
func Path() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "audit.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "audit.yaml"), nil
}

// EnsureDefault writes Template to the default path when no file exists
// there. It reports the path and whether it created the file.
func EnsureDefault() (string, bool, error) {
	path, err := Path()
	if err != nil {
		return "", false, err
	}
	if _, err := os.Stat(path); err == nil {
		return path, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return path, false, err
	}
	if err := WriteTemplate(path); err != nil {
		return path, false, err
	}
	return path, true, nil
}

// WriteTemplate writes Template to path, creating its directory.
func WriteTemplate(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(Template), 0o600)
}

func defaultDataDir() string {
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "audit")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "audit")
}

// DBPath is the SQLite database location.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "audit.db") }

// ReportDir is where HTML reports are written.
func (c *Config) ReportDir() string { return filepath.Join(c.DataDir, "reports") }

// ExportDir is where the JSON snapshots are written.
func (c *Config) ExportDir() string {
	if c.Export.Dir != "" {
		return expandHome(c.Export.Dir)
	}
	return filepath.Join(c.DataDir, "export")
}

func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~"))
}

// Template is the commented file written on first run and by
// `audit config --init`. TestTemplateMatchesDefaults keeps it in step with
// defaults().
const Template = `# audit configuration. Every value shown is the default; edit or delete any
# key. Keys can also be set as AUDIT_<KEY> environment variables, with dots
# as underscores (AUDIT_STALE_WARN=12h).

# Where the results database and HTML reports live: an absolute path, ~/ and
# $VARS expanded. Empty means $XDG_DATA_HOME/audit (~/.local/share/audit).
data_dir: ""

# Saved runs kept per command and scope.
history: 20

# Disable colors (also off when NO_COLOR is set or output is not a terminal).
no_color: false

# GitHub login whose repositories are tagged "mine". Empty means ask
# gh (gh api user) once and remember the answer.
github_user: ""

# Saved results older than warn are shown with a yellow notice and, when a
# command runs without --report/--list/--summary/--json, trigger a rescan.
# Results older than old are flagged in red. commands overrides per command.
stale:
  warn: 24h
  old: 168h
  commands:
    files: {warn: 168h, old: 720h}

# Done and resolved tasks are deleted this long after they closed (0 keeps
# them all). Won't-do tasks are always kept: they stop the task coming back.
todo:
  closed_max_age: 2160h      # 90 days

# audit schedule install: a systemd user timer that runs audit -r -q on
# this calendar (systemd OnCalendar: daily, hourly, "Mon *-*-* 09:00"),
# rescanning the stale ones of these commands. packages is left out by
# default since it asks the registries; [] means every command. ai adds an
# AI review of each rescanned command, which costs money unless cached.
schedule:
  calendar: daily
  commands: [system, environment, repos, files, backups, containers, configs, scripts, history, ai]
  ai: false

# audit containers: dangling images, volumes no container uses and
# containers stopped longer than stopped_after, from each installed engine.
containers:
  engines: [docker, podman]
  stopped_after: 720h   # 30 days
  check_tags: false     # ask registries whether each image's tag moved on (HEAD requests; skopeo or docker buildx for private images)

# audit backups: when each backup last finished and whether paths are
# covered. Deja Dup is read from its settings when installed; other tools
# are sources whose command prints the last backup's finish time (RFC 3339
# or Unix seconds, empty for never), run through sh, e.g.
#   sources:
#     - name: restic
#       command: restic snapshots --latest 1 --json | jq -r '.[0].time // empty'
#       covers: ["~"]
backups:
  deja_dup: true
  sources: []
  paths: ["~"]          # each should be covered by some backup
  max_age: 168h         # older last backups are stale (an error past 4x)

# After an unattended audit -r (the schedule timer, or no terminal), send a
# desktop notification (notify-send) when tasks at or above min_priority
# are new or reopened. Needs a session bus; off by default.
notify:
  enabled: false
  min_priority: high

# Findings to hide. Each entry is a full key (command:check:subject), a
# command-qualified check (packages:pnpm.legacy_shim) or a bare check id.
ignore: []

# audit -r: rescans the stale commands (-a every command). packages scans
# first, since configs reads its results; the rest scan this many at once.
scan:
  concurrency: 3

display:
  # Detail lines shown per finding in a printed report; the dashboard's
  # expanded report (toggle_details) shows all of them.
  details: 5
  # Nerd Font icons for commands, sections, severities and priorities;
  # needs a patched font. false uses plain Unicode markers. -G/--nerd-fonts
  # turns them on for one run, --nerd-fonts=false off.
  nerd_fonts: false

# The dashboard (bare audit) and task editor (audit todo -i).
tui:
  # tui (Bubble Tea) or fzf (fzf lists with previews; needs fzf on PATH).
  # -F/--fzf picks fzf for one run, --fzf=false the TUI.
  interface: tui
  # Keys per action; an action takes any number of keys, and [] unbinds it.
  # Setting one action keeps the defaults of the rest. A key may serve two
  # actions only when they never share a screen (rescan and reask). ctrl+c
  # always quits. Key names: letters, enter, esc, backspace, tab, space,
  # up, down, left, right, pgup, pgdown, home, end, ctrl+x, alt+x.
  keys:
    quit: [q]
    back: [esc, backspace, h, left]
    help: ["?"]                    # every key of the current screen
    tasks: [t]                     # dashboard, report, task, explain
    up: [k, up]
    down: [j, down]
    page_up: [pgup, b, ctrl+b]     # report, tasks, task, explain, packages
    page_down: [pgdown, f, " ", ctrl+f]
    half_page_up: [ctrl+u, u]
    half_page_down: [ctrl+d]
    top: [home, g]
    bottom: [end, G]
    open: [enter, l, right]        # dashboard: report; tasks: details
    rescan: [r]                    # dashboard, report
    rescan_stale: [R]              # dashboard: every stale or never-run command, like audit -r
    action: [a]                    # dashboard, report: the command's action (packages update, history prune, files/configs clean, repos sync)
    toggle_details: [x]            # report: expand or collapse findings
    reask: [r]                     # explain: ask the AI again
    explain: [e]                   # tasks, task
    editor: [v]                    # tasks, task: open locations in $EDITOR
    fix: [F]                       # tasks, task: fix in an interactive AI session
    status_open: [o]               # tasks
    status_in_progress: [i]
    status_done: [d]
    status_wont_do: [w]
    note: [n]
    search: [/]
    toggle_closed: [a]
    cycle_command: [c]
    toggle_new: [N]                # tasks: only tasks the last scan of their command created
    packages: [p]                  # dashboard: the package inventory
    fixes: [L]                     # dashboard: the fixes log (audit history runs fixes)
    mark: [m]                      # packages: mark the package for update
    update: [U]                    # packages: run audit packages update for the marked ones
    toggle_outdated: [a]           # packages: all packages or only outdated ones
  # Keys of the fzf interface, in fzf's key names. Plain letters go to the
  # query, so actions use alt-; scrolling, searching (just type) and leaving
  # (esc) are fzf's own. Only these actions exist in fzf.
  fzf_keys:
    open: [enter]                  # command list: report in $PAGER; tasks: details
    rescan: [alt-r]                # command list
    action: [alt-x]                # command list: the command's action
    tasks: [alt-t]                 # command list: open the task list
    explain: [alt-e]               # this one and the rest: task list
    editor: [alt-v]
    fix: [alt-f]
    status_open: [alt-o]
    status_in_progress: [alt-i]
    status_done: [alt-d]
    status_wont_do: [alt-w]
    note: [alt-n]
    toggle_closed: [alt-a]
    cycle_command: [alt-c]

# Opt-in review of findings with --ai, through the claude CLI in print mode.
ai:
  # Which CLI answers: claude (claude -p, tools off) or codex (codex exec in
  # its read-only sandbox, from an empty directory). -I/--ai-provider
  # overrides it per run.
  provider: claude
  claude:
    command: claude
    model: claude-sonnet-5-5
  codex:
    command: codex
    model: ""                # empty: codex's configured default
  analysis_level: standard   # brief | standard | deep
  timeout: 5m
  # Detail lines per finding sent in the prompt.
  max_details: 10
  # audit ai reports CLAUDE.md/AGENTS.md files larger than this (they are
  # loaded into every session).
  instruction_limit_kb: 40
  # Cached AI answers older than this are deleted when audit starts; each
  # changed set of findings adds a new one. 0 keeps them all.
  cache_max_age: 2160h       # 90 days
  # After audit todo fix closes a task: ask to commit the files the session
  # changed in each git work tree (only files that were clean before), or
  # never.
  commit_fixes: ask
  # Commands whose every full scan gets an AI review; its points become
  # ai.review suggestions (lowest priority), dropped when a finding already
  # covers their subject. An unchanged result set is answered from the
  # cache for free; new calls stop for the day once review_daily_usd is
  # spent, or review_daily_calls calls reported no cost, as codex's do
  # (0: no cap). e.g. [system, configs]
  review_on_scan: []
  review_daily_usd: 1.0
  review_daily_calls: 20
  # Automatic reviews (those, and schedule.ai's) also stop once this percent
  # of the provider's session or week is used (0: never). The dashboard and
  # AI commands show the usage, read from ccstatusline's cache for claude and
  # codex's own session logs; unknown usage stops nothing.
  usage_limit: 90.0

system:
  # Extra journalctl flags for the journal source.
  journal: "-p 4 -b -n 500 --no-pager"
  # Log sources: boot, dmesg, journal, auth, kern, misc.
  logs: [boot, dmesg, journal]
  # Newest lines read per log source, and normalized patterns reported per source.
  log_max_lines: 5000
  log_patterns: 10
  # Program configurations to check.
  programs: [sshd, nginx, postgres, apache, docker, cron]
  procs:
    top: 10              # processes listed by CPU and by memory
    high_cpu: 80         # percent
    high_mem: 25         # percent
    high_threads: 1000
  services:
    user_units: true     # also scan the user systemd manager
    high_restarts: 5     # flag units restarted this often; 0 disables
    unit_file_perms: true
  storage:
    warn_pct: 90         # filesystem or inode use that is a warning
    error_pct: 97        # and an error
    smart: false         # smartctl -H per disk via sudo -n (needs cached sudo or NOPASSWD)
  keep_kernels: 3        # installed kernels beyond this are reported

packages:
  # Where PATH and the other variables come from: login (a fresh login shell,
  # the first of environment.shells, so a stale terminal session does not
  # cause false findings) or process (the environment audit was started in).
  env: login
  managers: [uv, pnpm, cargo, go, gem, gh, bins]
  # Whether package scans include apt, snap and flatpak: ask (before each scan
  # in a terminal; skipped otherwise, keeping their last results marked with
  # their age), always, or never (their results and tasks are dropped).
  # --system / --system=false overrides this for one run.
  system_managers: ask
  # Directories of loose executables: checked for broken interpreters, and
  # their regular files (not symlinks) are the bins manager's inventory.
  scan_dirs: [~/.local/bin]
  # audit packages registry looks packages up in their registries (PyPI,
  # npm, crates.io, the Go proxy, rubygems.org, GitHub) and caches the answer.
  # Every packages scan also looks up the entries older than max_age, unless
  # refresh_on_scan is false; the inventory views only read the cache.
  registry:
    max_age: 24h             # refetch versions older than this
    metadata_max_age: 168h   # refetch descriptions where that costs extra requests
    concurrency: 8
    timeout: 10s             # per package
    unmaintained_after: 26280h   # 3 years without a release; 0 disables
    refresh_on_scan: true    # packages scans look up entries older than max_age
  # audit packages update runs each manager's own update command per package.
  update:
    timeout: 15m             # per package; cargo builds from source
    # Packages never updated, as name or manager:name (e.g. cargo:ripgrep).
    exclude: []
  # Vocabulary that audit packages registry --ai-tags chooses from.
  tags: [cli, tui, gui, library, lsp, formatter, linter, compiler, build, testing, debugging,
         profiling, docs, git, github, http, network, database, cloud, container, kubernetes,
         security, crypto, shell, terminal, editor, files, search, text, json, yaml, markdown,
         monitoring, system, package-manager, version-manager, ai, media, image, audio, video,
         productivity]

environment:
  shells: [zsh, bash]
  startup_files: [~/.profile, ~/.bash_profile, ~/.bash_login, ~/.bashrc, ~/.bash_aliases,
                  ~/.zshenv, ~/.zprofile, ~/.zshrc, ~/.zlogin]
  startup_dirs: [~/.shell]
  # Regular expressions for intentional startup output (e.g. a timing banner).
  known_output: ['^\s*--\s+[0-9.]+s\s+::']
  startup_timeout: 15s
  slow_startup: 500ms
  shellcheck:
    severity: warning    # error | warning | info | style
    exclude: [SC2034]

# JSON snapshots of the saved results (summary, tasks, updates and each
# command's latest run) for other programs such as a dashboard; see EXPORT
# FILES in man audit. They are rewritten whenever a command saves something.
export:
  enabled: true
  dir: ""   # empty means <data_dir>/export

# Shell-history scans never save command text or send it to AI.
shell_history:
  files: [~/.zsh_history, ~/.bash_history, "$XDG_DATA_HOME/fish/fish_history"]
  histdb: ~/.histdb/zsh-history.db
  # Case-sensitive literal substrings. A plain string is known by its
  # position (pattern-1, ...); {name, match} keeps its findings, tasks and
  # ignore rules when the list is reordered. e.g.
  #   patterns: ["curl | sh", {name: aws-key, match: AKIA}]
  patterns: []
  max_lines: 10         # report entries with at least this many logical lines
  max_mb: 32            # skip larger history files, reporting an error
  # The format of a file whose name and content do not tell (zsh, bash or
  # fish); e.g. [{path: ~/.histfile, format: zsh}]. Others are detected.
  formats: []
  # prune, sync and restore keep a private backup beside each history.
  # They are removed only by audit history backups clean unless one of
  # these is set, which then applies after each of those commands.
  backup_max_age: 0s    # e.g. 720h
  backup_keep: 0        # newest backups kept per history

scripts:
  # Script directories (globs expanded), walked max_depth levels deep.
  roots: [~/bin, ~/.local/bin, "~/.config/*/scripts"]
  max_depth: 2
  exclude: [.git, node_modules, __pycache__, venv, .venv]
  max_kb: 512           # larger files are not treated as scripts
  stale_after: 17520h   # a script with no interpreter, unchanged this long, is reported as dead

configs:
  # Walked for json, jsonc, yaml, toml, ini and xml files to parse.
  roots: [~/.config]
  max_depth: 4
  # Directory names never descended into (plugin checkouts, dependencies).
  exclude: [.git, node_modules, plugins, plugged, pack, site-packages, __pycache__]
  max_kb: 1024          # larger files are not parsed

files:
  # Measured without crossing into other filesystems.
  roots: ["~"]
  exclude: []
  downloads: ~/Downloads
  large_mb: 1024        # files this big are listed
  dup_min_mb: 50        # files this big are compared for duplicates
  cache_min_mb: 200     # caches reported from this size
  build_min_mb: 50      # node_modules, target, .venv... reported from this size
  orphan_min_mb: 50     # data of uninstalled programs reported from this size
  downloads_min_mb: 100 # old downloads reported once they add up to this
  stale_after: 2160h    # a build dir unchanged this long counts as idle
  old_downloads: 4320h  # downloads older than this are reported
  hash_limit_gb: 10     # bytes read in full to confirm duplicates
  top: 20               # largest directories listed

repos:
  # Walked for git repositories, up to max_depth directories deep; a repo
  # reached from two roots counts once.
  roots: [~/ghq, "~"]
  max_depth: 4
  # Never descended into: paths, or **/NAME for any directory called NAME.
  exclude: [~/.zinit, ~/.cache, ~/.local/share, ~/.local/state, ~/.cargo, ~/.rustup,
            ~/go/pkg, ~/.npm, ~/snap, ~/.vscode, '**/node_modules', '**/vendor']
  # Directories of symlinks to repos; broken links are reported.
  link_dirs: [~/git]
  ghq_root: ""          # empty: git config ghq.root, else ~/ghq
  concurrency: 8        # repos inspected or fetched at once
  fetch_timeout: 2m     # per git fetch
  stale_fetch: 720h     # report repos not fetched for this long
  meta_max_age: 168h    # reuse cached GitHub data this long
`
