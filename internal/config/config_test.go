package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"time"

	"gopkg.in/yaml.v3"
)

func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
	return dir
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDefaults(t *testing.T) {
	dir := isolate(t)
	cfg, used, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if used != "" {
		t.Errorf("no file should be reported, got %q", used)
	}
	if cfg.System.Journal != DefaultJournalFlags || cfg.AI.Claude.Model != DefaultModel || cfg.AI.Provider != ProviderClaude || cfg.History != DefaultHistory {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	if cfg.DataDir != filepath.Join(dir, "data", "audit") || !strings.HasSuffix(cfg.DBPath(), "audit/audit.db") {
		t.Errorf("data dir: %q", cfg.DataDir)
	}
	if got := cfg.Stale.For("packages"); got.Warn != 24*time.Hour || got.Old != 168*time.Hour {
		t.Errorf("default thresholds: %+v", got)
	}
	if got := cfg.Stale.For("files"); got.Warn != 168*time.Hour || got.Old != 720*time.Hour {
		t.Errorf("files thresholds: %+v", got)
	}
	if !cfg.Export.Enabled || cfg.ExportDir() != filepath.Join(dir, "data", "audit", "export") {
		t.Errorf("export: %+v %q", cfg.Export, cfg.ExportDir())
	}
	home, _ := os.UserHomeDir()
	cfg.Export.Dir = "~/dash/audit"
	if got := cfg.ExportDir(); got != filepath.Join(home, "dash", "audit") {
		t.Errorf("export dir with ~: %q", got)
	}
	if len(cfg.Packages.Managers) != 7 || cfg.Environment.StartupTimeout != 15*time.Second {
		t.Errorf("command defaults: %+v %+v", cfg.Packages, cfg.Environment)
	}
}

func TestLoadFile(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, "config", "audit.yaml")
	write(t, path, `
history: 5
stale:
  warn: 2h
  old: 10h
  commands:
    repos: {old: 48h}
ignore: [path.missing]
ai: {provider: codex, codex: {model: gpt-test}, claude: {model: claude-haiku-5-5}}
packages: {managers: [cargo]}
`)
	cfg, used, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if used != path || cfg.History != 5 || cfg.AI.Claude.Model != "claude-haiku-5-5" || cfg.Ignore[0] != "path.missing" {
		t.Errorf("file not applied: %+v", cfg)
	}
	if name, pc := cfg.AI.For(""); name != ProviderCodex || pc.Model != "gpt-test" || pc.Command != "codex" {
		t.Errorf("ai.provider codex: %s %+v", name, pc)
	}
	if name, pc := cfg.AI.For(ProviderClaude); name != ProviderClaude || pc.Model != "claude-haiku-5-5" {
		t.Errorf("explicit provider: %s %+v", name, pc)
	}
	if got := cfg.Stale.For("repos"); got.Warn != 2*time.Hour || got.Old != 48*time.Hour {
		t.Errorf("partial override: %+v", got)
	}
	if len(cfg.Packages.Managers) != 1 || cfg.System.Journal != DefaultJournalFlags {
		t.Errorf("merge with defaults: %+v", cfg)
	}
}

func TestLoadEnvOverride(t *testing.T) {
	isolate(t)
	t.Setenv("AUDIT_AI_CLAUDE_MODEL", "from-env")
	cfg, _, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AI.Claude.Model != "from-env" {
		t.Errorf("env override: %q", cfg.AI.Claude.Model)
	}
}

func TestLoadDataDirExpanded(t *testing.T) {
	dir := isolate(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("AUDITTEST_ROOT", dir)
	path := filepath.Join(dir, "c.yaml")
	for body, want := range map[string]string{
		"data_dir: ~/audit-data":               filepath.Join(home, "audit-data"),
		"data_dir: $AUDITTEST_ROOT/db":         filepath.Join(dir, "db"),
		"data_dir: ${AUDITTEST_ROOT}/db":       filepath.Join(dir, "db"),
		"data_dir: " + filepath.Join(dir, "x"): filepath.Join(dir, "x"),
	} {
		write(t, path, body)
		cfg, _, err := Load(path)
		if err != nil || cfg.DataDir != want {
			t.Errorf("%q: %q %v, want %q", body, cfg.DataDir, err, want)
		}
	}
}

func TestLoadUnknownKeys(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, "c.yaml")
	write(t, path, "histroy: 5\npackages:\n  registery: {max_age: 1h}\n  registry: {max_age: 2h}\ntui:\n  keys: {quit: [q]}\n") //nolint:misspell // deliberate typos under test
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"histroy", "packages.registery"}; !reflect.DeepEqual(cfg.Unknown, want) {
		t.Errorf("unknown = %v, want %v", cfg.Unknown, want)
	}
	if cfg.Packages.Registry.MaxAge != 2*time.Hour {
		t.Error("known keys still apply")
	}
	write(t, path, "ai: {model: x}\n")
	if cfg, _, _ := Load(path); !reflect.DeepEqual(cfg.UnknownDescribed(), []string{"ai.model (now ai.claude.model)"}) {
		t.Errorf("a renamed key names its new place: %v", cfg.UnknownDescribed())
	}
	write(t, path, "history: 5\n")
	if cfg, _, _ := Load(path); len(cfg.Unknown) != 0 {
		t.Errorf("a clean file has no unknown keys: %v", cfg.Unknown)
	}
	write(t, path, Template)
	if cfg, _, err := Load(path); err != nil || len(cfg.Unknown) != 0 {
		t.Errorf("the shipped template has unknown keys: %v %v", cfg.Unknown, err)
	}
	if cfg, _, err := Load(""); err != nil || len(cfg.Unknown) != 0 {
		t.Errorf("the defaults alone: %v %v", cfg.Unknown, err)
	}
}

func TestLoadHistoryFormats(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, "c.yaml")
	write(t, path, "shell_history:\n  formats:\n    - {path: ~/.histfile, format: zsh}\n    - {path: /Logs/Bash.History, format: bash}\n")
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []HistoryFormat{{Path: "~/.histfile", Format: "zsh"}, {Path: "/Logs/Bash.History", Format: "bash"}}
	if !reflect.DeepEqual(cfg.ShellHistory.Formats, want) || len(cfg.Unknown) != 0 {
		t.Errorf("formats keep dotted, mixed-case paths intact: %+v unknown %v", cfg.ShellHistory.Formats, cfg.Unknown)
	}
}

func TestLoadErrors(t *testing.T) {
	dir := isolate(t)
	if _, _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("explicit missing file must error")
	}
	bad := filepath.Join(dir, "bad.yaml")
	write(t, bad, "history: [")
	if _, _, err := Load(bad); err == nil {
		t.Error("invalid YAML must error")
	}
	for _, body := range []string{
		"history: 0", "stale: {warn: 5h, old: 1h}", "environment: {shells: [fish]}", "ai: {provider: gemini}",
		"display: {details: 0}", "ai: {max_details: -1}", "ai: {cache_max_age: -1h}", "ai: {usage_limit: -1}", "ai: {usage_limit: 101}", "system: {log_max_lines: 0}",
		"shell_history: {max_lines: 0}", "shell_history: {formats: [{path: x, format: tcsh}]}", "shell_history: {formats: [{format: zsh}]}", "shell_history: {max_mb: 0}", "shell_history: {max_mb: 1025}", `shell_history: {patterns: [""]}`,
		"system: {procs: {high_cpu: 0}}", "system: {services: {high_restarts: -1}}",
		"environment: {shellcheck: {severity: loud}}", "packages: {env: shell}",
		"packages: {registry: {max_age: 0s}}", "packages: {registry: {metadata_max_age: -1h}}",
		"packages: {registry: {concurrency: 0}}", "packages: {registry: {timeout: 0s}}",
		"packages: {registry: {unmaintained_after: -1h}}", "packages: {tags: [Has Space]}", "packages: {tags: [UPPER]}",
		"packages: {update: {timeout: 0s}}", `packages: {update: {exclude: [""]}}`,
		"tui: {keys: {qiut: [x]}}", "tui: {keys: {rescan: [ctrl+c]}}", "tui: {keys: {quit: [d]}}",
		"data_dir: relative/audit",
		"tui: {interface: dmenu}", "tui: {fzf_keys: {status_done: [d]}}", "tui: {fzf_keys: {up: [alt-k]}}",
	} {
		write(t, bad, body)
		if _, _, err := Load(bad); err == nil {
			t.Errorf("invalid config %q must error", body)
		}
	}
}

func TestLoadKeys(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, "k.yaml")
	write(t, path, "tui: {keys: {quit: [Q, z], status_done: [D], editor: []}}")
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k := cfg.TUI.Keys
	if !reflect.DeepEqual(k["quit"], []string{"Q", "z"}) || !reflect.DeepEqual(k["status_done"], []string{"D"}) {
		t.Errorf("overrides keep their case and replace the default list: %v %v", k["quit"], k["status_done"])
	}
	if len(k["editor"]) != 0 {
		t.Errorf("[] unbinds: %v", k["editor"])
	}
	if !reflect.DeepEqual(k["bottom"], []string{"end", "G"}) || !reflect.DeepEqual(k["page_down"], []string{"pgdown", "f", " ", "ctrl+f"}) {
		t.Errorf("other actions keep their defaults: %v %v", k["bottom"], k["page_down"])
	}
}

// The template documents every default, so loading it must give exactly the
// config that no file gives.
func TestTemplateMatchesDefaults(t *testing.T) {
	dir := isolate(t)
	want, _, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "t.yaml")
	write(t, path, Template)
	got, _, err := Load(path)
	if err != nil {
		t.Fatalf("template does not load: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("template disagrees with defaults:\n got %+v\nwant %+v", got, want)
	}
	if got.Packages.Registry.MaxAge != 24*time.Hour || got.Packages.Registry.Concurrency != 8 || len(got.Packages.Tags) != len(DefaultTags) {
		t.Errorf("registry defaults: %+v tags=%d", got.Packages.Registry, len(got.Packages.Tags))
	}
	write(t, path, "packages: {registry: {unmaintained_after: 0s}, tags: [my-tag]}")
	if c, _, err := Load(path); err != nil || c.Packages.Registry.UnmaintainedAfter != 0 || c.Packages.Tags[0] != "my-tag" {
		t.Errorf("unmaintained_after 0 disables the check and custom tags load: %v %+v", err, c)
	}
	if got.System.Procs.HighCPU != 80 || got.Environment.Shellcheck.Exclude[0] != "SC2034" || got.Display.Details != 5 {
		t.Errorf("new keys: %+v %+v", got.System.Procs, got.Environment.Shellcheck)
	}
}

func TestEnsureDefault(t *testing.T) {
	dir := isolate(t)
	want := filepath.Join(dir, "config", "audit.yaml")
	path, created, err := EnsureDefault()
	if err != nil || path != want || !created {
		t.Fatalf("first call: %q %v %v", path, created, err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != Template {
		t.Fatalf("written file is not the template: %v", err)
	}
	write(t, path, "history: 3\n")
	if _, created, err := EnsureDefault(); err != nil || created {
		t.Fatalf("existing file must be left alone: %v %v", created, err)
	}
	if cfg, used, err := Load(""); err != nil || used != want || cfg.History != 3 {
		t.Errorf("load after ensure: %q %v", used, err)
	}
}

func TestEnsureDefaultUnwritable(t *testing.T) {
	dir := isolate(t)
	ro := filepath.Join(dir, "config")
	if err := os.MkdirAll(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if _, _, err := EnsureDefault(); err == nil {
		t.Error("unwritable config dir must error")
	}
}

func TestValidateSystemManagers(t *testing.T) {
	cfg, _, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Packages.SystemManagers != SystemAsk {
		t.Errorf("default = %q", cfg.Packages.SystemManagers)
	}
	cfg.Packages.SystemManagers = "sometimes"
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "packages.system_managers") {
		t.Errorf("err = %v", err)
	}
}

func TestHistoryPatterns(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("shell_history:\n  patterns: [\"curl | sh\", {name: aws-key, match: AKIA}]\n")
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []HistoryPattern{{Match: "curl | sh"}, {Name: "aws-key", Match: "AKIA"}}
	if !reflect.DeepEqual(cfg.ShellHistory.Patterns, want) || len(cfg.Unknown) != 0 {
		t.Fatalf("mixed list: %+v unknown %v", cfg.ShellHistory.Patterns, cfg.Unknown)
	}
	b, err := yaml.Marshal(cfg.ShellHistory)
	if err != nil || !strings.Contains(string(b), "- curl | sh\n") || !strings.Contains(string(b), "name: aws-key") {
		t.Errorf("an unnamed pattern prints as a plain string:\n%s %v", b, err)
	}
	for body, msg := range map[string]string{
		"shell_history: {patterns: [\"\"]}":                                     "item 1 has nothing to match",
		"shell_history: {patterns: [{name: a}]}":                                "item 1 has nothing to match",
		"shell_history: {patterns: [{name: 'a:b', match: x}]}":                  `name "a:b" must be`,
		"shell_history: {patterns: [{name: pattern-2, match: x}]}":              "not start with pattern-",
		"shell_history: {patterns: [{name: a, match: x}, {name: a, match: y}]}": `name "a" is used twice`,
	} {
		write(body + "\n")
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want %q", body, err, msg)
		}
	}
}

func TestHistoryPatternsFromEnv(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, "c.yaml")
	write(t, path, "no_color: true\n")
	t.Setenv("AUDIT_SHELL_HISTORY_PATTERNS", "curl | sh,AKIA")
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []HistoryPattern{{Match: "curl | sh"}, {Match: "AKIA"}}; !reflect.DeepEqual(cfg.ShellHistory.Patterns, want) {
		t.Errorf("env patterns: %+v", cfg.ShellHistory.Patterns)
	}
}

func TestValidateAI(t *testing.T) {
	for _, edit := range []func(*Config){
		func(c *Config) { c.AI.AnalysisLevel = "depe" },
		func(c *Config) { c.AI.Timeout = 0 },
	} {
		cfg, _, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		edit(cfg)
		if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "ai.") {
			t.Errorf("err = %v", err)
		}
	}
	cfg, _, _ := Load("")
	cfg.TUI.Keys["page_down"] = []string{"space"}
	if err := cfg.validate(); err != nil || cfg.TUI.Keys["page_down"][0] != " " {
		t.Errorf("space is the space bar: %v %q", err, cfg.TUI.Keys["page_down"])
	}
}
