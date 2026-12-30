package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/njhoffman/audit/internal/ai"
	"github.com/njhoffman/audit/internal/backups"
	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/configs"
	"github.com/njhoffman/audit/internal/containers"
	"github.com/njhoffman/audit/internal/environment"
	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/files"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/progress"
	"github.com/njhoffman/audit/internal/registry"
	"github.com/njhoffman/audit/internal/repos"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/scan/procs"
	"github.com/njhoffman/audit/internal/scan/services"
	"github.com/njhoffman/audit/internal/scan/storage"
	"github.com/njhoffman/audit/internal/scripts"
	"github.com/njhoffman/audit/internal/system"
)

// Commands lists the audit commands in dashboard order.
var Commands = []string{system.Command, environment.Command, packages.Command, repos.Command, files.Command, backups.Command, containers.Command, configs.Command, scripts.Command, "history", ai.Command}

// Action is a command's built-in fix: an audit subcommand that previews
// what it will change, asks first and reports failures (and backups).
type Action struct {
	// Label names it in key hints: update, prune, clean, sync.
	Label string
	// Args follow audit.
	Args []string
	// Rescans says the action rescans its command itself afterwards.
	Rescans bool
}

// Actions are the commands with a built-in action.
var Actions = map[string]Action{
	packages.Command:   {Label: "update", Args: []string{"packages", "update"}, Rescans: true},
	"history":          {Label: "prune", Args: []string{"history", "prune"}, Rescans: true},
	repos.Command:      {Label: "sync", Args: []string{"repos", "sync"}, Rescans: true},
	files.Command:      {Label: "clean", Args: []string{"files", "clean"}},
	configs.Command:    {Label: "clean", Args: []string{"configs", "clean"}},
	containers.Command: {Label: "clean", Args: []string{"containers", "clean"}},
}

// ScopeFlags names the flag that selects each command's scope.
var ScopeFlags = map[string]string{system.Command: "--only", packages.Command: "--manager"}

// RescanHint is the command line that refreshes saved results of command.
func RescanHint(command, scope string) string {
	hint := "audit " + command + " --rescan"
	if f, ok := ScopeFlags[command]; ok && scope != "" {
		hint += " " + f + " " + scope
	}
	return hint
}

// prefixOwner owns every check under one of its prefixes.
type prefixOwner []string

func (p prefixOwner) Owns(check string) bool {
	for _, pre := range p {
		if strings.HasPrefix(check, pre) {
			return true
		}
	}
	return false
}

// SystemScanner adapts system.Scanner.
type SystemScanner struct {
	*system.Scanner
	// Env finds the programs' executables and runs dpkg-query.
	Env *exec.Env
	// Packages, when set, matches each analyzed program to its package from
	// the saved packages run; nil leaves the program checks unmatched.
	Packages ProgramPackageStore
	// Dpkg names the apt package of a path; nil asks dpkg-query (tests).
	Dpkg func(path string) string
	// Now is the scan's clock; zero means time.Now.
	Now time.Time
}

// NewSystem builds the system scanner; only restricts it to some parts.
// env runs the command-based parts.
func NewSystem(cfg *config.Config, env *exec.Env, only []string) (*SystemScanner, error) {
	sc := cfg.System
	s, err := system.NewScanner(system.Options{
		Env: env, KeepKernels: sc.KeepKernels,
		Storage: storage.Options{WarnPct: sc.Storage.WarnPct, ErrorPct: sc.Storage.ErrorPct, SMART: sc.Storage.SMART},
		Only:    only, LogSources: sc.Logs, JournalArgs: sc.Journal, Programs: sc.Programs,
		LogMaxLines: sc.LogMaxLines, LogPatterns: sc.LogPatterns,
		Procs: procs.Options{
			TopN: sc.Procs.Top, HighCPUPct: sc.Procs.HighCPU,
			HighMemPct: float32(sc.Procs.HighMem), HighThreadCount: int32(min(sc.Procs.HighThreads, math.MaxInt32)), // #nosec G115 -- clamped
		},
		Services: services.Options{
			SkipUserScope: !sc.Services.UserUnits,
			Findings: services.FindingOptions{
				CheckUnitFilePerms: sc.Services.UnitFilePerms, HighRestartCount: sc.Services.HighRestarts,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	return &SystemScanner{Scanner: s, Env: env}, nil
}

// Command implements Scanner.
func (*SystemScanner) Command() string { return system.Command }

// Owns implements Owner: a scoped run owns the checks of its parts.
func (s *SystemScanner) Owns(check string) bool {
	pre := make(prefixOwner, len(s.Parts))
	for i, p := range s.Parts {
		pre[i] = p.Kind + "."
	}
	return pre.Owns(check)
}

// Scan implements Scanner.
func (s *SystemScanner) Scan(ctx context.Context, rep progress.Reporter) (*Outcome, error) {
	s.Progress = rep
	res, err := s.Scanner.Scan(ctx)
	if err != nil {
		return nil, err
	}
	now := s.Now
	if now.IsZero() {
		now = time.Now()
	}
	if pps := s.programPackages(ctx, res, now); pps != nil {
		res.Data.Parts["programs"]["packages"] = pps
	}
	var gaps []Gap
	for _, f := range res.Failed {
		gaps = append(gaps, Gap{Check: f})
	}
	return &Outcome{Findings: res.Findings, Stats: res.Stats, Errors: res.Errors, Data: res.RawData(), Gaps: gaps}, nil
}

// EnvironmentScanner adapts environment.Scanner.
type EnvironmentScanner struct {
	*environment.Scanner
}

// NewEnvironment builds the environment scanner over the process environment.
func NewEnvironment(cfg *config.Config, env *exec.Env) (*EnvironmentScanner, error) {
	ec := cfg.Environment
	s, err := environment.NewScanner(env, ec.Shells, ec.StartupFiles, ec.StartupDirs, ec.KnownOutput,
		ec.StartupTimeout, ec.SlowStartup)
	if err != nil {
		return nil, err
	}
	s.ShellcheckSeverity, s.ShellcheckExclude = ec.Shellcheck.Severity, ec.Shellcheck.Exclude
	// audit scripts owns every file on its roots, sourced at startup or
	// not, so no file is linted by both commands.
	owned := sync.OnceValue(func() map[string]bool {
		m := map[string]bool{}
		for _, p := range scripts.Discover(NewScripts(cfg, env).Options.Options) {
			m[p] = true
		}
		return m
	})
	s.LintedElsewhere = func(path string) bool { return owned()[path] }
	return &EnvironmentScanner{s}, nil
}

// Command implements Scanner.
func (*EnvironmentScanner) Command() string { return environment.Command }

// Scope implements Scanner; environment runs are never partial.
func (*EnvironmentScanner) Scope() string { return "" }

// Scan implements Scanner.
func (s *EnvironmentScanner) Scan(ctx context.Context, rep progress.Reporter) (*Outcome, error) {
	s.Progress = rep
	res := s.Scanner.Scan(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rep.Phase("checking environment", 0)
	fs := environment.Analyze(res.State)
	rep.Done()
	var gaps []Gap
	var errs []string
	if sc := res.State.Shellcheck; sc != nil && sc.Err != "" {
		errs, gaps = append(errs, sc.Err), append(gaps, Gap{Check: "shell.shellcheck"})
	}
	if !res.Captured {
		errs, gaps = append(errs, "no login shell could be captured"), append(gaps, Gap{})
	}
	return &Outcome{Findings: fs, Stats: res.Stats, Data: res.RawData(), Errors: errs, Gaps: gaps}, nil
}

// PackagesScanner inventories package managers and runs the package checks.
type PackagesScanner struct {
	Env      *exec.Env
	Managers []packages.Manager
	ScanDirs []string
	// LoginShell, when set, is started as a fresh login shell and the scan
	// runs over its environment instead of Env's, so a terminal opened before
	// a PATH change does not report stale problems.
	LoginShell string
	Capturer   ShellCapturer
	// Meta is the registry cache. When set, the registry checks run over it;
	// nil skips them.
	Meta MetaStore
	// Refresh, when set, updates the cache from the registries before the
	// checks run.
	Refresh *RegistryRefresh
	// Updates, when set, supplies the last update run for the report and
	// failed update attempts for the outdated findings.
	Updates UpdateStore
	// Runtimes, when set, supplies the runtime cache and remembers the node
	// major of the pnpm globals; nil leaves runtime statuses out.
	Runtimes RuntimeStore
	// RuntimeRefresh, when set, looks the runtimes up before the checks run.
	RuntimeRefresh    *RuntimeRefresh
	UnmaintainedAfter time.Duration
	// Now is the scan's clock; zero means time.Now.
	Now time.Time
	// AptStamp overrides apt's last-update stamp file (tests).
	AptStamp string
	// SkipSystem names the system managers this run leaves out but still
	// reports; Carried supplies their last results. Without an earlier result
	// they are listed in Data.Skipped.
	SkipSystem []string
	Carried    InventoryStore
	// ScanEnv is the environment the last Scan ran in, so follow-up commands
	// (audit packages update) run against the same PATH.
	ScanEnv *exec.Env
	scope   string
}

// InventoryStore supplies saved inventories (implemented by *store.Store).
type InventoryStore interface {
	LatestInventories(ctx context.Context, managers []string) ([]packages.Inventory, error)
}

// UpdateStore holds package update runs (implemented by *store.Store).
type UpdateStore interface {
	LastUpdate(ctx context.Context) (*packages.Update, error)
	UpdateFailures(ctx context.Context) (map[string]packages.UpdateFailure, error)
}

// RuntimeStore holds the runtime cache and settings (implemented by
// *store.Store).
type RuntimeStore interface {
	RuntimeMeta(ctx context.Context) (map[string]packages.RuntimeMeta, error)
	SaveRuntimeMeta(ctx context.Context, ms []packages.RuntimeMeta) error
	Setting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// NodeMajorSetting stores the node major the pnpm globals were last
// installed under.
const NodeMajorSetting = "packages.node_major"

// RuntimeRefresh says which runtimes a scan looks up.
type RuntimeRefresh struct {
	// Names limits the lookup; empty means every runtime.
	Names  []string
	MaxAge time.Duration
	Force  bool
	// Looker answers the lookups; nil uses a registry.Client over the scan's
	// environment.
	Looker    registry.RuntimeLooker
	UserAgent string
	Timeout   time.Duration
}

// MetaStore holds cached registry data (implemented by *store.Store).
type MetaStore interface {
	PackageMeta(ctx context.Context) (map[string]packages.Meta, error)
	SavePackageMeta(ctx context.Context, ms []packages.Meta) error
}

// RegistryRefresh says what a scan refreshes from the registries.
type RegistryRefresh struct {
	Options   registry.Options
	UserAgent string
	// Only limits the refresh to these packages, which are looked up whatever
	// the age of their cache entry. Empty means every package.
	Only []packages.Ref
	// Looker answers the lookups; nil uses a registry.Client over the scan's
	// environment, so GOPROXY and gh come from the login shell.
	Looker registry.Looker
	// Updated receives the entries the refresh wrote, for follow-up work
	// such as tagging.
	Updated func([]packages.Meta)
}

// ShellCapturer starts a shell and reports the environment it ends up with.
type ShellCapturer interface {
	Capture(ctx context.Context, shell, mode string) environment.Capture
}

// CheckLoginEnv is the finding raised when the login shell cannot be used.
const CheckLoginEnv = "packages.login_env"

// NewPackages builds the packages scanner. only restricts it to some of the
// configured managers; includeSystem adds apt, snap and flatpak to a scan of
// all of them. A run covering the user managers without the system ones is
// still a full run: it keeps their last results unless
// packages.system_managers is never.
func NewPackages(cfg *config.Config, env *exec.Env, only []string, includeSystem bool) (*PackagesScanner, error) {
	configured := cfg.Packages.Managers
	if len(configured) == 0 {
		configured = packages.Names()
	}
	user := slices.DeleteFunc(slices.Clone(configured), packages.IsSystem)
	all := append(slices.Clone(user), packages.SystemNames()...)
	names, scope, skip := user, "", packages.SystemNames()
	if includeSystem {
		names, skip = all, nil
	}
	if len(only) > 0 {
		switch {
		case sameSet(only, all):
			names, skip = only, nil
		case sameSet(only, user):
			names, skip = user, packages.SystemNames()
		default:
			names, scope, skip = only, strings.Join(only, ","), nil
		}
	}
	if cfg.Packages.SystemManagers == config.SystemNever {
		skip = nil
	}
	var ms []packages.Manager
	if len(names) > 0 {
		var err error
		if ms, err = packages.Resolve(names); err != nil {
			return nil, err
		}
	}
	dirs := make([]string, len(cfg.Packages.ScanDirs))
	for i, d := range cfg.Packages.ScanDirs {
		dirs[i] = env.Expand(d)
	}
	for i, m := range ms {
		if b, ok := m.(packages.Bins); ok {
			b.Dirs = dirs
			ms[i] = b
		}
	}
	s := &PackagesScanner{Env: env, Managers: ms, ScanDirs: dirs, scope: scope, SkipSystem: skip, UnmaintainedAfter: cfg.Packages.Registry.UnmaintainedAfter}
	if cfg.Packages.Env == config.EnvLogin && len(cfg.Environment.Shells) > 0 {
		s.LoginShell = cfg.Environment.Shells[0]
		s.Capturer = &environment.OSCapturer{Env: env, Timeout: cfg.Environment.StartupTimeout}
	}
	return s, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// Command implements Scanner.
func (*PackagesScanner) Command() string { return packages.Command }

// Scope implements Scanner.
func (s *PackagesScanner) Scope() string { return s.scope }

// Scan implements Scanner.
func (s *PackagesScanner) Scan(ctx context.Context, rep progress.Reporter) (*Outcome, error) {
	defer rep.Done()
	env, source, envFinding := s.Env, "process", (*finding.Finding)(nil)
	if s.LoginShell != "" {
		rep.Phase("starting a login "+s.LoginShell, 0)
		le, err := loginEnv(ctx, s.Env, s.Capturer, s.LoginShell)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err != nil {
			source = "process (login " + s.LoginShell + " failed)"
			envFinding = &finding.Finding{
				Command: packages.Command, Check: CheckLoginEnv, Kind: finding.Issue, Severity: finding.Warning,
				Subject: s.LoginShell,
				Message: fmt.Sprintf("could not read the environment of a login %s (%v); checked against audit's own environment instead", s.LoginShell, err),
				Hint:    "Run `audit environment -r` to see why the shell fails to start, or set packages.env: process.",
			}
		} else {
			env, source = le, "login "+s.LoginShell
		}
	}
	s.ScanEnv = env
	rep.Phase("collecting packages", len(s.Managers))
	invs := packages.CollectAll(ctx, env, s.Managers, func(inv packages.Inventory) { rep.Step(inv.Manager) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invs, skipped, err := s.withCarried(ctx, invs)
	if err != nil {
		return nil, err
	}
	now := s.Now
	if now.IsZero() {
		now = time.Now()
	}
	var metas map[string]packages.Meta
	var errs []string
	var regStats []run.Stat
	if s.Meta != nil {
		var err error
		if metas, err = s.Meta.PackageMeta(ctx); err != nil {
			return nil, fmt.Errorf("load registry cache: %w", err)
		}
		if s.Refresh != nil {
			st, rerrs, err := s.refresh(ctx, rep, env, invs, metas, now)
			if err != nil {
				return nil, err
			}
			errs = append(errs, rerrs...)
			regStats = append(regStats, run.Stat{Group: "registry", Name: "looked up",
				Value: fmt.Sprint(st.Checked), Note: fmt.Sprintf("%d failed, %d already fresh", st.Failed, st.Fresh)})
		}
		regStats = append(regStats, registryAge(invs, metas, now))
	}
	var failures map[string]packages.UpdateFailure
	if s.Updates != nil {
		last, err := s.Updates.LastUpdate(ctx)
		if err != nil {
			return nil, fmt.Errorf("load last update: %w", err)
		}
		if last != nil {
			regStats = append(regStats, run.Stat{Group: "update", Name: "last",
				Value: last.FinishedAt.Local().Format("2006-01-02 15:04"), Note: last.Summary()})
		}
		if failures, err = s.Updates.UpdateFailures(ctx); err != nil {
			return nil, fmt.Errorf("load update failures: %w", err)
		}
	}
	var runtimes []packages.RuntimeStatus
	nodeMajor := ""
	if s.Runtimes != nil {
		var rerrs []string
		var err error
		if runtimes, nodeMajor, rerrs, err = s.runtimeStatuses(ctx, rep, env, invs, now); err != nil {
			return nil, err
		}
		errs = append(errs, rerrs...)
	}
	rep.Phase("checking packages", 0)
	state := &packages.State{Ctx: ctx, Env: env, Inventories: invs, ScanDirs: s.ScanDirs,
		Meta: packages.LocalMeta(invs, metas, now), AptStamp: s.AptStamp, UnmaintainedAfter: s.UnmaintainedAfter, Now: now, UpdateFailures: failures,
		Runtimes: runtimes, NodeMajor: nodeMajor}
	fs := packages.Analyze(state)
	if envFinding != nil {
		fs = append(fs, *envFinding)
		finding.Sort(fs)
	}
	data, err := json.Marshal(packages.Data{Inventories: invs, Runtimes: runtimes, NodeMajor: nodeMajor, Skipped: skipped})
	if err != nil {
		return nil, err
	}
	stats := append([]run.Stat{{Name: "environment", Value: source}}, packageStats(invs, skipped, state.Meta)...)
	stats = append(stats, updateStats(invs, state.Meta)...)
	stats = append(stats, regStats...)
	var gaps []Gap
	for _, inv := range invs {
		if inv.Error != "" {
			gaps = append(gaps, Gap{Subject: inv.Manager})
		}
	}
	return &Outcome{Findings: fs, Stats: stats, Data: data, Errors: errs, Gaps: gaps}, nil
}

// withCarried adds the last results of the skipped system managers to invs,
// so their findings and tasks stay. It also returns the managers with none.
func (s *PackagesScanner) withCarried(ctx context.Context, invs []packages.Inventory) ([]packages.Inventory, []string, error) {
	if len(s.SkipSystem) == 0 {
		return invs, nil, nil
	}
	var carried []packages.Inventory
	if s.Carried != nil {
		var err error
		if carried, err = s.Carried.LatestInventories(ctx, s.SkipSystem); err != nil {
			return nil, nil, fmt.Errorf("load saved system packages: %w", err)
		}
	}
	var skipped []string
	for _, m := range s.SkipSystem {
		if !slices.ContainsFunc(carried, func(inv packages.Inventory) bool { return inv.Manager == m }) {
			skipped = append(skipped, m)
		}
	}
	return append(invs, carried...), skipped, nil
}

// refresh looks the inventory up in the registries, saves what changed and
// merges it into metas.
func (s *PackagesScanner) refresh(ctx context.Context, rep progress.Reporter, env *exec.Env, invs []packages.Inventory,
	metas map[string]packages.Meta, now time.Time) (registry.Stats, []string, error) {
	r := s.Refresh
	opts := r.Options
	opts.Now = now
	var pkgs []packages.Package
	var errs []string
	if len(r.Only) == 0 {
		for _, inv := range invs {
			pkgs = append(pkgs, inv.Packages...)
		}
	} else {
		opts.Force = true
		for _, ref := range r.Only {
			found := ref.Find(invs)
			if len(found) == 0 {
				errs = append(errs, fmt.Sprintf("no installed package matches %q", ref))
			}
			for _, p := range found {
				if p.Registry() == "" {
					errs = append(errs, fmt.Sprintf("%s was installed from %s, not a registry", p.Key(), p.Source))
				}
			}
			pkgs = append(pkgs, found...)
		}
	}
	n := 0
	seen := map[string]bool{}
	for _, p := range pkgs {
		if p.Registry() != "" && !seen[p.Key()] {
			seen[p.Key()] = true
			n++
		}
	}
	looker := r.Looker
	if looker == nil {
		looker = registry.NewClient(env, r.UserAgent, opts.Timeout)
	}
	rep.Phase("checking registries", n)
	opts.OnDone = func(p packages.Package, _ error) { rep.Step(p.Name) }
	updated, st := registry.Refresh(ctx, looker, pkgs, metas, opts)
	if err := ctx.Err(); err != nil {
		return st, nil, err
	}
	if err := s.Meta.SavePackageMeta(ctx, updated); err != nil {
		return st, nil, fmt.Errorf("save registry cache: %w", err)
	}
	for _, m := range updated {
		metas[m.Key()] = m
	}
	if r.Updated != nil {
		r.Updated(updated)
	}
	return st, errs, nil
}

// runtimeStatuses refreshes the runtime cache when asked, remembers the node
// major the first time node is seen, and describes the runtimes.
func (s *PackagesScanner) runtimeStatuses(ctx context.Context, rep progress.Reporter, env *exec.Env,
	invs []packages.Inventory, now time.Time) ([]packages.RuntimeStatus, string, []string, error) {
	metas, err := s.Runtimes.RuntimeMeta(ctx)
	if err != nil {
		return nil, "", nil, fmt.Errorf("load runtime cache: %w", err)
	}
	var errs []string
	if r := s.RuntimeRefresh; r != nil {
		names := r.Names
		if len(names) == 0 {
			names = packages.RuntimeNames
		}
		looker := r.Looker
		if looker == nil {
			looker = registry.NewClient(env, r.UserAgent, r.Timeout)
		}
		rep.Phase("checking runtime releases", len(names))
		updated := registry.RefreshRuntimes(ctx, looker, names, metas, r.MaxAge, r.Force, now, rep.Step)
		if err := ctx.Err(); err != nil {
			return nil, "", nil, err
		}
		if err := s.Runtimes.SaveRuntimeMeta(ctx, updated); err != nil {
			return nil, "", nil, fmt.Errorf("save runtime cache: %w", err)
		}
		for _, m := range updated {
			metas[m.Name] = m
			if m.Error != "" {
				errs = append(errs, fmt.Sprintf("%s release lookup: %s", m.Name, m.Error))
			}
		}
	}
	nodeMajor, err := s.Runtimes.Setting(ctx, NodeMajorSetting)
	if err != nil {
		return nil, "", nil, err
	}
	for _, inv := range invs {
		if inv.Manager == "pnpm" && inv.Available && inv.Runtime != nil && inv.Runtime.Version != "" && nodeMajor == "" {
			nodeMajor = packages.VersionLine(packages.RuntimeNode, inv.Runtime.Version)
			if err := s.Runtimes.SetSetting(ctx, NodeMajorSetting, nodeMajor); err != nil {
				return nil, "", nil, err
			}
		}
	}
	sts := packages.RuntimeStatuses(invs, packages.RuntimeContext{Env: env, Meta: metas, NodeMajor: nodeMajor})
	return sts, nodeMajor, errs, nil
}

// registryAge reports how old the oldest cached registry answer is.
func registryAge(invs []packages.Inventory, metas map[string]packages.Meta, now time.Time) run.Stat {
	st := run.Stat{Group: "registry", Name: "checked"}
	var oldest time.Time
	total, unchecked := 0, 0
	for _, a := range packages.Annotate(invs, metas, nil, "") {
		total += len(a.Items) - countNoRegistry(a.Items)
		unchecked += a.Unchecked
		if !a.CheckedAt.IsZero() && (oldest.IsZero() || a.CheckedAt.Before(oldest)) {
			oldest = a.CheckedAt
		}
	}
	switch {
	case total == 0:
		st.Value = "no packages from a registry"
	case oldest.IsZero():
		st.Value = "never; run audit packages registry"
	default:
		st.Value = "oldest " + packages.Age(now.Sub(oldest)) + " ago"
		if unchecked > 0 {
			st.Note = fmt.Sprintf("%d never checked", unchecked)
		}
	}
	return st
}

func countNoRegistry(items []packages.Item) int {
	n := 0
	for _, it := range items {
		if it.Registry() == "" {
			n++
		}
	}
	return n
}

// loginEnv starts shell as a fresh login shell and returns env over the
// variables it ends up with. A startup file that exits non-zero still counts
// as long as the shell got far enough to report its environment.
func loginEnv(ctx context.Context, env *exec.Env, c ShellCapturer, shell string) (*exec.Env, error) {
	cp := c.Capture(ctx, shell, environment.ModeNoTTY)
	switch {
	case cp.TimedOut:
		return nil, fmt.Errorf("it did not finish starting in time")
	case cp.Err != "":
		return nil, errors.New(cp.Err)
	case len(cp.Env) == 0 || cp.Env["PATH"] == "":
		return nil, fmt.Errorf("it exited with status %d before reporting its environment", cp.Code)
	}
	vars := maps.Clone(cp.Env)
	delete(vars, "AUDIT_ENV_OUT")
	return env.WithVars(vars), nil
}

func packageStats(invs []packages.Inventory, skipped []string, metas map[string]packages.Meta) []run.Stat {
	var out []run.Stat
	total := 0
	for _, inv := range invs {
		v := "not installed"
		switch {
		case inv.Available && inv.Error != "":
			v = "error"
		case inv.Available:
			v = fmt.Sprint(len(inv.Packages))
			total += len(inv.Packages)
		}
		st := run.Stat{Group: "managers", Name: inv.Manager, Value: v}
		if u, _ := countUpdates([]packages.Inventory{inv}, metas); u.Total > 0 {
			st.Updates = &u
		}
		if !inv.CarriedFrom.IsZero() {
			st.Note = "not rescanned; checked " + inv.CarriedFrom.Local().Format("2006-01-02 15:04")
		}
		out = append(out, st)
	}
	for _, m := range skipped {
		out = append(out, run.Stat{Group: "managers", Name: m, Value: "not scanned"})
	}
	return append([]run.Stat{{Name: "packages", Value: fmt.Sprint(total)}}, out...)
}

// countUpdates counts the packages of invs behind their latest release;
// compared is false when none could be compared with one.
func countUpdates(invs []packages.Inventory, metas map[string]packages.Meta) (u run.UpdateCounts, compared bool) {
	for _, a := range packages.Annotate(invs, metas, nil, "") {
		for _, it := range a.Items {
			compared = compared || it.Gap != packages.GapUnknown
			if !it.Gap.Behind() {
				continue
			}
			u.Total++
			switch {
			case it.Gap == packages.GapMajor:
				u.Major++
			case it.Gap == packages.GapMinor:
				u.Minor++
			case it.Gap == packages.GapPatch:
				u.Patch++
			case !packages.IsSystem(it.Manager):
				u.NewCommits++
			}
		}
	}
	return u, compared
}

// updateStats lists the packages behind their latest release: all of them,
// then by level. Updates without a level are split into the system managers'
// and git installs with new commits, each shown only when there are some. It
// is empty when no package could be compared, so an inventory that was never
// checked does not read as up to date.
func updateStats(invs []packages.Inventory, metas map[string]packages.Meta) []run.Stat {
	u, compared := countUpdates(invs, metas)
	if !compared {
		return nil
	}
	count := func(name string, n int) run.Stat {
		return run.Stat{Group: "updates", Name: name, Value: fmt.Sprint(n)}
	}
	out := []run.Stat{count("total", u.Total), count("major", u.Major), count("minor", u.Minor), count("patch", u.Patch)}
	if system := u.Total - u.Major - u.Minor - u.Patch - u.NewCommits; system > 0 {
		out = append(out, count("system", system))
	}
	if u.NewCommits > 0 {
		out = append(out, count("new commits", u.NewCommits))
	}
	return out
}
