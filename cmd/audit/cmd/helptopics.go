package cmd

import (
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/files"
	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/history"
	"github.com/njhoffman/audit/internal/llm"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/system"
	"github.com/njhoffman/audit/internal/todo"
)

// valueSet is a kind of literal value a switch or an argument takes. Each
// value has a topic (audit help VALUE), and so has the set (audit help NAME),
// except the command names, whose topic is their own help.
type valueSet struct {
	Name, Placeholder, Summary, Description string
	Values                                  []string
}

// topic is the help page of one value.
type topic struct {
	Summary     string
	Description string
	Examples    []helpExample
}

func names[T ~string](vs []T) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = string(v)
	}
	return out
}

// statusNames are the task statuses as the command line spells them.
func statusNames() []string {
	out := names(todo.Statuses)
	for i, s := range out {
		out[i] = strings.ReplaceAll(s, "_", "-")
	}
	return out
}

var valueSets = []*valueSet{
	{Name: "severity", Placeholder: "SEVERITY", Summary: "How serious a finding is, from critical to info",
		Description: "Every finding has a severity. --min-severity hides the findings below the one given. Errors and criticals become high-priority tasks, warnings medium, notices low; the info findings of a check are rolled into one low-priority task.",
		Values:      names(finding.Severities)},
	{Name: "level", Placeholder: "LEVEL", Summary: "How deep an AI review or explanation goes",
		Description: "The analysis level of --ai, analyze and todo explain; ai.analysis_level is the default (standard). A deeper level asks for a longer answer and costs more.",
		Values:      llm.Levels},
	{Name: "provider", Placeholder: "PROVIDER", Summary: "The AI CLI that reviews, explains and fixes",
		Description: "AI reviews, explanations, descriptions and fixes run through an AI command-line tool you are logged in to: ai.provider, or --ai-provider for one run. Answers are cached by prompt.",
		Values:      []string{"claude", "codex"}},
	{Name: "command", Placeholder: "COMMAND", Summary: "The scanning commands, whose results are saved",
		Description: "The commands that scan and save their results; each has a help page of its own (audit help system).",
		Values:      core.Commands},
	{Name: "task-command", Placeholder: "COMMAND", Summary: "What a task belongs to: a scanning command, or manual",
		Description: "Tasks of a scan belong to its command. Tasks added by hand with audit todo add belong to manual, unless --cmd files them under a command.",
		Values:      append(slices.Clone(core.Commands), "manual")},
	{Name: "part", Placeholder: "PART", Summary: "The parts of audit system that --only scans",
		Description: "audit system scans these parts; --only scans some of them and keeps the saved results of the others.",
		Values:      system.Kinds},
	{Name: "manager", Placeholder: "MANAGER", Summary: "The package managers audit packages inventories",
		Description: "User-level package managers, and the system ones (apt, snap and flatpak, included as packages.system_managers or --system says). --manager limits a scan, list or update to some of them.",
		Values:      packages.Names()},
	{Name: "gap", Placeholder: "GAP", Summary: "How far a package is behind its latest release",
		Description: "--gap keeps the packages this far behind; several are comma-separated.",
		Values:      append(names(packages.GapLevels), "all")},
	{Name: "category", Placeholder: "CATEGORY", Summary: "What audit files clean reclaims",
		Description: "The cleanup categories of audit files clean --categories (default: cache, build and cores).",
		Values:      append(slices.Clone(files.Categories), "all")},
	{Name: "prune", Placeholder: "KIND", Summary: "What audit history prune removes",
		Description: "The kinds of history entries audit history prune --only removes (default: duplicates).",
		Values:      append(slices.Clone(history.Categories), "all")},
	{Name: "priority", Placeholder: "PRIORITY", Summary: "How urgent a task is",
		Description: "A task's priority comes from its finding's severity; audit todo add sets one by hand.",
		Values:      names(todo.Priorities)},
	{Name: "status", Placeholder: "STATUS", Summary: "Where a task stands",
		Description: "audit todo lists the open and in-progress tasks; --status or --all show the others. Rescans resolve the tasks whose problem is gone and reopen resolved ones when it comes back.",
		Values:      statusNames()},
	{Name: "owner", Placeholder: "OWNER", Summary: "Whose repos audit repos --owner lists",
		Description: "--owner takes a GitHub owner's name, or one of these.",
		Values:      []string{"mine", "others"}},
	{Name: "runtime", Placeholder: "RUNTIME", Summary: "The runtimes packages run on",
		Description: "audit packages runtimes lists them; its update and migrate commands take some of them.",
		Values:      []string{"python", "node", "ruby", "rust", "go"}},
	{Name: "shell", Placeholder: "SHELL", Summary: "The shells audit completion writes a script for",
		Description: "audit completion prints the completion script of one shell.",
		Values:      []string{"zsh", "bash", "fish", "powershell"}},
}

// flagValueSets maps "PATH --flag", or "--flag" for every command, to the
// set of values the switch takes.
var flagValueSets = map[string]string{
	"--min-severity":             "severity",
	"--level":                    "level",
	"--ai-provider":              "provider",
	"--manager":                  "manager",
	"--gap":                      "gap",
	"--categories":               "category",
	"--priority":                 "priority",
	"--status":                   "status",
	"audit --only":               "command",
	"audit system --only":        "part",
	"audit history prune --only": "prune",
	"audit todo --cmd":           "task-command",
	"audit todo add --cmd":       "task-command",
	"audit repos --owner":        "owner",
}

// argValueSets maps "PATH PLACEHOLDER" to the set of values the argument
// takes.
var argValueSets = map[string]string{
	"audit todo set STATUS":                   "status",
	"audit history runs COMMAND":              "command",
	"audit packages runtimes update RUNTIME":  "runtime",
	"audit packages runtimes migrate RUNTIME": "runtime",
	"audit completion SHELL":                  "shell",
}

func valueSetNamed(name string) *valueSet {
	for _, vs := range valueSets {
		if vs.Name == name {
			return vs
		}
	}
	return nil
}

// flagValueSet is the set of values c's switch name takes, nil for none.
func flagValueSet(c *cobra.Command, name string) *valueSet {
	owner := c
	for p := c; p != nil; p = p.Parent() {
		if p.LocalNonPersistentFlags().Lookup(name) != nil || p.PersistentFlags().Lookup(name) != nil {
			owner = p
			break
		}
	}
	if s, ok := flagValueSets[owner.CommandPath()+" --"+name]; ok {
		return valueSetNamed(s)
	}
	if s, ok := flagValueSets["--"+name]; ok {
		return valueSetNamed(s)
	}
	return nil
}

// argValueSet is the set of values c's placeholder takes, nil for none.
func argValueSet(c *cobra.Command, placeholder string) *valueSet {
	if s, ok := argValueSets[c.CommandPath()+" "+placeholder]; ok {
		return valueSetNamed(s)
	}
	return nil
}

// isCommandValue reports whether v names a scanning command: its topic is
// the command's help.
func isCommandValue(v string) bool { return slices.Contains(core.Commands, v) }

// valueSummary is v's one-line summary.
func valueSummary(root *cobra.Command, v string) string {
	if t, ok := topics[v]; ok {
		return t.Summary
	}
	if c, rest, err := root.Root().Find([]string{v}); err == nil && len(rest) == 0 && c != root.Root() {
		return c.Short
	}
	return ""
}

// topicNames lists every help topic: the value sets and their values.
func topicNames() []string {
	var out []string
	for _, vs := range valueSets {
		out = append(out, vs.Name)
	}
	for name := range topics {
		out = append(out, name)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// valueSites are the usage forms of the switches and arguments that take
// a value of vs, with value in their place.
func valueSites(root *cobra.Command, vs *valueSet, value string) []string {
	type site struct{ flag, path string }
	var flagSites []site
	var out []string
	walkCommands(root, func(c *cobra.Command) {
		for _, f := range commandFlags(c) {
			if flagValueSet(c, f.Name) == vs {
				flagSites = append(flagSites, site{f.Name, c.CommandPath()})
			}
		}
		for _, ph := range placeholders(useArgs(c)) {
			if argValueSet(c, ph) == vs {
				args := useArgs(c)
				args = strings.Replace(args, ph, value, 1)
				out = append(out, c.CommandPath()+" "+strings.NewReplacer("[", "", "]", "").Replace(args))
			}
		}
	})
	byFlag := map[string][]string{}
	var flags []string
	for _, s := range flagSites {
		if _, ok := byFlag[s.flag]; !ok {
			flags = append(flags, s.flag)
		}
		byFlag[s.flag] = append(byFlag[s.flag], s.path)
	}
	var lines []string
	for _, f := range flags {
		paths := byFlag[f]
		global := root.PersistentFlags().Lookup(f) != nil
		if global || len(paths) > 2 {
			lines = append(lines, "audit COMMAND --"+f+"="+value)
			continue
		}
		for _, p := range paths {
			lines = append(lines, p+" --"+f+"="+value)
		}
	}
	return append(lines, out...)
}

// setsOf lists the value sets v belongs to.
func setsOf(v string) []*valueSet {
	var out []*valueSet
	for _, vs := range valueSets {
		if slices.Contains(vs.Values, v) {
			out = append(out, vs)
		}
	}
	return out
}

// topicPage is the help page of a value or a value set.
func topicPage(root *cobra.Command, name string) (helpPage, bool) {
	if vs := valueSetNamed(name); vs != nil {
		p := helpPage{Name: "audit " + name, Summary: vs.Summary, Description: vs.Description, known: commandPaths(root)}
		p.Usage = valueSites(root, vs, vs.Placeholder)
		for _, v := range vs.Values {
			p.Arguments = append(p.Arguments, helpRow{v, valueSummary(root, v)})
			if t, ok := topics[v]; ok && len(p.Examples) < 3 && len(t.Examples) > 0 {
				p.Examples = append(p.Examples, t.Examples[0])
			}
		}
		if vs.Name == "command" {
			p.Examples = []helpExample{
				{"audit -r -O system,packages", "Rescan two commands"},
				{"audit history runs packages", "The saved runs of one command"},
			}
		}
		for _, v := range vs.Values {
			if !isCommandValue(v) {
				p.SeeAlso = append(p.SeeAlso, "audit help "+v)
			}
		}
		return p, true
	}
	t, ok := topics[name]
	if !ok {
		return helpPage{}, false
	}
	p := helpPage{Name: "audit " + name, Summary: t.Summary, Description: t.Description, Examples: t.Examples,
		known: commandPaths(root)}
	for _, vs := range setsOf(name) {
		p.Usage = append(p.Usage, valueSites(root, vs, name)...)
		p.SeeAlso = append(p.SeeAlso, "audit help "+vs.Name)
	}
	return p, true
}

// topics holds the page of every value but the command names.
var topics = map[string]topic{
	// severity
	"critical": {Summary: "The most serious findings: something is exposed or about to fail",
		Description: "A finding that needs attention now, such as a filesystem about to fill up. It becomes a high-priority task.",
		Examples: []helpExample{{"audit system -l -m critical", "Only the critical findings of the saved system results"},
			{"audit -r -O system -A", "Rescan system with an AI review of what it found"}}},
	"error": {Summary: "Something does not work: a failed unit, a broken executable",
		Description: "A finding about something broken now. It becomes a high-priority task.",
		Examples:    []helpExample{{"audit packages -l -m error", "Only the errors and criticals of the saved packages results"}}},
	"warning": {Summary: "Something likely to cause trouble",
		Description: "A finding that is not broken yet but should be fixed. It becomes a medium-priority task.",
		Examples:    []helpExample{{"audit environment -l -m warning", "The warnings and worse of the saved environment results"}}},
	"notice": {Summary: "Worth knowing and fixing when convenient",
		Description: "A minor finding. It becomes a low-priority task.",
		Examples:    []helpExample{{"audit repos -l -m notice", "Every repos finding but the info ones"}}},
	"info": {Summary: "Facts with nothing to fix",
		Description: "Information a scan records. The info findings of one check are rolled into a single low-priority task.",
		Examples:    []helpExample{{"audit files -l", "Every files finding, info included"}}},
	// level
	"brief": {Summary: "A short AI answer: the main points only",
		Description: "The shortest and cheapest analysis level.",
		Examples:    []helpExample{{"audit analyze -L brief", "A short review of every command's saved results"}}},
	"standard": {Summary: "The default AI answer: causes, fixes and their order",
		Description: "The analysis level ai.analysis_level sets by default.",
		Examples:    []helpExample{{"audit packages -a -L standard", "The saved packages results with a standard AI review"}}},
	"deep": {Summary: "A thorough AI answer, longer and costlier",
		Description: "The most detailed analysis level.",
		Examples:    []helpExample{{"audit todo explain 675 -L deep", "Explain task 675 at length"}}},
	// provider
	"claude": {Summary: "Claude Code's CLI, run as claude -p",
		Description: "Reviews and explanations run claude -p; todo fix starts an interactive claude session. ai.claude.command names the program.",
		Examples:    []helpExample{{"audit analyze -I claude", "Review every command's results with claude"}}},
	"codex": {Summary: "OpenAI's Codex CLI, run as codex exec",
		Description: "Reviews and explanations run codex exec; todo fix starts an interactive codex session. ai.codex.command names the program.",
		Examples:    []helpExample{{"audit todo explain 675 -I codex", "Explain task 675 with codex"}}},
	// part
	"procs": {Summary: "Running processes: zombies, heavy CPU and memory users",
		Description: "The processes running when the scan runs.",
		Examples:    []helpExample{{"audit system -r -O procs", "Scan the processes again"}}},
	"services": {Summary: "systemd units, system and user: failed or flapping ones",
		Description: "systemd's system and user units.",
		Examples:    []helpExample{{"audit system -r -O services", "Scan the units again"}}},
	"users": {Summary: "User and group accounts",
		Description: "The accounts and groups of the machine.",
		Examples:    []helpExample{{"audit system -r -O users", "Scan the accounts again"}}},
	"logs": {Summary: "The journal, dmesg, boot, auth and kernel logs",
		Description: "Errors and warnings in the system logs.",
		Examples:    []helpExample{{"audit system -r -O logs", "Scan the logs again"}}},
	"programs": {Summary: "Configs of known programs and the packages they come from",
		Description: "sshd, nginx, apache, postgres, docker and cron configurations, with the package each executable comes from.",
		Examples:    []helpExample{{"audit system -r -O programs", "Check the program configs again"}}},
	"storage": {Summary: "Filesystem space and inodes, read-only mounts, disk health",
		Description: "Space and inode use per mount, read-only filesystems, zfs pools, and with system.storage.smart each disk's SMART health.",
		Examples:    []helpExample{{"audit system -r -O storage", "Check the filesystems again"}}},
	"resources": {Summary: "Memory, I/O and CPU pressure, OOM kills, load, temperatures",
		Description: "Stall time (PSI), memory and swap, OOM kills, load, temperatures, throttling and battery wear.",
		Examples:    []helpExample{{"audit system -r -O resources", "Check the resources again"}}},
	"updates": {Summary: "Pending reboots, newer kernels, security and firmware updates",
		Description: "A reboot a package asked for, a newer kernel than the running one, pending security updates, failed unattended upgrades and firmware updates.",
		Examples:    []helpExample{{"audit system -r -O updates", "Check for pending updates again"}}},
	"security": {Summary: "Firewall, exposed ports, ~/.ssh, world-writable PATH, clock sync",
		Description: "No active firewall, ports listening beyond loopback, ~/.ssh permissions and keys without a passphrase, world-writable PATH entries and clock synchronization.",
		Examples:    []helpExample{{"audit system -r -O security", "Check the security settings again"}}},
	// manager
	"uv": {Summary: "Python tools installed with uv tool install",
		Description: "uv's tools, updated with uv tool upgrade.",
		Examples:    []helpExample{{"audit packages list -M uv", "The uv tools and their updates"}}},
	"pnpm": {Summary: "Global node packages installed with pnpm add -g",
		Description: "pnpm's global packages, updated with pnpm add -g NAME@latest.",
		Examples:    []helpExample{{"audit packages list -M pnpm", "The pnpm globals and their updates"}}},
	"cargo": {Summary: "Rust crates installed with cargo install",
		Description: "Crates cargo installed, updated with cargo install --locked (or cargo install-update when installed).",
		Examples:    []helpExample{{"audit packages update -M cargo -N", "The plan for updating the crates"}}},
	"go": {Summary: "Go binaries from go install, or the go runtime",
		Description: "As a manager: binaries go install built, updated with go install PKG@latest (or gup when installed). As a runtime: the go toolchain; audit packages runtimes migrate --rebuild rebuilds binaries built by an older one.",
		Examples: []helpExample{{"audit packages list -M go", "The Go binaries and their updates"},
			{"audit packages runtimes migrate go -b -N", "The plan for rebuilding binaries built by an older go"}}},
	"gem": {Summary: "Ruby gems installed with gem install --user-install",
		Description: "User-installed gems, updated with gem update --user-install.",
		Examples:    []helpExample{{"audit packages list -M gem", "The user gems and their updates"}}},
	"gh": {Summary: "GitHub CLI extensions",
		Description: "gh extensions, updated with gh extension upgrade.",
		Examples:    []helpExample{{"audit packages list -M gh", "The gh extensions and their updates"}}},
	"apt": {Summary: "Debian packages, a system manager",
		Description: "apt's packages. Updates refresh the lists first and run under one sudo session; scans need no sudo.",
		Examples:    []helpExample{{"audit packages -r -M apt", "Scan only the apt packages"}}},
	"snap": {Summary: "Snap packages, a system manager",
		Description: "Installed snaps, updated with snap refresh.",
		Examples:    []helpExample{{"audit packages list -M snap", "The snaps and their updates"}}},
	"flatpak": {Summary: "Flatpak applications, a system manager",
		Description: "Installed flatpaks, updated with flatpak update.",
		Examples:    []helpExample{{"audit packages list -M flatpak", "The flatpaks and their updates"}}},
	"bins": {Summary: "Loose binaries in packages.scan_dirs, tracked to GitHub releases",
		Description: "Executables no manager owns. A binary tracked with audit packages bins track is updated from its GitHub releases.",
		Examples:    []helpExample{{"audit packages bins", "The loose binaries and where they come from"}}},
	// gap
	"patch": {Summary: "A patch release behind: 1.2.3 to 1.2.4",
		Description: "The smallest gap; colored cyan.",
		Examples:    []helpExample{{"audit packages update -g patch -N", "The plan for the patch updates only"}}},
	"minor": {Summary: "A minor release behind: 1.2.3 to 1.3.0",
		Description: "Colored yellow.",
		Examples:    []helpExample{{"audit packages list -g minor", "The packages a minor release behind"}}},
	"major": {Summary: "A major release behind: 1.2.3 to 2.0.0",
		Description: "Colored red. Updates skip major releases unless --major, or --gap major, is given.",
		Examples:    []helpExample{{"audit packages list -g major", "The packages a major release behind"}}},
	"update": {Summary: "An update without a level: a system manager's, or a new commit",
		Description: "An update apt, snap or flatpak offers, or a new commit of an unreleased program.",
		Examples:    []helpExample{{"audit packages list -g update", "The packages with such an update"}}},
	"all": {Summary: "Every value of the list it is given to",
		Description: "--gap all: every gap. files clean --categories all: every category, emptying the trash included. history prune --only all: duplicates, multiline entries and pattern matches.",
		Examples: []helpExample{{"audit files clean -C all -N", "The plan for every cleanup category"},
			{"audit history prune -O all -N", "Preview removing everything prune can"}}},
	// task-command
	"manual": {Summary: "The tasks added by hand with audit todo add",
		Description: "The command of a task that belongs to no scan. Only these tasks can be deleted, with audit todo rm; no rescan closes them.",
		Examples:    []helpExample{{"audit todo -C manual", "The open tasks added by hand"}}},
	// category
	"cache": {Summary: "Tool and system caches, through their own cleaners",
		Description: "uv cache clean, go clean -cache, pnpm store prune, apt-get clean, journalctl --vacuum-size and others; caches known to be rebuilt are deleted.",
		Examples:    []helpExample{{"audit files clean -C cache -N", "The plan for the caches"}}},
	"build": {Summary: "Idle projects' node_modules, target, .venv and other build directories",
		Description: "Build directories of projects idle for files.stale_after, deleted; they are rebuilt on demand.",
		Examples:    []helpExample{{"audit files clean -C build -N", "The plan for the build directories"}}},
	"cores": {Summary: "Core dumps, deleted",
		Description: "Core dump files.",
		Examples:    []helpExample{{"audit files clean -C cores", "Delete the core dumps, after confirming"}}},
	"appcache": {Summary: "Large ~/.cache directories of other programs, to the trash",
		Description: "They may hold downloaded models or history, so they are moved to the trash.",
		Examples:    []helpExample{{"audit files clean -C appcache -N", "The plan for the large caches"}}},
	"orphaned": {Summary: "Data of programs that look uninstalled, to the trash",
		Description: "Directories in ~/.cache, ~/.local/share and ~/.local/state that no installed program owns.",
		Examples:    []helpExample{{"audit files clean -C orphaned -N", "The plan for the orphaned data"}}},
	"downloads": {Summary: "Downloads older than files.old_downloads, to the trash",
		Description: "Old files in the downloads directory.",
		Examples:    []helpExample{{"audit files clean -C downloads -N", "The plan for the old downloads"}}},
	"duplicates": {Summary: "Duplicate files, or repeated shell history entries",
		Description: "files clean --categories duplicates: every copy of a duplicate file but the first (in sorted order) goes to the trash. history prune --only duplicates (the default): repeats of an earlier entry are removed, the first occurrence stays.",
		Examples: []helpExample{{"audit files clean -C duplicates -N", "The plan for the duplicate files"},
			{"audit history prune -O duplicates -N", "Preview removing repeated history entries"}}},
	"trash": {Summary: "Empty the trash (cannot be undone)",
		Description: "Empties the trash when it is large.",
		Examples:    []helpExample{{"audit files clean -C trash", "Empty the trash, after confirming"}}},
	// prune
	"multiline": {Summary: "History entries of at least shell_history.max_lines lines",
		Description: "Large multiline entries, removed whole.",
		Examples:    []helpExample{{"audit history prune -O multiline -N", "Preview removing them"}}},
	"patterns": {Summary: "History entries holding a shell_history.patterns substring",
		Description: "Entries that contain one of the configured literal substrings, such as a token's prefix.",
		Examples:    []helpExample{{"audit history prune -O patterns -N", "Preview removing them"}}},
	// priority
	"high": {Summary: "Fix soon: from errors and criticals",
		Description: "Tasks of error and critical findings.",
		Examples:    []helpExample{{"audit todo -p high", "The open high-priority tasks"}}},
	"medium": {Summary: "Fix when you can: from warnings",
		Description: "Tasks of warnings, and the default of audit todo add.",
		Examples:    []helpExample{{"audit todo -p medium -C packages", "The medium tasks of audit packages"}}},
	"low": {Summary: "Minor: from notices and rolled-up info findings",
		Description: "Tasks of notices, and the one task per check that rolls up its info findings.",
		Examples:    []helpExample{{"audit todo -p low", "The low-priority tasks"}}},
	"suggestion": {Summary: "Not a problem: an improvement or a tip",
		Description: "Tasks of suggestions and tips a scan or an AI review made.",
		Examples:    []helpExample{{"audit todo -p suggestion", "The suggestions"}}},
	// status
	"open": {Summary: "Not started",
		Description: "A new task, or one whose problem came back.",
		Examples:    []helpExample{{"audit todo set 675 open", "Reopen task 675"}}},
	"in-progress": {Summary: "Being worked on",
		Description: "Listed with the open tasks.",
		Examples:    []helpExample{{"audit todo set 675 in-progress", "Mark task 675 in progress"}}},
	"done": {Summary: "Fixed by you",
		Description: "A task you closed. A rescan that finds the problem again reopens it.",
		Examples:    []helpExample{{"audit todo set 675 done", "Mark task 675 done"}}},
	"wont-do": {Summary: "Closed on purpose: stays closed across rescans",
		Description: "A task you decided not to fix; the scans leave it closed.",
		Examples:    []helpExample{{"audit todo set 675 wont-do", "Close task 675 for good"}}},
	"resolved": {Summary: "Closed by a rescan that no longer finds the problem",
		Description: "Set by the scans, not by hand.",
		Examples:    []helpExample{{"audit todo -S resolved", "The tasks rescans resolved"}}},
	// owner
	"mine": {Summary: "Your own repos: owned by your GitHub login",
		Description: "Repos whose owner is the GitHub user gh is logged in as.",
		Examples:    []helpExample{{"audit repos -O mine", "Only your own repos"}}},
	"others": {Summary: "Clones of other people's repos",
		Description: "Repos owned by someone else.",
		Examples:    []helpExample{{"audit repos -O others -u", "Others' repos behind their upstream"}}},
	// runtime
	"python": {Summary: "uv-managed pythons and the interpreters uv tools run on",
		Description: "Updated with uv python upgrade; migrate moves uv tools onto the current python.",
		Examples:    []helpExample{{"audit packages runtimes update python -N", "The plan for the python updates"}}},
	"node": {Summary: "pnpm's node runtime and the globals installed under it",
		Description: "Updated with pnpm runtime set node; migrate reinstalls pnpm globals after a major change.",
		Examples:    []helpExample{{"audit packages runtimes update node -N", "The plan for node"}}},
	"ruby": {Summary: "The system ruby and gems left in another ruby's directory",
		Description: "Left to the system package manager; migrate reinstalls user gems found only under another ruby.",
		Examples:    []helpExample{{"audit packages runtimes migrate ruby -N", "The plan for the gems"}}},
	"rust": {Summary: "rustup toolchains and crates built by an older rustc",
		Description: "Updated with rustup update; migrate --rebuild reinstalls crates built by an older rustc.",
		Examples:    []helpExample{{"audit packages runtimes update rust -N", "The plan for the toolchains"}}},
	// shell
	"zsh": {Summary: "The zsh completion: groups, descriptions and values",
		Description: "A static script: commands and switches in separate groups, every one described, and the values switches and arguments take.",
		Examples:    []helpExample{{"audit completion zsh > ~/.local/share/zsh/site-functions/_audit", "Install it"}}},
	"bash": {Summary: "The bash completion, through audit's own __complete",
		Description: "cobra's bash completion, with descriptions.",
		Examples:    []helpExample{{"audit completion bash > ~/.local/share/bash-completion/completions/audit", "Install it"}}},
	"fish": {Summary: "The fish completion",
		Description: "cobra's fish completion, with descriptions.",
		Examples:    []helpExample{{"audit completion fish > ~/.config/fish/completions/audit.fish", "Install it"}}},
	"powershell": {Summary: "The PowerShell completion",
		Description: "cobra's PowerShell completion, with descriptions.",
		Examples:    []helpExample{{"audit completion powershell", "Print it"}}},
}
