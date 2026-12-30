package cmd

// cmdSpec is what a command's help needs beyond its cobra definition (name,
// summary, description and switches come from there).
type cmdSpec struct {
	// Usage overrides the forms built from the command's Use.
	Usage []string
	// Args describes each UPPERCASE placeholder of the Use.
	Args map[string]string
	// ExtraArgs are Arguments rows after the placeholders.
	ExtraArgs   []helpRow
	Examples    []helpExample
	SeeAlso     []string
	Environment []helpRow
	Files       []helpRow
}

// flagPlaceholders names the value of switches that take one and have no
// value set (see valueSets); the rest are named after their type.
var flagPlaceholders = map[string]string{
	"config": "FILE", "width": "N", "check": "PREFIX", "find": "TEXT", "tag": "TAG", "dir": "DIR",
	"file": "FILE", "release": "TAG", "installed": "VERSION", "keep": "N", "older-than": "DURATION",
	"limit": "N", "since": "DURATION", "port": "PORT", "note": "TEXT", "hint": "TEXT", "owner": "OWNER",
}

// scanExamples are the examples shared by the scanning commands' help.
func scanExamples(cmd, what string, extra ...helpExample) []helpExample {
	out := []helpExample{
		{"audit " + cmd, "The saved " + what + " results while they are fresh, else a new scan"},
		{"audit " + cmd + " -r", "Scan again now, whatever the age of the saved results"},
		{"audit " + cmd + " -l -m warning", "One line per warning or worse, plus the inventory, without scanning"},
	}
	return append(out, extra...)
}

// cmdSpecs is keyed by command path.
var cmdSpecs = map[string]cmdSpec{
	"audit": {
		Usage: []string{
			"audit [switches]",
			"audit -r [-a] [-O COMMAND,...] [-A] [switches]",
			"audit COMMAND [switches]",
		},
		Examples: []helpExample{
			{"audit", "The dashboard in a terminal: every command's last run, its age and open tasks"},
			{"audit -s", "The same overview as text"},
			{"audit -r", "Rescan every stale command, several at once, then print the overview"},
			{"audit -r -a -O repos,files", "Rescan repos and files even if their results are fresh"},
			{"audit -o", "Write every command's HTML report and the index, then open the index"},
		},
	},
	"audit ai": {
		Examples: scanExamples("ai", "AI tooling",
			helpExample{"audit ai -r -p", "Scan again and send one tiny request to each logged-in provider"}),
		SeeAlso: []string{"audit analyze", "audit todo explain"},
	},
	"audit analyze": {
		Examples: []helpExample{
			{"audit analyze", "An AI review of every command's saved results and the open tasks"},
			{"audit analyze -L brief", "The same review, shorter"},
			{"audit analyze -t", "File the AI's suggestions as tasks instead of printing a review"},
		},
		SeeAlso: []string{"audit todo", "audit help level", "audit help provider"},
	},
	"audit backups": {
		Examples: scanExamples("backups", "backups"),
	},
	"audit completion": {
		Args: map[string]string{"SHELL": "The shell to print the completion script for"},
		Examples: []helpExample{
			{"audit completion zsh > ~/.local/share/zsh/site-functions/_audit", "Install the zsh completion where zsh finds it"},
			{"audit completion bash > ~/.local/share/bash-completion/completions/audit", "Install the bash completion"},
		},
		SeeAlso: []string{"audit manpage"},
	},
	"audit config": {
		Examples: []helpExample{
			{"audit config", "The configuration in effect, with the keys that match no setting"},
			{"audit config -p", "Only the path of the config file"},
			{"audit config -i -f", "Write the commented default file again over the existing one"},
		},
		Environment: []helpRow{
			{"AUDIT_*", "Override a setting: AUDIT_AI_PROVIDER=codex for ai.provider"},
			{"XDG_CONFIG_HOME", "Where audit.yaml is (default: ~/.config)"},
			{"XDG_DATA_HOME", "Where the database, reports and exports are (default: ~/.local/share)"},
			{"NO_COLOR", "Turn colors off"},
			{"CLICOLOR_FORCE", "Color help even when it is not printed to a terminal"},
		},
		Files: []helpRow{
			{"$XDG_CONFIG_HOME/audit.yaml", "The configuration, written with every default on the first run"},
			{"$XDG_DATA_HOME/audit/audit.db", "Saved runs, findings, tasks and caches (SQLite)"},
		},
	},
	"audit configs": {
		Examples: scanExamples("configs", "configs",
			helpExample{"audit configs -O", "Only the configs that belong to no installed program"}),
		SeeAlso: []string{"audit configs clean"},
	},
	"audit configs clean": {
		Args: map[string]string{"PATH": "Only these orphaned configs; one not named like an uninstalled package must be named"},
		Examples: []helpExample{
			{"audit configs clean -N", "The plan: which orphaned configs would go to the trash"},
			{"audit configs clean", "Move them to the trash, after confirming the plan"},
			{"audit configs clean -L", "The last cleanup again"},
		},
		SeeAlso: []string{"audit configs"},
	},
	"audit containers": {
		Examples: scanExamples("containers", "containers"),
		SeeAlso:  []string{"audit containers clean"},
	},
	"audit containers clean": {
		Args: map[string]string{"NAME": "Only these containers, images or volumes (names or IDs)"},
		Examples: []helpExample{
			{"audit containers clean -N", "The plan: the stopped containers and dangling images to remove"},
			{"audit containers clean -V", "Remove them and the unused volumes, after confirming"},
		},
		SeeAlso: []string{"audit containers"},
	},
	"audit environment": {
		Examples: scanExamples("environment", "shell environment",
			helpExample{"audit environment -o", "Write the HTML report and open it"}),
	},
	"audit export": {
		Examples: []helpExample{
			{"audit export", "Write the JSON snapshots to export.dir and print its path"},
			{"audit export -d /tmp/audit-export", "Write them to another directory"},
		},
	},
	"audit files": {
		Examples: scanExamples("files", "disk use"),
		SeeAlso:  []string{"audit files clean"},
	},
	"audit files clean": {
		Args: map[string]string{"PATH": "Only these targets of the saved results"},
		Examples: []helpExample{
			{"audit files clean -N", "The plan for caches, idle build directories and core dumps"},
			{"audit files clean -C all -N", "The plan for every category, the trash included"},
			{"audit files clean -C downloads", "Move old downloads to the trash, after confirming"},
			{"audit files clean -L", "The last cleanup again"},
		},
		SeeAlso: []string{"audit files", "audit help category"},
	},
	"audit help": {
		Args: map[string]string{
			"COMMAND": "A command, or a command and its subcommands: the same text as COMMAND --help",
			"TOPIC":   "A value a switch or argument takes, or a kind of value",
		},
		Examples: []helpExample{
			{"audit help packages update", "The help of audit packages update"},
			{"audit help severity", "The severities, from critical to info"},
			{"audit help warning", "What a warning is and how to show only those"},
		},
	},
	"audit history": {
		Examples: scanExamples("history", "shell history",
			helpExample{"audit history runs packages", "The saved runs of audit packages"}),
		SeeAlso: []string{"audit history prune", "audit history runs"},
	},
	"audit history backups": {
		Examples: []helpExample{
			{"audit history backups", "The backups beside each history, newest first"},
			{"audit history backups -j", "The same as JSON"},
		},
		SeeAlso: []string{"audit history prune", "audit history sync"},
	},
	"audit history backups clean": {
		Examples: []helpExample{
			{"audit history backups clean -o 720h", "Remove the backups older than 30 days, after confirming"},
			{"audit history backups clean -k 2 -N", "What keeping the two newest backups per history would remove"},
		},
	},
	"audit history backups restore": {
		Args: map[string]string{"BACKUP": "A backup file that audit history backups lists"},
		Examples: []helpExample{
			{"audit history backups restore -N ~/..zsh_history.audit-backup-1234", "What putting that backup back would change (a name audit history backups lists)"},
			{"audit history backups restore ~/..zsh_history.audit-backup-1234", "Put it back over ~/.zsh_history, after backing up the current history"},
		},
	},
	"audit history prune": {
		Args: map[string]string{"FILE": "Only these of the configured history files"},
		Examples: []helpExample{
			{"audit history prune -N", "Preview the duplicate removals (the first occurrence stays)"},
			{"audit history prune", "Remove the duplicates after confirming, with a backup beside each file"},
			{"audit history prune -O all -N", "Preview duplicates, multiline entries and pattern matches"},
			{"audit history prune -L", "The last prune, sync or restore"},
		},
		SeeAlso: []string{"audit history backups", "audit help prune"},
	},
	"audit history runs": {
		Args: map[string]string{"COMMAND": "Only the runs of this command"},
		Examples: []helpExample{
			{"audit history runs", "The last 20 saved runs of every command"},
			{"audit history runs packages -l 5", "The last five runs of audit packages"},
		},
		SeeAlso: []string{"audit history runs diff", "audit history runs fixes"},
	},
	"audit history runs diff": {
		Args: map[string]string{
			"A": "A run ID from audit history runs",
			"B": "The run to compare with (default: the run of the same command saved before A)",
		},
		Examples: []helpExample{
			{"audit history runs diff 179", "What changed in run 179 since the files run before it"},
			{"audit history runs diff 179 178 -j", "The difference between two runs, as JSON"},
		},
	},
	"audit history runs fixes": {
		Examples: []helpExample{
			{"audit history runs fixes", "The last 30 things that got fixed, with totals"},
			{"audit history runs fixes -s 168h", "What got fixed in the last week"},
		},
	},
	"audit history sync": {
		Examples: []helpExample{
			{"audit history sync", "Rebuild ~/.zsh_history from this machine's histdb entries, after confirming"},
			{"audit history sync -a", "Use every machine's histdb entries"},
			{"audit history sync -f ~/.zsh_history -y", "Rebuild that file without asking"},
		},
	},
	"audit manpage": {
		Examples: []helpExample{
			{"audit manpage > ~/.local/share/man/man1/audit.1", "Install the manual page"},
			{"audit manpage -m", "Its Markdown source, man/audit.1.md"},
		},
		SeeAlso: []string{"audit completion"},
	},
	"audit packages": {
		Examples: scanExamples("packages", "package",
			helpExample{"audit packages -u", "The outdated packages, with their latest release and its age"},
			helpExample{"audit packages -t node -f lint", "Packages tagged node whose name or description mentions lint"}),
		SeeAlso: []string{"audit packages update", "audit help manager"},
	},
	"audit packages bins": {
		Examples: []helpExample{
			{"audit packages bins", "The loose binaries, their kind and where they are tracked from"},
			{"audit packages bins -j", "The same as JSON"},
		},
	},
	"audit packages bins install": {
		Args: map[string]string{"NAME": "A binary tracked with audit packages bins track"},
		Examples: []helpExample{
			{"audit packages bins install bat", "Install bat's latest release (once tracked)"},
			{"audit packages bins install bat -r v0.24.0", "Install that release instead"},
		},
	},
	"audit packages bins track": {
		Args: map[string]string{
			"NAME":       "A loose binary in packages.scan_dirs",
			"OWNER/REPO": "The GitHub repo whose releases it comes from",
			"ASSET-GLOB": "The release asset to take, when the automatic choice is wrong",
		},
		Examples: []helpExample{
			{"audit packages bins track bat sharkdp/bat", "Record that bat comes from sharkdp/bat's releases"},
			{"audit packages bins track bat 'sharkdp/bat:*x86_64-unknown-linux-musl*'", "The same, taking the musl build"},
		},
	},
	"audit packages bins untrack": {
		Args:     map[string]string{"NAME": "A tracked binary"},
		Examples: []helpExample{{"audit packages bins untrack bat", "Forget where bat comes from"}},
	},
	"audit packages info": {
		Args: map[string]string{"PACKAGE": "An installed package, as manager:name when the name is ambiguous"},
		Examples: []helpExample{
			{"audit packages info ansible-lint", "Installed and latest version, description, tags and more"},
			{"audit packages info uv:ansible-lint -j", "The same as JSON, naming the manager"},
		},
	},
	"audit packages list": {
		Examples: []helpExample{
			{"audit packages list", "Every installed package in one table"},
			{"audit packages list -g major,minor -M uv,cargo", "The uv and cargo packages a major or minor release behind"},
			{"audit packages list -u -T", "The outdated packages as tab-separated lines for scripts"},
			{"audit packages list -u -z", "Lines for fzf --ansi -d '\\t' --with-nth 2.., each starting with manager:name"},
		},
		SeeAlso: []string{"audit packages update", "audit help gap"},
	},
	"audit packages outdated": {
		Examples: []helpExample{
			{"audit packages outdated", "Scan, refresh the registry cache and list the outdated packages"},
			{"audit packages outdated -F", "The same, looking every package up again"},
			{"audit packages outdated -l", "The saved list, without scanning"},
		},
		SeeAlso: []string{"audit packages update"},
	},
	"audit packages registry": {
		Args: map[string]string{"PACKAGE": "Look these up whatever their cache age (manager:name when ambiguous)"},
		Examples: []helpExample{
			{"audit packages registry", "Refresh the stale registry entries, then rescan"},
			{"audit packages registry ansible-lint", "Look one package up now"},
			{"audit packages registry -a", "Also tag the untagged packages through the AI CLI"},
		},
	},
	"audit packages runtimes": {
		Examples: []helpExample{
			{"audit packages runtimes", "python, node, rust, go and ruby: installed, newest and what owns them"},
			{"audit packages runtimes -F", "The same, looking the releases up again"},
		},
		SeeAlso: []string{"audit packages runtimes update", "audit packages runtimes migrate"},
	},
	"audit packages runtimes migrate": {
		Args: map[string]string{"RUNTIME": "Only the packages on these runtimes"},
		Examples: []helpExample{
			{"audit packages runtimes migrate -N", "The plan: packages to reinstall onto the current runtimes"},
			{"audit packages runtimes migrate python", "Move the uv tools onto the current python, after confirming"},
			{"audit packages runtimes migrate -b -N", "Also plan rebuilding cargo and go binaries"},
		},
	},
	"audit packages runtimes update": {
		Args: map[string]string{"RUNTIME": "Only these runtimes"},
		Examples: []helpExample{
			{"audit packages runtimes update -N", "The plan: each runtime's newest release of its line"},
			{"audit packages runtimes update node -m", "Move node to the newest LTS major, after confirming"},
			{"audit packages runtimes update -L", "The last runtime update or migration again"},
		},
	},
	"audit packages tag": {
		Args: map[string]string{
			"PACKAGE": "An installed package (manager:name when ambiguous)",
			"TAG":     "Tags to add, or with --delete remove",
		},
		Examples: []helpExample{
			{"audit packages tag", "Every tag in use, with how many packages carry it"},
			{"audit packages tag ansible-lint", "The tags of one package"},
			{"audit packages tag ansible-lint linter", "Add the tag linter"},
			{"audit packages tag ansible-lint linter -d", "Remove it again"},
		},
	},
	"audit packages update": {
		Args: map[string]string{"PACKAGE": "Only these packages (manager:name when ambiguous); named ones are always listed"},
		Examples: []helpExample{
			{"audit packages update -N", "The plan and the commands it would run"},
			{"audit packages update", "Update the packages a minor or patch release behind, after confirming"},
			{"audit packages update uv:ansible-lint", "Update one named package"},
			{"audit packages update -p -g patch", "Pick patch updates in fzf, then update them"},
			{"audit packages update -L", "The last update and its errors again"},
		},
		SeeAlso: []string{"audit packages outdated", "audit packages list"},
	},
	"audit repos": {
		Examples: scanExamples("repos", "repo",
			helpExample{"audit repos -d", "Only the repos with local work: changes, stashes or unpushed commits"},
			helpExample{"audit repos -z", "Lines for fzf --ansi -d '\\t' --with-nth 2.., each starting with the repo's path"}),
		SeeAlso: []string{"audit repos refresh", "audit repos sync"},
	},
	"audit repos info": {
		Args: map[string]string{"REPO": "A repo by name, owner/name or path"},
		Examples: []helpExample{
			{"audit repos info audit", "Path, remote, branch, tags and GitHub data of one repo"},
			{"audit repos info audit -j", "The same as JSON"},
		},
	},
	"audit repos refresh": {
		Examples: []helpExample{
			{"audit repos refresh", "Fetch every repo and refresh the stale GitHub data, then rescan"},
			{"audit repos refresh -N -F", "Only ask GitHub about every repo again"},
		},
	},
	"audit repos sync": {
		Args: map[string]string{"REPO": "Only these repos"},
		Examples: []helpExample{
			{"audit repos sync -N", "Fetch, then show the plan"},
			{"audit repos sync", "Fast-forward the clean repos and apply renames, after confirming"},
			{"audit repos sync -o -p -N", "Plan from the last fetch, pushes of your own repos included"},
		},
	},
	"audit repos tag": {
		Args: map[string]string{
			"REPO": "A repo by name, owner/name or path",
			"TAG":  "Tags to add, or with --delete remove",
		},
		Examples: []helpExample{
			{"audit repos tag audit cli", "Tag the audit repo cli"},
			{"audit repos tag audit cli -d", "Remove the tag again"},
		},
	},
	"audit schedule": {
		Examples: []helpExample{
			{"audit schedule", "Whether the timer is installed, when it runs next and how it last ended"},
			{"audit schedule -j", "The same as JSON"},
		},
		SeeAlso: []string{"audit schedule install", "audit schedule remove"},
	},
	"audit schedule install": {
		Examples: []helpExample{
			{"audit schedule install -N", "The unit files it would write"},
			{"audit schedule install", "Write and enable the timer"},
		},
	},
	"audit schedule remove": {
		Examples: []helpExample{{"audit schedule remove", "Disable the timer and delete its unit files"}},
	},
	"audit scripts": {
		Examples: scanExamples("scripts", "scripts",
			helpExample{"audit scripts -f torrent", "The scripts whose path or description mentions torrent"}),
		SeeAlso: []string{"audit scripts info", "audit scripts describe"},
	},
	"audit scripts describe": {
		Args: map[string]string{"SCRIPT": "Only these scripts, by name or path"},
		Examples: []helpExample{
			{"audit scripts describe", "Ask the AI to describe the scripts without a header description"},
			{"audit scripts describe add-torrent.sh -A", "Describe one script again"},
		},
	},
	"audit scripts info": {
		Args: map[string]string{"SCRIPT": "A script by name or path"},
		Examples: []helpExample{
			{"audit scripts info add-torrent.sh", "Its description, usage and issues"},
			{"audit scripts info add-torrent.sh -j", "The same as JSON"},
		},
	},
	"audit system": {
		Examples: scanExamples("system", "system",
			helpExample{"audit system -r -O logs,services", "Scan only the logs and services again"}),
		SeeAlso: []string{"audit help part"},
	},
	"audit todo": {
		Examples: []helpExample{
			{"audit todo", "The open and in-progress tasks"},
			{"audit todo -C packages -p high,medium", "The high and medium tasks of audit packages"},
			{"audit todo -i", "Browse and change tasks in a terminal UI"},
			{"audit todo -s -o", "Serve the tasks page on 127.0.0.1 and open it"},
		},
		SeeAlso: []string{"audit help status", "audit help priority"},
	},
	"audit todo add": {
		Args: map[string]string{"TITLE": "The task's title"},
		Examples: []helpExample{
			{"audit todo add split the aliases file -p low -C environment", "A low-priority task under environment"},
			{"audit todo add 'renew the backup disk' -N 'before March'", "A medium task with a note"},
		},
	},
	"audit todo explain": {
		Args: map[string]string{"ID": "A task's ID, from audit todo"},
		Examples: []helpExample{
			{"audit todo explain 675", "Why task 675's problem happens and how to fix it"},
			{"audit todo explain 675 -L deep -A", "Ask again, at length"},
		},
	},
	"audit todo fix": {
		Args:     map[string]string{"ID": "A task's ID, from audit todo"},
		Examples: []helpExample{{"audit todo fix 675", "Fix task 675 in an AI session, then rescan its command"}},
	},
	"audit todo note": {
		Args: map[string]string{"ID": "A task's ID, from audit todo", "TEXT": "The note; empty clears it"},
		Examples: []helpExample{
			{"audit todo note 675 waiting for the upstream fix", "Set task 675's note"},
			{"audit todo note 675 ''", "Clear it"},
		},
	},
	"audit todo rm": {
		Args:     map[string]string{"ID": "The ID of a task added by hand"},
		Examples: []helpExample{{"audit todo rm 675", "Delete task 675, if it was added by hand"}},
	},
	"audit todo set": {
		Args: map[string]string{"ID": "A task's ID, from audit todo", "STATUS": "Its new status"},
		Examples: []helpExample{
			{"audit todo set 675 in-progress", "Mark task 675 in progress"},
			{"audit todo set 675 done -N 'fixed in dotfiles'", "Mark it done, with a note"},
			{"audit todo set 675 wont-do", "A won't-do task stays closed across rescans"},
		},
	},
	"audit todo show": {
		Args: map[string]string{"ID": "A task's ID, from audit todo"},
		Examples: []helpExample{
			{"audit todo show 675", "Every field of task 675"},
			{"audit todo show 672 -l", "Only its FILE:LINE: message lines, for vim -q"},
		},
	},
}
