# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.79.0] - 2026-12-29

### Added

- `--fzf` (`-z`) on every scanning command, `packages outdated` and `packages list` prints the list's items for fzf: a ref, a tab, then the colored row (`fzf --ansi -d '\t' --with-nth 2..`, with the ref in `{1}`). Packages are referred to by `manager:name`, repos and scripts by path, findings by their key. It never scans without `--rescan`.
- The other lists take `--fzf` (`-z`) too: `packages bins` (by name), `packages runtimes` (by runtime), `packages tag` (by tag), `history runs` (by run ID), `history runs fixes` (by task key or package), `history backups` (by path), and `configs --orphans` (by path).
- `audit todo --fzf` into a pipe prints the tasks the same way, by ID, instead of failing.

### Fixed

- `audit environment` waited for a daemon or `nohup` job a startup file leaves running on the terminal, up to its timeout, instead of moving on a second after the shell exits.

## [0.78.0] - 2026-12-29

### Added

- The `audit packages` summary shows each manager's updates beside its package count: `24 updates  2 major  15 minor  7 patch`. The levels are colored in blue-tinted greens, major brightest and patch darkest, there and in the `updates` group and the HTML report. The counts appear from the next packages scan on.
- Tab completes what audit has saved, each with a summary, in zsh, bash and fish: task IDs (`todo show|set|note|rm|explain|fix`), packages (`packages info|tag|registry`, and the outdated ones for `packages update`), binaries (`packages bins track|untrack|install`), repos, scripts, tags (`packages -t`, `repos -t`, `packages tag`, `repos tag`), run IDs (`history runs diff`) and history backups (`history backups restore`). The lookups only read. Print the zsh script again (`audit completion zsh`) to get them there.
- `todo --cmd` and `todo add --cmd` complete `manual`, the tasks added by hand, which has its own page: `audit help manual`.

### Fixed

- `audit -r` without a terminal could mix the lines and warnings of scans running at the same time.

## [0.77.0] - 2026-12-29

### Changed

- `audit packages outdated` prints short preview and update commands instead of naming every package: `audit packages update`, with `--manager` and `--system` as listed. After `-f` they still name the packages shown, or offer `--pick` when there are more than 10.

### Added

- The `audit packages` summary (`--summary`, the report, HTML and the dashboard) counts the packages behind their latest release in an `updates` group: total, major, minor and patch, plus `system` for apt, snap and flatpak updates and `new commits` for git installs, which have no level. It appears from the next packages scan on.

## [0.76.0] - 2026-12-12

### Added

- Help in one layout for every command (help-format v1): a line with the command and its summary, then Usage, Description, Commands, Arguments, Switches (each switch's values and default last, in parentheses), Examples and See also; colored on a terminal or with `CLICOLOR_FORCE`, wrapped to `FZF_PREVIEW_COLUMNS` or `COLUMNS`. `COMMAND --help`, `-h` and `audit help COMMAND` print the same text.
- `audit help TOPIC`: a page for each value a switch or an argument takes (`audit help warning`, `audit help uv`, `audit help wont-do`) and for each kind of value (`audit help severity`).
- `audit completion zsh` is written from the help's spec: commands and switches in groups of their own, each described, the values of switches and arguments offered with their summaries, and a context per subcommand (`complete:audit-packages-update:`) for fzf-tab's previews. bash, fish and powershell completion offer the same values.
- `audit manpage` prints the man page, with a COMMAND REFERENCE written from the help's spec; `-m` prints its Markdown source. `just install` installs the man page and the bash completion; `just docs` rewrites the generated parts of `man/audit.1.md` and `README.md`.

### Changed

- `audit help nosuch` and `audit COMMAND nosuch --help` fail instead of printing a help.
- Shorter summaries for `containers`, `containers clean`, `packages outdated`, `history runs fixes` and `todo rm`.

## [0.75.0] - 2026-12-10

### Added

- Tips: advice that answers no problem, in its own report section, not counted and without tasks. The first ones: startup lines that could load lazily, aliases scattered over many files, git options worth setting, and large caches on a nearly full disk. Ignore a tip like any finding (`tip.git_options`).
- `?` in the dashboard lists every key of the current screen (`tui.keys.help`).
- AI usage shows in `audit -s`, in the fzf command list and as `ai_usage` in the exported `summary.json`.
- `audit schedule` says when the installed timer differs from the settings.
- Registry lookups that are rate limited or fail with a server error are retried, honoring Retry-After.
- `history sync -a` uses every machine's histdb entries.

### Changed

- `history sync` uses only this machine's histdb entries, and refuses when histdb lacks any command the file has, not only when it has fewer entries.
- Updates of apt, snap and flatpak packages no longer show as patch, minor or major.
- `ai.analysis_level` and `--level` refuse unknown levels, `--level` needs `--ai`, and `ai.timeout` must be more than 0.

### Fixed

- `--json` honors `--min-severity` and `--check`; `audit todo -N -F` keeps `-N`; `space` works in `tui.keys`.
- The HTML report names the right command for closing a task, and the docs no longer say prompts never quote a log line.

## [0.74.0] - 2026-12-10

### Added

- `ai.review_daily_calls` (20): automatic AI reviews stop for the day after this many calls that reported no cost, as codex's do.
- `system` says how many older log lines it left out (`older lines skipped`).

### Changed

- Packages without a recent release share one task, and one whose GitHub repository was pushed to recently is not reported. Scripts in startup folders that no shell sources share one task too.
- `procs.high_cpu` measures CPU use for one second instead of averaging over a process's life, leaves out what audit itself runs, and no longer stores command lines, which can hold passwords.
- `script.missing_commands` parses scripts properly and follows the files they source, so text, awk code and sourced functions are no longer taken for missing programs; missing commands alone no longer make a script "dead".
- `history.histdb_behind` warns when a good part of this week's commands are not in histdb, rather than whenever histdb has more entries than the history file.
- Interrupted or timed-out commands get SIGTERM, with their children, and time to clean up (15 seconds for package managers and git commits) before they are killed. A commit's hooks may take ten minutes.
- An unattended `audit -r` skips a command another audit has held for two minutes, and the timer's service stops after two hours. Run `audit schedule install` again to get the new unit.

### Fixed

- `repos sync` no longer renames your branch when GitHub's default branch changed but the old one still exists, and never pulls or pushes a branch it just renamed.
- `repos sync -m` repairs linked worktrees, and leaves symlinks alone when a move failed. A remote URL holding a token is never rewritten without it.
- Narrow scans (`packages -M apt -r`) no longer push the last full run out of the history.
- Log scans read the newest lines of each source; once a log passed `system.log_max_lines`, new errors were missed.
- `logs.hardware_error` no longer fires on the kernel's "MCE decoding enabled" boot message.
- `config.permissions` ignores files other users cannot reach, and scripts.
- Ctrl-C at a y/n prompt takes effect at once, and during an action started from the dashboard or fzf it no longer closes them too.
- A late AI answer no longer replaces the report being read.
- The selected row shows without color (`-n`, `NO_COLOR`).
- Actions, updates and AI fixes started from the dashboard keep `-c`, `-I` and `-n`.
- Terminal escape codes in file names, package descriptions, log lines and AI answers are stripped.
- `ai.review_daily_usd` counts every call, refreshed and malformed answers included, and reviews in parallel no longer overshoot it. A malformed AI answer is not cached.
- `audit analyze -t` can file tasks under every command.
- `files clean -C duplicates` no longer skips nearly every duplicate; hard links are not duplicates.

## [0.73.0] - 2026-12-10

### Added

- `files clean -C appcache`: other programs' large `~/.cache` directories, which may hold downloaded models or history, go to the trash. The default `cache` category no longer deletes them; it only deletes caches known to be rebuilt.

### Changed

- `configs clean` plans only configs named like an uninstalled apt package; the others matched no program but may be in use, so name their paths to remove them.
- Masked systemd units are informational: masking is deliberate.
- With no firewall active and ports open to the network, `security.firewall` is a warning.

### Fixed

- `files clean` no longer deletes build directories in use. A project counts as idle only when none of its files, its git log, its builds or its venv changed or ran for `files.stale_after`, and nothing running or any systemd unit uses the directory; the plan checks again.
- `files clean` no longer runs `docker system prune`, which also deleted stopped containers; it clears docker's build cache, and `containers clean` has the rest.
- Only ELF core files count as core dumps, not any large file named `core`.
- `config.orphaned` no longer lists what is in use: entries on PATH or fpath, named in shell startup files or audit's config, changed in the last 30 days, or whose whole name is a desktop one (`gtk-3.0`, `mimeapps.list`).
- A scan that could not look at everything (a container engine down, a package manager failing, shellcheck timing out, a skipped AI review) no longer marks the tasks it missed as fixed.
- The firewall check no longer calls ufw active while it is off.
- Masked units are no longer critical `services.unit_file_writable` findings.
- The dashboard fits short terminals: the rows scroll, and the status, help and questions always show.
- The task list's cursor stays on its task when the list re-sorts, so a key never acts on another one.

## [0.72.0] - 2026-12-10

### Added

- The dashboard shows how much of the AI provider's session and week is used and when each resets; AI commands print it before they ask. It is read from files already on this machine: ccstatusline's cache for claude, codex's own session logs for codex.
- `ai.usage_limit` (90): automatic AI reviews (`ai.review_on_scan`, and `schedule.ai` runs) stop at this percent of either. 0 turns it off.

## [0.71.0] - 2026-12-10

### Changed

- The terminal UI runs on version 2 of the charm libraries (bubbletea, bubbles, lipgloss, glamour, log); version 1 is deprecated and gets no more fixes. audit no longer asks the terminal for its colors at startup, and tables end without trailing spaces.

### Fixed

- `--no-color` and `no_color` apply to the whole dashboard, not only its reports.
- Built with Go 1.27.5, which fixes GO-2026-7052 (excessive CPU use in net/http's reverse proxy, which audit does not use).

## [0.70.2] - 2026-12-10

### Fixed

- Collapsed reports name what each finding is about when its message does not: outdated packages show their manager and name (`apt:google-chrome-stable  158.0.8127.88-1 -> 159.0.8154.58-1 (major)`), failed services their unit.

## [0.70.1] - 2026-11-27

### Changed

- `just test` runs through `~/.shell/scripts/test-progress` when it is installed: results
  stream with a live view, and each run is kept in `~/.local/state/test-progress`
  (`TEST_PROGRESS_MODE=pane` or `events just test` picks the view). Without it the recipe
  runs go test as before.

## [0.70.0] - 2026-11-27

### Changed

- `containers.check_tags` asks the registries itself with a HEAD of each tag's manifest and an anonymous token, so Docker Hub no longer counts the check against its pull rate limit. `docker buildx imagetools inspect` counted one pull per platform (9 for `alpine`), so about 11 images used up the anonymous 100 an hour. skopeo, or docker buildx for docker, is still used for images the registry will not show anonymously (private ones), with your registry login; without either, the check works for public images and names the private ones it could not read. The summary says which way it asked.

## [0.69.2] - 2026-11-27

### Fixed

- Actions now hold their command's lock from plan to rescan: `packages update`, `packages runtimes update` and `migrate`, `repos sync`, `files clean`, `configs clean`, `containers clean`, and `history prune`, `sync`, `backups clean` and `backups restore`. Two updates started at once (a terminal and the dashboard's `a`) used to plan from the same scan and run the same steps; now the second waits, says so, and can be stopped with ctrl+c. A scan of the command waits for the action too.
- The dashboard's fixes log (`L`) is drawn again at the new width when the terminal is resized.
- The `todo` entry in the man page no longer says twice what `F` in the task editor does.

## [0.69.1] - 2026-11-27

### Fixed

- `system`'s storage checks no longer carry a command's indentation into a finding: the first lines of `zpool status -x` (and of lsblk and smartctl errors) are trimmed before they are joined.
- Internal: tests for the users scan (finding order, readable and unreadable shadow, the real account files), ZFS pool status, and the render views of the fixes log, diffs, files, AI answers and repo states. Coverage: `internal/scan/users` 66.9% to 92.8%, `internal/scan/storage` 72.0% to 81.4%, `internal/render` 66.2% to 84.2%.

## [0.69.0] - 2026-11-27

### Added

- The fixes log outside the terminal command: `L` on the dashboard opens it (totals and the newest 50 entries, as `audit history runs fixes` prints them; `tui.keys.fixes` rebinds it), and the tasks page, written or served by `audit todo`, ends with a collapsible "Recently fixed" table of the newest 30.

### Fixed

- Internal: the command-layer tests run with a temporary HOME. Four history tests had been reading the real `~/.histdb/zsh-history.db`, which made the race-enabled test run take over six minutes (and fail the 10-minute limit with the rest of the gate); it now takes about a minute and a half.

## [0.68.0] - 2026-11-27

### Added

- `containers.check_tags` (off by default, since it asks the registries): `audit containers` reports tagged images whose tag now points at a newer image in their registry, as `containers.image_behind` with the pull to run. The registry's digest for the tag comes from `skopeo inspect`, or `docker buildx imagetools inspect` for docker when skopeo is missing, and is compared with every repo digest the image was pulled as, so a multi-platform image is not reported by mistake. Locally built and `localhost/` images are left out; the summary counts the images checked and names the first lookup that failed.

## [0.67.8] - 2026-11-27

### Changed

- Dependencies updated: charmbracelet/bubbles v1.0.0, x/ansi v0.12.0, chroma v2.27.0, the SQLite driver modernc.org/sqlite v1.63.0, gopsutil v4.26.10, pflag v1.1.0, go-toml v2.4.3 and others. No change in behavior; the tests, the dashboard summary and the existing database were checked on them.

## [0.67.7] - 2026-11-27

### Fixed

- Two audit processes no longer scan the same command at once: a scan holds a per-command lock under `~/.local/share/audit/locks/`, and a second one (the schedule timer while you rescan, say) waits, shows that it is waiting, and can be stopped with ctrl+c. Before, both did the full work and the last to finish decided the task rows.
- The man page names 22 flags by their long form too (`--categories`, `--dirty`, `--no-fetch`, `--skip-checksum`, `--init` and others were there only as a letter); a test now fails when a flag is missing from it.
- ctrl+c now interrupts the first repos scan while it asks `gh` for your GitHub login, and the configs and packages scanner setup, instead of waiting for them.

## [0.67.6] - 2026-11-27

### Security

- Built with Go 1.27.4 (go.mod's `toolchain` line; the justfile now uses `GOTOOLCHAIN=auto`, so an older installed Go downloads it) instead of Go 1.25, which no longer gets security fixes, and with golang.org/x/net v0.63.0, golang.org/x/text v0.44.0 and goldmark v1.8.7. `govulncheck` reported 36 known vulnerabilities reachable from audit's code in the old build, in the standard library's HTTP, HTML template, TLS and URL code (the tasks page and server, the HTML report, git remote parsing) and in those modules. CI and the release build take the Go version from go.mod, and CI runs govulncheck.

## [0.67.5] - 2026-11-26

### Changed

- The legend under the dashboard and `audit --summary` no longer lists the `+`/`-` deltas, and its `│` before the task markers now sits in the same column as the table's.

## [0.67.4] - 2026-11-26

### Changed

- Internal: the engine saves runs and tasks through a `core.RunStore` interface instead of the SQLite store type, so its failure paths are tested with a failing store: pruning, loading and saving tasks, saving an AI review, and the AI review on scan (budget reached, spend lookup failed, call failed). With tests for the backups and containers adapters, dpkg ownership and the python cleanup plan, `internal/core` coverage goes from 81.0% to 90.4%. No user-visible change.

## [0.67.3] - 2026-11-26

### Changed

- Internal: choosing the packages `audit packages --ai-tags` asks about and batching, saving and stamping their AI tags moved from the command layer into `packages.TagCandidates` and `core.AITag`, tested with a fake AI and store. No user-visible change.

## [0.67.2] - 2026-11-26

### Changed

- Internal: assembling the `audit packages update` plan, planning the stale-runtime cleanup from the saved run and the runtime cache, listing installed pythons and remembering the node major moved from the command layer into `internal/core` (`PackagesScanner.UpdatePlan`, `RuntimeCleanupPlan`, `InstalledPythons`, `RememberNodeMajor`) with their own tests. No user-visible change.

## [0.67.1] - 2026-11-26

### Fixed

- The dashboard's and `audit --summary`'s red `+N` (findings new since the command's previous run) and green `-N` (findings resolved since then) now line up in their own columns: they start at the same place on every row, and a row with only resolved findings leaves the `+` column blank instead of putting its `-N` there. The legend names them.

## [0.67.0] - 2026-11-26

### Added

- `audit containers clean` removes what `audit containers` reported: containers stopped longer than `containers.stopped_after` and dangling images, and with `-V`/`--volumes` the volumes no container uses. Each step is the engine's plain `rm`, `rmi` or `volume rm`, so anything running or in use again since the scan is refused and stays; each object is inspected afterwards to confirm it is gone. Names limit the plan, an ignored finding keeps its objects out, and it is confirmed like `packages update` (`-y`, `-N`, `-L`). It is the containers row's action (`a` on the dashboard, alt-x in fzf) and the action `todo fix` points container tasks at.

## [0.66.0] - 2026-11-26

### Added

- `audit containers`: docker and podman containers stopped longer than `containers.stopped_after` (30 days), dangling images, volumes no container uses and engines that cannot be reached, with each engine's version, rootless or rootful, and reclaimable space from `system df`. Listing commands only; the hints name the prune commands. It is on the dashboard and in the schedule timer's default commands.

## [0.65.0] - 2026-11-26

### Added

- `audit history runs fixes` lists what got done: tasks resolved by a rescan, marked done or won't do, and reopened, and every successful package update, repo sync, cleanup and history prune with the versions or counts it moved between, with totals per command and priority. The log survives run, task and update pruning and keeps no command text. A reopened task that was fixed before says so in its details, which `todo show`, `todo explain` and `todo fix` see.

## [0.64.0] - 2026-11-26

### Added

- `audit packages list` (`ls`): every package of the last full scan in one aligned table across managers, installed `->` latest colored by level (major red, minor yellow, patch cyan, system updates amber), with a count per level. `-M` filters managers and `-g patch,minor,major` levels; `-T` prints tab-separated lines (ref, manager, name, version, latest, gap, colored row) for fzf, fzx and scripts.
- `audit packages update -g LEVELS` plans only those levels, `--all` plans everything the filters match including majors, and `--pick` chooses the packages in fzf (multi-select, `ctrl-a` all, `packages info` preview) before the usual plan and confirmation.

### Changed

- Patch updates are cyan instead of the dim yellow they shared with system updates, so patch, minor and major read apart in every package view.

## [0.63.1] - 2026-11-26

### Changed

- `ctrl+f` and `ctrl+b` page down and up on every scrolling screen of the dashboard (reports, tasks, task, explain, packages) and in audit's fzf lists.

## [0.63.0] - 2026-11-26

### Added

- `a` on a dashboard row or a report (`tui.keys.action`; `alt-x` in fzf) runs the command's built-in action on the terminal: `packages update`, `history prune`, `repos sync`, `files clean` or `configs clean`, each with its own preview, confirmation, failures and backup locations. The dashboard reloads afterwards, rescanning files and configs first since their actions do not.

## [0.62.0] - 2026-11-26

### Added

- Crates installed with `cargo install --git` are now checked and updated: the registry lookup reads the head of the branch they follow with `git ls-remote` (no clone, no credential prompt), they show as `version@commit` and are behind when the remote moved on, and `audit packages update` rebuilds them (`cargo install-update --git`, or `cargo install --git URL --force` without cargo-update), counting the update once the installed commit changed. Crates pinned to a rev or tag, and path installs, are still skipped.

## [0.61.0] - 2026-11-26

### Added

- The HTML index has a Trend column: per command, one bar per kept full run, stacked by severity in the report colors, with each run's date and counts as a tooltip.

## [0.60.0] - 2026-11-26

### Added

- `audit system` (updates) lists firmware updates from `fwupdmgr get-updates` when fwupd is installed, as `updates.firmware` with each device's current and newest version; a release marked high or critical urgency makes it a warning.

## [0.59.0] - 2026-11-26

### Added

- `audit backups`: when Deja Dup (read from its settings) and each `backups.sources` command last finished a backup, flagging none at all, never, older than `backups.max_age` (7 days; an error past four times it), Deja Dup not running automatically, `backups.paths` (default `~`) no backup covers, and failing source commands. restic, borg or any other tool joins as a source whose command prints its last backup time. It is on the dashboard and in the schedule timer's default commands.

## [0.58.0] - 2026-11-26

### Added

- `ai.review_on_scan` (empty by default) lists commands whose every full scan gets an AI review. Its points become `ai.review` suggestions (the lowest task priority), and points about a subject a finding already reports are dropped. An unchanged result set is answered from the AI cache at no cost; new calls stop for the day once `ai.review_daily_usd` (default $1) is spent, which is noted on the run. Ignore rules apply to these findings like any other.

## [0.57.0] - 2026-11-26

### Added

- `audit todo fix` (and `F` in the task editor, which now runs it) offers to commit what the AI session changed in git work trees once the task closes: only files that were clean before the session, as `audit: fix #ID title`, leaving your own uncommitted and staged changes as they were and naming files that had both. `ai.commit_fixes: never` turns it off.

### Changed

- `F` in the task editor runs `audit todo fix ID` on the terminal instead of the bare AI CLI, so the rescan and the commit question happen there; the dashboard reloads afterwards instead of rescanning a second time.

## [0.56.0] - 2026-11-26

### Added

- A "new in the last scan" task filter: `audit todo -N`, `N` in the task editor (`tui.keys.toggle_new`) and a status choice on `tasks.html` keep the open tasks the last scan of their command created and no later scan has seen since.

## [0.55.0] - 2026-11-26

### Added

- The dashboard and `audit --summary` show after each command's finding counts how many findings its latest run added (`+3`, red) and resolved (`-5`, green) against the run before it of the same scope, as `--diff` lists them.

## [0.54.0] - 2026-11-26

### Added

- `notify.enabled` (off by default): after an unattended `audit -r` (the schedule timer, or any run without a terminal), one desktop notification through `notify-send` lists the tasks at or above `notify.min_priority` (default high) that the rescan created or reopened. Skipped quietly without a session bus.

## [0.53.0] - 2026-11-26

### Added

- `audit history prune`, `history sync` and `history backups restore` record what they did to each file (entries before and after, the backup left, the error of a failed file; no command text), so a partial prune can be inspected later: `audit history prune -L` shows the last one, `-L -j` as JSON.

## [0.52.0] - 2026-11-26

### Added

- `audit schedule install` writes and enables a systemd user timer that runs `audit -r -q` on `schedule.calendar` (default daily) for `schedule.commands` (by default every command but packages, which asks the registries); `audit schedule` shows whether it is enabled, the next and last run and the last result, and `audit schedule remove` deletes it. No sudo needed.
- `audit -r -A` (`--ai`) adds an AI review of each rescanned command, cached per result set; `schedule.ai: true` makes the timer use it (off by default, since reviews cost money unless cached).

## [0.51.0] - 2026-11-26

### Added

- A packages screen in the dashboard (`p`): the outdated packages of the last full `audit packages` run across managers, with version, latest, gap and release age; `a` lists every package. `m` marks rows and `U` runs `audit packages update` for the marked ones (or the one under the cursor) in the terminal, with its usual plan, question and sudo prompt, then rescans packages and reloads the list. New `tui.keys`: `packages`, `mark`, `update`, `toggle_outdated`.

## [0.50.0] - 2026-11-26

### Added

- `audit system` names the package each analyzed program (sshd, nginx, postgres, apache, docker, cron) runs from, with its version and whether an update is available, matched against the last `audit packages` run (apt through `dpkg-query -S`, snaps, and other managers' recorded locations). The copy first on PATH is the one described; other copies are listed as shadowed, and `programs.shadowed` is raised when a shadowed copy is newer than the one that runs.

## [0.49.0] - 2026-11-26

### Changed

- The dashboard and `audit --summary` separate finding counts from open task counts with a `│` and name the markers in a legend under the table. Task priorities now use the marker and color of the severity whose findings become them: high `●` (error), medium `▲` (warning), low `◆` (notice); suggestion keeps `◇`, and info's `○` no longer doubles as low. The Nerd Font icons follow the same pairing. The task editor, `audit todo` and the fzf task list show the new priority markers too.

## [0.48.0] - 2026-11-26

### Added

- `audit history backups` lists the private backups prune and sync leave beside each history (age, size, record count; never their commands). `backups clean -o AGE -k N` removes them by age or count after asking, and `backups restore BACKUP` shows how many records would come back or go, then puts the backup back under prune's checks and locks, backing up the current file first. Backups are only removed when you ask, unless `shell_history.backup_max_age` or `shell_history.backup_keep` is set, which then applies after every prune, sync and restore.

## [0.47.0] - 2026-11-26

### Added

- `shell_history.patterns` entries may be named: `{name: aws-key, match: AKIA}` gives findings, tasks and ignore rules the subject `PATH:aws-key`, which stays the same when the list is reordered or grows. Plain strings work as before and keep their positional `PATH:pattern-N`. Names are letters, digits, `.`, `_` and `-`, unique, and may not start with `pattern-`.

## [0.46.0] - 2026-11-26

### Added

- Done and resolved tasks are deleted at startup once they have been closed longer than `todo.closed_max_age` (default 90 days; 0 keeps them all), so `tasks.html` and `tasks.json` stop growing. Won't-do tasks are always kept, since they stop a dismissed finding from coming back. A task whose finding reappears is created again, as it would have reopened anyway; an AI suggestion marked done can likewise return if `analyze -t` suggests it again.

## [0.45.2] - 2026-11-26

### Changed

- Internal: tests for the history and system scan adapters, the carried-over apt/snap/flatpak results and the repos cache bring `internal/core` coverage from 79.6% to 89.5%. No user-visible change.

## [0.45.1] - 2026-11-26

### Changed

- Internal: planning and verifying the stale-runtime cleanup of `audit packages update` and `runtimes migrate`, and the rule for remembering the node major, moved from the command layer into `internal/packages` with their own tests. No user-visible change.

## [0.45.0] - 2026-11-26

### Added

- Package views date the installed version too: for a package behind its latest release, RELEASED reads e.g. "7 days ago (yours 1 month)", and `audit packages info` shows the installed version's release date. PyPI, npm and crates.io supply it on the next registry lookup (npm and crates.io fetch their full record once more per package to fill it in); the Go proxy, rubygems and GitHub releases stay undated. The database moves to schema version 3 (a column added to the registry cache), so an older audit binary refuses it afterwards.

## [0.44.0] - 2026-11-26

### Added

- `--diff`/`-w` on every scanning command shows the findings added, resolved and changed in severity since the previous saved run of the same command and scope (keyed by command, check and subject, like ignore rules and tasks). It reads saved runs only, unless `-r` is given to scan first; `-m` and `-k` filter both runs; `-j` prints it as JSON.
- `audit history runs diff A [B]` compares two saved runs of one command, or a run with the one before it.

## [0.43.0] - 2026-11-26

### Added

- `R` on the dashboard (`tui.keys.rescan_stale`) rescans every stale or never-run command, the ones `audit -r` would, one after another: the row being scanned shows the spinner, queued rows are marked, the status line counts them off, and a failed scan is reported at the end without stopping the rest. The packages question about apt, snap and flatpak is asked once for the whole sweep.

## [0.42.3] - 2026-11-26

### Changed

- Internal: `audit history` and `audit history prune` now share one parser for record byte ranges and one classifier, so the entries a scan reports as multiline or pattern matches are exactly the ones prune removes; a test holds them to that.

## [0.42.2] - 2026-11-26

### Changed

- Internal: the scanning commands are wired from one table (`cmd/audit/cmd/scanners.go`) that builds their cobra commands and the scanners the dashboard, fzf and `todo fix` rescan with; a test checks it against the command list and scope flags. No user-visible change.

## [0.42.1] - 2026-11-26

### Fixed

- `audit packages bins install` skips symlink members of a zip release instead of writing the link target out as a regular file, and removes its temporary file when copying the new binary fails. The download, checksum, unpack and replace steps moved from the command layer into `internal/packages`, where they are tested on their own.

## [0.42.0] - 2026-11-26

### Changed

- `audit packages outdated` leads with the package table instead of printing every finding first; a line counts the findings and names `audit packages -l` for them, and `-m` or `-k` still lists the filtered findings. The default `audit packages` report ends with how many packages are behind and the command that lists them.

## [0.41.2] - 2026-11-26

### Fixed

- After `audit packages update -M uv` (or any narrowed update), `audit packages -l` shows the updated versions: the rescan that follows an update covers every manager, looking up only the attempted packages again, instead of saving a uv-only run the saved views skip.

## [0.41.1] - 2026-11-26

### Fixed

- After `audit todo fix` on an apt, snap or flatpak task, the rescan includes the system managers even under `packages.system_managers: ask`, so a fixed task closes. The fzf interface's packages rescan asks whether to include them, as a packages scan on the command line does, instead of leaving them out.

## [0.41.0] - 2026-11-26

### Added

- `shell_history.formats` names the format (zsh, bash or fish) of a history whose name and content do not tell, such as a plain zsh history under another name, which used to be read as bash and lose its multiline records. The history summary lists the format each file was read as and whether it was detected or configured.

## [0.40.0] - 2026-11-26

### Changed

- `audit todo --serve`: the printed link works once. Opening it sets an HttpOnly, SameSite=Strict session cookie and redirects to a URL without the token; a second use is refused, so a token read from `xdg-open`'s command line by another local user cannot be used unnoticed. Reloading the page keeps working through the cookie; restart the server for a new link.

## [0.39.0] - 2026-11-26

### Changed

- `audit todo fix` (and **F** in the task editor) passes an earlier `audit todo explain` answer for the same task and findings, at any analysis level, to the AI session as context, encoded and marked as an earlier answer rather than instructions. Nothing extra is asked of the AI; the answer comes from the cache.

## [0.38.0] - 2026-11-26

### Added

- The dashboard shows a line under the command list saying what the selected command scans for, taken from the command's own help so the two agree.

## [0.37.0] - 2026-11-26

### Changed

- `audit todo` and the fzf task list mark each priority (`● high`, `◇ suggestion`) and, with `display.nerd_fonts`, show the command's icon, as the task editor does.

## [0.36.0] - 2026-11-26

### Changed

- Package tables have a GAP column (patch, minor, major, update or ahead), so how far behind a package is reads without color, with `-n` or in a pipe; each manager's header counts the packages behind.

## [0.35.2] - 2026-11-26

### Fixed

- `audit packages bins install` refuses a tracked binary that is a symlink, naming its target, instead of installing a second copy or replacing the link with a file and leaving its target behind. After an install it notes when another copy of the binary comes first on PATH.

## [0.35.1] - 2026-11-26

### Fixed

- `audit history` and `history prune` read zsh histories as zsh writes them (metafied), so a `shell_history.patterns` entry with non-ASCII text such as `→` matches, and duplicates compare the commands as typed.

## [0.35.0] - 2026-11-26

### Changed

- `audit history sync` refuses when histdb is empty, and when histdb has fewer entries than the history file (it only knows the commands since it was installed), unless `-F`/`--force` is given; it prints both counts first. It replaces the file under the same locks and checks as `history prune`, prints the backup's path, keeps the new file's modification time (it used to restore the old one, hiding the change from shells), and writes commands metafied as zsh does, so non-ASCII commands such as `ă` or `→` read back intact. `-f`/`--file` names the file; otherwise the first configured history that reads as zsh is used, so a custom name such as `~/.histfile` is found.

## [0.34.0] - 2026-11-26

### Added

- The project is licensed under the MIT license (`LICENSE`), which release archives now include.

## [0.33.0] - 2026-11-26

### Changed

- `audit packages outdated` says how complete its answer is: how many packages it could check, how many were never looked up, failed, or have versions that do not compare, and how old the registry data is, with the command that looks the rest up. An empty list no longer reads "No known outdated packages" when some were never checked, and stale apt lists are called out with the command that refreshes them (`--force` does not).

## [0.32.1] - 2026-11-26

### Fixed

- `audit files clean` checks each target of the saved scan again before acting: duplicates and the copy that stays are re-hashed, so an edited or deleted kept copy never leaves the others trashed; a build directory changed since the scan (a new install) is skipped; and a target reached through a symlinked directory outside `files.roots` is refused. Planning from a scan older than `stale.warn` prints a warning.

## [0.32.0] - 2026-11-26

### Changed

- GitHub releases are published only after the tagged tree passes `go vet` and the race tests, and the release fails on an untidy `go.mod` instead of tidying it mid-release. The release notes' header describes the current tool.

## [0.31.0] - 2026-11-26

### Added

- Unknown config keys are reported instead of silently ignored: every command warns about them (the fzf callbacks excepted), and `audit config` exits 1 after printing the configuration. Keys earlier versions used say where the setting lives now: `ai.command` and `ai.model` are `ai.claude.command` and `ai.claude.model`.

## [0.30.2] - 2026-11-26

### Fixed

- Bash histories with CRLF line endings are read as timestamped, so multiline records keep their boundaries in `audit history` and `history prune`. A record whose first command line is blank now starts at that line, so its location and line count are right.

## [0.30.1] - 2026-11-26

### Fixed

- `shell_history.files` and `shell_history.histdb` are always made absolute: `${XDG_DATA_HOME}` (braced) falls back to `~/.local/share` when unset like `$XDG_DATA_HOME` already did, instead of becoming `/fish/fish_history`, and a relative path is taken from the home directory. A configured relative path used to be rejected by `audit history prune` as "not in shell_history.files".

## [0.30.0] - 2026-11-26

### Changed

- Every packages scan (`audit packages -r`, the dashboard's rescan, `audit -r`) now looks up the registry entries older than `packages.registry.max_age`, as `outdated` does, instead of only reading the cache. A plain rescan used to leave uv, pnpm, cargo, go, gem and gh versions (and the export's `checked_at`) as old as the last `outdated` or `registry` run. Saved views (`-l`, `-R`, `-s`, `-j` without `-r`) still only read the cache.

### Added

- `packages.registry.refresh_on_scan` (default `true`): set it to `false` to keep packages scans offline, as before.

## [0.29.2] - 2026-11-26

### Fixed

- `audit history prune` now holds the locks zsh honors while it replaces a history: `$HISTFILE.LOCK` (zsh's default) and an fcntl lock (`HIST_FCNTL_LOCK`). Its flock alone was ignored by zsh, so a shell saving during a prune could write to the file being replaced and lose those lines. A zsh saving meanwhile now waits and appends to the new file. Lines a lock-free writer such as bash appends just before the replacement are copied onto the new file, and the directory is synced so the replacement survives a crash.

## [0.29.1] - 2026-11-26

### Fixed

- A list view that cannot read its saved data or cache (`packages -l`, `packages outdated`, `repos -l`, `files -l`, `configs -l`, `scripts -l`, `ai -l`, `environment -l`, `packages registry -l`, `repos refresh -l`) now fails with the error instead of logging a warning and exiting successfully without the list.

## [0.29.0] - 2026-11-26

### Added

- `summary.json` in the export directory has a `packages` block: per manager, whether it is available, how many packages are installed, how many are outdated, counts by gap (current, patch, minor, major, update, ahead, unknown), how many were never looked up, and when the registry was last checked. A dashboard no longer has to parse the much larger `packages.json` for these numbers. `schema_version` stays 1, since nothing was renamed or removed.

## [0.28.0] - 2026-11-26

### Added

- `ai.cache_max_age` (default `2160h`, 90 days; `0` keeps everything): cached AI answers older than this are deleted when audit starts. Each changed set of findings added an entry that was never read again, so the cache only grew.

## [0.27.8] - 2026-11-26

### Fixed

- `audit environment` writes the login shell's environment dump and its timing and stats files inside a private (0700) temporary directory. The side files used to be created by the shell in shared `/tmp` under names derived from a visible file, open to a planted symlink.

## [0.27.7] - 2026-11-26

### Fixed

- A command that crashes or is killed (SIGSEGV, an OOM kill) is reported as "killed by SIGSEGV", and one stopped with Ctrl-C as "interrupted", in update, sync and clean results and AI errors, instead of "timed out".

## [0.27.6] - 2026-11-26

### Fixed

- Saved action runs are kept per kind: `history` now bounds package updates, runtime updates, migrations, repo syncs and cleanups separately, so a run of frequent package updates no longer evicts the last sync or cleanup and leaves its `--last` empty.

## [0.27.5] - 2026-11-26

### Fixed

- `data_dir` expands `~/` and `$VARS` like `export.dir`, and a relative path is refused. `data_dir: ~/...` used to create a separate, empty database under a literal `~` folder in whatever directory audit was run from.

## [0.27.4] - 2026-11-26

### Fixed

- `audit files clean` empties the trash before moving orphaned data, old downloads and duplicates into it. With `-C all` (or `trash` together with any of those) it used to empty the trash last, deleting the files it had just said were moved to the trash.

## [0.27.3] - 2026-11-26

### Fixed

- A stable install is no longer offered a prerelease as its latest version. npm's `latest` dist-tag (for example `node` at `27.0.0-alpha`) and a prerelease `info.version` on PyPI are replaced by the newest stable release; crates already worked this way. A prerelease install is still offered newer prereleases.
- `audit packages update` installs the planned version of a pnpm package (`name@X.Y.Z`) instead of `name@latest`, so it can no longer install a prerelease the plan did not show.

## [0.27.2] - 2026-11-05

### Fixed

- The test suite no longer depends on the machine's `/etc/pip.conf`, which failed it on GitHub's runners.

## [0.27.1] - 2026-11-05

### Fixed

- CI lint passes again: it uses the same golangci-lint version (v2.15.0) as the documented install command, and two file-descriptor conversions in `audit history prune` are annotated, so CI reaches its test and build steps.

## [0.27.0] - 2026-11-05

### Added

- `packages.system_managers` (`ask`, `always` or `never`, default `ask`) decides whether package scans include apt, snap and flatpak. Under `ask`, `audit packages`, `packages outdated`, `packages update` and `audit -r` ask before scanning in a terminal, and a dashboard rescan of packages asks with `y`, `n` or `esc`. Runs with no terminal, `-q` and `-j` skip them without asking, and `packages update -y` does too.
- `--system`/`-S` on `audit packages`, `packages outdated` and `packages update` includes the system managers for one run; `--system=false` leaves them out.
- A scan that skips the system managers keeps their last results, marked `not rescanned; checked 3 days ago`, and their tasks stay open. Kept packages are never updated from. Under `never` they are dropped and their tasks resolved.
- `audit packages update` runs Go updates through `gup update` and cargo updates through `cargo install-update --locked` when those tools are on PATH, and falls back to `go install` and `cargo install --locked` otherwise.

### Changed

- apt, snap and flatpak left the default `packages.managers`; `packages.system_managers` governs them even where `packages.managers` lists them.

### Fixed

- A narrowed scan such as `audit packages -M apt -r` no longer replaces the results that `audit packages -l`, the dashboard and exports read; those now always use the latest full run. This applies to `audit system --only` too.
- The LATEST column shows the available version of apt, snap and flatpak packages instead of staying blank.

## [0.26.0] - 2026-10-27

### Added

- `audit todo fix ID`, `F` in the task editor and `alt-f` in fzf: fix a task in an interactive `claude` or `codex` session that starts with the task and its findings, with the CLI's own permission prompts. Tasks a built-in action covers are pointed at it. When the session ends, audit rescans the task's command and says whether the task resolved.

### Changed

- The task editor colors priority and status, marks priorities and command icons as the dashboard does, and, opened from a dashboard row or a report, lists that command's tasks first above an "other commands" divider.

## [0.25.0] - 2026-10-22

### Fixed

- Outdated-package preview and update hints select only displayed packages and preserve manager filters, including text-filtered and saved views.

### Changed

- Repeated shell commands no longer create history issues; all historical entries are retained and counted. Histdb total, host and session statistics appear under the history summary.

## [0.24.0] - 2026-10-22

### Added

- `audit history` reports histdb totals by database, host and session and warns when configured history files appear behind. `audit history sync` rebuilds the zsh history file from histdb, preserving timestamps and durations with a private backup.

## [0.23.0] - 2026-10-22

### Added

- Shell-history scanner in `audit history` and the dashboard: duplicate entries within each file, large multiline entries, and configured literal substring matches. `shell_history` configures paths, patterns and limits. Supports zsh, timestamped bash multiline records and fish; saves counts and file locations without command text or pattern values.
- `audit history prune`: preview and confirm removal of duplicate, large multiline or pattern-matched records, with private backups, atomic replacement, changed-file and lock checks, ignore rules, and a rescan afterwards.
- `audit packages outdated`: refresh installed/registry versions and show outdated packages, with manager/text filters, forced registry refresh and saved-result views; uses the existing `packages update` workflow for all or selected packages.

### Changed

- Saved audit run listings move from `audit history [COMMAND]` to `audit history runs [COMMAND]`; the existing `history` retention setting is unchanged.

## [0.22.1] - 2026-10-21

### Fixed

- `audit repos refresh` and `audit repos sync` ran git with an environment holding only `GIT_TERMINAL_PROMPT` and `GIT_SSH_COMMAND`, so every fetch (and every sync step) failed with `git: command not found`. They now run in the scan's environment with those two set on top.

## [0.22.0] - 2026-10-21

### Changed

- The collapsed report in the dashboard packs each summary group onto as few lines as fit (`zsh  540 aliases  1890 functions ...`), numbers first and notes left to the expanded view; environment's summary goes from about 40 lines to 6. Printed reports and `--summary` keep the full columns.

## [0.21.0] - 2026-10-21

### Added

- `audit -r/--rescan` rescans every command whose results are stale or missing, then prints the summary; `-a/--all` rescans every command, `-O/--only` takes command names. `packages` scans first (configs reads its inventory), the rest `scan.concurrency` (default 3) at a time. A terminal shows one live line per command; a failed scan does not stop the others, and the exit status says it failed.

## [0.20.0] - 2026-10-20

### Added

- `-G/--nerd-fonts` and `display.nerd_fonts`: Nerd Font icons for commands, report sections, summary groups, severities and priorities. Without them, Unicode markers stand for severities (`◉ ● ▲ ◆ ○`) and priorities (`● ◐ ○ ◇`).

### Changed

- The dashboard and `audit --summary` line finding counts up in one column per severity and open tasks in one per priority, each marker and count in a muted shade of its color, blanks where a command has none, and `✓ none` for a run that found nothing. Report headers show their counts with the severity markers.

## [0.19.0] - 2026-10-20

### Added

- The dashboard's report screen opens collapsed: one line per finding (a colored severity marker, the check and the message) and only the summary of the shell in `$SHELL`. `x` (`toggle_details` in `tui.keys`) expands every finding with all its detail lines and both shells' stats, and collapses them again, keeping the scroll position.

### Changed

- `-v/--verbose` no longer lifts the `display.details` cap on printed reports; it only shows info logs (and package sources and executables in `audit packages`). The dashboard's expanded report shows every detail line.

## [0.18.0] - 2026-10-20

### Changed

- Report summaries are laid out as columns: dim labels, numbers in bold and right-aligned, and what qualifies them (`1936 (notty)`, `7 unexpected line(s)`, `105 mine`) dimmer after them. Environment startup rows drop `exit 0` and a zero output count.
- Terminal output (reports, task lists, the dashboard and fzf) shows paths under your home directory as `~`. JSON exports and HTML reports keep full paths.

### Added

- Summary stats carry an optional `note`, and `extra` on lines only the expanded view shows (the stats of a shell other than `$SHELL`), in the run JSON and the export files.

## [0.17.3] - 2026-10-20

### Fixed

- `ai.hook_broken` no longer reports a hook command that starts with a shell builtin or keyword (`cd`, `[`, `if`, a subshell) as a program that is not installed.

## [0.17.2] - 2026-10-20

### Fixed

- `ai.hook_broken` splits a hook command the way sh does (quotes, backslash escapes, `~` and `$VAR`), so a script path with spaces is checked whole. A word using a variable that is only set when the hook runs, such as `$CLAUDE_PROJECT_DIR`, is no longer reported as missing, and a command that leaves a quote open is reported.

## [0.17.1] - 2026-10-20

### Fixed

- `ai.hook_broken` no longer reports a Claude Code hook whose script path is quoted (`"\"$HOME/bin/hook\""` in settings.json) as missing, and now checks a quoted script argument too.

## [0.17.0] - 2026-10-20

### Added

- An fzf interface for the dashboard and the task editor: `tui.interface: fzf`, or `-F`/`--fzf` on bare `audit` and `audit todo` (`--fzf=false` for the TUI). The command list previews saved reports; the task list previews tasks and changes them through alt- keys (`tui.fzf_keys`, validated like `tui.keys`), reloading after each change. Needs fzf 0.51 or later.

## [0.16.0] - 2026-10-20

### Added

- `audit environment` counts what each login shell defines once startup is done, with and without a terminal: aliases, functions, parameters, exported and integer variables, arrays, PATH entries, programs on PATH, commands, completions and key bindings, plus fpath entries, widgets and zinit plugins and snippets in zsh. Each count is a summary row, with the no-terminal count when it differs. Only names are collected.
- New environment checks: `shell.alias_broken` (an alias runs a command that does not exist; one rolled-up task with a file:line per definition), `shell.alias_shadows` (info: aliases that hide a program of the same name), `shell.fpath_missing`, `shell.fpath_duplicate`, and `shell.notty_definitions` (info: fewer aliases or functions without a terminal).

## [0.15.0] - 2026-10-20

### Added

- Configurable dashboard and task editor keys: `tui.keys` binds each action to any number of keys, `[]` unbinds one, and setting one action keeps the defaults of the rest. Conflicts on a screen, unknown actions and `ctrl+c` are config errors, and the help line is built from the bindings. `man audit` (KEYS) lists the actions.
- `g`/`G` (`home`/`end`) jump to the top and bottom of reports, task details and explanations.

### Changed

- `d` no longer scrolls half a page in reports and explanations (it marks a task done in the task list, and one action now has the same keys on every screen); `ctrl+d` still does. `l`/`right` no longer scroll reports sideways.

## [0.14.2] - 2026-10-20

### Fixed

- The source tree no longer ships `cmd/audit/cmd/tool-v2.0-linux-amd64.tar.gz`, an archive left behind by an early version of the bins install test.
- `CLAUDE.md` lists every scanning command and package; `TODO.md` holds the roadmap and known issues with priorities.

## [0.14.1] - 2026-10-20

### Fixed

- `audit environment` also leaves files under `scripts.roots` that a shell sources at startup to `audit scripts`, so no file is linted by both commands.

## [0.14.0] - 2026-10-20

### Changed

- `audit environment` no longer parses or shellchecks files under `scripts.roots` that no shell sources at startup; `audit scripts` owns them, so the same file no longer shows up in both commands' lint tasks.

## [0.13.0] - 2026-10-20

### Added

- Tasks page: `audit todo -H` writes `tasks.html` next to the reports with search, priority cards, status/command/source filters, grouping, sorting and expandable details, linked from the index and rewritten whenever the database changes; `-o` opens it. `audit todo -s` serves it on 127.0.0.1 (`-P` port) with status buttons and note editing, behind a per-run token and a loopback Host check. `audit -H` writes it too.
- `audit todo show ID -l` prints only the detail lines, `FILE:LINE: message` for lint tasks, ready for `vim -q`.
- Task editor: `enter` shows a task's every field and detail line; `v` opens its file locations in `$VISUAL`/`$EDITOR` (a quickfix list in vim and neovim).

### Changed

- shellcheck and parse errors (`shell.shellcheck`, `shell.syntax`, `script.shellcheck`, `script.syntax`, `config.syntax`) become one task per check and priority, such as "Fix shellcheck errors in 20 shell files", instead of one task per file; the details list every file and line. The per-file tasks resolve on the next scan.

## [0.12.0] - 2026-10-19

### Added

- `audit ai`: AI CLIs (claude, codex, gh copilot, aichat, ollama) with versions and login state, provider keys in the environment by name, ollama's server and models, MCP servers from Claude Code, Codex and mcphub (`ai.mcp_missing`), Claude Code hooks with missing programs or scripts (`ai.hook_broken`), allow rules that permit any command (`ai.permissions_broad`), large instruction files (`ai.instructions_large`, `ai.instruction_limit_kb`), and AI projects from repos.roots plus Claude Code's session directories (markers, git state, commands, skills, agents, MCP servers, sessions; `ai.stale_sessions`). `-p/--ping` sends one tiny request per logged-in provider.

## [0.11.0] - 2026-10-19

### Added

- `audit scripts`: inventories scripts under `scripts.roots` (~/bin, ~/.local/bin, ~/.config/*/scripts), describes each from its header comment or docstring, and checks them without running them: shellcheck (batched), `zsh -n`, a Python ast parse plus ruff syntax rules, `node --check`, `luac -p`, `ruby -c`, `fish -n`, missing shebang interpreters, missing exec bits, CRLF endings, PATH shadowing, commands not installed (heuristic) and dead scripts (suggestion). `-f/--find` filters the list. Config section `scripts`.
- `audit scripts describe [script...] [-a] [-A]` fills missing descriptions through the AI CLI in batches of ten, cached by content hash; `audit scripts info SCRIPT`.

## [0.10.0] - 2026-10-19

### Added

- `audit configs`: parses json/jsonc/yaml/toml/ini/xml files under `configs.roots` (`config.syntax`), runs read-only validators (`git config --global --list`, `ssh -G`, `systemd-analyze --user verify`, `i3 -C`, `sway -C`, `fish -n`, `tmux source-file -n` with a running server; `config.validator`), flags readable files holding credential-looking values by key name only (`config.permissions`), and matches every ~/.config entry and home dotfile to its program (inventories, apt with dpkg file lists, flatpak, snap, PATH) so orphans are reported with a likely apt package (`config.orphaned`). `-O/--orphans` lists them. Config section `configs`.
- `audit configs clean [path...]`: moves orphaned configs to the trash, confirmed, verified and saved like other cleanups; ignored orphans are never planned.

### Changed

- `just release` reinstalls the binary (`just install`) after pushing the tag, so `audit` on PATH is always the latest release.

## [0.9.0] - 2026-10-19

### Added

- `audit files clean [path...] [-C categories]`: plans the cleanup of the saved files results. Default categories `cache` (each cache's own cleaner, `sudo -n` for apt, the journal and snap revisions, else deleted), `build` and `cores` (deleted); opt-in `orphaned`, `downloads`, `duplicates` (to the trash with `gio trash`, the first duplicate kept) and `trash` (emptied). Targets must exist, lie inside `files.roots` and be neither a root nor home. Confirmed, verified and saved like updates (`-N`, `-y`, `-x`, `-j`, `-L`, `-e`).

## [0.8.0] - 2026-10-19

### Added

- `audit files`: one parallel, single-filesystem walk of `files.roots` measuring allocated space, the largest directories, and reclaimable space: tool and system caches (uv, pip, go, pnpm, npm, yarn, cargo, thumbnails, apt archives, the journal, disabled snap revisions, docker), idle projects' build and dependency directories (tools' own installs excluded), data of programs that look uninstalled, large files, old downloads, the trash, hash-confirmed duplicates, core dumps, empty directories and broken links. Git internals, caches, dependency trees and repo working trees are never offered as large files or duplicates. Config section `files`.

## [0.7.0] - 2026-10-19

### Added

- `audit system` parts `storage` (space and inode fullness per mount, read-only remounts, zfs pool health; opt-in `system.storage.smart` runs `smartctl -H` and btrfs device stats through `sudo -n`), `resources` (PSI memory/I/O/CPU pressure, available memory, swap, OOM kills in the last week, load against cores, temperatures near critical, thermal throttling, battery wear), `updates` (reboot required, newer kernel installed than running, pending security updates, failed unattended-upgrades/apt-daily runs and recent log errors, old kernels beyond `system.keep_kernels`) and `security` (no active firewall, ports listening beyond loopback with risky services as warnings, `~/.ssh` permissions and passphrase-less keys, world-writable PATH entries, clock sync). Config `system.storage.{warn_pct,error_pct,smart}` and `system.keep_kernels`.

## [0.6.0] - 2026-10-19

### Added

- `audit repos sync [repo...]`: fetches (unless `-o/--offline`), then plans per repo `set-url` after a GitHub rename or transfer (same URL form), `set-head` plus a local branch rename and new upstream after a default-branch rename, `fast-forward` (`git merge --ff-only`) for clean repos behind their upstream, `push` for your own repos that are only ahead (`-p/--push`) and `move` to the ghq path with links repointed (`-m/--move`, never onto a taken path). Dirty, mid-operation and diverged repos are listed with the reason and left alone. Confirmed and verified like package updates (`-y`, `-N`, `-x`, `-j`, `-e`); results are saved and `-L/--last` shows them.

## [0.5.0] - 2026-10-19

### Added

- `audit repos`: finds git repositories under `repos.roots` (ghq root and home to `repos.max_depth`, skipping `repos.exclude`) and checks them with local git only (remote URLs saved without credentials): operations in progress, uncommitted changes, unpushed commits, no remote, duplicate clones, behind, untracked, stashes, no upstream, detached HEAD, stale fetch, ghq layout, broken links in `repos.link_dirs`, plus `repo.missing`, `repo.moved`, `repo.default_branch` and `repo.archived` from the GitHub cache. The list shows branch, state, last commit, last fetch and tags (mine/others, host, language, local, fork, archived, GitHub topics); `-t`, `-f`, `-O mine|others|OWNER`, `-d`, `-u` filter it.
- `audit repos refresh [-F] [-N]` fetches every repo (concurrent, non-interactive) and refreshes GitHub data with batched `gh api graphql` queries; `repos tag REPO TAG... [-d]`, `repos info REPO`.
- Config section `repos` (`roots`, `max_depth`, `exclude`, `link_dirs`, `ghq_root`, `concurrency`, `fetch_timeout`, `stale_fetch`, `meta_max_age`); `repos.json` export file.

## [0.4.0] - 2026-10-19

### Added

- `packages` phase 5b: loose binaries (`bins` manager, on by default) are the regular executables in `packages.scan_dirs`, with kind `elf` or `script`. `audit packages bins` lists them; `bins track NAME OWNER/REPO[:ASSET-GLOB] [-s VERSION]` records a GitHub origin (version from `NAME --version` unless given) and looks the latest release up; `bins untrack NAME`; `bins install NAME [-r TAG] [-k] [-F]` downloads the asset with `gh release download`, verifies its sha256 (GitHub digest or the release's checksum file; refused without one unless `-k`), unpacks tar/zip/gzip in process (tar.xz and tar.zst through `tar`, members kept inside the work dir), replaces the binary atomically and keeps the old one under `<data_dir>/bins/`. Tracked binaries get registry lookups and are planned by `packages update`.
- Check `bins.untracked`: compiled loose binaries with no recorded origin (one task).

## [0.3.0] - 2026-10-19

### Added

- `packages` phase 5a: apt, snap and flatpak managers (on by default). apt inventories manually installed packages plus anything upgradable (`dpkg-query`, `apt-mark`, `apt list --upgradable` over the cached lists), snap uses `snap refresh --list`, flatpak covers system and user installations with `flatpak remote-ls --updates`. Scans never use sudo. Pending updates show in LATEST and `--outdated` and count as `registry.outdated` (gap `update` when the versions do not say how far), never as major.
- `packages update` updates them with one command per manager (`sudo -n apt-get install -y --only-upgrade ...` non-interactively, keeping config files; `sudo -n snap refresh ...`; `sudo -n flatpak update --system ...`; `flatpak update --user ...`), verifying each package. apt lists are refreshed first (`sudo apt-get update`) when apt is covered. Sudo is authenticated once (`sudo -v`, password on the terminal) and kept alive; without a terminal or cached credentials the root items are skipped with the reason. Held apt packages are skipped.
- Checks `apt.stale_lists` (lists older than a week) and `apt.held` (held packages with upgrades waiting).

## [0.2.0] - 2026-10-19

The project is renamed from `sysaudit` to `audit` and restructured around saved, task-tracked scans.

### Added

- Subcommands `system`, `environment`, `packages`, `todo`, `history` and `config`. Bare `audit` opens a Bubble Tea dashboard in a terminal and prints the summary otherwise; `-s/--summary`, `-H/--html` and `-o/--open` work on the root.
- `environment`: captures each login shell with and without a tty, traces sourced startup files, times start-up, and checks PATH, environment variables and startup scripts (syntax, shellcheck).
- `packages`: inventory and checks for uv, pnpm, cargo, go, gem and gh (ported from the Python `pkgm` prototype, phase 1).
- SQLite store (`$XDG_DATA_HOME/audit/audit.db`) for runs, findings, tasks and the AI cache; `history` setting prunes old runs.
- Freshness: a bare scan command reuses saved results younger than `stale.warn` and rescans otherwise; `-R/--report`, `-l/--list`, `-s/--summary`, `-j/--json` never scan unless `-r/--rescan` is given. Saved results carry an age banner, yellow when stale and red when old.
- Tasks: findings become tasks by severity (high, medium, low, suggestion); info findings share one task per check. Rescans add and resolve tasks; user statuses (in progress, done, won't do) persist. Narrowed scans only resolve tasks of the parts they scanned. `audit todo` lists, filters, shows, sets, notes, adds and removes tasks; `-i` opens the task editor.
- `ignore` config rules (`command:check:subject`, `command:check`, `check`), re-applied when saved runs are shown.
- Self-contained HTML reports per command plus an index page, with severity and text filters and light/dark themes.
- `-a/--ai`, `-A/--ai-refresh`, `-L/--level`: opt-in review through the `claude` CLI (`claude -p`, tools disabled, no session persistence), cached by prompt hash.
- `-m/--min-severity` and `-k/--check` filters; `-W/--width`, `-n/--no-color`, `-c/--config` global flags.
- `audit config` prints the effective configuration; `--init` writes a commented starter file.
- The first run creates `~/.config/audit.yaml` with every default written out and commented. A file passed with `-c` is never created; a missing one is an error.
- Config keys `display.details`, `ai.max_details`, `system.log_max_lines`, `system.log_patterns`, `system.programs`, `system.procs.*`, `system.services.*` and `environment.shellcheck.{severity,exclude}`, replacing values that were hard-coded.
- `packages` runs against the environment of a fresh login shell (`packages.env: login`, the default; `process` restores the old behaviour), so a terminal opened before a PATH change no longer reports stale problems. If the shell cannot start it falls back and reports `packages.login_env`. The summary shows which environment was used.
- `packages` phase 2: `audit packages registry [pkg...]` looks packages up on PyPI, npm, crates.io (sparse index, API only on new releases, one request per second), the Go module proxy (honours `GOPROXY`, `GONOPROXY`, `GOPRIVATE`), rubygems.org and GitHub through `gh`, and caches latest version, release date, description, repository, homepage, license, keywords and deprecated, yanked and archived status in the store. `-F/--force` ignores cache age; `-a/--ai-tags` and `-A/--ai-retag` tag packages through the `claude` CLI from the `packages.tags` vocabulary.
- The packages inventory shows LATEST (colored by how far behind), RELEASED (age of the latest release) and TAGS, read from the cache with a header saying how old it is; plain scans never contact a registry. The HTML report adds tag, text and outdated filters.
- `audit packages -t/--tag`, `-f/--find`, `-u/--outdated` filter the inventory and imply `--list`; `--json` adds the annotated inventory as `packages`.
- `packages` phase 3: `audit packages update [pkg...]` updates outdated packages one at a time with each manager's command (`uv tool upgrade`, `pnpm add -g NAME@latest`, `cargo install --locked`, `go install PKG@latest`, `gem update --user-install`, `gh extension upgrade`) behind a progress bar with a status line per package. It refreshes the registry cache first, prints the plan and asks `[y/N]` (`-y/--yes` skips it and is required without a terminal; `-N/--dry-run` stops after the plan with the commands). Major releases need `-m/--major`; git and path installs and `packages.update.exclude` entries are skipped; `-x/--stop-on-error` stops at the first failure. Updates are verified against a fresh inventory, so a command that exits 0 without changing the version fails. Results and the tail of failed output are saved; `-L/--last` shows the last update, the `packages` report shows its counts, and a failed attempt is noted on the package's outdated task. Config `packages.update.timeout` (15m) and `packages.update.exclude`.
- `audit packages info <pkg>` and `audit packages tag [<pkg> [tag...]] [-d]`. Automatic tags (manager, runtime, `git`, `local`, `mine`) are derived; user and AI tags are stored.
- Checks `registry.outdated` (one task per manager), `registry.major_behind`, `registry.deprecated`, `registry.yanked`, `registry.archived`, `registry.unmaintained` and `registry.error`.
- Config keys `github_user`, `packages.registry.{max_age,metadata_max_age,concurrency,timeout,unmaintained_after}` and `packages.tags`.
- AI providers: `ai.provider` picks `claude` (as before) or `codex` (`codex exec --sandbox read-only --ephemeral` from an empty temp dir, prompt on stdin, told not to run commands); per-provider `ai.claude.{command,model}` and `ai.codex.{command,model}`; `-I/--ai-provider` overrides it for one run. Cache entries are keyed by provider too; existing claude entries stay valid.
- `audit analyze`: one AI review across every command's saved results, the open tasks and the last update's failures. `-t/--tasks` asks for structured suggestions (JSON schema) and files them as tasks with source `ai`, reconciled across runs without overriding statuses you set; scans never resolve them.
- `audit todo explain ID` and the task editor's `e` key: an AI explanation of one task with every detail of the findings behind it.
- `-e/--explain` on `packages update` and `packages runtimes update|migrate`, after a run with failures or with `-L`: an AI explanation of the failed items from their command output.
- `packages` phase 4: `audit packages runtimes` lists python, node, rust, go and ruby with their owner (uv, pnpm, rustup, system, manual), the newest release of the installed line and overall, and how many packages run on another version; releases come from `uv python list`, nodejs.org, go.dev and `rustup check`, cached in the store (`-F/--force` refreshes). `runtimes update [rt...]` runs `uv python upgrade MINOR`, `pnpm runtime set node VERSION -g` and `rustup update TOOLCHAIN`, within the installed line unless `-m/--major` (new python minor, newest node LTS); system-owned go and ruby are reported and skipped. `runtimes migrate [rt...]` reinstalls uv tools on the default python, pnpm globals after a node major change, and user gems from an old ruby ABI dir, plus with `-b/--rebuild` cargo and go binaries built by an older toolchain; afterwards it offers to trash stale runtime dirs (`gio trash`) and uninstall replaced python patches, kept under `-y` unless `-P/--prune`. Both confirm, verify against a fresh scan, save results (`-L/--last`) and share `-N`, `-y`, `-x`, `-j` with `packages update`.
- Check `runtime.outdated` (from the runtime cache). `runtime.drift` now covers pnpm globals after a node major change (audit remembers the major they were installed under), is a notice for uv and pnpm, and hints at `audit packages runtimes migrate`.
- `packages.json` in the export carries the runtimes; `updates.json` items carry `kind` (`package`, `runtime`, `migration`).
- Export files for dashboards and scripts: `summary.json`, `<command>.json`, `tasks.json` and `updates.json` in `export.dir` (default `$XDG_DATA_HOME/audit/export`), versioned with `schema_version`, written atomically after every command that saves something (also when it then fails) and on demand with `audit export [-d DIR]`. Raw scanner data and update command output are not exported. Config `export.enabled` and `export.dir`.
- `just release [patch|minor|major]` (`tools/release`): semver bump inferred from this file, dated section, `Release vX.Y.Z` commit, annotated tag, atomic push of `main` and the tag.
- A `justfile` with `build`, `run`, `install`, `test` (runner argument), `test-one`, `cover`, `lint`, `vet`, `fmt`, `fmt-check`, `check`, `manpage` and `clean`.

### Changed

- `ai.command` and `ai.model` move to `ai.claude.command` and `ai.claude.model`; the old keys are ignored, so `audit config --init --force` (or editing the file) carries a custom value over.

- The database schema is version 2 (`update_items.kind`); a version 1 database is upgraded in place on open.
- `audit packages update -L` shows the last package update, not a runtime update or migration.

- The "N task(s) updated" notice counts only tasks created, reopened, resolved or with new content; a rescan that only sees the same problems again is silent. Content changes now bump a task's `updated_at`.
- Registry findings carry the release date (`released 2026-10-13`, `no release since ...`) instead of a relative age, so task titles do not change every day.
- Config moves to `~/.config/audit.yaml`; environment overrides use the `AUDIT_` prefix.
- Shell start-up time excludes background jobs a startup file leaves running; the time is stamped by the shell itself.
- Task titles no longer repeat the subject when the finding message already starts with it.
- The `--procs`/`--services`/`--users`/`--logs`/`--programs`/`--all` switches are replaced by `audit system -O procs,services,users,logs,programs`.

### Removed

- The Anthropic SDK client and API-key configuration (`--tokens`, `--model`, `--claude-verbosity`, `--no-claude`); AI review now goes through the `claude` CLI and is off by default.
- Markdown file output (`--output`); use `--json` or the HTML report.
- The Makefile; use `just`.

### Previously unreleased

### Added

- End-to-end integration tests for `runRoot` covering `--version`, `--help` (asserts every flag is documented), `--procs --no-claude` smoke (stdout shape), `--procs --no-claude --output FILE` (markdown file shape), `--logs=invalid_source` (validation error), `--programs=typo` (validation error), `--users --no-claude`, `--all --no-claude`, and YAML config loading from `XDG_CONFIG_HOME`.
- `runRoot` now writes the stdout report to `cmd.OutOrStdout()` instead of `os.Stdout` directly so tests can capture output via `cmd.SetOut(buf)`. No behavior change for users — `OutOrStdout()` defaults to `os.Stdout`.

- `--programs` analyzers expanded from `{sshd, nginx}` to `{sshd, nginx, postgres, apache, docker, cron}`. Each new analyzer follows the existing skipped-when-absent pattern so a host that lacks the program produces a clean "no <X> config" note rather than an error.
  - **postgres**: globs `/etc/postgresql/*/main/postgresql.conf`, parses key=value directives, and audits `listen_addresses` (warns on `*` / `0.0.0.0`), `ssl off` (warning), `password_encryption md5` (notice; deprecated since PG 10), `log_statement all` (notice). Sibling `pg_hba.conf` adds two rules: `trust` auth method (critical) and plain `host` (non-`hostssl`) on a non-loopback address (warning).
  - **apache**: detects `apache2.conf` (Debian/Ubuntu) or `httpd.conf` (RHEL/Fedora). Runs `apache2ctl|apachectl|httpd|apache2 -t` for syntax. Reads main config plus `conf.d`, `conf-enabled`, `sites-enabled`, `mods-enabled` `*.conf` files. Findings: `ServerTokens Full|OS` (notice), `ServerSignature On` (notice), `TraceEnable On` (warning), `Options Indexes` (warning), deprecated `SSLProtocol` (error), weak `SSLCipherSuite` (RC4/DES/MD5/NULL) (error).
  - **docker**: parses `/etc/docker/daemon.json`. Findings: `tcp://` host without `tlsverify=true` (critical — anyone reaching the socket has root on the host), explicit `icc=true` (notice), `live-restore=false` (notice), `no-new-privileges=false` (notice), `json-file` log driver without `max-size` log-opt (notice — disk-fill vector). Parse failures themselves surface as an error finding so the user knows the engine is reading invalid JSON.
  - **cron**: walks `/etc/crontab`, `/etc/anacrontab`, and `/etc/cron.d/*`. Findings: world-writable cron file (critical), group-writable (warning), insecure `http://` curl/wget/fetch fetch in a job command (warning).
- `--programs` (no value) now defaults to every supported analyzer (was `sshd,nginx`).

## [0.1.0] - 2026-04-27

Initial release. Every spec subcommand switch is implemented end-to-end and exercised by tests.

### Added

#### Scanners

- `internal/scan/procs`: process scanner via `gopsutil/v4`. Surfaces zombies, high CPU, high memory, and high thread counts.
- `internal/scan/services`: systemd services on system and user buses via `systemctl --output=json` + `systemctl show`. Findings for failed, masked, load-error, missing-fragment, world-writable unit files, and high restart counts. Gracefully skips user scope when no session bus is reachable.
- `internal/scan/users`: parses `/etc/passwd`, `/etc/group`, and (best-effort) `/etc/shadow`. Findings for extra UID 0 users, UID/GID collisions, system accounts with login shells, members of privileged groups (`sudo`/`wheel`/`root`/`adm`/`docker`/`lxd`/`kvm`/`disk`, with the trivial `root`-in-`root` case suppressed), empty/locked password hashes, and loose mode/owner on the three system files. When `/etc/shadow` is unreadable, the scan continues with an info-severity finding noting that hash checks were skipped.
- `internal/scan/logs`: per-source dispatcher with bucketed pattern aggregation (Normalize collapses PIDs / IPs / UUIDs / hex / paths / numbers) and high-priority rules: kernel panic, OOM kill, hardware error, kernel BUG, segfault, I/O error, filesystem error, auth failure, sudo-not-in-sudoers, audit failed.
  - `journal` runs `journalctl` with the user's `--journal` passthrough flags plus a forced `--output=json` for stable parsing.
  - `dmesg` prefers `dmesg --kernel --ctime` and falls back to `/var/log/dmesg` when the kernel ring buffer is restricted.
  - `boot` reads `/var/log/boot.log`; falls back to `journalctl -b -p err` when the file is missing/empty.
  - `auth` reads `/var/log/auth.log`; falls back to `journalctl SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 -p info` (auth + authpriv facilities).
  - `kern` reads `/var/log/kern.log`; falls back to `journalctl -k` (kernel transport).
  - `misc` walks `/var/log/` recursively, skipping compressed archives (gz/xz/zst/bz2/lz4/zip/7z), `.journal` binaries, the `journal/` and `private/` subdirectories, files already covered by other sources, rotated tails (`*.log.1`, etc.), and per-file >5 MiB (with a truncation flag). Honors a global per-walk line cap so the walk terminates promptly.
- `internal/scan/programs`: per-program configuration audits.
  - **sshd**: parses `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` (first-occurrence-wins per OpenSSH semantics, Match blocks skipped). Findings: `PermitRootLogin yes` (critical), `PermitRootLogin without-password|prohibit-password` (notice), `PasswordAuthentication yes` (warning), `PermitEmptyPasswords yes` (critical), Protocol 1 (critical), `X11Forwarding yes` (notice), `PermitTunnel` non-no (notice), `LogLevel QUIET|FATAL|ERROR` (notice), `MaxAuthTries > 6` (notice). The `sshd -t -f` syntax check is run; the unprivileged "no hostkeys available" failure is downgraded to a note instead of a false-positive finding.
  - **nginx**: skipped gracefully when not on PATH. Otherwise runs `nginx -t` for syntax check and `nginx -T` for the effective config dump, then matches: `server_tokens on` (notice), `autoindex on` (warning), deprecated `ssl_protocols` (TLSv1/TLSv1.1/SSLv2/SSLv3) (error), weak `ssl_ciphers` (RC4/DES/MD5/NULL) (error).

#### CLI / Infrastructure

- `cmd/sysaudit` cobra CLI implementing the full subcommand-switch surface from the spec: `--procs`, `--services`, `--users`/`--groups`, `--logs[=LIST]`, `--journal=FLAGS`, `--programs[=LIST]`, `--all`, plus global `--verbose`/`--debug`/`--quiet`/`--output`/`--version` and Claude controls (`--tokens`, `--model`, `--analysis-level`, `--claude-verbosity`, `--no-claude`).
- `internal/log` wrapping `charmbracelet/log`, level driven by `--verbose`/`--debug`/`--quiet`.
- `internal/config`: viper-backed loader for `~/.config/sysaudit/config.yaml` (XDG-aware); CLI flags override config values; `ANTHROPIC_API_KEY` honored as a fallback.
- `internal/claude`: wraps `anthropic-sdk-go`. Honors token budget, analysis level, and verbosity. Renders the scan digest as a JSON-payload prompt with a level-tuned system prompt.
- `internal/report`: stdout (colorful via `lipgloss` + Claude analysis rendered with `glamour`) and Markdown file output. Honors `NO_COLOR`.

#### Build / Distribution

- `Makefile` targets: `build`, `lint`, `test` (with `TEST_RUNNER=go|gotestsum|gotestfmt|tparse`), `test-one`, `cover`, `manpage`, `tools`, `help`.
- `make manpage` renders `man/sysaudit.1` from `man/sysaudit.1.md` via `go run github.com/cpuguy83/go-md2man/v2` — pure Go, no pandoc required.
- `golangci-lint` v2 configuration with `errcheck`, `govet`, `staticcheck`, `revive`, `gocritic`, `gosec`, `unconvert`, plus `gofmt`/`goimports` formatters.
- GitHub Actions CI workflow: gofmt verification, `go vet`, golangci-lint pinned to v2.11.4, `make test` (race + count=1), `make build`, `make manpage`. Concurrency-grouped, contents:read only.
- GoReleaser v2 release workflow: linux amd64 + arm64 static binaries, ldflags-injected version, archives include README/CHANGELOG/manpage, checksums.txt, GitHub release with auto-derived changelog.

#### Documentation

- `README.md`: overview, quickstart, scanner table, configuration, dev cheat sheet, doc pointers.
- `man/sysaudit.1.md`: full manpage source with NAME/SYNOPSIS/DESCRIPTION/OPTIONS/CONFIGURATION/EXAMPLES/EXIT STATUS/FILES/ENVIRONMENT/SEE ALSO sections.
- `CLAUDE.md`: spec + package layout + conventions for Claude Code instances working in this repo.
