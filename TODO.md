# audit task list

Roadmap features first, then issues found in the code. Everything here is a
proposal to discuss, not a decision; items under "Decisions to make" need an
answer before work starts.
Every open item carries a priority, `(p1)` (high), `(p2)` (normal) or `(p3)` (low), and a `[category]`.
`(due YYYY-MM-DD)` adds a date and an OVERDUE flag. `~/.shell/scripts/todo-status`,
`/todo` and `/todo-pop` (sorted by urgency) read both.

Refreshed 2026-12-10 against 0.74.0. Checked items may be
implemented but not released yet. Issues below are based on source review;
suggestions describe proposed behavior rather than existing guarantees.

Reviewed: 2026-12-29

## Completed

### Completion follow-ups (completed 2026-12-29)

- [x] **Complete operands from audit's own data.** (p3) [feature] (added 2026-12-12) (done 2026-12-29 22:16)
  The zsh completion offers the literal values of the help spec, but operands that come from the
  database get only a message: task IDs (`todo show|set|note|rm|explain|fix ID`), package names
  (`packages info|tag|update|registry`), repos (`repos info|tag|sync`), scripts (`scripts info|describe`),
  tags (`packages -t`, `repos -t`), run IDs (`history runs diff`) and history backups
  (`history backups restore`). Each needs a fast read-only lookup (cobra's `__complete`, or the
  sqlite3 command at Tab time as musicman does), a summary per item and something to preview;
  `todo --cmd` could also offer `manual`.

### Tests, docs and CI (completed 2026-12-29)

- [x] **Speed up the real-shell capture tests.** (p3) [perf] (added 2026-12-29) (done 2026-12-29 22:16)
  `internal/environment` takes 14 to 20 s, nearly all in four tests run one after another
  (`TestCaptureRealBash`, `TestCaptureDurationExcludesBackgroundJobs`, `TestCaptureStatsRealShells`,
  `TestCaptureFilesArePrivate`). `t.Parallel()` where the test does not measure time would cut it.
- [x] **List `internal/gitfix` and `internal/schedule` in CLAUDE.md.** (p3) [docs] (added 2026-12-29) (done 2026-12-29 22:16)
  The architecture section names every other package under `internal/`.

### Packages (completed 2026-12-29)

- [x] **Shorten the update hints of `packages outdated`.** (p2) [feature] (added 2026-12-29) (done 2026-12-29 21:44)
  `cmd/audit/cmd/outdated.go` prints every displayed package by name in both the "Preview updates"
  and the "Update" line; with 293 outdated packages that is two lines of several thousand characters
  that bury the coverage line. Suggested: name packages only when `-f` narrowed the list and there are
  few of them, else print `audit packages update [--manager ...]`.

### Help format (2026-12-12) (completed 2026-12-12)

- [x] **Help and completion in help-format v1, with its completion data.** (p2) [feature] (added 2026-12-12) (done 2026-12-12 06:11)
  `audit`: the "--help format" and its "Completion data" rule in `~/.claude/CLAUDE.md` (settled with
  the musicman and fzf-tab sessions, 2026-12-11/12; fzf-tab's list and previews read it):
  - `--help`, `SUB --help`, `-h` and `help SUB` the same text: line 1 `NAME [SUB] - summary` (at most
    70 characters, no final period), then Usage, Description, Commands, Arguments, Switches,
    Environment, Files, Examples, See also; colored when it can be (CLICOLOR_FORCE, NO_COLOR),
    width from FZF_PREVIEW_COLUMNS/COLUMNS, under 300 ms (timed in the tests), no side effects.
  - A man page and zsh and bash completions from the same spec as the help; a test fails when one
    is missing or out of date.
  - Every completion item has a description and something to preview: subcommands their line-1
    summary and help, switches their Switches entry, literal values (modes, names, fields) a
    one-line summary and a `audit help TOPIC` page (help-format v1: Usage, Description, Examples;
    an unknown topic exits non-zero). Subcommands and switches in separate completion groups.
  - Fields, where there are any: `FIELD:VALUE` filters (`~FIELD:VALUE` excludes), `FIELD=VALUE`,
    `FIELD=+VALUE`, `FIELD=-VALUE` assign.
  - Examples: 2 to 5 whole commands starting with the tool's name, copyable as typed, each with
    its explanation at indent 6; fzf-tab's examples group offers them as completions.
  When it lands, `~/.shell`'s `ftb_help_preview_commands` (zsh/plugin-configs/fzf-tab.zsh) gets
  `audit`, so fzf-tab previews their help.

### Tips (completed 2026-12-10)

- [x] **Proactive tips, not tied to a problem.** (p3) [feature] (added 2026-10-21) (done 2026-12-10 17:46) Advice on performance,
  organization and good practice found while scanning (a slow startup file
  that could be lazy-loaded, aliases scattered over many files, a cache
  directory worth moving, a config that could use a newer option), as their
  own lowest level below suggestions: a `tip` finding kind and a `tip` task
  priority, hidden from counts and the dashboard's columns by default and
  shown in their own report section. Suggestions today (`Kind ==
  Suggestion`) still answer a detected issue; tips need no issue.

Decided: tips show only in reports and make no tasks; they come from static checks, one finding each, and an
ignore rule dismisses one.

### Data safety (completed 2026-12-10)

- [x] **files clean deletes build directories still in use.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  "Idle" is the mtime of the build directory itself (internal/files/walk.go `dir`), which
  moves only when a direct child is added or removed, so a `.venv` or `target/` used daily
  looks idle after `files.stale_after` and the default plan removes it with `rm -rf`; the
  re-check before deleting (clean.go `changedSince`) uses the same mtime. Judge the project
  instead: newest of its source files, lockfile and `.git/logs/HEAD`, and skip a venv a
  running process uses.
- [x] **files clean's default cache category removes more than caches.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  internal/files/caches.go: docker's entry is `docker system prune -f`, which also deletes
  every stopped container, bypassing `containers clean`'s 30 days and its plan; and any
  child of `~/.cache` of 200 MB or more with no cleaner of its own is `rm -rf`ed, which
  would include downloaded models (huggingface) and JetBrains' local history. Prune only
  images and build cache, and make unknown `~/.cache` directories opt-in or trash them.
- [x] **files clean takes any file named core for a core dump.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  internal/files/walk.go `coreRe` matches the name `core` or `core.N` over 1 MB, with no
  look at the contents, and the default plan deletes it without the trash. Require an ELF
  core header (ET_CORE) when scanning and again before deleting, and skip files git tracks.
- [x] **configs clean plans live data as orphaned configs.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  config.orphaned (129 findings) lists `~/.zinit` (which PATH runs programs from),
  `~/.histdb` (which `audit history` reads), gtk-3.0, mimeapps.list and more. `entries`
  (internal/configs/configs.go) strips the extension before the name is matched (gtk-3.0
  becomes gtk-3), and never asks whether the path is on PATH or fpath, is sourced at
  startup, or is named in audit's own config. `configs clean` trashes them all, so it is
  recoverable. Match the full name first, own those paths, and have clean plan only names
  that match an uninstalled apt package unless paths are given.
- [x] **A failed or partial scan marks its tasks fixed.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  `reconcile` (internal/core/core.go) ignores the run's errors, so a source that could not
  be read (docker stopped, shellcheck past its 60 s, `uv tool list` failing) resolves every
  task it owns, logs them as fixed and reopens them next scan. Let a scanner name the checks
  or managers it did not finish and leave their tasks alone, as scoped runs already do
  (`inScope`). Also: environment/scan.go drops shellcheck's failure silently.
- [x] **repos sync can push to a branch nobody chose.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  When GitHub's default branch changes and the old one still exists, `planRepo`
  (internal/repos/sync.go) renames the local branch and points it at the new default; the
  pull and push planned in the same sync then act on that branch. Rename only when origin's
  old branch is gone after a prune, and never pull or push in the same sync as a rename.
- [x] **repos sync's move and set-url side effects.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  internal/repos/sync.go: the symlink step runs even if the move failed, leaving a working
  link pointing nowhere; linked worktrees break when a clone moves (run `git worktree
  repair`); and set-url is built from a URL with its credentials stripped, so an origin with
  a token loses it.
- [x] **Narrow scans push out the last full run.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  `Store.Prune` keeps the newest 20 runs per command whatever their scope, so 20 scoped runs
  (`packages -M apt -r`, `system -O logs -r`) delete the last full one, and the dashboard,
  `-l`, configs and the export act as if the command never ran. Keep the newest N per
  command and scope.
- [x] **history sync mixes hosts and checks only counts.** (p3) [bug] (added 2026-12-10) (done 2026-12-10 17:46)
  internal/history/sync.go reads every host's histdb entries into this machine's file, and
  refuses only when histdb has fewer entries than the file, so entries missing from histdb
  can be dropped (a backup is kept). Filter by host and refuse on entries missing. Priority
  2 if histdb is merged between minerva and charon.

### Wrong or noisy findings (completed 2026-12-10)

- [x] **The firewall check calls a disabled ufw active.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  internal/scan/security/security.go trusts `systemctl is-active ufw`, which says active for
  its one-shot unit even when ufw is off. On minerva it is off (`ENABLED=no` in
  /etc/ufw/ufw.conf), yet audit reports no finding and "firewall ufw", with ports exposed.
  Require ENABLED=yes too, and make no firewall with exposed ports a warning.
- [x] **Masked systemd units become critical findings.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  A masked unit links to /dev/null; `unitFilePermFindings`
  (internal/scan/services/findings.go) follows the link and reports "anyone can rewrite
  ExecStart" (4 false criticals now). The same units make 4 services.masked warnings and 8
  config.validator ones. Skip masked units and anything that is not a regular file.
- [x] **Log scans read the oldest lines, so new errors are missed.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  internal/scan/logs keeps the first `system.log_max_lines` (5000) of each source, and
  journalctl, dmesg and syslog are oldest first, so once the cap is reached nothing later is
  checked, with no notice. Keep the last N and say when a source was cut.
- [x] **logs.hardware_error fires on a normal boot message.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  "MCE: In-kernel MCE decoding enabled" matches `\bMCE:\s` (internal/scan/logs/patterns.go),
  so every system run has an error that hides a real failing CPU or RAM. Match `Hardware
  Error` only, and test this line.
- [x] **config.permissions ignores the parent directories.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  internal/configs/configs.go tests only the file's own mode; with `~` at 0750 and
  `~/.config` at 0700 nobody else can read any of the 12 files it warns about. Check that
  others can reach the file through every parent, and skip scripts without an extension.
- [x] **script.missing_commands is mostly noise.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  Quotes are tracked per line and sourced files are not followed
  (internal/scripts/scripts.go), so prose in multi-line strings, awk functions and sourced
  functions count as missing programs, and script.dead then suggests deleting those scripts.
  Parse with mvdan.cc/sh, and don't let missing commands alone make a script dead.
- [x] **history.histdb_behind is always on and backwards.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  internal/core/history.go warns when histdb has more entries than the capped history file,
  which is normal, and its count changes the task's title on most scans. Warn when the file
  has recent entries histdb lacks; make the sizes a stat.
- [x] **procs.high_cpu shows a lifetime average and stores command lines.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  gopsutil's CPU percent is an average since the process started, so a new compiler (or
  audit's own shellcheck) is flagged and a daemon that just began spinning is not. The
  finding also keeps 200 characters of the command line, which can hold a password, in the
  database, reports and AI prompts (internal/scan/procs/procs.go). Sample twice, skip
  audit's own children, and store only the program.
- [x] **One task per unmaintained package.** (p2) [refactor] (added 2026-12-10) (done 2026-12-10 17:35)
  registry.unmaintained makes 79 of the 257 open tasks, and shell.unloaded 20 more. Group
  each into one task (finding.Group Rollup), and don't call a package unmaintained when its
  repository had recent pushes.
- [x] **System package gaps are mislabeled.** (p3) [bug] (added 2026-12-10) (done 2026-12-10 17:46)
  Chrome 158 -> 159 shows "(major)" although system packages are kept out of major updates
  on purpose, and Debian epochs (1:2.0) are not parsed, so `LocalGap`
  (internal/packages/version.go) can call a major jump a patch. Strip the epoch, and show
  system packages without a level.
- [x] **Retry registry lookups that are rate limited.** (p3) [feature] (added 2026-12-10) (done 2026-12-10 17:46)
  internal/registry has no handling of 429 or 5xx: a failed lookup keeps the old data until
  packages.registry.max_age (24 h). Retry with backoff, honoring Retry-After.

### Dashboard and prompts (completed 2026-12-10)

- [x] **The dashboard cuts off its help and questions on short terminals.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  Since 0.71.0 (bubbletea 2) a screen taller than the terminal loses its bottom instead of
  its top, so under about 22 rows the dashboard hides the help, the status and the y/n
  question before a packages rescan, which then looks hung. Scroll the rows, drop the
  legend, usage and description first, and pin status and help (internal/tui/tui.go `view`).
- [x] **Task list keys can act on the wrong task.** (p1) [bug] (added 2026-12-10) (done 2026-12-10 17:20)
  `setRows` (internal/tui/tasks.go) keeps the cursor's row number, so after a task changes
  status or a rescan finishes, the list re-sorts under it and the next key (done, won't do,
  fix with AI) hits another task. Keep the selected task's ID instead.
- [x] **Ctrl-C at a y/n prompt does nothing, and closes the dashboard under an action.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  `askYesNo` (cmd/audit/cmd/update.go) blocks in a read that ignores the canceled context
  until Enter. When an action runs from the dashboard or fzf, the same Ctrl-C also cancels
  their context, so they quit when it exits. Select on the context, and don't let SIGINT
  reach the UI while a child has the terminal.
- [x] **A forgotten y/n prompt blocks the scheduled scans.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  Actions hold their command's lock while they ask (cmd/audit/cmd/actionlock.go), the
  timer's `audit -r -q` waits for it without limit, and its unit has no timeout. Skip a
  locked command after a bounded wait when unattended, and set TimeoutStartSec.
- [x] **Package managers are killed outright on Ctrl-C or timeout.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  internal/exec runs commands with Go's default kill: SIGKILL to the direct child, so an
  interrupted install gets no cleanup and its children may keep running. gitfix's commit
  limit of 30 s includes hooks, so a slow hook can leave `.git/index.lock`. Signal the
  process group, wait, then kill.
- [x] **A late AI answer lands on another screen.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  `explainMsg` (internal/tui/tui.go) checks the task but not the screen, and the screens
  share one viewport, so an explanation that arrives after esc replaces the report being
  read. Require the explain screen, as the fixes log does.
- [x] **The selected row is invisible without color.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  `cursorStyle` (internal/tui/tui.go) is only colors, so with `--no-color` or NO_COLOR the
  task and package lists show no cursor. Use reverse video there. Confirmed.
- [x] **Dashboard actions ignore -c FILE.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  Actions, updates and AI fixes start `audit` again without `-c`, `-I` or `-n`
  (cmd/audit/cmd/tui.go, fzf.go), so under `audit -c other.yaml` they act on the default
  config and database. Build their arguments in one place.
- [x] **Escape codes in scanned text reach the terminal.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  Package descriptions, deprecation notices, file names and AI answers are printed as they
  are, so one holding terminal escape codes could set the clipboard or title or hide text; a
  newline in a title also breaks list rows. Strip control characters from findings, tasks
  and registry data in one place in internal/render.
- [x] **A key help overlay.** (p3) [feature] (added 2026-12-10) (done 2026-12-10 17:46)
  `?` opens every key of the current screen, from keys.Actions: at 80 columns the one-line
  help is cut, and the task list's last keys never show.
- [x] **Show AI usage in the summary, fzf and export too.** (p3) [feature] (added 2026-12-10) (done 2026-12-10 17:46)
  The usage line added in 0.72.0 is on the dashboard and before AI commands only; `audit
  -s`, the fzf interface and the JSON export (for desktop widgets) lack it.

### AI, commands and docs (completed 2026-12-10)

- [x] **ai.review_daily_usd misses spending.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  Codex reports no cost, so the cap never stops it; `--ai-refresh` overwrites the earlier
  cost; and three scans at once each check the budget before any has spent. A malformed JSON
  answer is also cached and returned until the findings change (internal/llm/llm.go). Keep a
  list of calls, cap calls for codex, and cache only what decodes.
- [x] **audit analyze -t files tasks under 3 of 11 commands.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  `suggestionSchema` (internal/llm/prompts.go) allows only system, environment, packages and
  general, so a suggestion about repos or files is mislabeled. Build the list from
  core.Commands.
- [x] **files clean -C duplicates skips nearly every duplicate.** (p2) [bug] (added 2026-12-10) (done 2026-12-10 17:35)
  The scan stores allocated sizes and `dupMismatch` (internal/files/clean.go) compares them
  with the real length, so only files whose length is a multiple of 4096 pass. Compare like
  with like, ignore hard links, and test a scan followed by its plan.
- [x] **Flags and settings accepted but ignored.** (p3) [bug] (added 2026-12-10) (done 2026-12-10 17:46)
  `-j` with `-m` or `-k` prints every finding; `audit todo -N -F` drops `-N`; `-L` without
  an AI flag does nothing; a misspelled `ai.analysis_level` becomes standard; `ai.timeout:
  0` means 30 s; `tui.keys` takes `space` but only a literal space works. Honor or refuse
  each.
- [x] **audit schedule doesn't notice an outdated unit.** (p3) [feature] (added 2026-12-10) (done 2026-12-10 17:46)
  The installed audit.service still lists eight commands, without backups and containers.
  `audit schedule status` could compare the unit with the config and say to reinstall.
- [x] **Docs that disagree with the code.** (p3) [docs] (added 2026-12-10) (done 2026-12-10 17:46)
  The HTML report says `audit todo <id> --status done` (it is `audit todo set <id> done`);
  README and the man page say prompts never carry raw logs, but log findings include a
  sample line; the man page's list of AI features leaves out `scripts describe` and
  `ai.review_on_scan`.
- [x] **Pin the release workflow's actions.** (p3) [chore] (added 2026-12-10) (done 2026-12-10 17:46)
  release.yml runs third-party actions by tag with `contents: write`. Pin them to commit
  SHAs, and update both workflows' versions together.

### AI review and fix workflow (completed 2026-12-10)

- [x] **Commit AI fixes made inside a git repo.** (ai.commit_fixes: ask; git status snapshot with content hashes before the session; only files clean before are committed, with --only) (p2) [feature] (done 2026-11-26 19:01) After `audit todo fix`
  (fixTask in cmd/audit/cmd/ai.go) succeeds and the rescan closes the task, check
  whether the files it changed are in a git work tree. If they are, offer a
  commit of only those files with a message naming the task (`audit: fix #ID
  <title>`). Today the change is left uncommitted, so it is easy to lose or to
  mix into unrelated work.
  Decisions: commit on its own or after a prompt (config `ai.commit_fixes`);
  how to find the changed files (diff `git status` before and after, or ask the
  session to report them); refuse when the tree was already dirty.
- [x] **Pass the task's explanation to AI fix.** (p2) [feature] (done 2026-11-26 11:41) `audit todo explain`
  answers are kept only in `llm_cache` under a prompt hash, and FixTaskPrompt
  (internal/llm/prompts.go) sends just the task and its findings. Look up the
  cached explanation for the task (or save explanations against the task id) and
  add it to the fix prompt as context, marked as an earlier AI answer and not as
  instructions.
- [x] **AI review as part of scanning, with suggestions as findings.** (ai.review_on_scan, empty by default; ai.review suggestions at the lowest priority; ai.review_daily_usd cap, cached answers free) (p2) [feature] (done 2026-11-26 19:10)
  `--ai`/`-a` already adds a review to a scan (Engine.Analyze), but only when
  given, and the review is prose in `run.Analysis`, so its points never become
  tasks. Add config `ai.review_on_scan` (off by default) and ask for structured
  output (JSON list of issues/suggestions) that turns into findings of a
  dedicated `ai-review` check, deduped against the existing findings.
  Decisions: which commands it applies to; cost limit per scan; whether
  AI-sourced findings get a lower default priority.
- [x] **Show remaining AI usage on the dashboard.** (p3) [feature] (added 2026-11-05) (done 2026-12-10 17:04) Before an AI
  review or fix, show how much of the provider's usage window is left, and skip
  automatic reviews (above) when it is under a threshold. Needs research first:
  `claude` and `codex` report usage differently (rate-limit info in session
  output, cost per call in our cache); the cost summed from `llm_cache` is a
  fallback that only counts audit's own calls.

### Review of 2026-12-10 (completed 2026-12-10)

- [x] **Move the terminal UI to the charm v2 modules.** (p3) [chore] (added 2026-12-10) (done 2026-12-10 16:56) The
  github.com/charmbracelet bubbles, bubbletea, glamour, lipgloss and log
  modules in go.mod are marked deprecated in favor of charm.land/*/v2 (`go
  list -m -u`), so fixes will stop reaching v1. It is a breaking API change
  for internal/tui, internal/render and internal/log, and CLAUDE.md names
  the old log path; move all five in one change, with a look at the
  dashboard.

### Rescan everything and run unattended (completed 2026-11-26)

- [x] **Scheduled scans through a systemd user timer.** (p2) [feature] (done 2026-11-26 18:03) `audit schedule
  install|remove|status` writes `~/.config/systemd/user/audit.{service,timer}`
  running `audit -r -q`. Config key for the calendar spec (default daily) and
  which commands it covers. No sudo, no network-heavy commands by default.
- [x] **Notify on new high-priority tasks.** (p3) [feature] (done 2026-11-26 18:38) After an unattended scan,
  `notify-send` (when a session bus exists) with the count of tasks that are
  new since the previous run, and a pointer to `audit todo`. Opt-in
  `notify.enabled`, `notify.min_priority`.
- [x] **Rescan every stale command from the dashboard.** (`R`, tui.keys rescan_stale: audit -r's targets one at a time, asking the system-managers question once; the TUI only, fzf has no binding) (p2) [feature] (done 2026-11-26 16:41) A key (say `R`) that
  runs what `audit -r` runs, with the dashboard rows as its progress.

### Change tracking between runs (completed 2026-11-26)

- [x] **`audit <command> --diff`** (`-w`, since -d is repos' --dirty; also reports severity changes) (p2) [feature] (done 2026-11-26 16:46) (and `audit history runs diff A B`): findings
  added and resolved between the last two runs (or two run IDs), keyed by
  command, check and subject, the same key ignore rules use.
- [x] **Deltas on the dashboard and summary.** (p3) [feature] (done 2026-11-26 18:42) `+3 -5` next to each
  command's finding count (Store.RunDelta, the same key as --diff).
- [x] **"New since last run" filter.** (`audit todo -N`, `N` in the task editor, "new in the last scan" on tasks.html) (p3) [feature] (done 2026-11-26 18:47) Split from the deltas item: a filter
  in the task editor and tasks page for tasks the latest run of their command created
  or reopened.
- [x] **Trend in the HTML index.** [feature] (done 2026-11-26 19:29) (p3) Finding counts per severity over the kept
  runs, as a small inline chart per command.
- [x] **History of fixes and what audit has done.** (activity table; `audit history runs fixes`; reopened tasks say they were fixed before. A dashboard panel and HTML page are not done.) (p3) [feature] (done 2026-11-26 21:08) A log that outlives run
  pruning: every task resolved by a rescan or closed by hand, every package
  update, repo sync, files or configs clean, history prune, with the date,
  command, check, subject and what changed (space reclaimed, versions moved, task title and
  details as they were, without shell command text). A summary view
  (`audit history runs fixes`, a dashboard panel, an HTML page) totals it:
  problems fixed per command and severity,
  space reclaimed, packages updated. The past entries double as diagnostics:
  when a finding comes back, its task and the explain prompt can show that it
  was fixed before, when and how.

### New scanners (candidates) (completed 2026-11-26)

- [x] **`audit containers`** [feature] (done 2026-11-26 21:16) (p3) (`containers clean` landed in 0.67.0; images behind their tag are not done): docker and podman dangling images, unused
  volumes, stopped containers older than N days, images far behind their tag,
  rootless vs rootful. `files` already reports docker's cache size; this
  would own the per-object view and `containers clean`.
- [x] **`audit backups`** (p2) [feature] (done 2026-11-26 19:16) (Deja Dup from gsettings plus command sources; restic, borg and timeshift through backups.sources commands) : last snapshot age and last check result for
  restic, borg, timeshift or a configured command; paths in a configured list
  that no backup covers. High value, small surface.
- [x] **Firmware in `system updates`** [feature] (done 2026-11-26 19:20) (p3): `fwupdmgr get-updates` (no sudo
  needed to list) as `updates.firmware`.

### Data retention in the store (completed 2026-11-26)

- [x] **Prune `llm_cache`.** (p2) [chore] (done 2026-11-26 02:40) Entries are keyed by prompt hash, so every
  changed result set adds a row that is never read again. Drop entries older
  than a configured age (`ai.cache_max_age`, default 90d) on open or after
  each AI call.
- [x] **Bound saved update runs.** (done 2026-10-22 22:20) `Store.PruneUpdates` keeps the newest
  `history` update runs; package updates and the shared `finishUpdate` path
  call it after saving.
- [x] **Keep update history per action kind.** (p2) [bug] (done 2026-11-26 02:25) `PruneUpdates` currently
  applies one global limit. Frequent package updates can evict the last repo
  sync, runtime migration or cleanup, making that action's `--last` empty.
  Keep the newest N per kind and test mixed-kind runs and child-row cleanup.
- [x] **Prune closed tasks.** [chore] (done 2026-11-26 17:29) (p3) Resolved and done tasks accumulate forever and
  feed `tasks.html` and `tasks.json`. Delete ones closed longer than a
  configured age; keep `wont-do`, since it suppresses re-creation.
  Decided 2026-11-26: `todo.closed_max_age`, default 90 days.
- [x] **Migration ladder instead of `if v == "1"`.** [refactor] (done 2026-11-26 09:31) (p3) `checkVersion` handles
  one hard-coded upgrade. A slice of `func(*sql.Tx) error` indexed by
  version, each step in its own transaction, scales to the next schema change
  and makes each step testable on its own.

### Architecture cleanups (completed 2026-11-26)

- [x] **One scanner registry.** (scanEntries in cmd/audit/cmd/scanners.go builds the cobra commands and default scanners; a test keeps it in step with core.Commands and core.ScopeFlags, which stay in core for its own use) (p2) [refactor] (done 2026-11-26 16:34) Adding a command touches `core.Commands`,
  `core.ScopeFlags`, `defaultScanner` in `cmd/audit/cmd/tui.go`, the
  `root.AddCommand` list and the scan subcommand. A single table of
  `{name, scopeFlag, build func, newCmd func}` in core (or cmd) would make
  the list, the TUI backend and cobra wiring all derive from it, and a test
  could assert every entry is complete.
- [x] **Move bins install out of the cmd package.** (now internal/packages/install.go: FetchRelease, InstallRelease, Unpack, ReplaceBin) (p2) [refactor] (done 2026-11-26 16:31) `cmd/audit/cmd/bins.go`
  holds the release download, sha256 check, untar/unzip/gunzip and atomic
  replace (`installBin` through `copyFile`). That is package logic with
  security-relevant edge cases (archive member paths, symlinks); it belongs
  in `internal/packages` (or `internal/bins`) behind the exec runner, where
  it can be tested without cobra.
- [x] **Thin the cmd layer generally.** [refactor] (done 2026-11-26 22:56) (p3) `cmd/audit/cmd` is about 7.6k lines
  of non-test code; `update.go`, `runtimes.go` and `packages.go` carry
  planning and cleanup logic (`cleanupPlan`, `installedPythons`,
  `rememberNodeMajor`) that would sit better in core or packages.
  Progress 2026-11-26: runtime cleanup planning, its verification and the
  node-major rule are now packages.CleanupPlan, VerifyCleanup and
  NodeMajorAfter; cmd keeps only the store and lookup calls. Bins install
  moved earlier. Progress 2026-11-26 (0.67.2): the store and lookup calls
  too are now PackagesScanner.RuntimeCleanupPlan, InstalledPythons and
  RememberNodeMajor, and update.go's plan assembly is
  PackagesScanner.UpdatePlan with Update.Attempted; cmd keeps the prompts,
  sudo and output. Done 2026-11-26 (0.67.3): aiTag's choice of packages is
  packages.TagCandidates and its batching and saving core.AITag, over
  TagStore and Asker interfaces.

### Test coverage gaps (completed 2026-11-26)

- [x] **`internal/core` at 90.4%** [test] (done 2026-11-26 23:10) (done 2026-11-26 in 0.67.4: `Engine.Store` is the `RunStore` interface, and tests cover the Prune, Todos and SaveTodos failures of Execute, the failed save of Analyze, the AI review on scan with its budget, the backups and containers adapters, dpkg ownership and the python cleanup; what stays uncovered is json.Marshal errors of the adapters) (was 41.7%; 79.6% before the 2026-11-26 tests for the history and system adapters, carried system managers and the repos cache). (p3) What is left: the
  Prune and SaveTodos failure branches of Execute (testing them needs
  `Engine.Store` as an interface), the `time.Now` fallbacks, and the
  json.Marshal errors of the adapters.
- [x] **Legacy system scanners at 34-43%** (2026-11-26: procs 97.5%, services 96.3%, logs 88.3%, programs 88.4%) (p2) [test] (done 2026-11-26 12:07) : `scan/procs`, `scan/services`,
  `scan/logs`, `scan/programs` (the sysaudit-era code). The newer
  `scan/resources`, `scan/updates`, `scan/security` are at 88-94%; bring the
  old ones up with the same fixture style.
- [x] **`tools/release` at 36.7%.** (now 81.7%: run() against a temp repo and bare remote) (p2) [test] (done 2026-11-26 02:19) It bumps versions, commits, tags and
  pushes. The bump-inference from CHANGELOG headings and the pre-1.0 rule
  are pure functions worth table tests; the git side can go through a fake.

### Housekeeping (completed 2026-11-26)

- [x] **Refresh history-related documentation wording.** [docs] (done 2026-11-26 07:04) (p3) `CLAUDE.md`
  omits the history scanner and prune action from its overview and tree.
  README's scanner paragraph says histories are never modified; qualify
  that as scanning behavior so it agrees with the prune workflow below it.
- [x] **Remove the committed test artifact** (done 2026-10-20 06:10)
  `cmd/audit/cmd/tool-v2.0-linux-amd64.tar.gz` (150 bytes, mode 0600). It
  was written by an early version of the bins install test and committed in
  dd52728; the current code downloads into `os.MkdirTemp`, so nothing needs
  it.
- [x] **CLAUDE.md architecture tree is stale.** (p1) (done 2026-10-20 07:14) The overview line about
  `repos`/`files`/`configs`/`scripts`/`ai` being planned is fixed; the tree
  still omits `internal/{ai,configs,export,files,registry,
  repos,scripts,taskserver}` and `internal/scan/{resources,security,storage,
  updates}`.
- [x] **Bring CLAUDE.md and the TODO intro up to date.** (p3) [docs] (done 2026-11-26 07:04) CLAUDE.md's overview
  and architecture tree omit the `history` scanner and internal/history, though
  core.Commands includes it, and its "untagged is p2" (also in this file's intro)
  contradicts the rule that every open item has an explicit priority.
- [x] **Fix CI lint, failing on main since at least v0.22.1.** (p1) [bug] (done 2026-11-05 17:33) CI pins golangci-lint
  v2.11.4 and the local copy is 2.15.0, so `just lint` passes while CI stops at two gosec
  G115 errors in internal/history/prune.go:168,171 and never reaches its test step. Fix or
  annotate those conversions and use one version in both places, since `just release`
  cannot catch what only CI reports.

### Package management integration (completed 2026-11-26)

- [x] **List outdated packages directly.** (done 2026-10-22 22:20) `audit packages outdated`
  refreshes installed/registry versions; `-F` forces registry lookups,
  `-M`/`-f` filter the view, and output flags can read saved results.
- [x] **Update all or selected packages.** (done 2026-10-22 22:20) `audit packages update` supports
  named `manager:name` packages, manager filters, dry-run plans, confirmation,
  opt-in major updates, post-update verification and saved failures.
- [x] **Keep update hints within the displayed scope.** (p1) (done 2026-10-22 23:41)
  `cmd/audit/cmd/outdated.go` prints a bare `audit packages update` even
  after `-M` or `-f` narrows the list. Following that hint plans packages
  outside the view. Carry manager filters forward, and generate explicit
  package refs or clearly identify that an update covers all managers.
- [x] **Distinguish current packages from unchecked ones.** (p2) [bug] (done 2026-11-26 07:42) An empty
  outdated view says "No known outdated packages" even when lookups failed
  or versions are unknown. Show checked/unchecked/failed counts and cache
  age, including the age of system package lists. Offer the appropriate
  refresh command; `--force` only forces registry lookups, not apt lists.
- [x] **Return inventory-rendering errors to callers.** (p2) [bug] (done 2026-11-26 04:03) The outdated view
  logs annotation errors and returns from a callback, leaving the command
  successful without its requested package list. Let inventory views return
  errors and cover failed cache/tag reads in both text and JSON output.
- [x] **Show package versions and updates beside program checks.** (p2) [feature] (done 2026-11-26 17:51) Match each
  configured program to its package inventory entry and owning manager;
  include installed/latest versions and registry freshness in the program
  summary, linking to `audit packages info` and `audit packages update`.
  Handle executable/package name differences and ambiguous ownership.
  Decided 2026-11-26: use the package of the executable first on PATH; show the
  package name, and flag other managers' copies as shadowed (a finding when the
  shadowed copy is newer).
  Reuse package data and update plans rather than adding another updater.
- [x] **Verify parity with the original pkgm toolsets.** (p2) [test] (done 2026-11-26 22:56) (closed 2026-11-26: the owner confirmed pkgm is already integrated.) Compare its package
  groups, manager self-updates and install/update recipes against audit's
  managers and tracked binaries; document remaining gaps before retiring
  the prototype. The original prototype was not found in this checkout.
- [x] **Show the package inventory and outdated list in the dashboard.** (p2) [feature] (done 2026-11-26 17:57)
  tuiBackend.Report (cmd/audit/cmd/tui.go) renders findings only, and internal/tui
  has no inventory view, so installed versions and available updates cannot be
  reached from bare `audit`. Add a packages screen: per manager, name, installed,
  latest, gap; filter to outdated; preview and run updates from it (overlaps
  "Preview package updates" in section 10).
  Decided 2026-11-26: a view-only screen (all/outdated toggle); marking packages and
  pressing u suspends the TUI into `audit packages update` for them (its own plan,
  confirm and sudo), like F does for AI fixes, then rescans.
- [x] **Show the package table without a wall of findings.** (p2) [feature] (done 2026-11-26 12:19) Bare
  `audit packages` and `-R` print no version table at all, `-l` puts it after every
  finding, and `outdated` prints 225 finding rows before its first package. Make
  `outdated` lead with (or print only) the table, and have the default view say how
  many packages are behind and which command lists them.
- [x] **Say how far behind a package is in text.** (p2) [feature] (done 2026-11-26 09:34) The gap
  (patch/minor/major) is only the color of LATEST (gapStyle in internal/render/views.go),
  so it disappears with `-n` or in a pipe. RELEASED is the age of the latest release,
  not how long the install has trailed it. Add a gap column, the age of the installed
  version where the registry gives it, and per-manager behind counts in the summary.
  Done 2026-11-26: GAP column and "N behind" per manager. The installed version's age
  is split out below.
- [x] **Show how long ago the installed version was released.** (PyPI, npm and crates.io; the Go proxy, rubygems and GitHub would each need one more request per package and are left undated) (p3) [feature] (done 2026-11-26 16:53) RELEASED is
  the latest release's age. The registries give every version's date (npm's `time`,
  PyPI's `releases`, crates.io's versions) but the cache keeps only the latest's; store
  the installed version's date in packages.Meta and show it (or "behind for N days").
- [x] **Per-manager package counts in the export's summary.json.** (added without a schema_version bump: the contract bumps only on renames or removals) (p2) [feature] (done 2026-11-26 02:46)
  shdash's Packages panel wants, per manager, the installed count and how many
  can be updated (by gap: patch, minor, major, update; plus ahead and
  unchecked), and when they were checked. Today that means parsing
  `packages.json` (1.9 MB, every item with its registry metadata) for numbers
  audit already has. Add a `packages` block to `summary.json`:
  `{"<manager>": {"available", "installed", "outdated", "gaps": {...},
  "unchecked", "checked_at"}}`, with `schema_version` bumped, so other programs
  read a few hundred bytes instead.
- [x] **Refresh registry data on a normal packages rescan.** (decided 2026-11-26: refresh entries past max_age; `packages.registry.refresh_on_scan`, default on) (p2) [bug] (done 2026-11-26 04:25) Only `outdated`,
  `update`, `registry` and `bins` set Scanner.Refresh. `audit packages -r` and the
  dashboard rescan only read the cache, so a machine that never ran those shows
  `unchecked` in LATEST with no `registry.*` findings (seen on the 2026-10-30 run:
  "registry never checked"). Refresh when the cache is past `registry.max_age`, or
  have the dashboard prompt for it.
  Seen again 2026-11-26: after a plain rescan apt, snap and flatpak were
  checked that day, but every uv, pnpm, cargo, go, gem and gh lookup was still
  from 2026-11-05, so shdash's Packages panel (which reads
  `summary.json`'s `checked_at`) showed "checked 20d ago" right after the scan.
- [x] **Do not offer prereleases as the latest version.** (p2) [bug] (done 2026-11-26 02:13) `pnpm:node` shows
  `24.22.0 -> 27.0.0-alpha.0.0.0` with a `registry.major_behind` notice, because the
  npm lookup trusts the `latest` dist-tag (internal/registry/registry.go:378). Only
  the crates lookup filters prereleases (latestCrate). Apply one rule to every registry
  when the install is stable, and check what `packages update --major` plans here.
- [x] **Say when configured managers leave out system packages.** (p3) [feature] (done 2026-11-05 17:18) With
  `packages.managers` limited to user managers, `outdated` prints nothing about apt,
  snap or flatpak, while those had 1, 3 and 4 updates pending on 2026-11-05. An empty or
  partial list reads as complete. Name the managers not checked, with the flag to include them.
- [x] **Keep a narrowed scan from replacing the saved package results.** (p2) [bug] (done 2026-11-05 17:18)
  `audit packages -M apt,snap,flatpak -r` becomes the run that `audit packages -l` reads
  (scope `apt,snap,flatpak`), hiding the other managers until the next full scan, which
  then resolves the narrowed run's tasks (reproduced 2026-11-05: runs 69 and 70). Export
  already uses the latest full run. Default the saved views to that too, and keep tasks of
  explicitly requested managers open. Check whether `outdated -M` does the same.
- [x] **Update git-installed crates through cargo-update.** (latest = git ls-remote of the followed branch; updated = the installed commit changed) (p3) [feature] (done 2026-11-26 19:36) `packages update`
  skips 31 packages installed from git or a path because they have no registry
  version. `cargo install-update -g` can update git crates, but audit has no latest
  version to compare or verify against, so decide how such a package counts as updated.
- [x] **Check system packages when a rescan follows a fix.** (p3) [bug] (done 2026-11-26 12:13) Under
  `packages.system_managers: ask`, the rescan after `audit todo fix` and fzf's rescan
  (defaultScanner) skip apt, snap and flatpak without asking. A fixed system-package
  task stays open until a scan that includes them. Include them when the task is theirs.
- [x] **Refresh the saved view after a narrowed update.** (rescan every manager afterwards; registry lookups stay limited to the attempted packages) (p3) [bug] (done 2026-11-26 12:15) `audit packages
  update -M uv` rescans only uv, and that scoped run no longer reaches `audit packages -l`,
  which keeps showing the updated packages as behind until the next full scan.
  Merge a scoped run's inventories into the full view, or rescan fully after an update.

### Shell history follow-ups (completed 2026-11-26)

- [x] **Scan shell histories.** (done 2026-10-22 22:20) Dashboard and `audit history` find repeated
  entries, large multiline entries and configured literal substring matches
  in zsh, bash and fish. Findings retain counts and locations, not commands.
- [x] **Prune identified entries.** (done 2026-10-22 22:20) `audit history prune` supports category
  and file selection, previews, confirmation, ignore rules, private backups,
  whole-record preservation, changed-file and lock checks, and a rescan.
  Saved audit runs now live under `audit history runs`.
- [x] **Unmetafy zsh histories when scanning.** (p3) [bug] (done 2026-11-26 09:27) zsh stores bytes 0x83-0xa2
  escaped as 0x83 plus the byte xor 0x20 (measured on zsh 5.9; history sync now writes
  that way). Scan and prune compare the escaped bytes, so a non-ASCII
  `shell_history.patterns` entry never matches a zsh record. Unmetafy zsh text in
  parse (the raw bytes still drive prune's byte ranges) and test with "→" and "ă".
- [x] **Give patterns stable identities.** ({name, match} entries; plain strings stay positional) (p2) [refactor] (done 2026-11-26 17:33) Findings and ignore rules use
  `PATH:pattern-N`; reordering `shell_history.patterns` changes which pattern
  a saved task or ignore rule refers to. Support named pattern IDs without
  storing pattern values in findings, and test reorder/add/remove behavior.
- [x] **Make history formats explicit for custom paths.** (p2) [bug] (done 2026-11-26 11:55) `formatOf` guesses
  from filenames and content; a plain zsh history at a custom path is treated
  as bash, losing multiline boundaries. Allow a per-source format and show
  what was detected. Never infer multiline bash boundaries without timestamps.
- [x] **Handle CRLF timestamps and leading blank lines consistently.** (p2) [bug] (done 2026-11-26 04:31) Bash
  timestamp detection runs before CR stripping, so CRLF files are treated as
  untimestamped. Leading blank command lines are dropped during parsing.
  Normalize format detection and preserve logical line counts and raw record
  ranges; add scan/prune regression fixtures with CRLF and blank boundaries.
- [x] **Share history classification and record boundaries.** (records() maps entries to raw byte ranges once; one classifier serves scan and prune, and a test checks scan's reported lines equal prune's removals) (p2) [refactor] (done 2026-11-26 16:37) Scan and prune
  independently implement duplicate/multiline/pattern selection, and prune
  reconstructs byte ranges from line numbers. Have one parser expose raw
  ranges and one classifier select records so reporting and deletion agree.
- [x] **Test concurrent writers and replacement durability.** [test] (done 2026-11-26 04:20) (p1) Done: flock alone was ignored by zsh 5.9 in both modes (measured); prune now also takes $HISTFILE.LOCK and an OFD fcntl lock, salvages appends to the old inode, and fsyncs the directory, tested against a real zsh in both locking modes. The
  advisory lock belongs to the old inode, and a writer ignoring it can append
  between the final comparison and rename. Test that interval, investigate
  shell-compatible locking, and state the limits precisely. Sync the parent
  directory after replacement if crash durability is promised. Closing other
  shell sessions remains the current operating guidance.
- [x] **Manage history backups.** (p2) [feature] (done 2026-11-26 17:38) `audit history backups` lists them,
  `clean -o/-k` removes by age or count, `restore` previews by counts and replaces under
  prune's locks (backing up first); shell_history.backup_max_age / backup_keep opt in to
  automatic cleanup.
- [x] **Record prune outcomes.** (update runs of kind history; `history prune -L`) (p2) [feature] (done 2026-11-26 18:34) Split from the backups item. Persist prune
  counts, backup paths and per-file errors without command text so a partial
  prune can be inspected later; connect this to the action log in section 2.
- [x] **Normalize configured history paths.** (p2) [bug] (done 2026-11-26 04:29) `NewHistory` leaves relative
  paths relative, while explicit prune arguments become absolute, so a
  configured relative path can be rejected as unconfigured. Use consistent
  absolute paths and test `~`, relative paths, `$XDG_DATA_HOME` and
  `${XDG_DATA_HOME}` with the variable unset.

### Dashboard actions (completed 2026-11-26)

- [x] **fzx integration: an updates mode in fzx's packages module.** (fzx 0.121.0: `fzx -m packages:updates`; pipx replaced by uv) (p2) [feature] (done 2026-11-26 20:59) Decided 2026-11-26:
  rows from `audit packages list -u -T` (every manager, colored by level), alt-u upgrades the marked rows
  through `audit packages update REFS`, toggles for patch/minor/major and per manager. Waiting for the
  uncommitted work in the fzx checkout (VERSION 0.119.0, menu/session changes) to be committed first.
  In the same change, replace fzx's pipx mode with uv (uv tool list / upgrade / uninstall), as asked 2026-11-26.
- [x] **One aligned package list with update levels, and fzf selection.** (p2) [feature] (done 2026-11-26 19:59) (2026-11-26, asked for: `audit packages list` with -M/-g/-u/-T, `update -g/--all/--pick`; ctrl+f/ctrl+b paging)
- [x] **Preview package updates and history pruning from reports.** (`a` on a dashboard row or report, `alt-x` in fzf: the command's action on the terminal; the packages screen covers selected updates) [feature] (done 2026-11-26 19:42) (p3)
  Offer outdated-only inventory, selected-package update plans and history
  prune plans from the dashboard/fzf interfaces. Keep scope visible, require
  confirmation for changes, and display failures and backup locations.
- [x] **Markers and icons in the printed task list.** (p3) [feature] (done 2026-11-26 10:49)
  The task editor now marks priorities and shows command icons (internal/tui/tasks.go),
  but `audit todo` (render.Printer.Todos in internal/render/summary.go) and the fzf
  task lines still print bare words. Use the same Glyphs there so the three agree.

### Dashboard readability (completed 2026-11-26)

- [x] **Describe the selected command under the list.** (p3) [feature] (done 2026-11-26 10:52) As the cursor
  moves over the top-level rows (system, packages, repos, ...), show one line
  below the table on what that command scans for, taken from each cobra
  command's Short so the two cannot drift.
- [x] **Make finding and task count columns distinguishable.** (p2) [bug] (done 2026-11-26 17:43) The
  dashboard rows read `● 21 ▲ 138 ◆ 95 ○ 116 | ● 4 ◐ 1 ○ 96 ◇ 12`, and the
  styles in FindingCounts/TaskCounts (internal/render/summary.go) do not line up:
  `◆ 95` (suggestion) and `○ 96` (low priority) share a color with different
  icons, while `○ 116` (info) and `◇ 12` reuse the same shapes with other
  colors. Pick one mapping (shared shape and color where a severity maps to a
  priority, distinct otherwise), add a vertical separator between the findings
  and the open tasks columns, and keep the header legend matching.
  Decided 2026-11-26: as proposed (shared shape and color for mapped pairs).

### Review findings (2026-11-26) (completed 2026-11-26)

- [x] **`files clean -C all` empties the trash after moving files into it.** (p1) [bug] (done 2026-11-26 02:17)
  PlanClean (internal/files/clean.go) appended `gio trash --empty` after the orphaned,
  downloads and duplicates `gio trash` steps, and RunUpdates runs steps in order, so
  "move to the trash" was permanent. The empty step now runs first.
- [x] **Re-check targets before `files clean` acts on a saved scan.** (p2) [bug] (done 2026-11-26 07:39) The
  plan comes from the saved run (stale after 168h). Duplicates trash every copy but
  `Paths[0]` without checking the kept copy still exists with the same content; `Safe`
  only Lstats the target (no symlink resolution in the path); build dirs are not
  re-checked for idleness. Re-check size/mtime/hash and idleness at clean time, skip
  what changed with a reason, and warn past `stale.warn`.
- [x] **Guard `audit history sync`.** (p2) [bug] (done 2026-11-26 09:26) internal/history/history.go replaces the
  zsh history from histdb with no check that histdb is non-empty or covers the file,
  no lock or changed-since check like prune, restores the old mtime on the new file
  (`os.Chtimes`, line 124), writes commands without zsh metafication, never prints the
  backup path, and finds the target by `zsh` in the basename. Refuse on an empty or
  smaller histdb without `--force`, reuse prune's lock/recheck, keep the new mtime,
  metafy (with a round-trip test), print the backup, accept an explicit target.
- [x] **Expand and validate `data_dir`.** (p2) [bug] (done 2026-11-26 02:22) `export.dir` goes through
  expandHome, `data_dir` does not (internal/config/config.go:511), so `~/...` or a
  relative path creates a separate database under the working directory. Expand `~`
  and `$VAR`, reject relative paths in validate(), test it.
- [x] **Warn on unknown config keys.** (p2) [feature] (done 2026-11-26 04:34) `v.Unmarshal(cfg)` ignores typos
  such as `packages.registery.max_age`. Decode with ErrorUnused (or diff
  `v.AllKeys()` against the struct); warn on load, fail in `audit config`.
- [x] **Handle a symlinked binary in `bins install`.** (refused, not followed: which file a link should update is the user's call) (p3) [bug] (done 2026-11-26 09:29) findBin
  (cmd/audit/cmd/bins.go) uses Lstat + IsRegular, so a symlinked binary is "not found"
  and the install lands in `scan_dirs[0]`, replacing the link or leaving two copies.
  Resolve and replace the target (or refuse), then check `env.Which(name)` matches.
- [x] **Keep the task server token off process command lines.** (done as a one-time link exchanged for a cookie; the link itself still passes through xdg-open) (p3) [bug] (done 2026-11-26 11:47) `todo
  --serve --open` passes `?token=` to xdg-open, readable in /proc/*/cmdline without
  hidepid, while internal/taskserver's doc says other local users cannot reach tasks.
  Swap a single-use URL token for an HttpOnly SameSite=Strict cookie, or fix the claim.
- [x] **Report signals and cancels apart from timeouts.** (p3) [bug] (done 2026-11-26 02:35) internal/exec/exec.go
  maps any negative exit code (SIGSEGV, OOM kill, Ctrl-C) to ExitTimeout, so update
  results and explain prompts say "timed out" for crashes. Check ctx.Err() and
  WaitStatus.Signaled(); add ExitSignal/ExitCanceled.
- [x] **Create the environment capture's side files in a private directory.** (p3) [bug] (done 2026-11-26 02:37)
  internal/environment/capture.go creates `$AUDIT_ENV_OUT.t` and `.s` by shell
  redirection in shared /tmp with guessable names. Use os.MkdirTemp (0700) for all three.
- [x] **Gate the release workflow and refresh its metadata.** (MIT LICENSE added 2026-11-26) (p3) [chore] (done 2026-11-26 06:50)
  .github/workflows/release.yml runs goreleaser on a tag with no test step; the
  `go mod tidy` hook mutates the tree (use `go mod tidy -diff`); .goreleaser.yml's
  header describes the old sysaudit tool and archives `LICENSE*`, which does not exist.

### Review findings (2026-11-26, second pass) (completed 2026-11-27)

- [x] **Build on a supported Go.** (p1) (done 2026-11-27 00:33) [security] `govulncheck ./...` reports 36
  vulnerabilities reachable from audit's code: most in the standard library
  of go1.25.7 (net/http, html/template, crypto/x509, crypto/tls, net/url;
  `htmlreport.WriteTasks`, the tasks server and `repos.ParseRemote` are on
  the traces), plus golang.org/x/net v0.41.0 (fixed in v0.60.0),
  golang.org/x/text v0.30.0 and github.com/yuin/goldmark v1.7.13. Several
  fixes exist only in go1.26.x, so Go 1.25 no longer gets them. The
  workstation's Go is go1.25.7 (`golang-go 2:1.25~0longsleep1`, and the
  justfile's `GOTOOLCHAIN=local` holds `just install` to it), and CI and the
  release workflow use `go-version: '1.25'`. Move go.mod, CI and release to a
  supported Go, install it locally, update x/net, x/text and goldmark, and
  add `govulncheck ./...` to `just check` or CI so this shows up on its own.
- [x] **Update the other dependencies.** (p3) (done 2026-11-27 00:47) [housekeeping] `go list -u -m all`
  lists 30+ newer modules, among them charmbracelet/bubbles v1.0.0 (from
  v0.21.0; check for API changes in the list, viewport and textinput
  components the TUI uses), x/ansi v0.12.0, chroma v2.27.0 and gopsutil
  v4.26.10. Update in one change after the Go move, with the TUI tests and a
  look at the dashboard.
- [x] **One scan of a command at a time.** (p3) [bug] (done 2026-11-27 00:33) Nothing stops the schedule
  timer's `audit -r` and a manual scan (or the dashboard's rescan) of the
  same command from overlapping. SQLite's WAL mode and busy timeout keep the
  writes from failing, and the fixes log reads the old status inside the
  save transaction, so nothing is corrupted; but both runs do the full work
  (a packages scan refreshes the registries twice), and each reconciles
  from the tasks it read before the other saved, so the last to finish
  decides the task rows. A per-command lock (flock on a file in the state
  directory) held across Execute would serialize them, with the waiting run
  saying what it waits for.
- [x] **Honor ctrl+c in the GitHub login lookup.** (p3) [bug] (done 2026-11-27 00:33) `reposScanner`
  asks `githubUser(context.Background(), true)`, so an interrupt during the
  first repos scan (before the login is remembered) waits up to 15s for `gh`.
  Pass the command's context through `reposScanner`.
- [x] **Long flag names in the man page.** (p3) [docs] (done 2026-11-27 00:33) 21 flags appear in
  `man/audit.1.md` only by their letter (`-O`, `-s`, `-P`, ...): --categories,
  --dir, --dirty, --hint, --installed, --limit, --lines, --move, --no-fetch,
  --note, --offline, --orphans, --owner, --path, --port, --push, --release,
  --serve, --since, --skip-checksum, --tasks. Name both forms, and extend
  `TestEveryFlagHasShortForm` (or a sibling) to check that every long flag
  is in the man page.
- [x] **Images behind their tag in `audit containers`.** (p3) [feature] (done 2026-11-27 01:07) Left out
  of the containers scanner: an image whose tag now points at a newer digest
  in its registry (`docker manifest inspect` or `skopeo inspect` against the
  local `RepoDigests`), reported as info with the pull command. Needs
  network and registry auth, so off by default (`containers.check_tags`).
- [x] **Fixes log on the dashboard and in HTML.** (p3) [feature] (done 2026-11-27 01:51) `audit history
  runs fixes` is terminal-only. A dashboard panel (the last few fixes under
  the table, or a key that opens the log as a report) and a section on the
  tasks page would show the same data where the tasks are.
- [x] **Coverage of the renderers and two scanners.** (p3) [test] (done 2026-11-27 02:00) Lowest
  per-package coverage: `internal/scan/users` 66.9%, `internal/render` 70.7%,
  `internal/scan/storage` 72.0%, `cmd/audit/cmd` 77.6%. render's report and
  package views carry the most untested branches (empty data, narrow
  widths, nerd-font glyphs). Done 2026-11-27 (0.69.1): users 92.8%,
  storage 81.4%, render 84.2%; cmd stays near 78%, its gaps mostly the
  terminal-only paths (fzf picker, pager, sudo prompts).

### Review findings (2026-11-27) (completed 2026-11-27)

- [x] **Actions outside the scan lock.** (p3) [bug] (done 2026-11-27 05:54) `lockCommand` is taken only
  inside `Engine.Execute`, so the apply step of `packages update`, `repos
  sync` and the `clean` actions runs unlocked between its scan and its
  rescan. Two updates at once (a terminal and the dashboard's `a`) both
  plan from the same scan and run the same steps. Holding the command's
  lock across plan, apply and rescan needs Execute to accept a held lock:
  flock locks belong to the open file, so a second `lockCommand` in the
  same process waits on the first.
- [x] **Redraw the fixes screen on resize.** (p3) [bug] (done 2026-11-27 05:54) The `L` screen renders at
  the width it had when opened; the `WindowSizeMsg` case reloads only
  `screenReport`, so after a resize the totals table keeps its old width
  (cut off, or narrow). Reload it there too.
- [x] **Repeated sentence in the todo man entry.** (p3) [docs] (done 2026-11-27 05:54) `man/audit.1.md`'s
  `todo` entry says "**F** in the task editor runs the same **audit todo
  fix**, so it asks there too. Closed tasks are refused. **F** in the task
  editor does the same for the selected task." Drop the second F sentence.
- [x] **Docker Hub pull quota in the tag check.** (measured 2026-11-27: 9 pulls per buildx lookup of alpine, 0 for a HEAD; audit now sends the HEAD itself) (p3) (done 2026-11-27 06:04) [performance] With
  `containers.check_tags`, `skopeo inspect` GETs each image's manifest (and
  its config blob), and Docker Hub counts manifest GETs against the pull
  rate limit (100 per 6h anonymous); a HEAD of the manifest, which returns
  `Docker-Content-Digest`, does not count. `skopeo inspect --raw` plus a
  digest of the body still GETs. Worth measuring with `skopeo --debug`
  before changing anything; `crane digest` or `regctl image digest` use
  HEAD, if either is installed.
