audit 1 "October 2026" "audit Manual"
=====================================

# NAME

audit \- scan system health, the shell environment and installed packages, and track what to fix

# SYNOPSIS

**audit** [_global options_] [**-s**|**-H**|**-o**]

**audit** **-r** [**-a**] [**-O** _commands_] [**-H**|**-o**]

**audit** **system** [_scan options_] [**-O** _parts_]

**audit** **environment** [_scan options_]

**audit** **packages** [_scan options_] [**-M** _managers_] [**-S**] [**-t** _tag_]... [**-f** _text_] [**-u**]

**audit** **packages** **registry** [**-M** _managers_] [**-F**] [**-a**|**-A**] [**-j**|**-l**] [_package_...]

**audit** **packages** **outdated** [_scan options_] [**-M** _managers_] [**-S**] [**-F**] [**-f** _text_]

**audit** **packages** **list** [**-M** _managers_] [**-g** _levels_] [**-u**] [**-f** _text_] [**-t** _tag_] [**-T**|**-j**] [**-r**]

**audit** **packages** **update** [**-M** _managers_] [**-S**] [**-N**] [**-y**] [**-m**] [**-x**] [**-j**] [_package_...]

**audit** **packages** **update** **-L** [**-j**|**-e**]

**audit** **packages** **runtimes** [**-F**] [**-j**]

**audit** **packages** **runtimes** **update** [**-N**] [**-y**] [**-m**] [**-x**] [**-j**] [_runtime_...]

**audit** **packages** **runtimes** **update** **-L** [**-j**]

**audit** **packages** **runtimes** **migrate** [**-N**] [**-y**] [**-b**] [**-P**] [**-x**] [**-j**] [_runtime_...]

**audit** **packages** **info** [**-j**] _package_

**audit** **packages** **tag** [**-d**] [**-j**] [_package_ [_tag_...]]

**audit** **repos** [_scan options_] [**-t** _tag_]... [**-f** _text_] [**-O** _owner_] [**-d**] [**-u**]

**audit** **repos** **refresh** [**-F**] [**-N**] [**-j**|**-l**]

**audit** **repos** **sync** [**-N**] [**-y**] [**-p**] [**-m**] [**-o**] [**-x**] [**-j**|**-e**] [_repo_...]

**audit** **repos** **sync** **-L** [**-j**|**-e**]

**audit** **repos** **tag** [**-d**] _repo_ _tag_...

**audit** **repos** **info** [**-j**] _repo_

**audit** **configs** [_scan options_] [**-O**]

**audit** **configs** **clean** [**-N**] [**-y**] [**-x**] [**-j**|**-e**] [_path_...]

**audit** **scripts** [_scan options_] [**-f** _text_]

**audit** **scripts** **describe** [**-a**] [**-A**] [**-j**] [_script_...]

**audit** **scripts** **info** [**-j**] _script_

**audit** **ai** [_scan options_] [**-p**]

**audit** **files** [_scan options_]

**audit** **backups** [_scan options_]

**audit** **containers** [_scan options_]

**audit** **files** **clean** [**-C** _categories_] [**-N**] [**-y**] [**-x**] [**-j**|**-e**] [_path_...]

**audit** **files** **clean** **-L** [**-j**|**-e**]

**audit** **todo** [**show**|**set**|**note**|**add**|**rm**|**explain**|**fix**] ...

**audit** **analyze** [**-t**] [**-A**] [**-L** _level_] [**-j**]

**audit** **history** [_scan options_]

**audit** **history prune** [**-O** _categories_] [**-N**] [**-y**] [**-j**] [_file_...] | **-L** [**-j**]

**audit** **history sync** [**-f** _file_] [**-a**] [**-F**] [**-y**]

**audit** **history backups** [**-j**] | **clean** [**-o** _age_] [**-k** _n_] [**-N**] [**-y**] [**-j**] | **restore** _backup_ [**-N**] [**-y**] [**-j**]

**audit** **history runs** [_command_] [**-l** _n_] [**-j**]

**audit** **history runs diff** _A_ [_B_] [**-j**]

**audit** **history runs fixes** [**-s** _age_] [**-l** _n_] [**-j**]

**audit** **config** [**-i** [**-f**]] [**-p**]

**audit** **schedule** [**-j**] | **install** [**-N**] | **remove**

**audit** **export** [**-d** _dir_]

# DESCRIPTION

**audit** scans a Linux workstation and saves the results in a database. Each issue and suggestion a scan finds becomes a task with a priority and a status. Saved results are shown again on later runs with their age; results older than the stale thresholds are highlighted.

Without a command, **audit** opens an interactive dashboard when stdin and stdout are terminals, and prints the summary otherwise.

# COMMANDS

**system**
:   Processes, systemd units, user and group accounts, logs (journal, dmesg, boot, auth, kern, misc), program configurations (sshd, nginx, apache, postgres, docker, cron), and:

    **programs**: besides each installed program's configuration checks, the summary names the package its executable comes from (**sshd package  openssh-server 1:10.0p1-5ubuntu5.4 (apt)  up to date**), matched against the last **audit packages** run: apt by **dpkg-query -S** on the path, snaps by **/snap/bin**, other managers by their recorded locations and bin directories. The copy first on PATH is the one described; other copies are listed as shadowed, and **programs.shadowed** (notice) is raised when a shadowed copy is a newer version than the one that runs. An update available for the package is shown with the **audit packages update -M** _manager_ that applies it. Without a saved packages run the stat says to run one.

    **storage**: filesystem space and inode use per mount against **system.storage.warn_pct** and **error_pct**, filesystems mounted read-only (the kernel does so after errors), zfs pools that are not healthy, and with **system.storage.smart** each disk's SMART health (**smartctl -H**) and btrfs device errors, both through **sudo -n**, so they need cached credentials or a NOPASSWD rule.

    **resources**: memory, I/O and CPU stall time over five minutes (PSI), available memory and swap use, OOM kills in the last week's kernel log, the 15-minute load against the core count, temperatures within 5 C of their critical trip point, thermal throttling since boot, and battery wear (peripheral batteries left out).

    **updates**: a reboot a package asked for, a newer kernel installed than the one running, security updates pending in apt's cached lists, failed **unattended-upgrades**, **apt-daily** and **apt-daily-upgrade** runs and errors in the unattended-upgrades log of the last week, more kernels installed than **system.keep_kernels**, and firmware updates **fwupdmgr get-updates** lists (no sudo needed; **updates.firmware**, a warning when a release is marked high or critical urgency).

    **security**: no active firewall (ufw, firewalld, nftables; a warning when ports are open to the network), TCP ports listening beyond loopback (a warning for risky services such as rpcbind, smb, nfs, databases, redis, vnc; UDP only for those), **~/.ssh** permissions (directory, private keys, config, authorized_keys) and private keys without a passphrase (checked with **ssh-keygen -y -P ""**), world-writable PATH directories and files, and clock synchronization.

**environment**
:   Starts each configured login shell with and without a terminal, records unexpected output and which startup files are sourced, times start-up, and checks PATH, environment variables and the startup scripts (syntax and shellcheck). Once startup is done, each shell also counts what it defines: aliases, functions, parameters, exported and integer variables, arrays, PATH entries, programs on PATH, commands, completions and key bindings, and in zsh fpath entries, widgets and zinit plugins and snippets (plugins zinit loads after the first prompt are not counted). The summary shows each count, with the count without a terminal when it differs. Only names are collected, never alias bodies or variable values. Findings: **shell.alias_broken** for an alias whose first word is not a command, rolled up into one task with a **FILE:LINE** per definition; **shell.alias_shadows** (info) for aliases named like a program on PATH that run something else; **shell.fpath_missing** and **shell.fpath_duplicate**; and **shell.notty_definitions** (info) when the shell defines fewer aliases or functions without a terminal, which is how IDEs and AI agents start it. Files under **scripts.roots** are left to **audit scripts**, even when a shell sources them at startup, so no file is linted by both commands.

**packages**
:   Inventories uv, pnpm, cargo, go, gem, gh, apt, snap, flatpak and loose binaries (**bins**), and checks for broken or shadowed executables, runtime drift, stale runtime directories and misplaced installs. By default it runs against the environment of a fresh login shell (the first of **environment.shells**), so a terminal opened before a PATH change does not report stale problems; if that shell cannot start, it falls back to its own environment and reports **packages.login_env**.

    The summary (**\-\-summary**) counts the packages of each manager with its updates by level (greens, brighter the larger the step) and, under **updates**, those behind their latest release: **total**, **major**, **minor** and **patch**, then the updates without a level when there are any: **system** (apt, snap and flatpak) and **new commits** (git installs). The group is left out while no package has been compared with a release.

    apt, snap and flatpak are optional, under **packages.system_managers**: **ask** (default) asks before a scan in a terminal, and leaves them out without one, with **-q** or with **-j**; **always** and **never** do not ask. **-S**/**\-\-system** includes them for one run and **\-\-system=false** leaves them out. A scan that leaves them out keeps their last results, marked **not rescanned; checked** _age_ **ago**, and their tasks stay open; these packages are never updated from. Under **never** the results are dropped and the tasks resolved. Saved results, shown by **-l**, **-R**, **-s** and **-j**, always come from the latest full run; a narrowed **-M** run is only read back with the same **-M**.

    System packages come from the managers themselves and never need sudo to scan: apt lists manually installed packages plus any package with an upgrade pending, from **dpkg-query**, **apt-mark** and **apt list \-\-upgradable** over apt's cached lists; snap lists installed snaps with **snap refresh \-\-list**; flatpak lists apps and runtimes of the system and user installations with **flatpak remote-ls \-\-updates**. Their pending updates count as **registry.outdated** (never **registry.major_behind**: distribution upgrades are not releases to review), with the gap **update** when the versions do not tell how far (a new flatpak build, a snap revision). **apt.stale_lists** (notice) says when apt's lists were last refreshed more than a week ago; **apt.held** (info) lists held packages with upgrades waiting.

    Loose binaries are the regular executable files in **packages.scan_dirs** (symlinks belong to the managers that made them), with their kind (**elf** or **script**, also an automatic tag). A binary tracked with **packages bins track** carries its GitHub repo and installed release, so the registry lookup finds its latest release and **packages update** plans it like any package. **bins.untracked** (info, one task) lists compiled binaries with no recorded origin.

    The inventory (**\-\-list**) shows each package's latest release, how far behind it the install is (**GAP**: **patch**, **minor**, **major**, **update** or **ahead**, also without color), how long ago it was published and its tags, read from the registry cache; each manager's header counts the packages behind. The header says when the cache was last refreshed. A scan also looks up the entries older than **packages.registry.max_age** (unless **packages.registry.refresh_on_scan** is false); **-l**, **-R**, **-s** and **-j** on saved results only read the cache. Cached data adds the checks **registry.outdated** (info, one task per manager), **registry.major_behind** (notice), **registry.deprecated**, **registry.yanked** and **registry.archived** (warnings), **registry.unmaintained** (a suggestion when the latest release is older than **packages.registry.unmaintained_after**) and **registry.error** (info, a failed lookup).

    Runtime checks: **runtime.drift** reports packages installed against another version of their runtime (a notice for uv tools and pnpm globals, info for cargo and go binaries, which are self-contained) with the **runtimes migrate** command that moves them; **runtime.outdated** reports, from the runtime cache, a runtime behind the newest release of its line (a notice when uv, pnpm or rustup owns it, info for a system or manual install) or with a newer line available (info). pnpm records no node version per global, so audit remembers the node major the globals were installed under, starting with the major it first sees.

**packages registry** [_package_...]
:   Looks installed packages up on PyPI, npm, crates.io, the Go module proxy, rubygems.org and GitHub (through **gh**), caches the latest version, release date (and, on PyPI, npm and crates.io, the release date of the installed version, shown as "(yours _age_)" after the latest release's age when the two differ, and in **packages info**), description, repository, homepage, license, keywords and deprecation, archive and yank status, then rescans so findings and tasks reflect it. Entries younger than **packages.registry.max_age** are reused unless **-F** is given; named packages are always looked up. Descriptions are refreshed after **packages.registry.metadata_max_age** where that costs extra requests. Go modules matched by **GONOPROXY**/**GOPRIVATE**, or with **GOPROXY** set to **direct** or **off**, are not looked up. Requests to crates.io are spaced one second apart, as its crawler policy asks.

**packages outdated**
:   Scans installed packages, refreshes registry data subject to **packages.registry.max_age**, and lists only outdated packages with their installed/latest versions, release ages and tags, without the run's findings (a line counts them; **-m** or **-k** shows them). **-F**/**\-\-force** rescans and refreshes registry versions regardless of cache age. **-M** restricts managers; **-f** filters by package name, description or executable. The printed preview and update commands keep **-M** and add **\-\-system** when system packages are listed; after **-f** they name the packages shown, or offer **\-\-pick** when there are more than 10, so nothing outside the view is updated unasked. System managers use their existing package lists; this command neither refreshes apt lists nor installs packages. **-l**, **-R**, **-s** and **-j** read saved results unless **-r** or **-F** is given. To apply updates, preview with **audit packages update -N**, then run **audit packages update** or **audit packages update** _manager:name_ for selected packages. Updates require confirmation or **-y**, and major releases require **-m**.

**packages list**
:   Lists every package of the last full **audit packages** run in one aligned table across managers: manager, name, installed version (a git crate's as _version_**@**_commit_) and, for packages behind, **->** the latest with how far behind, colored by level (major red, minor yellow, patch cyan, a system manager's update amber), and the latest release's age; a last line counts them by level. **-M**/**\-\-manager** keeps some managers, **-g**/**\-\-gap** some levels (**patch**, **minor**, **major**, **update** or **all**; implies **-u**/**\-\-outdated**), **-f** and **-t** as for **audit packages**. **-T**/**\-\-tsv** prints tab-separated lines for fzf, fzx and scripts: _manager:name_, manager, name, version, latest, gap, then the row as printed (colored unless colors are off), **-j** JSON. **-r** scans first. Alias **ls**.

**packages update** [_package_...]
:   Updates packages behind their latest release, one at a time, with each manager's own command: **uv tool upgrade**, **pnpm add -g** _name_**@latest**, **cargo install \-\-locked**, **go install** _package_**@latest** (each Go binary by its own package path), **gem update \-\-user-install**, **gh extension upgrade**, and for system packages one command per manager: **sudo -n apt-get install -y \-\-only-upgrade** (non-interactive, keeping changed config files) for every selected apt package, **sudo -n snap refresh**, **sudo -n flatpak update \-\-system** and **flatpak update \-\-user**; each package is still verified on its own. Held apt packages are skipped. When apt is among the managers and no package is named (or one is named **apt:**_name_), apt's lists are refreshed first with **sudo apt-get update**. Sudo is authenticated once with **sudo -v**, asking for the password on the terminal, and kept fresh until the update ends; without a terminal it needs cached credentials or a NOPASSWD rule, and otherwise the items that need it are skipped with the reason. A dry run never uses sudo. The inventory is scanned and the registry cache refreshed first, then the plan is printed and confirmed with **[y/N]**; without a terminal, **-y** is required. Without packages, every outdated package is planned except major releases (**-m** includes them), **packages.update.exclude** entries and packages installed from a path. A crate installed with **cargo install \-\-git** follows its remote: the registry lookup reads the branch head with **git ls-remote** (no clone, no credential prompt), the crate is behind when that commit differs from the one it was built from (shown as _version_**@**_commit_), and it is updated with **cargo install-update \-\-git** when cargo-update is installed, else **cargo install \-\-git** _url_ **\-\-force**; the update counts once the installed commit changed. Crates pinned to a **rev** or **tag** are skipped. Named packages are always listed, with the reason when one is skipped; a name that matches nothing is an error. **-g**/**\-\-gap** _levels_ plans only packages that far behind (naming **major** permits majors), **-a**/**\-\-all** plans every package the filters match, majors included, and **-p**/**\-\-pick** opens fzf on the outdated list (filtered by **-M** and **-g**; tab marks several, **ctrl-a** marks all, the preview is **packages info**) and plans the chosen packages; esc chooses nothing.

    When **gup** is on PATH, Go binaries update with **gup update** _name_; when **cargo-install-update** is, crates update with **cargo install-update \-\-locked** _name_, so those tools' own settings apply. Naming a system package includes the system managers; naming only other managers' packages (_manager:name_) or giving **-y** does not ask, and anything else asks under **packages.system_managers: ask**.

    Each update prints a status line under the progress bar. A command that exits 0 counts as updated only when a fresh inventory shows a new version; one that leaves the version unchanged, or removes the package, is a failure. Commands are stopped after **packages.update.timeout**. Failures are itemized with the command and the tail of its output, and saved with the update; the exit status is 1 when any failed. Every manager's inventory is rescanned afterwards (even after **-M**, so the saved views show the update; only the attempted packages are looked up again) so tasks follow, a failed attempt is noted on the package's **registry.outdated** item until its version changes, and the **packages** report shows the last update's counts. **-L** shows the last update again.

**packages runtimes**
:   Lists python, node, rust, go and ruby with the installed version, the owner (**uv**, **pnpm**, **rustup**, **system** or **manual**), the newest release of the installed line, the newest release overall (the newest LTS for node) and how many packages run on another version. uv-managed pythons and rustup toolchains are listed one per row. Releases come from **uv python list** (local), nodejs.org, go.dev and **rustup check**, cached for **packages.registry.max_age**; **-F** looks them up again. Ruby belongs to the system package manager and is not looked up. The packages scan is saved, so runtime tasks follow.

**packages runtimes update** [_runtime_...]
:   Updates runtimes with their owner's command: **uv python upgrade** _minor_ for each uv-managed python with a newer patch, **pnpm runtime set node** _version_ **-g**, and **rustup update** _toolchain_ for each rustup toolchain with a newer release (toolchains follow their channel and are not limited). By default python and node stay on their line; **-m** also installs the newest python minor (**uv python install**) and moves node to the newest LTS major. System and manual installs are listed when behind and skipped. Releases are looked up first, the plan is confirmed like **packages update**, and an update counts only when the runtime reports the new version afterwards. Installed packages keep the interpreter they were installed with; the command says when **runtimes migrate** has work to do. **-L** shows the last runtime update or migration.

**packages runtimes migrate** [_runtime_...]
:   Reinstalls packages that run on another version of their runtime: uv tools with **uv tool upgrade \-\-reinstall \-\-python** _minor_ (uv tools keep the exact interpreter they were installed with, so a new patch needs this too, and the tool is also upgraded within its constraints); every pnpm global after a node major change with **pnpm add -g \-\-force** _name_**@**_version_; user gems found only in another ruby's gem directory with **gem install \-\-user-install** _name_ **-v** _version_; and with **-b**, cargo crates and go binaries built by an older toolchain (**cargo install \-\-locked \-\-force**, **go install** _pkg_**@**_version_). **packages.update.exclude** entries and git or path installs are skipped. Results are checked against a fresh inventory. Afterwards audit lists stale runtime directories (**runtime.stale_dirs**), to be moved to the trash with **gio trash**, and uv-managed python patches that a newer patch replaced and no tool uses, to be removed with **uv python uninstall**; it asks before removing them, and with **-y** keeps them unless **-P** is given.

**packages bins**
:   Lists the loose binaries now, with kind, tracked repo, installed release and the latest release from the registry cache. Nothing is scanned or downloaded.

**packages bins track** _name_ _owner/repo_[**:**_asset-glob_] [**-s** _version_]
:   Records that _name_ comes from the GitHub releases of _owner/repo_ and looks the latest release up. The glob picks the release asset when the automatic choice is ambiguous or wrong; automatically, audit takes the asset built for this OS and architecture, preferring glibc over musl builds and tar.gz over other archives over a bare file, and ignores packages (.deb, .rpm), checksums and signatures. The installed version is **-s**/**\-\-installed**, or the first version in the output of _name_ **\-\-version** (the binary is run for this). **packages bins untrack** _name_ forgets it; the file stays.

**packages bins install** _name_ [**-r** _tag_] [**-k**] [**-F**]
:   Downloads the release asset of a tracked binary with **gh release download**, checks its sha256 against GitHub's asset digest or a checksum file in the release (**checksums.txt**, **SHA256SUMS**, _asset_**.sha256**), unpacks it (tar, tar.gz, tar.bz2, zip and gzip in process; tar.xz and tar.zst through **tar**), and replaces the binary through a temporary file and a rename, after copying the old one to _data_dir_**/bins/**_name_**-**_version_. A release without a checksum is refused unless **-k**/**\-\-skip-checksum** is given; a mismatch always is. A binary that is a symlink in **packages.scan_dirs** is refused rather than replaced, and a note says when another copy comes first on PATH. **-r**/**\-\-release** installs another release, **-F** reinstalls the tracked one. **packages update** runs this for tracked binaries behind their latest release.

**packages info** _package_
:   Shows the cached details and tags of one package from the saved inventory, without scanning.

**packages tag** [_package_ [_tag_...]]
:   Without arguments, lists every tag with how many packages carry it and where the tags came from. With a package, shows its tags; with tags, adds them as user tags, or removes them with **-d**. Automatic tags (the manager, the runtime, **git**, **local** and **mine** for repositories owned by **github_user**) are derived and cannot be removed. Tags are lowercased with words joined by dashes.

    A _package_ is a name or Go module path, or _manager_**:**_name_ when the name is ambiguous.

**repos**
:   Finds the git repositories under **repos.roots** (by default the ghq root and home, up to **repos.max_depth** directories deep, skipping **repos.exclude**: plugin managers' checkouts, caches, node_modules, vendor) and inspects each with local git commands only; ahead and behind are as of the repo's last fetch, which the list shows. Remote URLs are saved without credentials. Checks: **repo.operation** (a merge, rebase, cherry-pick, revert or bisect in progress, or conflicts; warning), **repo.dirty** (uncommitted changes; notice), **repo.unpushed** (commits not on the upstream; notice), **repo.no_remote** (not backed up; notice), **repo.duplicate** (the same remote cloned twice; warning), **repo.behind**, **repo.untracked**, **repo.stash**, **repo.no_upstream**, **repo.detached**, **repo.stale_fetch** (older than **repos.stale_fetch**) and **repo.layout** (a clone under the ghq root away from its host/owner/name path), each info and grouped into one task, **repo.error**, and **links.broken** for symlinks in **repos.link_dirs** that point nowhere. From the GitHub cache: **repo.missing** (deleted or private; warning), **repo.moved** (renamed or transferred), **repo.default_branch** (renamed, e.g. master to main) and **repo.archived**.

    The list (**\-\-list**) shows each repo's slug (or path), branch, state, last commit, last fetch and tags. Your repos (owner **github_user**, detected through **gh** and remembered) are highlighted and tagged **mine**, others' **others**; automatic tags also cover the host, the main language (by file extension), **local** for repos without a remote, and from GitHub **fork**, **archived** and the repo's topics. **-t**, **-f**, **-O**/**\-\-owner** (**mine**, **others** or an owner), **-d**/**\-\-dirty** (local work: changes, untracked files, stashes or unpushed commits) and **-u** (behind upstream) filter the list and imply **\-\-list**.

**repos refresh**
:   Runs **git fetch \-\-all \-\-prune** in every repo with a remote (**repos.concurrency** at a time, **repos.fetch_timeout** each, with **GIT_TERMINAL_PROMPT=0** and ssh in batch mode so nothing prompts), asks GitHub about the github.com repos through **gh api graphql** (50 per request; entries younger than **repos.meta_max_age** are reused unless **-F**), then saves a fresh scan. **-N**/**\-\-no-fetch** skips the fetch.

**repos sync** [_repo_...]
:   Fetches every repo (unless **-o**/**\-\-offline**), refreshes stale GitHub data, and plans, per repo: **set-url** (origin's new URL after GitHub reports a rename or transfer, in the same form; one holding credentials is left to you), **set-head** (**git remote set-head origin \-\-auto** after the default branch was renamed, and when you are on the old branch, origin no longer has it and no operation is in progress, **git branch -m** _old_ _new_ and the new upstream; such a repo is neither pulled nor pushed until the next sync), **fast-forward** (**git merge \-\-ff-only** for clean repos on a branch behind its upstream), **push** (with **-p**/**\-\-push**, **git push** for your own repos that are only ahead) and **move** (with **-m**/**\-\-move**, a clone under the ghq root moved to its host/owner/name path, never onto a taken one, linked worktrees repaired and links in **repos.link_dirs** repointed). Nothing is merged, rebased, stashed or force-pushed: repos with local changes, an operation in progress or diverged history are listed with the reason and left alone. The plan is confirmed like **packages update** (**-y**, **-N**, **-x**); each step is checked against a rescan, results are saved (**-L** shows the last sync) and **-e** explains failures with AI.

**repos tag** _repo_ _tag_...
:   Adds tags to a repo, or removes them with **-d**. A _repo_ is its path, host/owner/name, owner/name or name when unambiguous.

**repos info** _repo_
:   Shows the saved state, GitHub data and tags of one repo.

**configs**
:   Parses the json, jsonc, yaml, toml, ini and xml files under **configs.roots** (default **~/.config**, to **configs.max_depth**, skipping **configs.exclude** and files over **configs.max_kb**) and reports **config.syntax** errors (JSON with comments and concatenated JSON values are accepted; a byte-order mark is ignored). **config.validator** runs the read-only checks programs offer: **git config \-\-global \-\-list**, **ssh -G -F ~/.ssh/config**, **systemd-analyze \-\-user verify** on user units, **i3 -C** and **sway -C**, **fish -n**, and **tmux source-file -n** when a tmux server is already running (audit never starts one). **config.permissions** reports config files other users can reach and read that hold a credential-looking value, naming the key only. Every ~/.config entry and home dotfile is matched to the program it belongs to, or to what uses it: PATH, fpath, shell startup files, audit's own config, or a change in the last 30 days (package inventories, apt packages with executables traced through dpkg's file lists, flatpaks, snaps, PATH executables, a program name plus a common suffix such as **.zshenv** or **.rgignore**); **config.orphaned** lists the rest, with an uninstalled apt package of the same name when apt-cache knows one. audit's own config is never an orphan. **-O**/**\-\-orphans** lists only the orphans and implies **\-\-list**.

**configs clean** [_path_...]
:   Moves the orphaned configs of the saved results to the trash (**gio trash**), confirmed like **packages update**. Only those named like an uninstalled apt package are planned; the others may be in use, so name their paths to remove them. Orphans you ignored (**configs:config.orphaned:**_path_) are never planned; each must still exist and lie in home.

**scripts**
:   Inventories the scripts under **scripts.roots** (default **~/bin**, **~/.local/bin** and every **~/.config/\*/scripts**; globs expanded, symlinked roots followed, to **scripts.max_depth**): files with a shebang or a script extension, never compiled binaries or symlinks. Each is described from its header comment or Python docstring (with its usage text), or by a cached AI description. Nothing is executed: **script.shellcheck** (one batched **shellcheck** call with the **environment.shellcheck** severity and excludes; the stats say when shellcheck is missing), **script.syntax** (**zsh -n**, a Python **ast** parse plus ruff's syntax rules when installed, **node \-\-check**, **luac -p**, **ruby -c**, **fish -n**; not **perl -c**, which runs BEGIN blocks), **script.interpreter** (the shebang names a missing interpreter), **script.not_executable**, **script.crlf**, **script.shadowed** (another command of the same name comes first on PATH), **script.missing_commands** (commands a shell script calls that are not installed, leaving out functions and aliases it or the files it sources define and commands it checks for first; a script that does not parse, or sources a file named at run time, is skipped) and **script.dead** (a suggestion: its interpreter is missing and it is unchanged for **scripts.stale_after**). **\-\-list** shows each script's language, issue count and description; **-f** filters by path or description.

**scripts describe** [_script_...]
:   Sends scripts without a header description (every one with **-a**, or the named ones) to the AI CLI, ten per request with each script's first 4000 bytes, and saves one-sentence descriptions by content hash, so a script is described again only after it changes; then rescans. Script contents leave the machine only with this command.

**scripts info** _script_
:   Shows one script's path, language, interpreter, description and its source, usage, and findings.

**ai**
:   Reports the AI tooling: the **claude**, **codex**, **gh copilot**, **aichat** and **ollama** CLIs (installed, version, logged in from **claude auth status** and **codex login status**, ollama's local server and models; **ai.not_logged_in**, **ai.ollama_down**), provider keys in the environment by name only, and the MCP servers configured in **~/.claude.json** (user and per project), **~/.codex/config.toml** and mcphub, with **ai.mcp_missing** when a server's command is not on PATH. Claude Code's settings are checked for hooks whose program or script is missing, or whose command leaves a quote open (**ai.hook_broken**; the command is split and expanded as sh would, and a word using a variable only set when the hook runs, such as **$CLAUDE_PROJECT_DIR**, is not checked, nor is a command starting with a shell builtin or keyword) and allow rules that let it run any command (**ai.permissions_broad**); unreadable configs are **ai.config_syntax**. AI projects are the repos under **repos.roots** with CLAUDE.md, .claude, AGENTS.md, GEMINI.md, .mcp.json, .cursor or copilot instructions, plus every directory Claude Code has sessions for, each with git branch and changes, instruction size, commands, skills, agents, MCP servers, session count and last session; **ai.instructions_large** flags instruction files over **ai.instruction_limit_kb**, **ai.stale_sessions** sessions of projects that are gone. Nothing is sent to a provider unless **-p**/**\-\-ping** is given, which sends one tiny request to each logged-in CLI (and asks ollama for its version) and implies **\-\-rescan**.

**backups**
:   Checks the workstation's backups: Deja Dup, read from its settings (**gsettings get org.gnome.DejaDup**) when installed (**backups.deja_dup**), and each **backups.sources** entry, a command run through **sh** that prints when its last backup finished (RFC 3339 or Unix seconds; empty output means never), with the paths it **covers**. Findings: **backups.none** (no backup at all; warning), **backups.never** (a source never finished one; warning), **backups.stale** (older than **backups.max_age**, default 7 days; an error past four times it), **backups.unscheduled** (Deja Dup not backing up automatically; notice), **backups.uncovered** (a **backups.paths** entry, default **~**, no source includes; warning) and **backups.error** (a source's command fails or prints no time; error). **\-\-list** shows each source with its last backup, whether it is automatic and what it covers.

**containers**
:   Asks each installed engine of **containers.engines** (**docker**, **podman**) for its objects, with listing commands only (and, with **containers.check_tags**, registry lookups): **containers.stopped** (info) for containers stopped and created longer than **containers.stopped_after** ago (30 days), **containers.dangling_images** (info), **containers.unused_volumes** (notice: volumes no container uses) and **containers.error** (notice: an engine that is not running, or a socket this user may not open). With **containers.check_tags** (off by default; it asks the registries over the network), **containers.image_behind** (info) lists tagged images whose tag the registry now points at a newer image: the registry's digest for the tag is none of the image's repo digests. audit asks the registry's v2 API itself with a **HEAD** of the tag's manifest and an anonymous token, which Docker Hub does not count against its pull rate limit (a **docker buildx imagetools inspect** of a multi-platform image counts one pull per platform, 9 for **alpine**). An image the registry will not show anonymously (a private one) is asked with **skopeo inspect**, or **docker buildx imagetools inspect** for docker when skopeo is missing, which use your registry login. Locally built images, which have no repo digest, and **localhost/** ones are left out; the summary says how many were checked, with what, and the first lookup that failed (a private registry needs a login). The summary shows each engine's version, whether it is rootless, its stopped containers, dangling images and unused volumes, and its **system df** sizes with what they could reclaim. **\-\-list** shows each object. The scan removes nothing.

**containers clean** [_name_...]
:   Removes what the saved results reported, confirmed like **packages update** (**-y**, **-N**, **-x**, **-L**, **-j**, **-e**): containers stopped and created longer than **containers.stopped_after** ago (**docker rm**), and dangling images (**docker rmi**); **-V**/**\-\-volumes** adds the unused volumes (**docker volume rm**), left out by default because a volume holds data. Names (container names or IDs, image IDs, volume names) limit the plan. Each step is the engine's plain remove, which refuses a container that runs again or an image or volume a container uses since the scan, so that step fails and the object stays; afterwards each removed object is inspected to confirm it is gone. An ignored finding (**containers:containers.stopped:docker**, for one) keeps that engine's objects of its kind out of the plan.

**files**
:   Measures **files.roots** (home by default) in one parallel walk that stays on each root's filesystem and counts allocated blocks, like **du**, and finds space to reclaim: **files.cache** (tool caches with their own cleaners: uv, pip, go build and modules, pnpm store, npm, yarn, cargo registry, thumbnails; apt archives, the systemd journal, disabled snap revisions, docker's build cache; other large children of **~/.cache**), **files.build** (node_modules, target, .venv, venv, .tox, .gradle and .next of projects where nothing changed or ran for **files.stale_after**: the project's files, its git log, the build's own records and a venv's last start all count, as do running programs and systemd units using the directory; a tool's own install, such as an LSP under ~/.local/share or a gh extension, never counts), **files.orphaned** (children of ~/.local/share and ~/.local/state whose name matches no installed program: PATH executables, apt packages, flatpaks, snaps, desktop entries), **files.large**, **files.downloads** (files in **files.downloads** older than **files.old_downloads**), **files.trash**, **files.duplicates** (same size, then the same hash of both ends, then of the whole file, reading at most **files.hash_limit_gb**), **files.core_dumps** (ELF core files, whatever else is named core), **files.empty_dirs** and **files.broken_links**. Version-control internals, caches, dependency trees and files inside git working trees are never listed as large files or duplicates. **\-\-list** shows the largest directories and every candidate; nothing is deleted.

**files clean** [_path_...]
:   Plans the cleanup of the saved files results by category (**-C**/**\-\-categories**, default **cache,build,cores**; **all** for every one): **cache** runs each cache's own cleaner (**uv cache clean**, **go clean -cache** and **-modcache**, **pnpm store prune**, **npm cache clean**, **pip cache purge**, **yarn cache clean**, **docker builder prune**, and through **sudo -n** **apt-get clean**, **journalctl \-\-vacuum-size=500M** and **snap remove \-\-revision**) or deletes it when it is known to be rebuilt; **build** and **cores** delete; **appcache** (other programs' large **~/.cache** directories, which may hold downloaded models or history), **orphaned**, **downloads** and **duplicates** (every copy but the first in sorted order) move to the trash with **gio trash**; **trash** empties it, which cannot be undone. Paths limit the plan. Each target must still exist, lie inside **files.roots** and be neither a root nor home. Confirmed like **packages update**; sudo is asked once when system caches are planned; results are saved and **-L** shows the last cleanup. Since the plan comes from a saved scan, each target is checked again first: every duplicate and the copy that stays are re-hashed (none is trashed unless the kept copy is still there and identical), a build directory whose project shows activity since the scan, or that a running program or systemd unit uses, is skipped, and a target reached through a symlinked directory outside **files.roots** is refused. A scan older than **stale.warn** is called out.

**todo**
:   Lists open and in-progress tasks. **-N**/**\-\-new** keeps the ones the last scan of their command created and no later scan has seen (a status choice on the tasks page and **toggle_new** in the task editor do the same). **-H** writes **tasks.html** into the report directory: every task, closed ones included, with search (press **/**), priority cards, filters by status, command and source, grouping, sorting and expandable details; lint and parse errors are listed per file with line numbers. The filters live in the URL, so a filtered view can be bookmarked. The index links the page, and any later command that changes the database rewrites it, so it never shows stale statuses. **-o** writes and opens it. **-s**/**\-\-serve** serves the same page on **127.0.0.1** (**-P**/**\-\-port** picks the port, default any free one) with buttons that set the status and a field that saves the note; the printed URL carries a random one-time token: opening it sets a session cookie (HttpOnly, SameSite=Strict) and drops the token from the address bar, and a second use is refused (restart for a new link), so a token read from another process's command line cannot be used unnoticed; requests naming another host are refused, and ctrl+c stops it. In the task editor (**-i**), **enter** shows every field and detail line of a task and **v** opens its file locations in **$VISUAL** or **$EDITOR** (vim and neovim get them all as a quickfix list). Subcommands: **show** _ID_ [**-l**] (**-l**/**\-\-lines** prints only the detail lines, **FILE:LINE: message** for lint tasks, for **vim -q <(audit todo show** _ID_ **-l)**), **set** _ID_ _STATUS_ [**-N** _note_], **note** _ID_ _TEXT_, **add** _TITLE_ [**-p** _priority_] [**-C** _command_] [**-H**/**\-\-hint** _hint_] [**-N**/**\-\-note** _note_], **rm** _ID_ (manual tasks only), and **explain** _ID_ [**-A**] [**-L** _level_] [**-j**], which sends the task with every detail of the saved findings behind it to the AI CLI and prints the likely cause, whether it matters, the fix and how to confirm it. **e** in the task editor does the same for the selected task. **fix** _ID_ (needs a terminal) starts the AI CLI interactively with the same task and findings and asks it to fix the task; the CLI keeps its own permission prompts, so each edit and command is yours to approve. An earlier **explain** answer for the same task and findings (at any level), found in the AI cache, is passed along as context marked as an earlier answer, not instructions. A task that a built-in action covers (**packages update**, **repos sync**, **files clean**, **configs clean**, **containers clean**) is pointed at that action. When the session ends, the task's command is rescanned and the task's new status printed; a manual or AI-suggested task is not rescanned. Before the session, the git work trees the task names (its file locations, the paths in its findings, and the current directory) are snapshotted; once the task is closed (or for a manual task), each tree the session changed is listed and, with **ai.commit_fixes: ask** (the default), a commit of only the files that were clean before is offered as **audit: fix #**_ID_ _title_. Files that already had your changes are named and left uncommitted, and anything you had staged stays staged and out of the commit. **never** skips the snapshot and the question. **F** in the task editor runs the same **audit todo fix** for the selected task, so it asks there too. Closed tasks are refused. The task editor colors priority and status, marks priorities as the dashboard does and, opened with **tasks** from a dashboard row or a report, lists that command's tasks first, above an **other commands** divider (until **cycle_command** filters to one command).

**analyze**
:   Sends the latest saved results of every command, the open tasks and the last update's failures to the AI CLI and prints one review: problems that share a root cause across commands, the errors that matter and an order to fix them in. Nothing is scanned. With **-t**/**\-\-tasks**, asks instead for at most ten structured suggestions that no open task covers, and files them as tasks with source **ai** under the command they concern (or **ai**). A later **-t** run keeps the suggestions it repeats, adds new ones and resolves open AI tasks it no longer suggests; AI tasks you moved to in progress, done or won't do keep their status, and scans never resolve them. **-A** asks again instead of using the cache, **-L** sets the level, **-j** prints JSON.

**history**
:   Checks **shell_history.files** for multiline and configured pattern matches. Repeated commands are retained without issues; use search-time duplicate filtering when desired. Shows histdb total, current-host and current-session entry counts in the history summary when available. Warns when histdb has more entries than the configured history files. Command text and pattern values are never saved or sent to AI. Configure the database with **shell_history.histdb** (default **~/.histdb/zsh-history.db**).

**history sync** [**-f** _file_] [**-a**] [**-F**] [**-y**]
:   Rebuilds a zsh history file from histdb, preserving its recorded timestamps, durations and commands, metafied as zsh writes its own history so non-ASCII commands read back intact. Only this machine's entries are used, unless **-a**/**\-\-all-hosts** takes those of every machine merged into the histdb. A histdb that lacks commands the file has is refused without **-F**. The target is **-f**/**\-\-file** _path_, or the first entry of **shell_history.files** that reads as zsh history (by content, so a custom name such as **~/.histfile** is found). It prints both entry counts and refuses when histdb is empty, and when histdb has fewer entries than the file (histdb only knows the commands since it was installed, so the rest would be dropped) unless **-F**/**\-\-force** is given. The file is replaced after confirmation (or **-y**) under the same locks and checks as **history prune**, after a private backup beside it whose path is printed.

**history prune** [_file_...]
:   Rechecks current configured histories and removes whole matching records, including bash timestamps and fish metadata. **-O**/**\-\-only** selects **duplicates** (default, keeps the first occurrence), **multiline**, **patterns**, or **all**. Ignore rules apply. Optional paths must name configured files. **-N**/**\-\-dry-run** previews counts and start lines without modifying files; **-j -N** prints a JSON plan. Otherwise the plan is confirmed, or **-y** skips confirmation; JSON execution requires **-y**. Each modified file gets a private mode-0600 **.NAME.audit-backup-*** beside it, then an atomic replacement preserving its permissions. Files changed after the preview, locked files, symlinks, hard links and files owned by others are refused. While replacing a file it holds the locks zsh honors: **$HISTFILE.LOCK** (zsh's default; one under 10 seconds old means a shell is saving, an older one is broken as zsh does) and an fcntl write lock (zsh with **HIST_FCNTL_LOCK**), plus a flock against other audit runs; a zsh saving meanwhile waits and then appends to the new file. bash takes no lock: lines it appends just before the replacement are copied onto the new file, and the directory is synced so the replacement survives a crash. Successful or partial pruning is followed by a rescan to reconcile tasks. Each prune, **sync** and backup **restore** is recorded per file (entries before and after, the backup it left, the error when it failed; never command text), kept like other update runs under **history**; **-L**/**\-\-last** shows the last one, **-L -j** as JSON. Close other shell sessions first: their in-memory histories can restore removed entries on their next save. Backups contain the original commands, including any removed secrets; restore by copying the backup over the original path while shells are closed, and remove backups when no longer needed.

**history backups**
:   Lists the private **.NAME.audit-backup-*** files that **prune**, **sync** and **restore** leave beside each configured history, newest first, with age, size and record count (never their commands). They keep removed entries, secrets included. **clean** removes those older than **-o**/**\-\-older-than** _age_ and, per history, all but the newest **-k**/**\-\-keep** _n_ (at least one is required), after listing them and asking (**-y** skips, **-N** only lists). Nothing is removed otherwise, unless **shell_history.backup_max_age** or **shell_history.backup_keep** is set: then the same rule runs after every prune, sync and restore. **restore** _backup_ compares the backup with its history by record counts (how many come back, how many go), then replaces the history under prune's checks and locks; the current file is backed up first, so a restore can be undone the same way. Close other shell sessions before restoring.

**history runs** [_command_]
:   Lists saved audit runs, newest first. This was previously **audit history**. **-l**/**\-\-limit** limits the count (20 by default, 0 for all); **-j** prints JSON. The top-level **history** configuration key still controls saved run retention.

**history runs fixes**
:   Lists what got done, newest first: tasks resolved by a rescan, marked done or won't do, and reopened when their problem came back (with their title, check and priority as they were), and every action step that succeeded (package and runtime updates and migrations, repo syncs, files, configs and containers cleanups, history prunes, with the versions or counts they moved between). Totals first: tasks fixed per command and priority, steps per kind, reopened tasks. The log is kept when runs, tasks (**todo.closed_max_age**) and update runs are pruned, and holds no command text. **-s**/**\-\-since** _age_ limits it to recent entries, **-l**/**\-\-limit** the rows listed (30; 0 for all; the totals count every entry), **-j** prints JSON. An open task that was fixed before gets a detail line saying when and how (**todo show**, **todo explain**, **todo fix**). **fixes** (**L**) on the dashboard shows the same log, totals and the newest 50 entries, and **tasks.html** (written or served by **audit todo**) ends with the newest 30 under **Recently fixed**.

**history runs diff** _A_ [_B_]
:   Compares saved run _A_ with run _B_, or with the run of the same command and scope saved just before _A_ when _B_ is left out, and prints the findings added, resolved and changed in severity, keyed by command, check and subject as ignore rules and tasks are. The older run is the baseline whatever the order. Both runs must be of one command. **-j** prints **{from, to, delta}** with **delta.added**, **delta.resolved**, **delta.changed** (each finding with its earlier severity in **from**) and **delta.unchanged**.

**config**
:   Prints the effective configuration and the file it came from. **-i**/**\-\-init** writes the default file (**-f** overwrites), **-p**/**\-\-path** prints the path.

**schedule**
:   Shows the systemd user timer that rescans unattended: whether **audit.timer** is installed and enabled, what it runs, when it runs next and how its last run ended (**-j** for JSON). **install** writes **audit.service** and **audit.timer** under **$XDG_CONFIG_HOME/systemd/user** and enables the timer (**-N** prints the files instead). On **schedule.calendar** (a systemd OnCalendar spec, default **daily**; missed runs happen at the next boot) it runs this binary as **audit -r -q -O** _schedule.commands_, which rescans the stale ones. **packages** is left out of the default command list because it asks the registries. With **schedule.ai** it adds **-A**, an AI review per rescanned command, which costs money unless the results are unchanged. No sudo is needed. **remove** disables the timer and deletes both files. Run **install** again after changing the settings, or when **audit schedule** calls the units **outdated** (an upgrade can change them too). With **notify.enabled**, a run that opens tasks at or above **notify.min_priority** (new ones, or ones a finding reopened) sends one desktop notification listing them through **notify-send**, when a session bus is reachable.

**export**
:   Writes the export files (see **EXPORT FILES**) into **export.dir**, or into _dir_ with **-d**/**\-\-dir**, and prints the directory. Nothing is scanned. With **export.enabled**, the default, the files are already rewritten after every command that saves something, including one that then fails; this writes them on demand.

<!-- begin command reference: generated from the help spec by audit manpage -m -->

# COMMAND REFERENCE

Each command as **audit** _COMMAND_ **\-\-help** shows it: its summary, usage, arguments, switches and examples. The global switches are under GLOBAL OPTIONS; **audit help** _TOPIC_ describes each value a switch or an argument takes.

### audit ai

Check AI tools, MCP servers and AI projects.

**audit** **ai** \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-p**, **\-\-ping**
:   Send one tiny request to each logged-in provider (implies \-\-rescan)

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit ai
    The saved AI tooling results while they are fresh, else a new scan
audit ai -r
    Scan again now, whatever the age of the saved results
audit ai -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit ai -r -p
    Scan again and send one tiny request to each logged-in provider
```

### audit analyze

Review every command's saved results together with AI.

**audit** **analyze** \[switches\]

**\-A**, **\-\-ai-refresh**
:   Ask again instead of using the cached answer

**\-j**, **\-\-json**
:   Print the answer as JSON

**\-L**, **\-\-level**=_LEVEL_
:   Analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-t**, **\-\-tasks**
:   File AI suggestions as tasks instead of printing a review

Examples:

```
audit analyze
    An AI review of every command's saved results and the open tasks
audit analyze -L brief
    The same review, shorter
audit analyze -t
    File the AI's suggestions as tasks instead of printing a review
```

### audit backups

Check when backups last ran and which paths they cover.

**audit** **backups** \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit backups
    The saved backups results while they are fresh, else a new scan
audit backups -r
    Scan again now, whatever the age of the saved results
audit backups -l -m warning
    One line per warning or worse, plus the inventory, without scanning
```

### audit completion

Print the zsh, bash, fish or powershell completion script.

**audit** **completion** _SHELL_ \[switches\]

_SHELL_
:   The shell to print the completion script for

**zsh**
:   The zsh completion: groups, descriptions and values

**bash**
:   The bash completion, through audit's own \_\_complete

**fish**
:   The fish completion

**powershell**
:   The PowerShell completion

Examples:

```
audit completion zsh > ~/.local/share/zsh/site-functions/_audit
    Install the zsh completion where zsh finds it
audit completion bash > ~/.local/share/bash-completion/completions/audit
    Install the bash completion
```

### audit config

Show the effective configuration or rewrite the default file.

**audit** **config** \[switches\]

**\-f**, **\-\-force**
:   With \-\-init, overwrite an existing file

**\-i**, **\-\-init**
:   Write the commented default config file

**\-p**, **\-\-path**
:   Print the config file path only

Examples:

```
audit config
    The configuration in effect, with the keys that match no setting
audit config -p
    Only the path of the config file
audit config -i -f
    Write the commented default file again over the existing one
```

### audit configs

Check config files and find configs of uninstalled programs.

**audit** **configs** \[switches\]

**audit** **configs** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-O**, **\-\-orphans**
:   List only configs that belong to no installed program (implies \-\-list)

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit configs
    The saved configs results while they are fresh, else a new scan
audit configs -r
    Scan again now, whatever the age of the saved results
audit configs -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit configs -O
    Only the configs that belong to no installed program
```

### audit configs clean

Move configs of uninstalled programs to the trash.

**audit** **configs** **clean** \[_PATH_ ...\] \[switches\]

_PATH_
:   Only these orphaned configs; one not named like an uninstalled package must be named

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed steps failed

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the cleanup as JSON

**\-L**, **\-\-last**
:   Show the last cleanup; change nothing

**\-x**, **\-\-stop-on-error**
:   Skip the remaining steps after the first failure

**\-y**, **\-\-yes**
:   Clean without asking

Examples:

```
audit configs clean -N
    The plan: which orphaned configs would go to the trash
audit configs clean
    Move them to the trash, after confirming the plan
audit configs clean -L
    The last cleanup again
```

### audit containers

Check docker and podman for old containers, images and volumes.

**audit** **containers** \[switches\]

**audit** **containers** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit containers
    The saved containers results while they are fresh, else a new scan
audit containers -r
    Scan again now, whatever the age of the saved results
audit containers -l -m warning
    One line per warning or worse, plus the inventory, without scanning
```

### audit containers clean

Remove the stopped containers and dangling images that scans found.

**audit** **containers** **clean** \[_NAME_ ...\] \[switches\]

_NAME_
:   Only these containers, images or volumes (names or IDs)

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed steps failed

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the cleanup as JSON

**\-L**, **\-\-last**
:   Show the last cleanup; change nothing

**\-x**, **\-\-stop-on-error**
:   Skip the remaining steps after the first failure

**\-V**, **\-\-volumes**
:   Also remove the volumes no container uses

**\-y**, **\-\-yes**
:   Clean without asking

Examples:

```
audit containers clean -N
    The plan: the stopped containers and dangling images to remove
audit containers clean -V
    Remove them and the unused volumes, after confirming
```

### audit environment

Scan shell startup, PATH and environment variables.

**audit** **environment** \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit environment
    The saved shell environment results while they are fresh, else a new scan
audit environment -r
    Scan again now, whatever the age of the saved results
audit environment -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit environment -o
    Write the HTML report and open it
```

### audit export

Write the JSON snapshots that other programs read.

**audit** **export** \[switches\]

**\-d**, **\-\-dir**=_DIR_
:   Write the files here instead of export.dir

Examples:

```
audit export
    Write the JSON snapshots to export.dir and print its path
audit export -d /tmp/audit-export
    Write them to another directory
```

### audit files

Show where disk space goes and what can be reclaimed.

**audit** **files** \[switches\]

**audit** **files** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit files
    The saved disk use results while they are fresh, else a new scan
audit files -r
    Scan again now, whatever the age of the saved results
audit files -l -m warning
    One line per warning or worse, plus the inventory, without scanning
```

### audit files clean

Reclaim the space audit files found.

**audit** **files** **clean** \[_PATH_ ...\] \[switches\]

_PATH_
:   Only these targets of the saved results

**\-C**, **\-\-categories**=_CATEGORY_
:   What to clean, comma-separated (cache, build, cores, appcache, orphaned, downloads, duplicates, trash, all; default: cache,build,cores)

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed steps failed

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the cleanup as JSON

**\-L**, **\-\-last**
:   Show the last cleanup; change nothing

**\-x**, **\-\-stop-on-error**
:   Skip the remaining steps after the first failure

**\-y**, **\-\-yes**
:   Clean without asking

Examples:

```
audit files clean -N
    The plan for caches, idle build directories and core dumps
audit files clean -C all -N
    The plan for every category, the trash included
audit files clean -C downloads
    Move old downloads to the trash, after confirming
audit files clean -L
    The last cleanup again
```

### audit help

Show the help of a command, or of a value or setting.

**audit** **help** \[_COMMAND_ ... | _TOPIC_\] \[switches\]

_COMMAND_
:   A command, or a command and its subcommands: the same text as COMMAND \-\-help

_TOPIC_
:   A value a switch or argument takes, or a kind of value

**severity**
:   How serious a finding is, from critical to info

**level**
:   How deep an AI review or explanation goes

**provider**
:   The AI CLI that reviews, explains and fixes

**command**
:   The scanning commands, whose results are saved

**task-command**
:   What a task belongs to: a scanning command, or manual

**part**
:   The parts of audit system that \-\-only scans

**manager**
:   The package managers audit packages inventories

**gap**
:   How far a package is behind its latest release

**category**
:   What audit files clean reclaims

**prune**
:   What audit history prune removes

**priority**
:   How urgent a task is

**status**
:   Where a task stands

**owner**
:   Whose repos audit repos \-\-owner lists

**runtime**
:   The runtimes packages run on

**shell**
:   The shells audit completion writes a script for

Examples:

```
audit help packages update
    The help of audit packages update
audit help severity
    The severities, from critical to info
audit help warning
    What a warning is and how to show only those
```

### audit history

Check shell history and show histdb statistics.

**audit** **history** \[switches\]

**audit** **history** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit history
    The saved shell history results while they are fresh, else a new scan
audit history -r
    Scan again now, whatever the age of the saved results
audit history -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit history runs packages
    The saved runs of audit packages
```

### audit history backups

List the backups prune, sync and restore keep beside each history.

**audit** **history** **backups** \[switches\]

**audit** **history** **backups** _COMMAND_ \[switches\]

**\-z**, **\-\-fzf**
:   Print the backups for fzf: path, tab, colored row

**\-j**, **\-\-json**
:   Print the backups as JSON

Examples:

```
audit history backups
    The backups beside each history, newest first
audit history backups -j
    The same as JSON
```

### audit history backups clean

Remove history backups by age or count.

**audit** **history** **backups** **clean** \[switches\]

**\-N**, **\-\-dry-run**
:   List what would be removed

**\-j**, **\-\-json**
:   Print the plan or result as JSON

**\-k**, **\-\-keep**=_N_
:   Keep only this many newest backups per history

**\-o**, **\-\-older-than**=_DURATION_
:   Remove backups older than this (e.g. 720h)

**\-y**, **\-\-yes**
:   Remove without asking

Examples:

```
audit history backups clean -o 720h
    Remove the backups older than 30 days, after confirming
audit history backups clean -k 2 -N
    What keeping the two newest backups per history would remove
```

### audit history backups restore

Put a history backup back over its history.

**audit** **history** **backups** **restore** _BACKUP_ \[switches\]

_BACKUP_
:   A backup file that audit history backups lists

**\-N**, **\-\-dry-run**
:   Show what restoring would change

**\-j**, **\-\-json**
:   Print the plan or result as JSON

**\-y**, **\-\-yes**
:   Restore without asking

Examples:

```
audit history backups restore -N ~/..zsh_history.audit-backup-1234
    What putting that backup back would change (a name audit history backups lists)
audit history backups restore ~/..zsh_history.audit-backup-1234
    Put it back over ~/.zsh_history, after backing up the current history
```

### audit history prune

Preview and remove duplicate or unwanted shell history entries.

**audit** **history** **prune** \[_FILE_ ...\] \[switches\]

_FILE_
:   Only these of the configured history files

**\-N**, **\-\-dry-run**
:   Preview removals without changing history

**\-j**, **\-\-json**
:   Print the preview or pruning results as JSON

**\-L**, **\-\-last**
:   Show the last recorded prune, sync or restore; change nothing

**\-O**, **\-\-only**=_KIND_
:   What to remove, comma-separated (duplicates, multiline, patterns, all; default: duplicates)

**\-y**, **\-\-yes**
:   Prune without asking; keep backups

Examples:

```
audit history prune -N
    Preview the duplicate removals (the first occurrence stays)
audit history prune
    Remove the duplicates after confirming, with a backup beside each file
audit history prune -O all -N
    Preview duplicates, multiline entries and pattern matches
audit history prune -L
    The last prune, sync or restore
```

### audit history runs

List saved runs, newest first.

**audit** **history** **runs** \[_COMMAND_\] \[switches\]

**audit** **history** **runs** _COMMAND_ \[switches\]

_COMMAND_
:   Only the runs of this command

**system**
:   Scan processes, services, users, logs and program configs

**environment**
:   Scan shell startup, PATH and environment variables

**packages**
:   Inventory user package managers and check their installs

**repos**
:   Find git repositories and check their state

**files**
:   Show where disk space goes and what can be reclaimed

**backups**
:   Check when backups last ran and which paths they cover

**containers**
:   Check docker and podman for old containers, images and volumes

**configs**
:   Check config files and find configs of uninstalled programs

**scripts**
:   Describe and check your scripts

**history**
:   Check shell history and show histdb statistics

**ai**
:   Check AI tools, MCP servers and AI projects

**\-z**, **\-\-fzf**
:   Print the runs for fzf: run ID, tab, colored row

**\-j**, **\-\-json**
:   Print runs as JSON

**\-l**, **\-\-limit**=_N_
:   Show at most this many runs (0 for all; default: 20)

Examples:

```
audit history runs
    The last 20 saved runs of every command
audit history runs packages -l 5
    The last five runs of audit packages
```

### audit history runs diff

Show findings added, resolved and changed between two saved runs.

**audit** **history** **runs** **diff** _A_ \[_B_\] \[switches\]

_A_
:   A run ID from audit history runs

_B_
:   The run to compare with (default: the run of the same command saved before A)

**\-j**, **\-\-json**
:   Print the difference as JSON

Examples:

```
audit history runs diff 179
    What changed in run 179 since the files run before it
audit history runs diff 179 178 -j
    The difference between two runs, as JSON
```

### audit history runs fixes

What got fixed: tasks closed, packages updated, repos synced, cleanups.

**audit** **history** **runs** **fixes** \[switches\]

**\-z**, **\-\-fzf**
:   Print the entries for fzf: task key or package, tab, colored row

**\-j**, **\-\-json**
:   Print the entries as JSON

**\-l**, **\-\-limit**=_N_
:   List at most this many entries (0 for all; the totals count every one; default: 30)

**\-s**, **\-\-since**=_DURATION_
:   Only entries newer than this (e.g. 720h)

Examples:

```
audit history runs fixes
    The last 30 things that got fixed, with totals
audit history runs fixes -s 168h
    What got fixed in the last week
```

### audit history sync

Rebuild a zsh history file from histdb.

**audit** **history** **sync** \[switches\]

**\-a**, **\-\-all-hosts**
:   Use every machine's histdb entries, not only this one's

**\-f**, **\-\-file**=_FILE_
:   The zsh history file to rebuild (default: the first zsh file in shell\_history.files)

**\-F**, **\-\-force**
:   Replace even when that drops entries histdb does not have

**\-y**, **\-\-yes**
:   Replace without asking; keep a private backup

Examples:

```
audit history sync
    Rebuild ~/.zsh_history from this machine's histdb entries, after confirming
audit history sync -a
    Use every machine's histdb entries
audit history sync -f ~/.zsh_history -y
    Rebuild that file without asking
```

### audit manpage

Print the manual page, in roff for man or as Markdown.

**audit** **manpage** \[switches\]

**\-m**, **\-\-markdown**
:   Print the Markdown source (man/audit.1.md) instead of roff

Examples:

```
audit manpage > ~/.local/share/man/man1/audit.1
    Install the manual page
audit manpage -m
    Its Markdown source, man/audit.1.md
```

### audit packages

Inventory user package managers and check their installs.

**audit** **packages** \[switches\]

**audit** **packages** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-f**, **\-\-find**=_TEXT_
:   List only packages whose name, description or executables contain this text (implies \-\-list)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-M**, **\-\-manager**=_MANAGER_
:   Inventory only these managers, comma-separated (uv, pnpm, cargo, go, gem, gh, apt, snap, flatpak, bins)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-u**, **\-\-outdated**
:   List only packages behind their latest release (implies \-\-list)

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

**\-S**, **\-\-system**
:   Include apt, snap and flatpak in this scan (\-\-system=false leaves them out; default: packages.system\_managers)

**\-t**, **\-\-tag**=_TAG_
:   List only packages with all of these tags (repeatable; implies \-\-list)

Examples:

```
audit packages
    The saved package results while they are fresh, else a new scan
audit packages -r
    Scan again now, whatever the age of the saved results
audit packages -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit packages -u
    The outdated packages, with their latest release and its age
audit packages -t node -f lint
    Packages tagged node whose name or description mentions lint
```

### audit packages bins

List loose binaries and where they come from.

**audit** **packages** **bins** \[switches\]

**audit** **packages** **bins** _COMMAND_ \[switches\]

**\-z**, **\-\-fzf**
:   Print the binaries for fzf: name, tab, colored row

**\-j**, **\-\-json**
:   Print the binaries as JSON

Examples:

```
audit packages bins
    The loose binaries, their kind and where they are tracked from
audit packages bins -j
    The same as JSON
```

### audit packages bins install

Install a tracked binary's latest (or a given) GitHub release.

**audit** **packages** **bins** **install** _NAME_ \[switches\]

_NAME_
:   A binary tracked with audit packages bins track

**\-F**, **\-\-force**
:   Install even when the tracked version is already that release

**\-r**, **\-\-release**=_TAG_
:   Install this release tag instead of the latest

**\-k**, **\-\-skip-checksum**
:   Install even when the release publishes no sha256

Examples:

```
audit packages bins install bat
    Install bat's latest release (once tracked)
audit packages bins install bat -r v0.24.0
    Install that release instead
```

### audit packages bins track

Record which GitHub repo's releases a loose binary comes from.

**audit** **packages** **bins** **track** _NAME_ OWNER/REPO\[:ASSET-GLOB\] \[switches\]

_NAME_
:   A loose binary in packages.scan\_dirs

_OWNER/REPO_
:   The GitHub repo whose releases it comes from

_ASSET-GLOB_
:   The release asset to take, when the automatic choice is wrong

**\-s**, **\-\-installed**=_VERSION_
:   The installed release, instead of asking NAME \-\-version

Examples:

```
audit packages bins track bat sharkdp/bat
    Record that bat comes from sharkdp/bat's releases
audit packages bins track bat 'sharkdp/bat:*x86_64-unknown-linux-musl*'
    The same, taking the musl build
```

### audit packages bins untrack

Forget where a loose binary comes from.

**audit** **packages** **bins** **untrack** _NAME_ \[switches\]

_NAME_
:   A tracked binary

Examples:

```
audit packages bins untrack bat
    Forget where bat comes from
```

### audit packages info

Show the cached registry details and tags of one package.

**audit** **packages** **info** _PACKAGE_ \[switches\]

_PACKAGE_
:   An installed package, as manager:name when the name is ambiguous

**\-j**, **\-\-json**
:   Print the package as JSON

Examples:

```
audit packages info ansible-lint
    Installed and latest version, description, tags and more
audit packages info uv:ansible-lint -j
    The same as JSON, naming the manager
```

### audit packages list

List installed packages across managers, with their updates by level.

**audit** **packages** **list** \[switches\]

**\-f**, **\-\-find**=_TEXT_
:   List only packages whose name, description or executables contain this text

**\-z**, **\-\-fzf**
:   Print the packages for fzf: ref, tab, colored row

**\-g**, **\-\-gap**=_GAP_
:   List only packages this far behind (patch, minor, major, update, all; implies \-\-outdated)

**\-j**, **\-\-json**
:   Print the packages as JSON

**\-M**, **\-\-manager**=_MANAGER_
:   List only these managers' packages, comma-separated (uv, pnpm, cargo, go, gem, gh, apt, snap, flatpak, bins)

**\-u**, **\-\-outdated**
:   List only packages behind their latest release

**\-r**, **\-\-rescan**
:   Scan the packages first

**\-t**, **\-\-tag**=_TAG_
:   List only packages with all of these tags

**\-T**, **\-\-tsv**
:   Print tab-separated lines: ref, manager, name, version, latest, gap, colored row

Examples:

```
audit packages list
    Every installed package in one table
audit packages list -g major,minor -M uv,cargo
    The uv and cargo packages a major or minor release behind
audit packages list -u -T
    The outdated packages as tab-separated lines for scripts
audit packages list -u -z
    Lines for fzf --ansi -d '\t' --with-nth 2.., each starting with manager:name
```

### audit packages outdated

Check for updates and list the outdated packages with their versions.

**audit** **packages** **outdated** \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-f**, **\-\-find**=_TEXT_
:   Filter by package name, description or executable

**\-F**, **\-\-force**
:   Rescan and refresh registry versions regardless of cache age

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-M**, **\-\-manager**=_MANAGER_
:   Check only these managers, comma-separated (uv, pnpm, cargo, go, gem, gh, apt, snap, flatpak, bins)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

**\-S**, **\-\-system**
:   Include apt, snap and flatpak (\-\-system=false leaves them out; default: packages.system\_managers)

Examples:

```
audit packages outdated
    Scan, refresh the registry cache and list the outdated packages
audit packages outdated -F
    The same, looking every package up again
audit packages outdated -l
    The saved list, without scanning
```

### audit packages registry

Look packages up in their registries and refresh the cache.

**audit** **packages** **registry** \[_PACKAGE_ ...\] \[switches\]

_PACKAGE_
:   Look these up whatever their cache age (manager:name when ambiguous)

**\-A**, **\-\-ai-retag**
:   Like \-\-ai-tags, but tag every package again

**\-a**, **\-\-ai-tags**
:   Tag untagged packages through the AI CLI (ai.provider)

**\-F**, **\-\-force**
:   Look everything up, ignoring the age of cached entries

**\-j**, **\-\-json**
:   Print the run and the annotated inventory as JSON

**\-l**, **\-\-list**
:   Print findings one per line plus the inventory

**\-M**, **\-\-manager**=_MANAGER_
:   Look up only these managers, comma-separated (uv, pnpm, cargo, go, gem, gh, apt, snap, flatpak, bins)

Examples:

```
audit packages registry
    Refresh the stale registry entries, then rescan
audit packages registry ansible-lint
    Look one package up now
audit packages registry -a
    Also tag the untagged packages through the AI CLI
```

### audit packages runtimes

List the runtimes packages run on and their newer releases.

**audit** **packages** **runtimes** \[switches\]

**audit** **packages** **runtimes** _COMMAND_ \[switches\]

**\-F**, **\-\-force**
:   Look the releases up again, ignoring the cache age

**\-z**, **\-\-fzf**
:   Print the runtimes for fzf: runtime, tab, colored row

**\-j**, **\-\-json**
:   Print the runtimes as JSON

Examples:

```
audit packages runtimes
    python, node, rust, go and ruby: installed, newest and what owns them
audit packages runtimes -F
    The same, looking the releases up again
```

### audit packages runtimes migrate

Move packages onto the current runtimes.

**audit** **packages** **runtimes** **migrate** \[_RUNTIME_ ...\] \[switches\]

_RUNTIME_
:   Only the packages on these runtimes

**python**
:   uv-managed pythons and the interpreters uv tools run on

**node**
:   pnpm's node runtime and the globals installed under it

**ruby**
:   The system ruby and gems left in another ruby's directory

**rust**
:   rustup toolchains and crates built by an older rustc

**go**
:   Go binaries from go install, or the go runtime

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed migrations failed

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the migration as JSON

**\-P**, **\-\-prune**
:   With \-\-yes, also remove stale runtime directories and replaced pythons

**\-b**, **\-\-rebuild**
:   Also rebuild cargo and go binaries built by an older toolchain

**\-x**, **\-\-stop-on-error**
:   Skip the remaining migrations after the first failure

**\-y**, **\-\-yes**
:   Migrate without asking

Examples:

```
audit packages runtimes migrate -N
    The plan: packages to reinstall onto the current runtimes
audit packages runtimes migrate python
    Move the uv tools onto the current python, after confirming
audit packages runtimes migrate -b -N
    Also plan rebuilding cargo and go binaries
```

### audit packages runtimes update

Update runtimes owned by uv, pnpm or rustup.

**audit** **packages** **runtimes** **update** \[_RUNTIME_ ...\] \[switches\]

_RUNTIME_
:   Only these runtimes

**python**
:   uv-managed pythons and the interpreters uv tools run on

**node**
:   pnpm's node runtime and the globals installed under it

**ruby**
:   The system ruby and gems left in another ruby's directory

**rust**
:   rustup toolchains and crates built by an older rustc

**go**
:   Go binaries from go install, or the go runtime

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed updates failed (with \-\-last, the last one's)

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the update as JSON

**\-L**, **\-\-last**
:   Show the last runtime update or migration; update nothing

**\-m**, **\-\-major**
:   Also move to a new python minor or node LTS major

**\-x**, **\-\-stop-on-error**
:   Skip the remaining updates after the first failure

**\-y**, **\-\-yes**
:   Update without asking

Examples:

```
audit packages runtimes update -N
    The plan: each runtime's newest release of its line
audit packages runtimes update node -m
    Move node to the newest LTS major, after confirming
audit packages runtimes update -L
    The last runtime update or migration again
```

### audit packages tag

List, add or remove package tags.

**audit** **packages** **tag** \[_PACKAGE_ \[_TAG_ ...\]\] \[switches\]

_PACKAGE_
:   An installed package (manager:name when ambiguous)

_TAG_
:   Tags to add, or with \-\-delete remove

**\-d**, **\-\-delete**
:   Remove the given tags instead of adding them

**\-z**, **\-\-fzf**
:   Print the tags in use for fzf: tag, tab, colored row

**\-j**, **\-\-json**
:   Print as JSON

Examples:

```
audit packages tag
    Every tag in use, with how many packages carry it
audit packages tag ansible-lint
    The tags of one package
audit packages tag ansible-lint linter
    Add the tag linter
audit packages tag ansible-lint linter -d
    Remove it again
```

### audit packages update

Update outdated packages with their own managers.

**audit** **packages** **update** \[_PACKAGE_ ...\] \[switches\]

_PACKAGE_
:   Only these packages (manager:name when ambiguous); named ones are always listed

**\-a**, **\-\-all**
:   Update every package the filters match, major releases included

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed updates failed (with \-\-last, the last update's)

**\-g**, **\-\-gap**=_GAP_
:   Update only packages this far behind (patch, minor, major, update, all; major implies \-\-major)

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the update as JSON

**\-L**, **\-\-last**
:   Show the last update and its errors; update nothing

**\-m**, **\-\-major**
:   Also update across major releases

**\-M**, **\-\-manager**=_MANAGER_
:   Update only these managers, comma-separated (uv, pnpm, cargo, go, gem, gh, apt, snap, flatpak, bins)

**\-p**, **\-\-pick**
:   Choose the packages to update in fzf from the outdated list (filtered by \-\-manager and \-\-gap)

**\-x**, **\-\-stop-on-error**
:   Skip the remaining updates after the first failure

**\-S**, **\-\-system**
:   Include apt, snap and flatpak (\-\-system=false leaves them out; default: packages.system\_managers)

**\-y**, **\-\-yes**
:   Update without asking

Examples:

```
audit packages update -N
    The plan and the commands it would run
audit packages update
    Update the packages a minor or patch release behind, after confirming
audit packages update uv:ansible-lint
    Update one named package
audit packages update -p -g patch
    Pick patch updates in fzf, then update them
audit packages update -L
    The last update and its errors again
```

### audit repos

Find git repositories and check their state.

**audit** **repos** \[switches\]

**audit** **repos** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-d**, **\-\-dirty**
:   List only repos with local work: changes, untracked files, stashes or unpushed commits (implies \-\-list)

**\-f**, **\-\-find**=_TEXT_
:   List only repos whose path, name or description contains this text (implies \-\-list)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-u**, **\-\-outdated**
:   List only repos behind their upstream (implies \-\-list)

**\-O**, **\-\-owner**=_OWNER_
:   List only repos of this owner, or mine or others (mine, others; implies \-\-list)

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

**\-t**, **\-\-tag**=_TAG_
:   List only repos with all of these tags (implies \-\-list)

Examples:

```
audit repos
    The saved repo results while they are fresh, else a new scan
audit repos -r
    Scan again now, whatever the age of the saved results
audit repos -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit repos -d
    Only the repos with local work: changes, stashes or unpushed commits
audit repos -z
    Lines for fzf --ansi -d '\t' --with-nth 2.., each starting with the repo's path
```

### audit repos info

Show what audit knows about one repo.

**audit** **repos** **info** _REPO_ \[switches\]

_REPO_
:   A repo by name, owner/name or path

**\-j**, **\-\-json**
:   Print the repo as JSON

Examples:

```
audit repos info audit
    Path, remote, branch, tags and GitHub data of one repo
audit repos info audit -j
    The same as JSON
```

### audit repos refresh

Fetch every repo and refresh the GitHub data, then rescan.

**audit** **repos** **refresh** \[switches\]

**\-F**, **\-\-force**
:   Ask GitHub about every repo, ignoring the cache age

**\-j**, **\-\-json**
:   Print the run and the repos as JSON

**\-l**, **\-\-list**
:   Print findings one per line plus the repos

**\-N**, **\-\-no-fetch**
:   Only refresh the GitHub data; do not fetch

Examples:

```
audit repos refresh
    Fetch every repo and refresh the stale GitHub data, then rescan
audit repos refresh -N -F
    Only ask GitHub about every repo again
```

### audit repos sync

Fast-forward clean repos and apply GitHub renames.

**audit** **repos** **sync** \[_REPO_ ...\] \[switches\]

_REPO_
:   Only these repos

**\-N**, **\-\-dry-run**
:   Print the plan and the commands it would run, then stop

**\-e**, **\-\-explain**
:   Ask the AI why the failed steps failed

**\-j**, **\-\-json**
:   Print the plan (with \-\-dry-run) or the sync as JSON

**\-L**, **\-\-last**
:   Show the last sync; change nothing

**\-m**, **\-\-move**
:   Also move clones to their ghq path and repoint links

**\-o**, **\-\-offline**
:   Plan from the last fetch instead of fetching first

**\-p**, **\-\-push**
:   Also push your own repos that are only ahead of their upstream

**\-x**, **\-\-stop-on-error**
:   Skip the remaining steps after the first failure

**\-y**, **\-\-yes**
:   Sync without asking

Examples:

```
audit repos sync -N
    Fetch, then show the plan
audit repos sync
    Fast-forward the clean repos and apply renames, after confirming
audit repos sync -o -p -N
    Plan from the last fetch, pushes of your own repos included
```

### audit repos tag

Add (or with -d remove) your own tags on a repo.

**audit** **repos** **tag** _REPO_ _TAG_ ... \[switches\]

_REPO_
:   A repo by name, owner/name or path

_TAG_
:   Tags to add, or with \-\-delete remove

**\-d**, **\-\-delete**
:   Remove the tags instead of adding them

Examples:

```
audit repos tag audit cli
    Tag the audit repo cli
audit repos tag audit cli -d
    Remove the tag again
```

### audit schedule

Show, install or remove the systemd user timer that rescans unattended.

**audit** **schedule** \[switches\]

**audit** **schedule** _COMMAND_ \[switches\]

**\-j**, **\-\-json**
:   Print the timer's state as JSON

Examples:

```
audit schedule
    Whether the timer is installed, when it runs next and how it last ended
audit schedule -j
    The same as JSON
```

### audit schedule install

Write and enable the timer from the schedule settings.

**audit** **schedule** **install** \[switches\]

**\-N**, **\-\-dry-run**
:   Print the unit files instead of installing them

Examples:

```
audit schedule install -N
    The unit files it would write
audit schedule install
    Write and enable the timer
```

### audit schedule remove

Disable the timer and delete its unit files.

**audit** **schedule** **remove** \[switches\]

Examples:

```
audit schedule remove
    Disable the timer and delete its unit files
```

### audit scripts

Describe and check your scripts.

**audit** **scripts** \[switches\]

**audit** **scripts** _COMMAND_ \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-f**, **\-\-find**=_TEXT_
:   List only scripts whose path or description contains this text (implies \-\-list)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit scripts
    The saved scripts results while they are fresh, else a new scan
audit scripts -r
    Scan again now, whatever the age of the saved results
audit scripts -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit scripts -f torrent
    The scripts whose path or description mentions torrent
```

### audit scripts describe

Ask the AI to describe scripts that have no header description.

**audit** **scripts** **describe** \[_SCRIPT_ ...\] \[switches\]

_SCRIPT_
:   Only these scripts, by name or path

**\-A**, **\-\-ai-refresh**
:   Ask again instead of using cached answers

**\-a**, **\-\-all**
:   Describe every script, header description or not

**\-j**, **\-\-json**
:   Print the new descriptions as JSON

Examples:

```
audit scripts describe
    Ask the AI to describe the scripts without a header description
audit scripts describe add-torrent.sh -A
    Describe one script again
```

### audit scripts info

Show one script's description, usage and issues.

**audit** **scripts** **info** _SCRIPT_ \[switches\]

_SCRIPT_
:   A script by name or path

**\-j**, **\-\-json**
:   Print the script as JSON

Examples:

```
audit scripts info add-torrent.sh
    Its description, usage and issues
audit scripts info add-torrent.sh -j
    The same as JSON
```

### audit system

Scan processes, services, users, logs and program configs.

**audit** **system** \[switches\]

**\-a**, **\-\-ai**
:   Add an AI review through the AI CLI (ai.provider; cached per result set)

**\-A**, **\-\-ai-refresh**
:   Like \-\-ai, but ask again instead of using the cache

**\-k**, **\-\-check**=_PREFIX_
:   Show only findings whose check id starts with this prefix

**\-w**, **\-\-diff**
:   Show what changed since the previous run: findings added, resolved and changed in severity (no scan unless \-\-rescan)

**\-z**, **\-\-fzf**
:   Print the list's items for fzf: ref, tab, colored row (no scan)

**\-H**, **\-\-html**
:   Write the HTML report and print its path

**\-j**, **\-\-json**
:   Print the run as JSON (no scan)

**\-L**, **\-\-level**=_LEVEL_
:   AI analysis level (brief, standard, deep; default: ai.analysis\_level)

**\-l**, **\-\-list**
:   Print one line per finding plus the command's inventory (no scan)

**\-m**, **\-\-min-severity**=_SEVERITY_
:   Hide findings below this severity (critical, error, warning, notice, info)

**\-O**, **\-\-only**=_PART_
:   Scan only these parts, comma-separated (procs, services, users, logs, programs, storage, resources, updates, security)

**\-o**, **\-\-open**
:   Write the HTML report and open it

**\-R**, **\-\-report**
:   Print the full report of saved results (no scan)

**\-r**, **\-\-rescan**
:   Scan now even if saved results are fresh

**\-s**, **\-\-summary**
:   Print the header and summary statistics only (no scan)

Examples:

```
audit system
    The saved system results while they are fresh, else a new scan
audit system -r
    Scan again now, whatever the age of the saved results
audit system -l -m warning
    One line per warning or worse, plus the inventory, without scanning
audit system -r -O logs,services
    Scan only the logs and services again
```

### audit todo

List and update the tasks scans create.

**audit** **todo** \[switches\]

**audit** **todo** _COMMAND_ \[switches\]

**\-a**, **\-\-all**
:   Include closed tasks (done, won't do, resolved)

**\-C**, **\-\-cmd**=_COMMAND_
:   Only tasks of this command (system, environment, packages, repos, files, backups, containers, configs, scripts, history, ai, manual)

**\-f**, **\-\-find**=_TEXT_
:   Only tasks whose title, key or note contains this text

**\-F**, **\-\-fzf**
:   Browse and change tasks in fzf (implies -i; default tui.interface); into a pipe, print them for fzf: ID, tab, colored row

**\-H**, **\-\-html**
:   Write the searchable tasks page (tasks.html in the report directory)

**\-i**, **\-\-interactive**
:   Browse and change tasks in a terminal UI

**\-j**, **\-\-json**
:   Print tasks as JSON

**\-N**, **\-\-new**
:   Only open tasks the last scan of their command created

**\-o**, **\-\-open**
:   Like \-\-html, then open it; with \-\-serve, open the live page

**\-P**, **\-\-port**=_PORT_
:   Port for \-\-serve (default: any free port)

**\-p**, **\-\-priority**=_PRIORITY_
:   Only these priorities, comma-separated (high, medium, low, suggestion)

**\-s**, **\-\-serve**
:   Serve the tasks page on 127.0.0.1, saving status and note changes

**\-S**, **\-\-status**=_STATUS_
:   Only these statuses, comma-separated (open, in-progress, done, wont-do, resolved)

Examples:

```
audit todo
    The open and in-progress tasks
audit todo -C packages -p high,medium
    The high and medium tasks of audit packages
audit todo -i
    Browse and change tasks in a terminal UI
audit todo -s -o
    Serve the tasks page on 127.0.0.1 and open it
```

### audit todo add

Add a task by hand.

**audit** **todo** **add** _TITLE_ ... \[switches\]

_TITLE_
:   The task's title

**\-C**, **\-\-cmd**=_COMMAND_
:   File the task under this command (system, environment, packages, repos, files, backups, containers, configs, scripts, history, ai, manual; default: manual)

**\-H**, **\-\-hint**=_TEXT_
:   How to do it

**\-N**, **\-\-note**=_TEXT_
:   A note

**\-p**, **\-\-priority**=_PRIORITY_
:   The task's priority (high, medium, low, suggestion; default: medium)

Examples:

```
audit todo add split the aliases file -p low -C environment
    A low-priority task under environment
audit todo add 'renew the backup disk' -N 'before March'
    A medium task with a note
```

### audit todo explain

Ask the AI why a task's problem happens and how to fix it.

**audit** **todo** **explain** _ID_ \[switches\]

_ID_
:   A task's ID, from audit todo

**\-A**, **\-\-ai-refresh**
:   Ask again instead of using the cached answer

**\-j**, **\-\-json**
:   Print the answer as JSON

**\-L**, **\-\-level**=_LEVEL_
:   Analysis level (brief, standard, deep; default: ai.analysis\_level)

Examples:

```
audit todo explain 675
    Why task 675's problem happens and how to fix it
audit todo explain 675 -L deep -A
    Ask again, at length
```

### audit todo fix

Fix a task in an interactive AI session, then rescan to check it.

**audit** **todo** **fix** _ID_ \[switches\]

_ID_
:   A task's ID, from audit todo

Examples:

```
audit todo fix 675
    Fix task 675 in an AI session, then rescan its command
```

### audit todo note

Set a task's note (an empty TEXT clears it).

**audit** **todo** **note** _ID_ _TEXT_ ... \[switches\]

_ID_
:   A task's ID, from audit todo

_TEXT_
:   The note; empty clears it

Examples:

```
audit todo note 675 waiting for the upstream fix
    Set task 675's note
audit todo note 675 ''
    Clear it
```

### audit todo rm

Delete a task added by hand.

**audit** **todo** **rm** _ID_ \[switches\]

_ID_
:   The ID of a task added by hand

Examples:

```
audit todo rm 675
    Delete task 675, if it was added by hand
```

### audit todo set

Change a task's status (open, in-progress, done, wont-do, resolved).

**audit** **todo** **set** _ID_ _STATUS_ \[switches\]

_ID_
:   A task's ID, from audit todo

_STATUS_
:   Its new status

**open**
:   Not started

**in-progress**
:   Being worked on

**done**
:   Fixed by you

**wont-do**
:   Closed on purpose: stays closed across rescans

**resolved**
:   Closed by a rescan that no longer finds the problem

**\-N**, **\-\-note**=_TEXT_
:   Also set the task's note

Examples:

```
audit todo set 675 in-progress
    Mark task 675 in progress
audit todo set 675 done -N 'fixed in dotfiles'
    Mark it done, with a note
audit todo set 675 wont-do
    A won't-do task stays closed across rescans
```

### audit todo show

Show every field of a task.

**audit** **todo** **show** _ID_ \[switches\]

_ID_
:   A task's ID, from audit todo

**\-j**, **\-\-json**
:   Print the task as JSON

**\-l**, **\-\-lines**
:   Print only the detail lines (FILE:LINE: message for lint tasks)

Examples:

```
audit todo show 675
    Every field of task 675
audit todo show 672 -l
    Only its FILE:LINE: message lines, for vim -q
```

<!-- end command reference -->

# GLOBAL OPTIONS

**-c**, **\-\-config** _file_
:   Config file. Default **$XDG_CONFIG_HOME/audit.yaml**, created with the defaults on first run. A file given with **-c** must exist.

**-n**, **\-\-no-color**
:   Disable colors. Colors are also off when **NO_COLOR** is set or stdout is not a terminal.

**-W**, **\-\-width** _n_
:   Wrap output at _n_ columns. Default: the terminal width, unlimited when redirected.

**-v**, **\-\-verbose**
:   Show info logs. **audit packages** also lists each package's source and executables.

**-G**, **\-\-nerd-fonts**
:   Use Nerd Font icons for commands, report sections, summary groups, severities and priorities instead of the Unicode markers. Default: **display.nerd_fonts**; **\-\-nerd-fonts=false** turns them off for one run.

**-D**, **\-\-debug**
:   Show debug logs.

**-q**, **\-\-quiet**
:   Errors only: no progress bars or notices.

**-I**, **\-\-ai-provider** _name_
:   The AI CLI for this run, **claude** or **codex**, instead of **ai.provider**.

**-V**, **\-\-version**
:   Print the version.

**-h**, **\-\-help**
:   Help for any command.

# ROOT OPTIONS

**-s**, **\-\-summary**
:   Print every command's last run, its age, its findings and its open tasks.

**-H**, **\-\-html**
:   Write the HTML report of every command's latest run and the index page. The index shows, per command, a trend of its kept full runs: one bar per run, stacked by severity, with each run's date and counts as a tooltip.

**-o**, **\-\-open**
:   Like **\-\-html**, then open the index with **xdg-open**.

**-F**, **\-\-fzf**
:   Open the dashboard in fzf instead of the terminal UI (see FZF). **\-\-fzf=false** opens the terminal UI when **tui.interface** is **fzf**.

**-r**, **\-\-rescan**
:   Scan every command whose unscoped results are stale (older than its **stale.warn**) or missing, then print the summary (or, with **-H**/**-o**, write the HTML reports). **packages** scans first, since **configs** reads its inventory; the rest scan **scan.concurrency** at a time, each with its configured scope and no AI review. On a terminal one line per command shows its phase, then its time and changed tasks; otherwise a line marks each start and end, and **-q** shows neither. A failed scan does not stop the others; the exit status is non-zero and the error lists every failure.

**-a**, **\-\-all**
:   With **-r**: rescan every command, fresh or not. Implies **-r**.

**-O**, **\-\-only** _commands_
:   With **-r**: consider only these commands (comma-separated or repeated). Implies **-r**.

**-A**, **\-\-ai**
:   With **-r**: add an AI review of each rescanned command, as **\-\-ai** does for one command (cached per result set). A failed review is logged; the scan is still saved. Requires **-r**.

# SCAN OPTIONS

These apply to **system**, **environment** and **packages**. Without an output option, saved results younger than the warn threshold are shown and older ones trigger a scan.

**-r**, **\-\-rescan**
:   Scan now even if saved results are fresh.

**-R**, **\-\-report**
:   Print the full saved report. Never scans unless **-r** is given.

**-l**, **\-\-list**
:   Print one line per finding plus the command's inventory. Never scans unless **-r** is given.

**-s**, **\-\-summary**
:   Print the header and statistics only. Never scans unless **-r** is given.

**-z**, **\-\-fzf**
:   Print the items of **\-\-list** for fzf(1), without scanning and without a header: a ref, a tab, then the row, aligned and colored even into a pipe (unless **\-\-no-color**, **NO_COLOR** or **no_color** is set). The ref is **manager:name** for **packages**, the path for **repos** and **scripts**, and the finding's key (**command:check:subject**, as **ignore** takes it) for the other commands, or when **\-\-min-severity** or **\-\-check** asks for findings; **configs \-\-orphans** gives the paths of the orphaned configs. **packages bins**, **packages runtimes**, **packages tag**, **history runs**, **history runs fixes** and **history backups** print theirs the same way. Read them with **fzf \-\-ansi -d '\\t' \-\-with-nth 2..**, where **{1}** is the ref.

**-j**, **\-\-json**
:   Print the run as JSON (**{"saved": bool, "run": {...}}**). Never scans unless **-r** is given.

**-H**, **\-\-html**
:   Write the HTML report and print its path on stderr.

**-o**, **\-\-open**
:   Write the HTML report and open it.

**-a**, **\-\-ai**
:   Add an AI review through the AI CLI (**ai.provider**). Cached per result set.

**-A**, **\-\-ai-refresh**
:   Like **\-\-ai**, but ask again instead of using the cache.

**-L**, **\-\-level** _level_
:   AI analysis level: **brief**, **standard** or **deep**.

**-m**, **\-\-min-severity** _severity_
:   Hide findings below **critical**, **error**, **warning**, **notice** or **info**.

**-k**, **\-\-check** _prefix_
:   Show only findings whose check id starts with _prefix_.

**-w**, **\-\-diff**
:   Show what changed since the previous saved run of the same command and scope: findings added, resolved and changed in severity, with **-m** and **-k** applied to both runs. Does not scan unless **-r** is given, so **-r -w** scans and then shows what the scan changed. With **-j**, the same JSON as **history runs diff**; **from** and **delta** are null when no earlier run is kept. Exclusive with **-R**, **-l** and **-s**.

**-O**, **\-\-only** _parts_ (system)
:   Scan only these parts: **procs**, **services**, **users**, **logs**, **programs**, **storage**, **resources**, **updates**, **security**.

**-S**, **\-\-system** (packages, packages outdated)
:   Include apt, snap and flatpak in this run; **\-\-system=false** leaves them out. Overrides **packages.system_managers**.

**-M**, **\-\-manager** _names_ (packages, packages registry)
:   Inventory only these managers.

**-t**, **\-\-tag** _tag_ (packages)
:   List only packages carrying every given tag. Repeatable; implies **\-\-list**.

**-f**, **\-\-find** _text_ (packages)
:   List only packages whose name, description or executables contain _text_, ignoring case. Implies **\-\-list**.

**-u**, **\-\-outdated** (packages)
:   List only packages behind their latest release. Implies **\-\-list**.

With **\-\-json**, **packages** adds the inventory joined with the registry cache and tags (filtered by **-t**, **-f** and **-u**) as **packages**.

**\-\-report**, **\-\-list**, **\-\-summary** and **\-\-json** are mutually exclusive; **\-\-fzf** goes with **\-\-list** only.

# PACKAGES REGISTRY OPTIONS

**-F**, **\-\-force**
:   Look everything up, ignoring the age of cached entries.

**-a**, **\-\-ai-tags**
:   After the lookup, ask the AI CLI to tag packages that have registry data and no AI tags yet, choosing up to four tags each from **packages.tags**.

**-A**, **\-\-ai-retag**
:   Like **-a**, but tag every package again and bypass the AI cache. Tags removed with **packages tag -d** are only put back by this option.

**-j**, **\-\-json** / **-l**, **\-\-list**
:   Print the result as JSON, or as findings plus the inventory, instead of the report.

# PACKAGES UPDATE OPTIONS

**-M**, **\-\-manager** _names_
:   Update only these managers.

**-S**, **\-\-system**
:   Include apt, snap and flatpak in this run; **\-\-system=false** leaves them out. Overrides **packages.system_managers**.

**-N**, **\-\-dry-run**
:   Print the plan with the command each package would run, then stop.

**-y**, **\-\-yes**
:   Update without asking.

**-m**, **\-\-major**
:   Also update across major releases.

**-x**, **\-\-stop-on-error**
:   Skip the remaining updates after the first failure. By default every planned update runs.

**-L**, **\-\-last**
:   Show the last update with every result and the output of its failures; update nothing. Takes no packages, **-N** or **-y**.

**-j**, **\-\-json**
:   Print the plan (with **-N**) or the update as JSON.

**-e**, **\-\-explain**
:   After an update with failures, or with **-L** for the last update, send the failed items (command, reason and the tail of their output) to the AI CLI and print why they failed and what to do. Command output can hold whatever the package manager printed; it only leaves the machine with this option. Not with **-j**. **runtimes update** and **runtimes migrate** take it too.

# PACKAGES RUNTIMES OPTIONS

**-F**, **\-\-force** (**runtimes**)
:   Look the releases up again, ignoring the cache age.

**-N**, **\-\-dry-run** / **-y**, **\-\-yes** / **-x**, **\-\-stop-on-error** / **-j**, **\-\-json**
:   As for **packages update**.

**-m**, **\-\-major** (**update**)
:   Also install the newest python minor and move node to the newest LTS major.

**-L**, **\-\-last** (**update**)
:   Show the last runtime update or migration; update nothing.

**-b**, **\-\-rebuild** (**migrate**)
:   Also rebuild cargo and go binaries built by an older toolchain.

**-P**, **\-\-prune** (**migrate**)
:   With **-y**, also remove the stale runtime directories and replaced pythons.

# PACKAGES TAG OPTIONS

**-d**, **\-\-delete**
:   Remove the given tags, whatever assigned them.

**-j**, **\-\-json**
:   Print as JSON (also for **packages info**).

# TODO OPTIONS

**-C**, **\-\-cmd** _command_
:   Only tasks of this command.

**-p**, **\-\-priority** _list_
:   Only these priorities: **high**, **medium**, **low**, **suggestion**.

**-S**, **\-\-status** _list_
:   Only these statuses: **open**, **in-progress**, **done**, **wont-do**, **resolved**.

**-a**, **\-\-all**
:   Include closed tasks.

**-f**, **\-\-find** _text_
:   Only tasks whose title, key or note contains _text_.

**-j**, **\-\-json**
:   Print tasks as JSON.

**-i**, **\-\-interactive**
:   Browse and change tasks in a terminal UI, or in fzf when **tui.interface** is **fzf**.

**-F**, **\-\-fzf**
:   Browse and change tasks in fzf (implies **-i**; see FZF). **\-\-fzf=false** with **-i** opens the terminal UI. When the output is a pipe, prints the tasks for fzf instead: ID, tab, colored row.

# TASKS

Tips (**tip.***, advice on an option or habit worth a look, shown in their own report section) make no tasks and are not counted; an ignore rule silences one. Errors and criticals become **high** tasks, warnings **medium**, notices **low**, and suggestions **suggestion**. Info findings of one check share a single **low** task. Lint and parse errors (**shell.shellcheck**, **shell.syntax**, **script.shellcheck**, **script.syntax**, **config.syntax**) are rolled up into one task per check and priority, such as "Fix shellcheck errors in 20 shell files", whose details list every **FILE:LINE: message**. A rescan adds tasks for new findings and marks tasks **resolved** when their finding is gone; **won't do** tasks stay closed. A scan narrowed with **\-\-only** or **\-\-manager** only resolves tasks of the parts it scanned. Tasks from **analyze -t** (source **ai**) and manual tasks are never resolved by a scan.

# KEYS

The dashboard and the task editor bind each action to a list of keys under **tui.keys**; any action takes several keys, **[]** unbinds it, and setting one action keeps the defaults of the others. A key may be bound to two actions only when they never share a screen. **ctrl+c** always quits. The help line at the bottom shows the first key of each action. The actions, their default keys and screens:

    quit                q                     all screens
    back                esc backspace h left  all screens
    tasks               t                     dashboard, report, task, explain
    up, down            k up, j down          all screens
    page_up, page_down  pgup b ctrl+b, pgdown f space ctrl+f   report, tasks, task, explain, packages
    half_page_up        ctrl+u u              same
    half_page_down      ctrl+d                same
    top, bottom         home g, end G         same
    open                enter l right         dashboard (report), tasks (details)
    rescan              r                     dashboard, report
    rescan_stale        R                     dashboard (every stale or never-run command, one at a time, like audit -r)
    action              a                     dashboard, report (the command's action, below)
    help                ?                     all (every key of the screen)
    toggle_details      x                     report (expand or collapse findings)
    reask               r                     explain (ask the AI again)
    explain             e                     tasks, task
    editor              v                     tasks, task (locations in $EDITOR)
    fix                 F                     tasks, task (interactive AI session, then rescan)
    status_open         o                     tasks
    status_in_progress  i                     tasks
    status_done         d                     tasks
    status_wont_do      w                     tasks
    note                n                     tasks
    search              /                     tasks
    toggle_closed       a                     tasks
    cycle_command       c                     tasks
    toggle_new          N                     tasks
    packages            p                     dashboard
    fixes               L                     dashboard
    mark                m                     packages
    update              U                     packages
    toggle_outdated     a                     packages

**action** on a dashboard row or a report leaves the dashboard for the command's built-in action: **audit packages update**, **audit history prune**, **audit repos sync**, **audit files clean**, **audit configs clean** or **audit containers clean**, each with its own preview, question, failure report and backup locations. When it exits the dashboard reloads, rescanning first for files, configs and containers, whose actions do not rescan themselves. Other commands have no action. fzf's command list runs it the same way.

**packages** on the dashboard opens the package inventory of the last full **audit packages** run: one row per package across managers with version, latest, gap and release age, outdated ones only until **toggle_outdated** lists them all. **mark** marks rows; **update** leaves the dashboard for **audit packages update** _manager:name_ ... with the marked packages (or the one under the cursor), which shows its own plan, asks, and prompts for sudo where apt, snap or flatpak need it. When it exits, packages is rescanned and the list reloaded.

The dashboard and **audit \-\-summary** line finding counts up in one column per severity (**◉** critical, **●** error, **▲** warning, **◆** notice, **○** info) and, after a **│**, open task counts in one per priority (**●** high, **▲** medium, **◆** low, **◇** suggestion), each in its color. A priority shares the marker and color of the severity whose findings become its tasks (error high, warning medium, notice low), so only critical, info and suggestion have markers of their own; a legend under the table names the markers in use, its **│** under the table's; a run that found nothing shows **✓ none**. The dashboard also shows how much of the AI provider's session and week is used, with when each resets, when that is known: for **claude** from the cache the **ccstatusline** status line keeps, for **codex** from its own session logs. A window that has reset since is **unknown**. AI commands print the same line before they ask. After the counts, **+**_n_ (red) and **-**_n_ (green) say how many findings the latest run added and resolved against the run before it of the same scope, as **\-\-diff** reports them, each in its own column across the rows (a row with only resolved findings leaves the **+** column blank). With **display.nerd_fonts** these markers are Nerd Font icons, and commands, report sections and summary groups get icons too. A report opens collapsed, one line per finding with its severity marker and with a compact summary: each group on as few lines as fit (**540 aliases  1890 functions ...**), without notes and without the lines of shells other than **$SHELL**; **toggle_details** expands every finding, with all its detail lines, and collapses them again, keeping the scroll position. Printed reports are always expanded. The note and find fields always use **enter** and **esc**. An unknown action, a blank key, **ctrl+c** or two actions sharing a key on one screen is a config error.

# FZF

With **tui.interface: fzf**, or **-F**, the dashboard and the task editor are fzf lists (fzf 0.51 or later on PATH). The command list previews each command's saved report; the task list previews the task, and typing filters it as in any fzf list. Keys call back into **audit**, then reload the list, so changes show at once. Your **FZF_DEFAULT_OPTS** still apply; audit's own options come after them, so its keys and preview window win.

Typing goes to fzf's query, so actions are bound to alt- keys under **tui.fzf_keys**, in fzf's key names (**alt-d**, **ctrl-x**, **enter**). Only these actions exist in fzf, with the same multi-key and conflict rules as **tui.keys**; a plain printable character, **esc**, **ctrl-c**, **ctrl-g** and **ctrl-q** cannot be bound. Scrolling, searching and leaving are fzf's own keys; **esc** in the task list returns to the command list.

    open                enter    command list: report in $PAGER; tasks: details in $PAGER
    rescan              alt-r    command list
    action              alt-x    command list
    tasks               alt-t    command list: open the task list
    explain             alt-e    tasks: AI explanation in $PAGER
    editor              alt-v    tasks: file locations in $EDITOR
    fix                 alt-f    tasks: audit todo fix, then waits for enter
    status_open         alt-o    tasks
    status_in_progress  alt-i    tasks
    status_done         alt-d    tasks
    status_wont_do      alt-w    tasks
    note                alt-n    tasks: prompts for the note (empty keeps it, - clears it)
    toggle_closed       alt-a    tasks
    cycle_command       alt-c    tasks

The prompt shows the task list's command filter and **+closed**. Without **$PAGER**, pages open in **less -R -+F -+X**, so a short page does not flash past when **$LESS** has **-F**. The terminal UI's report screen, explanation retries and search field have no fzf counterpart.

# AI

AI features run a local CLI: **claude -p** with tools disabled and no session persistence, or **codex exec** in its read-only sandbox, ephemeral, from an empty temporary directory and told to answer from the prompt only (codex is an agent with a shell; the sandbox keeps it from writing, not from reading). Prompts carry findings, statistics, task titles and, with **-e**, failed command output. Findings can quote what they are about, such as a sample log line; whole logs, shell traces and the export files are never sent. Answers are cached in the database by a hash of the provider, model and prompt, so asking again about unchanged results is free. Claude reports a cost per answer; codex does not. The features: **-a** on scans (one review per run), **packages registry -a** (tags), **ai.review_on_scan** (a review of every full scan of the commands it lists), **scripts describe** (what a script does), **analyze** (cross-command review or suggested tasks), **todo explain** and the task editor's **e** key, and **-e** on updates and migrations. **todo fix** (and **F**) is different: it starts the CLI as an ordinary interactive session in the current directory, with its usual tools and permission prompts, so it can change files and run commands once you approve them; its prompt asks it to treat the findings as data, back up untracked files before editing and change only what the task needs.

# EXPORT FILES

The export directory (**export.dir**, by default **~/.local/share/audit/export/**) holds JSON snapshots for other programs, such as a desktop dashboard, to read without opening the database. Each file is written to a temporary file and renamed into place, so a reader never sees a partial file. Every file starts with **schema_version** (currently 1), **generated_at** (UTC) and **host**. Within one schema version fields are only added; a renamed or removed field bumps it.

**summary.json**
:   One row per scanning command under **commands**: **command**, **file** (its own export file, absent when it never ran), **freshness** (**fresh**, **stale**, **old** or **none**, graded at **generated_at**), **stale_after_seconds** and **old_after_seconds** to regrade it later, **last_run** (**id**, **scope**, **started_at**, **finished_at**, **findings** counted by severity, **ignored**, **errors**) and **open_tasks** by priority. Then **open_tasks** totals, **last_update** (**id**, **finished_at**, **updated**, **failed**, **skipped**) once a package update has run, and **packages** once a packages scan has: per manager, **available**, **installed**, **outdated** (packages behind their latest release), **gaps** (**current**, **patch**, **minor**, **major**, **update**, **ahead**, **unknown**), **unchecked** (registry packages never looked up), **checked_at** (the oldest registry lookup, absent when none) and **carried_from** (set when the run kept an earlier scan of that manager). **ai_usage**, when known, is the AI provider's usage: **provider**, **read_at**, **limit_percent** (**ai.usage_limit**) and **windows** (**name**, **used_percent**, **resets_at**, after which the percent no longer holds).

_command_**.json**
:   The command's latest full run under **run**, with its findings and errors but without the scanner's raw data, which can hold environment values. Each summary stat has **group**, **name** and **value**, plus **updates** (a package manager's packages behind: **total**, **major**, **minor**, **patch**, **new_commits**), **note** (what qualifies the value) and **extra** (shown only in the expanded view) when set. A finding of **kind** **tip** is advice: the counts leave it out. **repos.json** adds the annotated repo list as **repos**; **files.json** adds the sizes and cleanup candidates as **files**. **packages.json** adds the annotated inventory as **packages**, as **audit packages \-\-json** prints it, and the runtimes as **runtimes**, as **audit packages runtimes \-\-json** prints them.

**tasks.json**
:   Every task under **tasks**, closed ones included.

**updates.json**
:   The saved package updates, runtime updates and migrations under **updates**, newest first, each item with its **kind** (**package**, **runtime** or **migration**), command, status and reason but not the command's output.

# CONFIGURATION

The first run creates **~/.config/audit.yaml** with every key set to its default and commented; edit or delete any key. **audit config \-\-init \-\-force** restores it. A key that matches no setting, usually a typo or a key an earlier version used (named with its new place, such as **ai.model**, now **ai.claude.model**), is ignored with a warning on every command, and makes **audit config** exit 1 after printing the configuration. The defaults:

    data_dir: ""               # empty: $XDG_DATA_HOME/audit; absolute, ~ and $VARS expanded
    github_user: ""            # empty: detected with gh api user on the first registry run
    history: 20                # saved runs kept per command and scope
    shell_history:
      files: [~/.zsh_history, ~/.bash_history, "$XDG_DATA_HOME/fish/fish_history"]
      backup_max_age: 0s       # remove prune/sync/restore backups older than this after each of them; 0: only history backups clean
      backup_keep: 0           # keep only this many newest backups per history after each of them; 0: no limit
      patterns: []             # case-sensitive literal substrings: "text" (subject PATH:pattern-N, by position) or {name: NAME, match: "text"} (subject PATH:NAME, kept when the list is reordered)
      max_lines: 10            # report entries with at least this many lines
      max_mb: 32               # skip larger files (1..1024), with a scan error
      formats: []              # [{path: ~/.histfile, format: zsh}]: zsh, bash or fish where detection fails
    no_color: false
    stale:
      warn: 24h
      old: 168h
      commands:
        files: {warn: 168h, old: 720h}
    ignore: []                 # command:check:subject, command:check or check
    notify:
      enabled: false           # after an unattended audit -r (no terminal, e.g. the schedule timer): notify-send about new or reopened tasks
      min_priority: high       # the least urgent priority that counts
    containers:
      engines: [docker, podman]
      stopped_after: 720h      # stopped containers created longer ago are reported
      check_tags: false        # ask the registries whether each image's tag moved on
    backups:
      deja_dup: true           # read Deja Dup's settings when it is installed
      sources: []              # [{name, command (prints the last backup time), covers: [paths]}]
      paths: ["~"]             # each should be covered by some backup
      max_age: 168h            # a last backup older than this is stale
    schedule:
      calendar: daily          # systemd OnCalendar spec for audit schedule install
      commands: [system, environment, repos, files, backups, containers, configs, scripts, history, ai]   # rescanned when stale; [] for all
      ai: false                # add -A: an AI review per rescanned command (costs money unless cached)
    todo:
      closed_max_age: 2160h    # done and resolved tasks deleted this long after closing (90 days) at startup; 0 keeps all; won't-do tasks are kept
    scan:
      concurrency: 3           # audit -r: commands scanning at once after packages
    display:
      details: 5               # detail lines per finding; the dashboard's expanded report shows all
      nerd_fonts: false        # Nerd Font icons instead of Unicode markers; -G
    tui:
      interface: tui           # tui or fzf; -F/--fzf per run
      keys: {quit: [q], status_done: [d], ...}   # every action; see KEYS
      fzf_keys: {open: [enter], status_done: [alt-d], ...}   # see FZF
    ai:
      commit_fixes: ask        # after todo fix closes a task: offer to commit the files it changed in git work trees; never
      review_on_scan: []       # commands whose every full scan gets an AI review; its points become ai.review suggestions
      review_daily_usd: 1.0    # stop new review calls for the day once the AI calls cost this much; 0: no cap
      review_daily_calls: 20   # or once this many of them reported no cost, as codex's do; 0: no cap
      usage_limit: 90.0        # stop automatic reviews (these and schedule.ai) at this percent of the provider's session or week; 0: never
      provider: claude         # claude or codex; -I overrides it per run
      claude: {command: claude, model: claude-sonnet-5-5}
      codex: {command: codex, model: ""}   # empty model: codex's default
      analysis_level: standard
      timeout: 5m
      max_details: 10          # detail lines per finding in the prompt
      instruction_limit_kb: 40 # audit ai: CLAUDE.md/AGENTS.md size reported as large
      cache_max_age: 2160h     # cached AI answers deleted after this (90 days) at startup; 0 keeps all
    system:
      journal: "-p 4 -b -n 500 --no-pager"
      logs: [boot, dmesg, journal]
      log_max_lines: 5000      # the newest lines of each log source
      log_patterns: 10
      programs: [sshd, nginx, postgres, apache, docker, cron]
      procs: {top: 10, high_cpu: 80, high_mem: 25, high_threads: 1000}
      services: {user_units: true, high_restarts: 5, unit_file_perms: true}
      storage: {warn_pct: 90, error_pct: 97, smart: false}
      keep_kernels: 3
    packages:
      env: login               # login (fresh login shell) or process
      managers: [uv, pnpm, cargo, go, gem, gh, bins]
      system_managers: ask   # apt, snap, flatpak: ask, always or never
      scan_dirs: [~/.local/bin]
      registry:
        max_age: 24h           # reuse cached versions younger than this
        metadata_max_age: 168h # refetch descriptions that cost extra requests
        concurrency: 8
        timeout: 10s           # per package
        unmaintained_after: 26280h  # 3 years; 0 disables registry.unmaintained
        refresh_on_scan: true       # packages scans look up entries older than max_age
      update:
        timeout: 15m           # per package update command
        exclude: []            # packages never updated, e.g. [cargo:ripgrep, black]
      tags: [cli, tui, gui, library, lsp, formatter, linter, ...]  # AI tag vocabulary
    environment:
      shells: [zsh, bash]
      startup_files: [~/.profile, ~/.bash_profile, ~/.bashrc, ~/.zshenv, ~/.zshrc, ...]
      startup_dirs: [~/.shell]
      known_output: ['^\s*--\s+[0-9.]+s\s+::']
      startup_timeout: 15s
      slow_startup: 500ms
      shellcheck: {severity: warning, exclude: [SC2034]}
    export:
      enabled: true            # rewrite the export files after commands that save
      dir: ""                  # empty: <data_dir>/export; ~ is expanded
    scripts:
      roots: [~/bin, ~/.local/bin, "~/.config/*/scripts"]
      max_depth: 2
      exclude: [.git, node_modules, __pycache__, venv, .venv]
      max_kb: 512
      stale_after: 17520h
    configs:
      roots: [~/.config]
      max_depth: 4
      exclude: [.git, node_modules, plugins, plugged, pack, site-packages, __pycache__]
      max_kb: 1024
    files:
      roots: ["~"]
      exclude: []
      downloads: ~/Downloads
      large_mb: 1024
      dup_min_mb: 50
      cache_min_mb: 200
      build_min_mb: 50
      orphan_min_mb: 50
      downloads_min_mb: 100
      stale_after: 2160h
      old_downloads: 4320h
      hash_limit_gb: 10
      top: 20
    repos:
      roots: [~/ghq, "~"]
      max_depth: 4
      exclude: [~/.zinit, ~/.cache, ~/.local/share, ~/.local/state, ~/.cargo, ~/.rustup,
                ~/go/pkg, ~/.npm, ~/snap, ~/.vscode, '**/node_modules', '**/vendor']
      link_dirs: [~/git]
      ghq_root: ""             # empty: git config ghq.root, else ~/ghq
      concurrency: 8
      fetch_timeout: 2m
      stale_fetch: 720h
      meta_max_age: 168h

Keys can also be set as **AUDIT_**_KEY_ environment variables, with dots as underscores (**AUDIT_STALE_WARN=12h**).

# EXAMPLES

Open the dashboard:

    audit

Rescan only the logs and services:

    audit system -r -O logs,services

Show saved package problems at warning or worse, with the inventory:

    audit packages -l -m warning

Refresh the registry cache, tag new packages with AI, then list outdated Python tools:

    audit packages registry -a
    audit packages -u -t uv

Preview the updates, run them, then show the failures again:

    audit packages update -N
    audit packages update
    audit packages update -L

Update one package across a major release without asking:

    audit packages update -m -y cargo:ripgrep

Tag a package and show it:

    audit packages tag ripgrep search
    audit packages info cargo:ripgrep

Ask for a deep AI review of the environment results and open the HTML report:

    audit environment -a -L deep -o

Mark task 12 done with a note:

    audit todo set 12 done -N "fixed in dotfiles"

# EXIT STATUS

**0** on success, **1** on any error (including **\-\-report**, **\-\-list**, **\-\-summary** or **\-\-json** with no saved run).

# FILES

**~/.config/audit.yaml**
:   Configuration, created with the defaults on first run.

**~/.local/share/audit/audit.db**
:   Runs, findings, tasks, the package registry and runtime caches, tags, saved updates and migrations, and the AI response cache. A database from an older audit is upgraded in place; one from a newer audit is refused.

**~/.local/share/audit/reports/**
:   HTML reports and **index.html**.

**~/.local/share/audit/bins/**
:   The previous file of each binary **packages bins install** replaced.

**~/.local/share/audit/export/**
:   JSON snapshots for other programs; see **EXPORT FILES**.

**~/.local/share/audit/locks/**
:   One lock file per command. A scan holds its command's lock (a **flock**, released when the process ends however it ends), so a second audit process scanning the same command, such as the schedule timer while you rescan from the dashboard, waits for it and says so; ctrl+c ends the wait, and **audit -r** without a terminal (the timer) skips a command still locked after two minutes. An action holds its command's lock from its plan to its rescan: **packages update**, **packages runtimes update** and **migrate** (packages), **repos sync**, **files clean**, **configs clean**, **containers clean**, and **history prune**, **sync**, **backups clean** and **backups restore** (history). Two of them on one command, or one and a scan of it, run one after the other.

# ENVIRONMENT

**XDG_CONFIG_HOME**, **XDG_DATA_HOME**
:   Base directories for the config file and the data directory.

**NO_COLOR**
:   Disables colors.

**AUDIT_***
:   Overrides config keys.

# SEE ALSO

**claude**(1), **codex**(1), **journalctl**(1), **shellcheck**(1)
