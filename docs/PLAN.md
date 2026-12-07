# zaza 0.1.0 plan

Status: **approved; milestones 1–5 implemented**, milestone 7 (more check categories) implemented on branch `feat/more-checks`. Milestone 6 (release) is open.

## Goal

A single read-only command, `zaza`, that a developer runs on their MacBook to see, check by check, whether the machine is set up securely for working with AI coding tools. Linux and Windows are detected but not checked yet.

Principles:
- **Read-only.** zaza never installs, changes or deletes anything. It prints what to do instead. The only file it writes is the JSON report, when asked.
- **Built-in checks only.** Checks are compiled into the binary. Configuration (later) may turn checks on/off and tune thresholds, never define commands to run.
- **Dependencies** beyond clap/serde/anstyle: `toml =1.2.1` (Bun config) and `yaml-rust2 =0.13.0` (pnpm, Yarn config), chosen after an ecosystem check (downloads, dependents, activity, archived status).
- **No secrets in output.** Details name the setting, never file contents, credential values or user names. Paths under the home folder are shown as `~/…`. Credential helper values and URL user info are never echoed. SSH key files are read only up to their first 200 bytes, enough to see whether they are encrypted, never the key material.
- **Offline**, except Apple's own `softwareupdate --list` and `gh auth status`, which checks the token with GitHub. Third-party tools are run only where no file can answer (`gh`, `docker ps`, `<tool> --version` as a last resort).

## Command line

```
zaza [DIR]                      run all checks; project checks look in DIR (default: .)
zaza --install | --init         print which external tools zaza uses and how to get them
zaza --list-permissions         list apps holding Privacy & Security permissions (read-only)
zaza --list-checks              list all checks with id, category and name
zaza --explain <ID>             why a check matters and how to fix it

Options:
  --json <FILE>                 also write the results as JSON (file mode 600)
  --fail-on fail|warn           exit 1 on any fail (default), or on any fail, warn or error
  --color auto|always|never     default: auto (terminal only; NO_COLOR respected)
  --no-sudo                     never prompt for sudo; checks that need it are skipped
  -v, --verbose                 rationale for every check, commands run and their timing
```

Action flags conflict with `DIR` and with each other. Exit codes: `0` nothing at or above `--fail-on`, `1` results at or above it, `2` usage or runtime error.

## Results

| Status | Mark | Colour | Meaning |
|---|---|---|---|
| Fail | `✗` | red | dangerous or non-compliant |
| Warn | `!` | amber | risky, worth a look |
| Error | `?` | magenta | zaza could not determine the result (unexpected output, timeout); also logged as `WARN` on stderr; counts like Warn for `--fail-on` |
| Pass | `✓` | green | compliant |
| Info | `i` | blue, bold | informational |
| Skip | `–` | grey | not applicable, tool missing (with install hint), or permission/sudo not available (reason shown) |

Colours use `anstyle`. Fail and Warn lines show the fix underneath.

## Running as root and sudo

- zaza run as root: amber `WARN` on stderr, then continue; sudo checks run directly.
- Sudo is asked for once, before any check runs. If stdin and stderr are a terminal and `--no-sudo` is not set, zaza says which checks need sudo and runs all their commands in one `sudo /bin/sh -c <script>` call: sudo prompts for the password itself, zaza never sees it. Each command's output is cut out by random markers and handed to its check; then `sudo -k`. No `sudo -v` + `sudo -n`, which fails when `timestamp_timeout=0`. Ctrl-C at the prompt quits; failed or no terminal: those checks are Skip, the rest continues.
- The `shell.sudo-session` check runs before the prompt, so it sees the user's own state.

## Check catalogue (0.1.0)

All commands were verified on macOS 27.2 (Apple silicon) to work without sudo unless marked.

### OS Security (`checks/os_security/macos/mod.rs`)

| Id | Source | Result |
|---|---|---|
| `os.platform` | `sw_vers -productVersion`, architecture; `/etc/os-release` on Linux | Info. Non-macOS: one Skip line instead of the macOS checks. |
| `os.version` | `sw_vers`; latest major from `ZAZA_LATEST_MACOS_MAJOR` (`.cargo/config.toml`); `softwareupdate --list` (90 s timeout, runs in parallel with everything else) | 1 major behind Warn, 2+ Fail; newer minor for the installed major Fail; only a newer patch (or Rapid Security Response) Warn; worst wins. `softwareupdate` failure: Info. |
| `os.auto-updates` | `softwareupdate --schedule`; `defaults read /Library/Preferences/com.apple.SoftwareUpdate` keys | Checking off or a key explicitly `0` → Warn. |
| `os.default-security` | `csrutil status`, `csrutil authenticated-root status`, `spctl --status`, XProtect `Info.plist` version, `system_profiler -json SPiBridgeDataType` | Any of SIP, SSV, Gatekeeper, Secure Boot (not Full Security) off → Fail. Each part is evaluated independently; the worst wins. |
| `os.disk-encryption` | `fdesetup status` | Off Fail, in progress Warn. |
| `os.firewall` | `socketfilterfw --getglobalstate`, `--getstealthmode` | Off Fail, stealth off Warn. |
| `os.login` | `autoLoginUser` in `com.apple.loginwindow`; `sysadminctl -screenLock status` | Auto-login or no screen lock Fail; delay over 5 minutes Warn. |
| `os.airdrop` | `DiscoverableMode` in `com.apple.sharingd` | Everyone Fail; Off, Contacts Only or unset Pass. |

Additional macOS rows (`checks/os_security/macos/{sharing,privacy}.rs`):

| Id | Source | Result |
|---|---|---|
| `os.sharing` | launchd jobs that exist only while on (`launchctl print system/<job>` exit 0 vs 113) for Remote Login, Screen Sharing, File Sharing, Remote Apple Events; `RemoteManagement.launchd` flag file; `com.apple.nat` `NAT` (Internet Sharing); `cupsctl` `_share_printers`; `com.apple.amp.mediasharingd`; `-currentHost com.apple.Bluetooth PrefKeyServicesEnabled`; `AssetCacheManagerUtil status`; `-currentHost com.apple.controlcenter AirplayRecieverEnabled` (Apple's spelling, also `…Receiver…`) | Any service on Fail. AirPlay Receiver on, or unset (on is the macOS default) Warn. Where its access level (own devices / network / everyone) is stored is not known yet, so "network/everyone" is not a Fail yet. |
| `os.privacy-permissions` | the TCC databases, as `--list-permissions` | Info: number of apps per permission (Full Disk Access, Accessibility, Screen Recording, Input Monitoring, Automation, Developer Tools, Camera, Microphone). Without Full Disk Access for the terminal: Skip. |

### Shell Security (`checks/shell_security.rs`)

| Id | Source | Result |
|---|---|---|
| `shell.login-shell` | `dscl . -read /Users/$USER UserShell`, fallback `$SHELL` | Info |
| `shell.sudo-session` | `sudo -n /usr/bin/true` (never prompts) | Works without password (cached session or NOPASSWD) Warn |
| `shell.sudo-timeout` | `sudo -V` as root (**needs sudo**) | 0 Pass, > 0 Warn, never expires Fail |
| `shell.ssh-permissions` | file modes; a file is a private key by name (`id_*`, `*.pem`, `*.key`) or by its first line | `~/.ssh` not 700, private keys not 600, or other files writable by others Fail |
| `shell.ssh-keys` | first 200 bytes of each file in `~/.ssh`: OpenSSH keys without a passphrase start with the fixed base64 text of `openssh-key-v1` + cipher `none`; PEM keys have a `Proc-Type: 4,ENCRYPTED` line when encrypted; PKCS#8 says `ENCRYPTED` in the header. No base64 decoding, no dependency. | No passphrase on an `id_*` key Fail, on another key Warn; unknown format Info. No key files and `IdentityAgent` in `~/.ssh/config`: Pass (agent). |
| `shell.env-secrets` | names of variables in the environment zaza runs in that look like secrets (`checks/secret_names.rs`) | Any Warn, names only. |
| `shell.exported-secrets` | `.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.bash_profile`, `.bash_login`, `.bashrc`, `.profile`, `.config/fish/config.fish`, whatever the login shell is | A literal value for a secret-looking name (`export`, plain, `typeset -x`, fish `set -gx`, `launchctl setenv`) Fail with file, line and name; `AWS_*` is left to `aws.env-keys`. Values filled in at runtime (`$(…)`, `${…}`, backticks, fish `(…)`) are fine. |

**Secret names** (`checks/secret_names.rs`, shared with the future repository checks): a name is a secret when one of its `_`-separated parts is TOKEN, KEY, SECRET, PASSWORD, PASSWD, APIKEY or CREDENTIALS, or ends in TOKEN/SECRET/APIKEY (`env | grep -iE 'token\|key\|secret'`), minus a short list of known non-secrets (`SSH_AUTH_SOCK`, `AWS_ACCESS_KEY_ID`). The same module parses shell assignments.

### Network Security (`checks/network.rs`)

| Id | Source | Result |
|---|---|---|
| `net.listening-ports` | `netstat -anv -p tcp` (all users' sockets and their process, no sudo) combined with `lsof +c 0 -nP -iTCP -sTCP:LISTEN -F cn` (full process names, own processes only) | Non-loopback listener of an app Warn; of a macOS daemon (`rapportd`, `ControlCenter`, …) Info; all on localhost Pass. **Gotcha:** on macOS 27, `netstat` started from an ad-hoc-signed binary (a local build) prints nothing at all; then only lsof's own-process view is used and the detail says so. |
| `net.netrc` | `~/.netrc` (only the `password` keyword is counted) and its mode | Passwords in it or mode not 600 Fail; exists without passwords Info. |

### Git/GitHub Security (`checks/git/`)

| Id | Source | Result |
|---|---|---|
| `git.credential-store` | `git -C / config --show-scope --get-regexp '^credential\..*helper$'` (system + global scopes; an empty value resets the list), `~/.git-credentials`, `~/.config/git/credentials` | `store` in system or global config, or a credential file present, Fail. Git: Homebrew's first; `/usr/bin/git` only when `xcode-select -p` succeeds (otherwise it is a stub that opens an install dialog). Helper commands and URL user info are never shown. |
| `git.hooks-path` | `core.hookspath` in system/global config | Not set Pass; set and private Info; folder missing or relative path Warn; writable by others Fail. |
| `git.gh-token` | `gh auth status --json hosts` (`tokenSource`, `refreshable`; no `--show-token`) | Token not in the keyring (e.g. `oauth_token`: plain text in `hosts.yml`) Fail; `workflow` in its scopes Fail (fix: `gh auth refresh --remove-scopes workflow`); not refreshable (not expiring) Warn; not logged in Info; no gh Skip. Account names are not shown. |
| `git.gh-telemetry` | `gh config list` (`telemetry=enabled\|disabled\|log`); `GH_TELEMETRY` / `DO_NOT_TRACK` in the environment | `enabled` Warn. |
| `git.local-credential-store` | same as `git.credential-store` with `-C DIR`, local and worktree scopes | `store` Fail; not a repository or another owner's repository Skip. |

### Brew Security (`checks/brew.rs`, macOS)

| Id | Source | Result |
|---|---|---|
| `brew.install` | `/opt/homebrew/bin/brew` or `/usr/local/bin/brew` exists (moved from Shell Security) | Info |
| `brew.last-update` | newest modification time of `<repository>/.git/FETCH_HEAD` and `~/Library/Caches/Homebrew/api/{formula,cask}_names.txt` (`HOMEBREW_CACHE` respected); `brew` is never run | Older than 7 days Warn; no record Warn. |
| `brew.prefix-writable` | mode of the prefix, `bin`, `sbin`, the repository and `Library/Taps` | Writable by every user (`o+w`) Fail. Group-writable is Homebrew's default (group `admin`) and passes. |
| `brew.third-party-taps` | folders under `<repository>/Library/Taps/<owner>/`; owner `homebrew` is Homebrew's own | Third-party taps Info with a count only (tap names can be personal account names). |
| `brew.cask-quarantine` | `HOMEBREW_CASK_OPTS` in the environment and the `brew.env` files | `--no-quarantine` Fail (newer Homebrew dropped the option, but older versions honour it). |
| `brew.analytics` | `HOMEBREW_NO_ANALYTICS` (environment, `brew.env` files); `homebrew.analyticsdisabled` in `<repository>/.git/config` (written by `brew analytics off`) | On Warn. |
| `brew.insecure-env` | `HOMEBREW_NO_VERIFY_ATTESTATIONS` (environment, `brew.env` files) | Set Warn. |

`HOMEBREW_*` settings are read from the environment zaza runs in and from Homebrew's `brew.env` files: `/etc/homebrew/brew.env`, `<prefix>/etc/homebrew/brew.env`, and `$XDG_CONFIG_HOME/homebrew/brew.env` or `~/.homebrew/brew.env`. A setting in any of them is reported, whichever wins in Homebrew. Like Homebrew, `0`, `false`, `no`, `off`, `nil` and empty count as unset. zaza does not run `brew doctor`: its output is prose for humans, few of its warnings are about security, and running `brew` loads every tap's Ruby code.

### Node/JS Security (`checks/node/`)

Per tool: is it on the latest major (below it Fail; the latest majors are `ZAZA_LATEST_{NPM,PNPM,YARN,BUN}_MAJOR` in `.cargo/config.toml`, bumped each release), and does its **global** config keep new and unvetted packages out (Warn). Project config is not read. A missing tool: version Info, settings Skip. Minimum release age: **3 days**.

Version without running the tool where possible: Homebrew's `Cellar/<tool>/<version>` path, else the tool's own `package.json`, else `<tool> --version`.

| Id | Config (verified by letting each tool write it) | Result |
|---|---|---|
| `node.npm-version` | | below 12 Fail |
| `node.npm-release-age` | `~/.npmrc` over `$PREFIX/etc/npmrc` (`NPM_CONFIG_USERCONFIG` / `NPM_CONFIG_GLOBALCONFIG`), read directly (some 11.x `npm config get` print `null`). `min-release-age` in **days**. | Unset or < 3 days Warn; `min-release-age-exclude` entries Warn. |
| `node.npm-scripts` | npm 12 blocks dependency scripts by default and defaults `allow-git=none` (from npm 12.2.3's own definitions) | npm 12: Pass unless `allow-scripts`, `allow-git=all` or `dangerously-allow-all-scripts=true` Warn. npm 11: `ignore-scripts=true` Pass, else Warn. |
| `node.npm-tokens` | both npmrc files | literal `_authToken`/`_auth`/`_password` Fail (line and key only) |
| `node.npm-registry` | both npmrc files | `http://` registry or `strict-ssl=false` Fail |
| `node.pnpm-version` | | below 12 Fail |
| `node.pnpm-settings` | `config.yaml`: `$XDG_CONFIG_HOME/pnpm/`, macOS `~/Library/Preferences/pnpm/`, `~/.config/pnpm/`. `minimumReleaseAge` in **minutes**. | < 4320 or unset, `minimumReleaseAgeExclude`, `trustPolicy` not `no-downgrade`, `dangerouslyAllowAllBuilds: true` Warn |
| `node.yarn-version` | | below 4 Fail (Yarn 1 included) |
| `node.yarn-settings` | Yarn 2+: `~/.yarnrc.yml` (Yarn 4.19 defaults: `enableScripts: false`, `npmMinimalAgeGate: 1d`, a bare number is minutes). Yarn 1: `~/.yarnrc`. | `enableScripts: true`, age gate < 3d, `npmPreapprovedPackages`, wildcard `approvedGitRepositories` (git deps run scripts even with scripts off) Warn. Yarn 1: no age gate Warn, no `ignore-scripts true` Warn. |
| `node.bun-version` | | below 1 Fail |
| `node.bun-settings` | `~/.bunfig.toml` or `$XDG_CONFIG_HOME/.bunfig.toml`, `[install]`. `minimumReleaseAge` in **seconds**. | < 259200 or unset, `minimumReleaseAgeExcludes`, `ignoreScripts` not true Warn; no `[install.security] scanner` Info. |

### Docker Security (`checks/docker/`, macOS)

`network.rs`, `containers.rs`, `desktop.rs`. Skip when there is neither a docker CLI nor `~/.docker/daemon.json` (Docker Desktop's engine config). Docker Desktop runs the engine as root in a Linux VM; that cannot be changed, so the checks look at who can reach the engine and what containers get. Commands that need the engine: not running Info; socket refuses us (`permission denied`) Skip. No container or image names in details. `docker scout` is not used (it sends image data to Docker); Docker Content Trust is not checked (being retired).

| Id | Source | Result |
|---|---|---|
| `docker.published-ports` | `"ip"` in `daemon.json`; `docker ps --format {{.Ports}}` | No `"ip": "127.0.0.1"` Warn; running containers published on `0.0.0.0`/`[::]` Fail (ports only, no container names); Docker not running Info. |
| `docker.tcp-daemon` | `hosts` with `tcp://` and no `tls`/`tlsverify` in `daemon.json`; anything listening on port 2375 (same listener list as `net.listening-ports`) | Either Fail. |
| `docker.socket-access` | mode of `~/.docker/run/docker.sock` and `/var/run/docker.sock` | Group- or world-writable Fail (every macOS user is in `staff`). No socket Skip. |
| `docker.risky-containers` | `docker ps -q --no-trunc`, then `docker inspect <ids>`: `HostConfig.Privileged`, `NetworkMode`, `PidMode`, `CapAdd`, `Mounts` | Privileged or Docker socket mounted Fail; host network, host PID namespace, added capabilities, bind mount of `/`, `/Users` or the home folder Warn. One detail lists every reason with a count. |
| `docker.root-containers` | `Config.User` from the same inspect (empty, `root`, `0`) | Running as root Info with a count (most images do; Warn would fire everywhere). |
| `docker.old-images` | `docker image ls -q --no-trunc`, then `docker image inspect <ids>` (`Created`) | Images older than 90 days Warn with a count, how many a running container uses, and `docker image prune -a --filter until=2160h`. Dates before 2000 (reproducible builds use 1970) are ignored. |
| `docker.desktop-version` | `defaults read /Applications/Docker.app/Contents/Info CFBundleShortVersionString` | Below `ZAZA_DOCKER_DESKTOP_MIN` Fail; below `ZAZA_DOCKER_DESKTOP_LATEST` Warn (both in `.cargo/config.toml`, from the release notes). Not installed Skip. |
| `docker.desktop-telemetry` | `AnalyticsEnabled` in `~/Library/Group Containers/group.com.docker/settings-store.json` (older: `analyticsEnabled` in `settings.json`) | On, or missing (the default is on), Warn. |
| `docker.credentials` | `auths` in `$DOCKER_CONFIG/config.json` (default `~/.docker`) | An entry with `auth`, `identitytoken` or `password` Fail with a count only. |

### AWS Security (`checks/aws.rs`)

Reads `~/.aws/credentials` and `~/.aws/config` (or `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE`). In `config`, only `[default]` and `[profile <name>]` sections count; `sso-session` and other sections are skipped.

| Id | Result |
|---|---|
| `aws.static-keys` | `aws_access_key_id` starting with `AKIA` (long-lived) in either file Warn, with file and profile names only; `ASIA` (temporary) is fine. Skip without any AWS configuration. |
| `aws.credentials-permissions` | credentials file not 600 Fail; config file not 600 Fail only when it holds keys (a config without keys is often 644). |
| `aws.env-keys` | literal `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` or `AWS_SESSION_TOKEN` in any shell startup file (same parser as `shell.exported-secrets`) Fail; an `AKIA…` key in the environment zaza was started from Warn. Runs without `~/.aws` too. |

### Anthropic Claude Code Security (`checks/claude_code.rs`)

| Id | Source | Result |
|---|---|---|
| `claude-code.install` | `claude` on `PATH`, `~/.local/bin`, `~/.claude/local`, `~/.npm-global/bin`, `/opt/homebrew/bin`, `/usr/local/bin`; symlinks resolved; never executed | Real path in a Homebrew `Cellar/` or `Caskroom/` Pass; npm (`/node_modules/`, also when linked into `/opt/homebrew/bin`) or anything else Warn; not installed Info. |
| `claude-code.user-settings` | `~/.claude/settings.json` | bypassPermissions or broad allow rules (`Bash(*)`, `Bash(curl:*)`, ...) Fail; suppressed bypass warning, `enableAllProjectMcpServers`, sandbox off Warn |

Project settings (`DIR/.claude/settings*.json`) are not checked: zaza checks the machine and user, not repositories (the one exception is `git.local-credential-store`).

### OpenAI Codex Security (`checks/codex.rs`)

| Id | Result |
|---|---|
| `codex.install` | same rule as `claude-code.install`. Codex settings (`~/.codex/config.toml`) are not checked yet: no TOML parser without a new dependency. |

### Security Tooling (`checks/tooling.rs`)

| Id | Source | Result |
|---|---|---|
| `tooling.safe-chain` | Aikido Safe Chain: `~/.safe-chain/bin/safe-chain` or `safe-chain` on `PATH`; a shell startup file sourcing `~/.safe-chain/scripts/init-*` (what `safe-chain setup` adds) | Installed and loaded Pass; installed but not loaded Warn; not installed Warn. |

## External tools and `--install`

`engine/tools.rs` lists every tool with its absolute path and how to get it. A missing tool makes the check Skip with that hint; `--install` / `--init` print the list and install nothing. Every tool used in 0.1.0 ships with macOS.

## `--list-permissions`

Reads the user and system TCC databases with `/usr/bin/sqlite3 -readonly` and lists apps with granted permissions, non-Apple apps first. Requires Full Disk Access for the terminal app; without it, zaza explains where to grant it and exits 2. Never resets anything.

## Code layout

```
src/
  main.rs                parse args, print the banner (colour only), call zaza::run
  lib.rs                 actions, scan engine (parallel), --fail-on
  cli.rs                 clap definitions
  permissions.rs         --list-permissions
  engine/                running checks against the machine
    check.rs             Check, Status, Outcome, Problem
    ctx.rs               the only code that touches the machine; Ctx::fake() for tests
    sudo.rs              root detection, the one sudo call
    tools.rs             external tools, install hints
  output/                what the user sees
    banner.rs            the logo with its sunset gradient
    palette.rs           the "tropical sunset" gradient (banner, category headings)
    progress.rs          "running checks..." line while the scan runs
    report.rs            text and JSON output
  checks/                one file or folder per report section, in report order
    mod.rs               registry
    support.rs           shared helpers (platform guards, Homebrew-or-not install source, shell startup file parser)
    os_security/{mod.rs, macos/{mod.rs, sharing.rs, privacy.rs}}
    shell_security.rs  network.rs  brew.rs  aws.rs  tooling.rs
    docker/{mod.rs, network.rs, containers.rs, desktop.rs}
    secret_names.rs      secret-name matcher and shell assignment parser (shared)
    node/{mod.rs, npm.rs, pnpm.rs, yarn.rs, bun.rs}
    git/{mod.rs, global.rs, github.rs, local.rs}
    claude_code.rs  codex.rs
tests/
  common/mod.rs  cli.rs  banner.rs  engine.rs  report.rs  permissions.rs
  os_security.rs  shell_security.rs  network.rs  git.rs  brew.rs  node.rs  docker.rs  aws.rs
  claude_code.rs  codex.rs  tooling.rs
  fixtures/<category>/…  recorded command output, scrubbed of identifiers
```

## Local development

`make check` (fmt, clippy, test), `cargo scan [DIR]` and `cargo lint` (aliases in `.cargo/config.toml`), `make run ARGS="…"`, `make install`.

## Milestones

1. ~~Skeleton: layout, result model, coloured report, CLI surface, Claude Code check migrated.~~
2. ~~Ctx (real and fake runner), tools table, `--install`, fixtures.~~
3. ~~OS Security checks.~~
4. ~~Shell Security checks and the sudo flow.~~
5. ~~`--list-permissions`, parallel `softwareupdate`, JSON output.~~
6. **Release.** Homebrew tap formula (`brew install aldgeu/tap/zaza`; homebrew-core needs more project history first), tag `v0.1.0`.
7. ~~More categories: Network, Git Global/Local, Brew, NPM, Docker, AWS, Claude Code and Codex install source; SSH key passphrases, secrets in shell startup files, sharing services, privacy permission counts.~~

## TODO (after 0.1.0)

- Check configuration file (enable/disable, thresholds such as the Homebrew update age; no commands).
- MCP servers across clients: unpinned `npx`/`uvx` servers, tokens written into the config, plain-http remotes.
- gh: `expiring_credentials` setting; Node.js itself on a supported LTS.
- Agent guardrails: `--dangerously-skip-permissions` / `--yolo` aliases in shell startup files, VS Code / Copilot auto-approve.
- Prompt-injection surface: invisible or direction-changing Unicode in `CLAUDE.md`, `AGENTS.md`, rules files.
- Codex and Cursor settings (Codex needs a TOML parser: dependency decision).
- AirPlay Receiver access level, so "anyone on the network / everyone" can Fail.
- `net.listening-ports`: optionally run lsof in the sudo call for a complete list when netstat gives no output; check whether a signed release binary avoids the netstat gotcha.
- More secret name suffixes for `shell.exported-secrets` (`_TOKEN`, `_SECRET`, `AWS_SECRET_ACCESS_KEY`).
- git `safe.directory=*`.
- `DIR` is only used by `git.local-credential-store` now; decide whether project checks stay.
- Linux support, then Windows.
