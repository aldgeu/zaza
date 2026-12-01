# zaza 0.1.0 plan

Status: **approved; milestones 1–5 implemented** on branch `chore/implement-initial-macos-checks`. Milestone 6 (release) is open.

## Goal

A single read-only command, `zaza`, that a developer runs on their MacBook to see, check by check, whether the machine is set up securely for working with AI coding tools. Linux and Windows are detected but not checked yet.

Principles:
- **Read-only.** zaza never installs, changes or deletes anything. It prints what to do instead. The only file it writes is the JSON report, when asked.
- **Built-in checks only.** Checks are compiled into the binary. Configuration (later) may turn checks on/off and tune thresholds, never define commands to run.
- **No secrets in output.** Details name the setting, never file contents, credential values or user names.
- **Offline**, except Apple's own `softwareupdate --list`.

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

### OS Security (`checks/os_security/macos.rs`)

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

### Shell Security (`checks/shell_security.rs`)

| Id | Source | Result |
|---|---|---|
| `shell.login-shell` | `dscl . -read /Users/$USER UserShell`, fallback `$SHELL` | Info |
| `shell.homebrew` | `/opt/homebrew/bin/brew`, `/usr/local/bin/brew` exist (not executed) | Info |
| `shell.sudo-session` | `sudo -n /usr/bin/true` (never prompts) | Works without password (cached session or NOPASSWD) Warn |
| `shell.sudo-timeout` | `sudo -V` as root (**needs sudo**) | 0 Pass, > 0 Warn, never expires Fail |
| `shell.ssh-permissions` | file modes only, keys are never opened | `~/.ssh` not 700, private keys (`id_*`, `*.pem`, `*.key`) not 600, or other files writable by others Fail |

### AI Tools (`checks/ai_tools.rs`)

| Id | Source | Result |
|---|---|---|
| `ai.claude-code-user` | `~/.claude/settings.json` | bypassPermissions or broad allow rules (`Bash(*)`, `Bash(curl:*)`, ...) Fail; suppressed bypass warning, `enableAllProjectMcpServers`, sandbox off Warn |
| `ai.claude-code-project` | `DIR/.claude/settings.json` and `settings.local.json` | same rules |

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
    progress.rs          "running checks..." line while the scan runs
    report.rs            text and JSON output
  checks/
    mod.rs               registry
    os_security/{mod.rs, macos.rs}
    shell_security.rs
    ai_tools.rs
tests/
  common/mod.rs  cli.rs  banner.rs  engine.rs  report.rs  permissions.rs
  os_security.rs  shell_security.rs  ai_tools.rs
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

## TODO (after 0.1.0)

- Check configuration file (enable/disable, thresholds; no commands).
- New categories: shell setup (secrets in startup files), Docker (`~/.docker/config.json` credentials), git global config (`credential.helper=store`, `safe.directory=*`, writable `core.hooksPath`), npm global config (`~/.npmrc` tokens). Prefer reading config files over running third-party tools; add a redaction helper before checks that read credential files.
- More AI tool checks: Codex approval/sandbox, Cursor auto-run, MCP configs with inline tokens or unpinned `npx` servers.
- Linux support, then Windows.
