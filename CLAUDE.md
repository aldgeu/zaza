# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`zaza` checks a developer's machine for insecure settings in the Age of AI (e.g. risky configuration around AI coding assistants). The project is intentionally built "vibe-coding" style with AI assistants doing most of the implementation. MIT licensed.

## Architecture

Rust CLI for macOS first, distributed through Homebrew. `Cargo.lock` is deliberately tracked. The agreed plan and check catalogue: [docs/PLAN.md](docs/PLAN.md).

Usage: `zaza [DIR]` runs every check (OS, shell and user checks always; project checks in `DIR`, default `.`). Action flags: `--install`/`--init`, `--list-permissions`, `--list-checks`, `--explain <ID>`. Options: `--json <FILE>`, `--fail-on fail|warn`, `--color`, `--no-sudo`, `-v`. Exit codes: 0 nothing at or above `--fail-on`, 1 results at or above it, 2 usage/runtime error.

- `main.rs` parses (`cli.rs`, clap) and calls `lib.rs::run`, which dispatches actions and runs the scan (`lib.rs::scan`): first the one sudo prompt (`engine/sudo.rs`), then `sudo -k`, then every check in parallel behind a "running checks..." line on stderr (`output/progress.rs`); nothing is printed until all checks are done or timed out.
- Sudo: all checks' `sudo_commands` run in **one** `sudo /bin/sh -c <script>` call, each wrapped in random begin/end markers, and `Ctx::run_sudo` returns the recorded output. No `sudo -v` + `sudo -n`: with `timestamp_timeout=0` (what zaza recommends) sudo keeps no session. This script is the only shell zaza uses; it is built from constant, single-quoted command lines. zaza cannot catch Ctrl-C (`unsafe` is forbidden, no `libc`), so Ctrl-C at the prompt quits; `--no-sudo` skips. Checks in `sudo::BEFORE_PROMPT` (`shell.sudo-session`) run before the prompt, which would otherwise create the session they look for.
- A check is a plain `Check` struct (`engine/check.rs`: `id`, `category`, `name`, `rationale`, `fix`, `gates`, `sudo_commands` (commands it runs as root; empty for none), `run`) listed in its category file under `checks/`. `run` executes commands, parses their output and returns an `Outcome` (Fail / Warn / Pass / Info) or a `Problem`: `Skip` (tool missing, no permission, needs sudo) or `Error` (unexpected output; shown as `?` and logged as `WARN` on stderr; counts like Warn for `--fail-on`).
- Checks touch the machine **only** through `Ctx` (`engine/ctx.rs`): `run` (absolute path, no shell, `LANG=C`, timeout), `run_sudo`, `defaults_read`, `read_file`, `mode`, `list_files`, `list_dirs`, `env`. Never `std::process` or `std::fs` in a check. `Ctx::fake()` replaces the machine in tests, so macOS checks are tested on Linux CI.
- Unknown output is an Error, never a Pass: match exact known phrases, prefer JSON or `defaults read` over scraping text.
- `engine/tools.rs` lists every external tool with how to get it (skip hints and `--install`; zaza installs nothing). `output/report.rs` renders text (anstyle colours) and the JSON file (mode 600). `permissions.rs` reads the TCC databases read-only.
- Outcome details and evidence never contain secret values or user names; name the setting instead.
- OS Security is a folder with one file per OS family (`checks/os_security/macos.rs`); the OS is chosen at runtime. The latest known versions (`ZAZA_LATEST_*_MAJOR`, `ZAZA_DOCKER_DESKTOP_LATEST`/`_MIN`) live in `.cargo/config.toml`: bump them each release (the file says where to look).
- Adding a check: add a `Check` to its category's `CHECKS` (new category: new file plus a line in `checks/mod.rs`), add any new tool to `engine/tools.rs`, and test it in `tests/<category>.rs` with `Ctx::fake()` and recorded output in `tests/fixtures/<category>/`. Recorded output from a real Mac must be scrubbed of identifiers (UUIDs, serials, model, user names) before committing.

## Commands

- Build: `cargo build --locked`
- Test: `cargo test --locked` (Rust's built-in test runner; no third-party test framework)
- Single test: `cargo test --locked --test <file> <test_name>` (e.g. `--test os_security firewall_states`)
- Lint: `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --check` (CI enforces both)
- All of the above: `make check`. Run locally: `cargo scan [DIR]` (alias) or `make run ARGS="~/Projects -v"`; install to `~/.cargo/bin`: `make install`.
- Running zaza for real inside the Claude Code sandbox mostly yields errors/skips: the sandbox blocks system queries (`fdesetup`, `dscl`, `csrutil`, ...). Never run it with sudo from an assistant session.
- Inside the Claude Code sandbox, `~/.cargo` is not writable: prefix cargo commands with `CARGO_HOME="$TMPDIR/cargo-home"`.

## Guides

- CLI (clap) conventions: [.claude/skills/rust-clap/SKILL.md](.claude/skills/rust-clap/SKILL.md). Claude Code loads it as the `rust-clap` skill; other assistants should read it before changing the CLI.

## Working agreements

- When asked for a plan, deliver the plan and stop. Do not start building until the maintainer approves it.
- Assistants never commit or push (no `git commit`, `git push`, amend, rebase or force-push, and no PR updates that add commits). They may stage changes with `git add` and report what is staged; the maintainer decides what gets committed and when.

## Code layout

- Readable by a human, designed for an AI to work with: small files with one clear responsibility, names that say what they are, and a predictable place for everything.
- Few files at the top of `src/`: `main.rs`, `lib.rs`, `cli.rs` and stand-alone features (`permissions.rs`). Everything else is grouped by role: `engine/` (running checks against the machine: `check`, `ctx`, `sudo`, `tools`), `output/` (what the user sees: `banner`, `palette`, `progress`, `report`; category headings get evenly spaced shades of the `palette` gradient, so adding a category needs no colour change), `checks/` (one file per check category). A new helper goes into the group it serves; no `common/` or `shared/` catch-all. A folder is `<name>/mod.rs` plus files, never `foo.rs` + `foo/`. A category becomes a folder (`checks/<category>/mod.rs` plus files) only when it needs more than one file (about 600 lines, or per-OS files like OS Security).
- All tests live in the single top-level `tests/` folder, one file per area (`tests/<category>.rs`, `cli.rs`, `engine.rs`, `report.rs`), sharing `tests/common/mod.rs`; no `#[cfg(test)]` modules in `src/`. Fixtures live under `tests/fixtures/<category>/`. `tests/cli.rs` never runs a real scan.

## Dependencies

No new dependency (crate, feature, GitHub Action, container image) without the maintainer's approval; pin everything exactly. Full policy: @.claude/memory/dependencies.md

## Knowledge lives in the repo

All project knowledge (decisions, conventions, architecture, gotchas) goes into this file or into docs inside the repo, never only into personal/user-level assistant memory. This keeps it available to every collaborator and every AI assistant. [AGENTS.md](AGENTS.md) points non-Claude assistants here, so keep this file the single source of truth. A long, self-contained topic may move to `.claude/memory/<topic>.md` and be imported here with an `@.claude/memory/<topic>.md` line plus a one-line summary of the rule, so it still loads every session.

## Public repository rules

This repo is public. Everything committed, including commit messages, PR text, and this file, must be safe to publish:

- No personal information: no human names, email addresses, usernames of individuals, machine paths like `/Users/<name>/`, hostnames, or internal URLs. Refer to roles ("the maintainer") instead.
- No secrets: no API keys, tokens, passwords, private keys, or real credentials, not even in tests or examples. Use obvious placeholders (`EXAMPLE_TOKEN`).
- No dangerous detail: zaza detects insecure settings. Describe *what* is checked and how to fix it, but do not publish step-by-step exploitation instructions or working attack payloads.
- `.env`, `.envrc`, and `.env.*` files are blocked for assistants by `.claude/settings.json` and ignored by git. Don't work around this.

## Repository security

Secret scanning, workflow hardening, blob checks, rulesets and CODEOWNERS: @.claude/memory/repository-security.md
