# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`zaza` checks a developer's machine for insecure settings in the Age of AI (e.g. risky configuration around AI coding assistants). The project is intentionally built "vibe-coding" style with AI assistants doing most of the implementation. MIT licensed.

## Architecture

Rust CLI, distributed through Homebrew. `Cargo.lock` is deliberately tracked. Subcommands: `scan`, `list-checks`, `explain <id>`.

- `main.rs` parses the CLI (`cli.rs`) and dispatches. Exit codes: 0 clean, 1 findings at or above `--fail-on`, 2 usage/runtime error.
- Each check implements the `Check` trait (`check.rs`: stable `id` like `claude-code.settings`, `title`, `explain`, `run`) and is registered in `checks::all()` (`checks/mod.rs`). A failing check is reported on stderr and does not abort the scan.
- Checks read the machine **only** through `Ctx` (`context.rs`: `home_path`, `read_optional`, `read_json`), never `std::fs` or env vars directly. That is what lets tests point `--home` at a fixture directory.
- Checks return `Finding`s (`finding.rs`) with a `Severity`; `report/` renders them as text or JSON. `Finding.evidence` must never contain a secret value; describe it instead (e.g. "token present").
- Adding a check: new module under `checks/`, register it in `checks::all()`, add `tests/fixtures/<case>/` home directories, and cover it in `tests/`.

## Commands

- Build: `cargo build --locked`
- Test: `cargo test --locked` (Rust's built-in test runner; no third-party test framework)
- Single test: `cargo test --locked --test cli <test_name>`
- Lint: `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --check` (CI enforces both)
- Run against a fixture: `cargo run -- scan --home tests/fixtures/risky`
- Inside the Claude Code sandbox, `~/.cargo` is not writable: prefix cargo commands with `CARGO_HOME="$TMPDIR/cargo-home"`.

## Guides

- CLI (clap) conventions: [.claude/skills/rust-clap/SKILL.md](.claude/skills/rust-clap/SKILL.md). Claude Code loads it as the `rust-clap` skill; other assistants should read it before changing the CLI.

## Working agreements

- When asked for a plan, deliver the plan and stop. Do not start building until the maintainer approves it.

## Code layout

- Readable by a human, designed for an AI to work with: small files with one clear responsibility, names that say what they are, and a predictable place for everything.
- The directory structure mirrors the code hierarchy, even where that is less idiomatic Rust. A leaf module is a single `foo.rs`; once a concept has (or is expected to grow) submodules it becomes `foo/mod.rs`, never `foo.rs` + `foo/`. Nest directories as deeply as the concept hierarchy goes.
- All tests live in the single top-level `tests/` folder (no `#[cfg(test)]` modules in `src/`). Fixtures live under `tests/fixtures/`.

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

## TODO

- Verify commit signatures in CI against a committed `allowed_signers` file (`git verify-commit` with `gpg.ssh.allowedSignersFile`). GitHub's "Verified" badge only proves some registered key signed; this would prove it was a maintainer key. Put the file under CODEOWNERS and add the job to the `protect-main` required status checks.
