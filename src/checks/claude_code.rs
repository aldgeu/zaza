//! Anthropic Claude Code Security: how Claude Code is installed, and its settings per user
//! and per project.

use crate::checks::support::install_source;
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;
use serde_json::Value;
use std::path::PathBuf;

pub static CHECKS: &[Check] = &[
    Check {
        id: "claude-code.install",
        category: Category::ClaudeCodeSecurity,
        name: "Claude Code install",
        rationale: "Installed with Homebrew, Claude Code is updated with `brew upgrade` together \
                    with your other tools, from a release whose checksum Homebrew verifies. Other \
                    installs (npm, install scripts) are a second update path to keep track of.",
        fix: "Install it with `brew install --cask claude-code`, then remove the other install \
              (npm: `npm uninstall -g @anthropic-ai/claude-code`; native installer: delete \
              ~/.local/bin/claude and ~/.local/share/claude).",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: install,
    },
    Check {
        id: "claude-code.user-settings",
        category: Category::ClaudeCodeSecurity,
        name: "Claude Code user settings",
        rationale: "Settings in ~/.claude/settings.json apply to every project: bypass mode or \
                    broad allow rules let the agent run any command without asking.",
        fix: "Remove `defaultMode: bypassPermissions`, `skipDangerousModePermissionPrompt` and \
              `enableAllProjectMcpServers`; replace broad allow rules like `Bash(*)` with narrow ones.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: claude_code_user,
    },
    Check {
        id: "claude-code.project-settings",
        category: Category::ClaudeCodeSecurity,
        name: "Claude Code project settings",
        rationale: "A repository's .claude/settings.json applies to everyone who opens it; a cloned \
                    repo can use it to widen what the agent may do.",
        fix: "Review the project's .claude/settings.json and .claude/settings.local.json and \
              remove the reported settings.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: claude_code_project,
    },
];

/// Allow rules that hand the agent an unrestricted shell or network access.
const BROAD_ALLOW_RULES: &[&str] = &[
    "Bash",
    "Bash(*)",
    "Bash(*:*)",
    "Bash(sh:*)",
    "Bash(bash:*)",
    "Bash(zsh:*)",
    "Bash(curl:*)",
    "Bash(wget:*)",
    "Bash(python:*)",
    "Bash(python3:*)",
    "Bash(node:*)",
    "Bash(sudo:*)",
];

fn install(ctx: &Ctx) -> Result<Outcome, Problem> {
    install_source(
        ctx,
        "claude",
        &[".local/bin", ".claude/local", ".npm-global/bin"],
    )
}

fn claude_code_user(ctx: &Ctx) -> Result<Outcome, Problem> {
    let path = ctx.home().join(".claude/settings.json");
    claude_code(ctx, &[(path, "~/.claude/settings.json")])
}

fn claude_code_project(ctx: &Ctx) -> Result<Outcome, Problem> {
    let dir = ctx.dir().join(".claude");
    claude_code(
        ctx,
        &[
            (dir.join("settings.json"), ".claude/settings.json"),
            (
                dir.join("settings.local.json"),
                ".claude/settings.local.json",
            ),
        ],
    )
}

fn claude_code(ctx: &Ctx, files: &[(PathBuf, &str)]) -> Result<Outcome, Problem> {
    let mut parts = Vec::new();
    let mut found = Vec::new();
    for (path, label) in files {
        let Some(text) = ctx.read_file(path)? else {
            continue;
        };
        found.push(*label);
        let settings: Value = serde_json::from_str(&text)
            .map_err(|e| Problem::error(format!("cannot parse {label}: {e}")))?;
        parts.extend(evaluate(&settings, label));
    }
    if found.is_empty() {
        return Ok(Outcome::info("no settings file"));
    }
    if parts.is_empty() {
        parts.push(Outcome::pass(format!("{} look safe", found.join(", "))));
    }
    Ok(worst(parts))
}

/// Evidence names settings and rule strings only, never other values.
fn evaluate(s: &Value, label: &str) -> Vec<Outcome> {
    let mut out = Vec::new();
    let perms = &s["permissions"];
    if perms["defaultMode"].as_str() == Some("bypassPermissions") {
        out.push(Outcome::fail(format!(
            "{label}: runs every tool without asking (bypassPermissions)"
        )));
    }
    if s["skipDangerousModePermissionPrompt"].as_bool() == Some(true) {
        out.push(Outcome::warn(format!(
            "{label}: bypass-mode warning is suppressed"
        )));
    }
    if s["enableAllProjectMcpServers"].as_bool() == Some(true) {
        out.push(Outcome::warn(format!(
            "{label}: MCP servers from any repo start without approval"
        )));
    }
    if s.pointer("/sandbox/enabled")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        out.push(Outcome::warn(format!("{label}: sandbox is turned off")));
    }
    for rule in perms["allow"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|r| BROAD_ALLOW_RULES.contains(r))
    {
        out.push(Outcome::fail(format!(
            "{label}: allow rule \"{rule}\" grants an unrestricted shell or network access"
        )));
    }
    out
}
