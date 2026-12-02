//! GitHub CLI (`gh`): where its token is stored, whether it expires, and telemetry.
//! Runs `gh auth status --json hosts` and `gh config list`; tokens are never requested
//! (no `--show-token`) and account names are not reported.

use crate::checks::support::unix_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::{Ctx, unexpected};
use serde_json::Value;
use std::path::PathBuf;

pub static CHECKS: &[Check] = &[
    Check {
        id: "git.gh-token",
        category: Category::GitSecurity,
        name: "GitHub CLI token",
        rationale: "gh keeps its token in the system keychain unless that fails or is bypassed; \
                    then it lands in plain text in ~/.config/gh/hosts.yml, where any program you \
                    run, including AI agents, can read it. Expiring tokens (refreshed by gh) limit \
                    how long a stolen token works. The `workflow` scope lets the token change \
                    GitHub Actions workflows, so anything that gets hold of it can run code in \
                    your CI with its secrets.",
        fix: "Remove the workflow scope with `gh auth refresh --remove-scopes workflow` (add it \
              back only for the moment you edit workflows). Plain-text token: `gh auth logout`, \
              then `gh auth login` without `--insecure-storage`, so it goes into the keychain. \
              Expiring tokens: `gh config set expiring_credentials enabled`, then log in again.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: token,
    },
    Check {
        id: "git.gh-telemetry",
        category: Category::GitSecurity,
        name: "GitHub CLI telemetry",
        rationale: "gh sends usage telemetry to GitHub by default, including which commands you \
                    run.",
        fix: "Run `gh config set telemetry disabled` (or set GH_TELEMETRY=false).",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: telemetry,
    },
];

fn gh(ctx: &Ctx) -> Result<String, Problem> {
    unix_only(ctx)?;
    let extra = ["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from);
    ctx.find_program("gh", &extra)
        .into_iter()
        .next()
        .map(|p| p.to_string_lossy().into_owned())
        .ok_or_else(|| Problem::skip("gh is not installed"))
}

fn token(ctx: &Ctx) -> Result<Outcome, Problem> {
    let gh = gh(ctx)?;
    let out = ctx.run(&gh, &["auth", "status", "--json", "hosts"])?;
    let json: Value = serde_json::from_str(&out.stdout)
        .map_err(|_| unexpected(&gh, &out, "unexpected output"))?;
    let Some(hosts) = json.get("hosts").and_then(Value::as_object) else {
        return Err(unexpected(&gh, &out, "no hosts in output"));
    };
    let mut parts = Vec::new();
    for (host, accounts) in hosts {
        for account in accounts.as_array().into_iter().flatten() {
            let field = |key: &str| account.get(key);
            let label = if field("active").and_then(Value::as_bool) == Some(true) {
                format!("{host} (active account)")
            } else {
                format!("{host} (other account)")
            };
            let source = field("tokenSource").and_then(Value::as_str).unwrap_or("");
            parts.push(match source {
                "keyring" => Outcome::pass(format!("{label}: token in the keychain")),
                "oauth_token" => Outcome::fail(format!(
                    "{label}: token stored in plain text (~/.config/gh/hosts.yml)"
                )),
                "" => Outcome::fail(format!("{label}: token storage unknown")),
                other => Outcome::fail(format!("{label}: token from {other}, not the keychain")),
            });
            if scopes(field("scopes")).iter().any(|s| s == "workflow") {
                parts.push(Outcome::fail(format!(
                    "{label}: token has the workflow scope (can change GitHub Actions workflows)"
                )));
            }
            if field("refreshable").and_then(Value::as_bool) != Some(true) {
                parts.push(Outcome::warn(format!("{label}: token does not expire")));
            }
        }
    }
    if parts.is_empty() {
        return Ok(Outcome::info("gh is not logged in"));
    }
    Ok(worst(parts))
}

fn telemetry(ctx: &Ctx) -> Result<Outcome, Problem> {
    let gh = gh(ctx)?;
    // The environment zaza runs in overrides the config file.
    let env_off = ctx
        .env("GH_TELEMETRY")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "disabled"))
        || ctx
            .env("DO_NOT_TRACK")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1"));
    if env_off {
        return Ok(Outcome::pass("telemetry is off (environment)"));
    }
    let out = ctx.run_ok(&gh, &["config", "list"])?;
    let value = out
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("telemetry="))
        // Older gh has no telemetry setting and sends none.
        .unwrap_or("disabled");
    Ok(match value {
        "disabled" => Outcome::pass("telemetry is disabled"),
        "log" => Outcome::pass("telemetry is only logged locally"),
        other => Outcome::warn(format!(
            "telemetry is {}",
            if other.is_empty() { "enabled" } else { other }
        )),
    })
}

/// Token scopes, given as `"gist, read:org, repo"` (gh 2.106) or as a list.
fn scopes(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => text
            .split(',')
            .map(|s| s.trim().trim_matches('\'').to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(|s| s.trim().to_string()))
            .collect(),
        _ => Vec::new(),
    }
}
