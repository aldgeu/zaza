//! Git Global Security: the system and global (user) git configuration.

use super::{effective, git, helpers, is_store, shown, shown_key};
use crate::checks::support::unix_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;

pub static CHECKS: &[Check] = &[Check {
    id: "git-global.credential-store",
    category: Category::GitGlobalSecurity,
    name: "Git credential storage",
    rationale: "`credential.helper=store` keeps git passwords and tokens in plain text in \
                ~/.git-credentials, where any program you run, including AI agents, can read \
                them. The file stays behind after switching to another helper.",
    fix: "Use the keychain instead: `git config --global credential.helper osxkeychain` (macOS) \
          and remove `store` from the system and global config. Then delete \
          ~/.git-credentials and revoke the tokens it held.",
    gates: &[Status::Fail],
    sudo_commands: &[],
    run: credential_store,
}];

/// Plain-text credential files git's `store` helper writes, relative to the home directory.
const CREDENTIAL_FILES: &[&str] = &[".git-credentials", ".config/git/credentials"];

fn credential_store(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let mut parts = Vec::new();
    for rel in CREDENTIAL_FILES {
        if ctx.exists(&ctx.home().join(rel)) {
            parts.push(Outcome::fail(format!(
                "~/{rel} exists (plain-text credentials)"
            )));
        }
    }
    let git = git(ctx)?;
    // Run from `/`, so the current directory's repository config is not mixed in.
    let found = effective(helpers(ctx, git, "/")?);
    let mut in_use = Vec::new();
    for h in found
        .iter()
        .filter(|h| matches!(h.scope.as_str(), "system" | "global"))
    {
        if is_store(&h.value) {
            parts.push(Outcome::fail(format!(
                "{} config: {}={}",
                h.scope,
                shown_key(&h.key),
                shown(&h.value)
            )));
        } else {
            in_use.push(shown(&h.value));
        }
    }
    if parts.is_empty() {
        parts.push(Outcome::pass(if in_use.is_empty() {
            "no credential helper set".to_string()
        } else {
            format!("credential helper: {}", in_use.join(", "))
        }));
    }
    Ok(worst(parts))
}
