//! Git/GitHub Security, git part: the system and global (user) git configuration.

use super::{effective, get_regexp, git, helpers, is_store, shown, shown_key};
use crate::checks::support::unix_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;

pub static CHECKS: &[Check] = &[
    Check {
        id: "git.credential-store",
        category: Category::GitSecurity,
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
    },
    Check {
        id: "git.hooks-path",
        category: Category::GitSecurity,
        name: "Global git hooks",
        rationale: "A global `core.hooksPath` makes every repository run the hooks in that one \
                    folder on commit, checkout and push. Whoever can write that folder (other \
                    users, or any program you run if it does not exist yet) gets code execution \
                    in every repository you touch.",
        fix: "Remove it with `git config --global --unset core.hooksPath` if you don't use it; \
              otherwise keep the folder private (`chmod 700`) and review its scripts.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: hooks_path,
    },
];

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

fn hooks_path(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let git = git(ctx)?;
    let Some(setting) = get_regexp(ctx, git, "/", r"^core\.hookspath$")?
        .into_iter()
        .rev()
        .find(|s| matches!(s.scope.as_str(), "system" | "global"))
    else {
        return Ok(Outcome::pass("no global hooks path"));
    };
    let raw = setting.value.as_str();
    let path = match raw.strip_prefix("~/") {
        Some(rest) => ctx.home().join(rest),
        None => std::path::PathBuf::from(raw),
    };
    if !path.is_absolute() {
        return Ok(Outcome::warn(format!(
            "{} core.hooksPath is relative ({raw}): each repository's own folder of that name runs",
            setting.scope
        )));
    }
    let shown = ctx.tilde(&path);
    Ok(match ctx.mode(&path)? {
        None => Outcome::warn(format!(
            "{} core.hooksPath {shown} does not exist; whatever creates it runs in every repository",
            setting.scope
        )),
        Some(mode) if mode & 0o022 != 0 => Outcome::fail(format!(
            "{} core.hooksPath {shown} is writable by others ({mode:o})",
            setting.scope
        )),
        Some(_) => Outcome::info(format!(
            "every repository runs the hooks in {shown} ({} config)",
            setting.scope
        )),
    })
}
