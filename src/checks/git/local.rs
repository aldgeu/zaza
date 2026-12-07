//! Git/GitHub Security, repository part: the configuration of the repository in DIR.

use super::{effective, git, helpers, is_store, shown, shown_key};
use crate::checks::support::unix_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;

pub static CHECKS: &[Check] = &[Check {
    id: "git.local-credential-store",
    category: Category::GitSecurity,
    name: "Git credential storage",
    rationale: "A repository's own config can set `credential.helper=store`, which overrides a \
                safe global setting and keeps that repository's credentials in plain text.",
    fix: "Run `git config --local --unset-all credential.helper` in the repository (and any \
          `credential.<url>.helper` it lists), then revoke the stored tokens.",
    gates: &[Status::Fail],
    sudo_commands: &[],
    run: credential_store,
}];

fn credential_store(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let git = git(ctx)?;
    let dir = ctx.dir().to_string_lossy().into_owned();
    let repo = ctx.run(git, &["-C", &dir, "rev-parse", "--git-dir"])?;
    if repo.code != 0 {
        let text = repo.text();
        return Err(Problem::skip(if text.contains("dubious ownership") {
            "the repository belongs to another user; git refuses to read its config"
        } else {
            "not a git repository"
        }));
    }
    let stores: Vec<String> = effective(helpers(ctx, git, &dir)?)
        .into_iter()
        .filter(|h| matches!(h.scope.as_str(), "local" | "worktree") && is_store(&h.value))
        .map(|h| format!("{}={}", shown_key(&h.key), shown(&h.value)))
        .collect();
    Ok(if stores.is_empty() {
        Outcome::pass("no plain-text credential helper in the repository config")
    } else {
        Outcome::fail(format!("repository config: {}", stores.join(", ")))
    })
}
