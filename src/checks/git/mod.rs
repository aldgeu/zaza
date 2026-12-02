//! Git checks: shared helpers, plus the Git/GitHub section (`global`: user and system git
//! config; `github`: the GitHub CLI) and Git Local Security (`local`: the repository in DIR).

pub mod github;
pub mod global;
pub mod local;

use crate::engine::check::Problem;
use crate::engine::ctx::{CmdOutput, Ctx, Os, unexpected};

/// Matches `credential.helper` and per-URL `credential.<url>.helper` keys.
pub(crate) const HELPER_KEY_REGEX: &str = r"^credential\..*helper$";

/// The git to run. On macOS `/usr/bin/git` is a stub that opens an install dialog when the
/// Command Line Tools are missing, so it is used only when `xcode-select -p` finds them.
pub(crate) fn git(ctx: &Ctx) -> Result<&'static str, Problem> {
    for candidate in ["/opt/homebrew/bin/git", "/usr/local/bin/git"] {
        if ctx.exists(std::path::Path::new(candidate)) {
            return Ok(candidate);
        }
    }
    let usable = match ctx.os() {
        Os::Macos => ctx
            .run("/usr/bin/xcode-select", &["-p"])
            .is_ok_and(|out| out.code == 0),
        _ => true,
    };
    if usable && ctx.exists(std::path::Path::new("/usr/bin/git")) {
        Ok("/usr/bin/git")
    } else {
        Err(Problem::skip(
            "git not found; install it with `xcode-select --install` or `brew install git`",
        ))
    }
}

/// One `credential.*helper` setting from `git config --show-scope --get-regexp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Helper {
    pub scope: String,
    pub key: String,
    pub value: String,
}

/// Runs `git [-C dir] config --show-scope --get-regexp <helper keys>`. Exit 1 means none set.
pub(crate) fn helpers(ctx: &Ctx, git: &str, dir: &str) -> Result<Vec<Helper>, Problem> {
    get_regexp(ctx, git, dir, HELPER_KEY_REGEX)
}

/// Runs `git -C <dir> config --show-scope --get-regexp <regex>` (keys are matched in lower
/// case, e.g. `core.hookspath`). Exit 1 means none set.
pub(crate) fn get_regexp(
    ctx: &Ctx,
    git: &str,
    dir: &str,
    regex: &str,
) -> Result<Vec<Helper>, Problem> {
    let out = ctx.run(
        git,
        &["-C", dir, "config", "--show-scope", "--get-regexp", regex],
    )?;
    match out.code {
        0 => Ok(parse_helpers(&out)),
        1 => Ok(Vec::new()),
        _ => Err(unexpected(git, &out, "unexpected exit code")),
    }
}

/// Lines look like `global<TAB>credential.helper osxkeychain`.
fn parse_helpers(out: &CmdOutput) -> Vec<Helper> {
    out.stdout
        .lines()
        .filter_map(|line| {
            let (scope, rest) = line.split_once('\t')?;
            let (key, value) = rest.split_once(' ').unwrap_or((rest, ""));
            Some(Helper {
                scope: scope.to_string(),
                key: key.to_string(),
                value: value.trim().to_string(),
            })
        })
        .collect()
}

/// The helpers that remain in effect: an empty value clears the earlier ones for that key.
pub(crate) fn effective(helpers: Vec<Helper>) -> Vec<Helper> {
    let mut result: Vec<Helper> = Vec::new();
    for h in helpers {
        if h.value.is_empty() {
            result.retain(|r| r.key != h.key);
        } else {
            result.push(h);
        }
    }
    result
}

/// `store` saves credentials in plain text (`~/.git-credentials`).
pub(crate) fn is_store(value: &str) -> bool {
    value.split_whitespace().next() == Some("store") || value.contains("credential-store")
}

/// A helper value safe to show: a plain name like `osxkeychain`. Inline commands (`!…`) or
/// values with arguments may contain a token, so they are only described.
pub(crate) fn shown(value: &str) -> &str {
    if is_store(value) {
        "store"
    } else if value.starts_with('!') || value.contains(char::is_whitespace) {
        "a custom command"
    } else {
        value
    }
}

/// A config key safe to show: user name and password removed from a per-URL key
/// (`credential.https://user:token@host.helper` becomes `credential.https://…@host.helper`).
pub(crate) fn shown_key(key: &str) -> String {
    match (key.find("://"), key.rfind('@')) {
        (Some(scheme), Some(at)) if at > scheme => {
            format!(
                "{}://…{}",
                key.get(..scheme).unwrap_or(""),
                key.get(at..).unwrap_or("")
            )
        }
        _ => key.to_string(),
    }
}
