//! Brew Security (macOS): where Homebrew is installed and how fresh its package list is.
//! zaza never runs `brew`; it reads timestamps of files Homebrew writes.

use crate::checks::support::macos_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub static CHECKS: &[Check] = &[
    Check {
        id: "brew.install",
        category: Category::BrewSecurity,
        name: "Homebrew",
        rationale: "Whether Homebrew is installed, and where.",
        fix: "Nothing to fix.",
        gates: &[],
        sudo_commands: &[],
        run: install,
    },
    Check {
        id: "brew.last-update",
        category: Category::BrewSecurity,
        name: "Homebrew last update",
        rationale: "`brew update` fetches the list of new package versions, including security \
                    fixes; until it runs, `brew upgrade` and `brew outdated` don't know about them.",
        fix: "Run `brew update && brew upgrade`. Homebrew updates itself before `brew install` \
              unless HOMEBREW_NO_AUTO_UPDATE is set.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: last_update,
    },
];

/// Older than this, the package list is stale.
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Homebrew prefixes (Apple silicon, Intel) and where each keeps its own git repository.
const PREFIXES: &[(&str, &str)] = &[
    ("/opt/homebrew", "/opt/homebrew"),
    ("/usr/local", "/usr/local/Homebrew"),
];

fn prefix(ctx: &Ctx) -> Option<(&'static str, &'static str)> {
    PREFIXES
        .iter()
        .copied()
        .find(|(prefix, _)| ctx.exists(&Path::new(prefix).join("bin/brew")))
}

fn install(ctx: &Ctx) -> Result<Outcome, Problem> {
    macos_only(ctx)?;
    Ok(match prefix(ctx) {
        Some((prefix, _)) => Outcome::info(format!("installed in {prefix}")),
        None => Outcome::info("not installed"),
    })
}

fn last_update(ctx: &Ctx) -> Result<Outcome, Problem> {
    macos_only(ctx)?;
    let Some((_, repository)) = prefix(ctx) else {
        return Err(Problem::skip("Homebrew is not installed"));
    };
    let cache = ctx
        .env("HOMEBREW_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx.home().join("Library/Caches/Homebrew"));
    // `brew update` fetches Homebrew's own repository and the package name lists.
    let candidates = [
        Path::new(repository).join(".git/FETCH_HEAD"),
        cache.join("api/formula_names.txt"),
        cache.join("api/cask_names.txt"),
    ];
    let mut newest = None;
    for path in &candidates {
        if let Some(t) = ctx.modified(path)? {
            newest = newest.max(Some(t));
        }
    }
    let Some(newest) = newest else {
        return Ok(Outcome::warn("no record of `brew update` ever running"));
    };
    let age = ctx.now().duration_since(newest).unwrap_or_default();
    let days = age.as_secs() / (24 * 60 * 60);
    let when = match days {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{n} days ago"),
    };
    Ok(if age > MAX_AGE {
        Outcome::warn(format!("package list last updated {when}"))
    } else {
        Outcome::pass(format!("package list updated {when}"))
    })
}
