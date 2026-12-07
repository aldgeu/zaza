//! Brew Security (macOS): where Homebrew is installed, how fresh its package list is, who
//! can write to it, which taps it trusts and which `HOMEBREW_*` settings weaken it.
//! zaza never runs `brew` (that would load every tap's Ruby code); it reads the files
//! Homebrew writes and the settings it reads.

use crate::checks::support::{file_name, macos_only};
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
    Check {
        id: "brew.prefix-writable",
        category: Category::BrewSecurity,
        name: "Homebrew folder permissions",
        rationale: "Homebrew's `bin` folder is early on most users' PATH. If every user on the \
                    Mac can write to it, any of them can put a program there that you run \
                    instead of the real one.",
        fix: "Run `chmod o-w` on each folder listed (Homebrew's own install uses 755 or 775).",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: prefix_writable,
    },
    Check {
        id: "brew.third-party-taps",
        category: Category::BrewSecurity,
        name: "Homebrew taps",
        rationale: "A tap is a git repository of package definitions in Ruby. Taps from outside \
                    Homebrew are not reviewed by Homebrew, and their code is loaded by `brew` \
                    commands.",
        fix: "Run `brew tap` to list taps and `brew untap <name>` for any you no longer use.",
        gates: &[],
        sudo_commands: &[],
        run: third_party_taps,
    },
    Check {
        id: "brew.cask-quarantine",
        category: Category::BrewSecurity,
        name: "Homebrew cask quarantine",
        rationale: "`--no-quarantine` in HOMEBREW_CASK_OPTS installs apps without the quarantine \
                    flag, so Gatekeeper never checks them before their first launch. Newer \
                    Homebrew versions no longer support the option.",
        fix: "Remove `--no-quarantine` from HOMEBREW_CASK_OPTS in your shell startup files and \
              any `brew.env` file.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: cask_quarantine,
    },
    Check {
        id: "brew.analytics",
        category: Category::BrewSecurity,
        name: "Homebrew analytics",
        rationale: "Homebrew sends anonymous usage analytics (packages installed, OS version) \
                    unless turned off.",
        fix: "Run `brew analytics off`, or set HOMEBREW_NO_ANALYTICS=1.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: analytics,
    },
    Check {
        id: "brew.insecure-env",
        category: Category::BrewSecurity,
        name: "Homebrew download checks",
        rationale: "HOMEBREW_NO_VERIFY_ATTESTATIONS turns off the check that a bottle was built \
                    by Homebrew's own CI, which is what catches a tampered download.",
        fix: "Remove HOMEBREW_NO_VERIFY_ATTESTATIONS from your shell startup files and any \
              `brew.env` file.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: insecure_env,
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

fn installed(ctx: &Ctx) -> Result<(&'static str, &'static str), Problem> {
    macos_only(ctx)?;
    prefix(ctx).ok_or_else(|| Problem::skip("Homebrew is not installed"))
}

fn prefix_writable(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (prefix, repository) = installed(ctx)?;
    let mut folders = vec![
        PathBuf::from(prefix),
        Path::new(prefix).join("bin"),
        Path::new(prefix).join("sbin"),
    ];
    if repository != prefix {
        folders.push(PathBuf::from(repository));
    }
    folders.push(Path::new(repository).join("Library/Taps"));
    let mut writable = Vec::new();
    for folder in &folders {
        if let Some(mode) = ctx.mode(folder)?
            && mode & 0o002 != 0
        {
            writable.push(format!("{} ({mode:o})", folder.display()));
        }
    }
    Ok(if writable.is_empty() {
        Outcome::pass("no Homebrew folder is writable by every user")
    } else {
        Outcome::fail(format!("writable by every user: {}", writable.join(", ")))
    })
}

fn third_party_taps(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (_, repository) = installed(ctx)?;
    let mut count = 0;
    // Taps live in `Library/Taps/<owner>/homebrew-<name>`; `homebrew` is Homebrew's own.
    for owner in ctx.list_dirs(&Path::new(repository).join("Library/Taps"))? {
        if file_name(&owner).eq_ignore_ascii_case("homebrew") {
            continue;
        }
        count += ctx.list_dirs(&owner)?.len();
    }
    // Tap names can be personal account names, so only the count is shown.
    Ok(match count {
        0 => Outcome::pass("only Homebrew's own taps"),
        1 => Outcome::info("1 third-party tap (`brew tap` lists it)"),
        n => Outcome::info(format!("{n} third-party taps (`brew tap` lists them)")),
    })
}

fn cask_quarantine(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (prefix, _) = installed(ctx)?;
    let sources: Vec<String> = settings(ctx, prefix, "HOMEBREW_CASK_OPTS")?
        .into_iter()
        .filter(|s| s.value.split_whitespace().any(|o| o == "--no-quarantine"))
        .map(|s| s.source)
        .collect();
    Ok(if sources.is_empty() {
        Outcome::pass("casks are installed with quarantine")
    } else {
        Outcome::fail(format!(
            "HOMEBREW_CASK_OPTS has --no-quarantine ({})",
            sources.join(", ")
        ))
    })
}

fn analytics(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (prefix, repository) = installed(ctx)?;
    if let Some(s) = enabled(ctx, prefix, "HOMEBREW_NO_ANALYTICS")?.first() {
        return Ok(Outcome::pass(format!(
            "analytics off (HOMEBREW_NO_ANALYTICS in {})",
            s.source
        )));
    }
    // `brew analytics off` stores `homebrew.analyticsdisabled` in the repository's git config.
    let config = ctx
        .read_file(&Path::new(repository).join(".git/config"))?
        .unwrap_or_default();
    Ok(if analytics_disabled(&config) {
        Outcome::pass("analytics off (`brew analytics off`)")
    } else {
        Outcome::warn("analytics are on")
    })
}

fn insecure_env(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (prefix, _) = installed(ctx)?;
    let sources: Vec<String> = enabled(ctx, prefix, "HOMEBREW_NO_VERIFY_ATTESTATIONS")?
        .into_iter()
        .map(|s| s.source)
        .collect();
    Ok(if sources.is_empty() {
        Outcome::pass("no setting turns off download checks")
    } else {
        Outcome::warn(format!(
            "HOMEBREW_NO_VERIFY_ATTESTATIONS is set ({})",
            sources.join(", ")
        ))
    })
}

/// A `HOMEBREW_*` value and where it is set.
struct Setting {
    source: String,
    value: String,
}

/// Every place `key` is set: the environment zaza runs in, then Homebrew's `brew.env` files
/// (system-wide, prefix, user). Which one wins does not matter here: any of them is reported.
fn settings(ctx: &Ctx, prefix: &str, key: &str) -> Result<Vec<Setting>, Problem> {
    let mut found = Vec::new();
    if let Some(value) = ctx.env(key) {
        found.push(Setting {
            source: "environment".to_string(),
            value,
        });
    }
    let user = match ctx.env("XDG_CONFIG_HOME").filter(|d| d.starts_with('/')) {
        Some(dir) => Path::new(&dir).join("homebrew/brew.env"),
        None => ctx.home().join(".homebrew/brew.env"),
    };
    let files = [
        PathBuf::from("/etc/homebrew/brew.env"),
        Path::new(prefix).join("etc/homebrew/brew.env"),
        user,
    ];
    for file in &files {
        let Some(text) = ctx.read_file(file)? else {
            continue;
        };
        for value in env_file_values(&text, key) {
            found.push(Setting {
                source: ctx.tilde(file),
                value,
            });
        }
    }
    Ok(found)
}

/// The places a boolean `key` is on. Like Homebrew, an empty value or `0`, `false`, `no`,
/// `off`, `nil` counts as off.
fn enabled(ctx: &Ctx, prefix: &str, key: &str) -> Result<Vec<Setting>, Problem> {
    Ok(settings(ctx, prefix, key)?
        .into_iter()
        .filter(|s| {
            let v = s.value.trim().to_ascii_lowercase();
            !matches!(v.as_str(), "" | "0" | "false" | "no" | "off" | "nil")
        })
        .collect())
}

/// Values of `key` in a `brew.env` file (`KEY=value` lines, `#` comments, optional
/// `export` and quotes).
fn env_file_values(text: &str, key: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (k, v) = line.split_once('=')?;
            if k.trim() != key {
                return None;
            }
            let v = v.trim();
            let unquoted = [('"', '"'), ('\'', '\'')]
                .iter()
                .find_map(|(open, close)| v.strip_prefix(*open)?.strip_suffix(*close))
                .unwrap_or(v);
            Some(unquoted.to_string())
        })
        .collect()
}

/// Whether a git config file sets `homebrew.analyticsdisabled` to true. Section and key
/// names are case-insensitive in git.
fn analytics_disabled(config: &str) -> bool {
    let mut in_homebrew = false;
    let mut disabled = false;
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_homebrew = line.eq_ignore_ascii_case("[homebrew]");
        } else if in_homebrew
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("analyticsdisabled")
        {
            disabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "true" | "yes" | "on" | "1"
            );
        }
    }
    disabled
}
