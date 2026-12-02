//! Node/JS Security: the JavaScript package managers npm, pnpm, Yarn and Bun. Per tool:
//! whether it is on the latest major version, and whether its global (user and system)
//! configuration keeps new and unvetted packages out. Project config is not read.

pub mod bun;
pub mod npm;
pub mod pnpm;
pub mod yarn;

use crate::checks::support::unix_only;
use crate::engine::check::{Check, Outcome, Problem};
use crate::engine::ctx::Ctx;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A new package version must be at least this old before it may be installed. Most
/// malicious releases are found and pulled within hours to a few days.
pub const MIN_RELEASE_AGE: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// Every Node/JS check, in report order.
pub fn all() -> Vec<&'static Check> {
    npm::CHECKS
        .iter()
        .chain(pnpm::CHECKS)
        .chain(yarn::CHECKS)
        .chain(bun::CHECKS)
        .collect()
}

/// Parses a `ZAZA_LATEST_*_MAJOR` value at compile time, so a bad value fails the build.
#[expect(
    clippy::panic,
    reason = "only evaluated in consts: a bad value fails the build, never a scan"
)]
const fn major(value: &str) -> u32 {
    match u32::from_str_radix(value, 10) {
        Ok(v) => v,
        Err(_) => panic!("ZAZA_LATEST_*_MAJOR values must be numbers"),
    }
}

/// A package manager zaza knows how to find.
pub struct Tool {
    /// Program name, also the Homebrew formula name.
    pub name: &'static str,
    /// The `name` in its own package.json, when it is a JS package.
    pub package: &'static str,
    /// Latest major version known to this build (`.cargo/config.toml`).
    pub latest_major: u32,
    /// Install folders outside `$PATH`, relative to the home directory.
    pub home_dirs: &'static [&'static str],
}

pub const NPM: Tool = Tool {
    name: "npm",
    package: "npm",
    latest_major: major(env!("ZAZA_LATEST_NPM_MAJOR")),
    home_dirs: &[".npm-global/bin"],
};
pub const PNPM: Tool = Tool {
    name: "pnpm",
    package: "pnpm",
    latest_major: major(env!("ZAZA_LATEST_PNPM_MAJOR")),
    home_dirs: &["Library/pnpm", ".local/share/pnpm"],
};
pub const YARN: Tool = Tool {
    name: "yarn",
    package: "yarn",
    latest_major: major(env!("ZAZA_LATEST_YARN_MAJOR")),
    home_dirs: &[".yarn/bin"],
};
pub const BUN: Tool = Tool {
    name: "bun",
    package: "bun",
    latest_major: major(env!("ZAZA_LATEST_BUN_MAJOR")),
    home_dirs: &[".bun/bin"],
};

pub struct Installed {
    /// Where it was found (on `$PATH` or in an install folder).
    pub path: PathBuf,
    pub version: String,
}

impl Installed {
    /// The major version; 0 when the version text does not start with a number.
    pub fn major(&self) -> u32 {
        self.version
            .trim_start_matches('v')
            .split('.')
            .next()
            .and_then(|m| m.parse().ok())
            .unwrap_or(0)
    }
}

/// Finds the first `tool` on `$PATH` or in its install folders; `None` when not installed.
pub fn installed(ctx: &Ctx, tool: &Tool) -> Result<Option<Installed>, Problem> {
    unix_only(ctx)?;
    let mut extra: Vec<PathBuf> = tool.home_dirs.iter().map(|d| ctx.home().join(d)).collect();
    extra.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    let Some(path) = ctx.find_program(tool.name, &extra).into_iter().next() else {
        return Ok(None);
    };
    let real = ctx.real_path(&path).unwrap_or_else(|| path.clone());
    let version = match brew_version(&real, tool.name) {
        Some(v) => v,
        None => match package_version(ctx, &real, tool.package)? {
            Some(v) => v,
            None => run_version(ctx, &path)?,
        },
    };
    Ok(Some(Installed { path, version }))
}

/// Like `installed`, but a missing tool is a Skip, for the checks of its settings.
pub fn require(ctx: &Ctx, tool: &Tool) -> Result<Installed, Problem> {
    installed(ctx, tool)?.ok_or_else(|| Problem::skip(format!("{} is not installed", tool.name)))
}

/// `…/Cellar/<formula>/<version>/…` or `…/Caskroom/<cask>/<version>/…`.
fn brew_version(real: &Path, formula: &str) -> Option<String> {
    let text = real.to_string_lossy();
    ["Cellar", "Caskroom"].iter().find_map(|dir| {
        let marker = format!("/{dir}/{formula}/");
        let rest = text.split_once(&marker)?.1;
        let version = rest.split('/').next()?;
        version
            .starts_with(|c: char| c.is_ascii_digit())
            .then(|| version.split('_').next().unwrap_or(version).to_string())
    })
}

/// The version in the package.json of `package`, found by walking up from the program.
fn package_version(ctx: &Ctx, real: &Path, package: &str) -> Result<Option<String>, Problem> {
    for dir in real.ancestors().skip(1).take(4) {
        let Some(text) = ctx.read_file(&dir.join("package.json"))? else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let field = |key: &str| json.get(key).and_then(serde_json::Value::as_str);
        if field("name") == Some(package)
            && let Some(version) = field("version")
        {
            return Ok(Some(version.to_string()));
        }
    }
    Ok(None)
}

/// Last resort: `<program> --version`, for native installs outside Homebrew.
fn run_version(ctx: &Ctx, path: &Path) -> Result<String, Problem> {
    let program = path.to_string_lossy();
    let out = ctx.run(&program, &["--version"])?;
    let version = out.stdout.lines().next().unwrap_or("").trim().to_string();
    if out.code != 0
        || !version
            .trim_start_matches('v')
            .starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(Problem::error(format!(
            "cannot tell the version of {}",
            ctx.tilde(path)
        )));
    }
    Ok(version)
}

/// The version check every tool shares: below the latest major Fails.
pub fn version_check(ctx: &Ctx, tool: &Tool) -> Result<Outcome, Problem> {
    let Some(found) = installed(ctx, tool)? else {
        return Ok(Outcome::info("not installed"));
    };
    let latest = tool.latest_major;
    let (name, version, major) = (tool.name, &found.version, found.major());
    Ok(if major < latest {
        Outcome::fail(format!(
            "{name} {version} is below the latest major version ({latest})"
        ))
    } else if major == latest {
        Outcome::pass(format!("{name} {version} (latest major)"))
    } else {
        Outcome::info(format!(
            "{name} {version} is newer than this zaza knows (latest known: {latest})"
        ))
    })
}

/// A duration as days for messages: `3 days`, `1.5 days`, `0 days`.
pub fn days(age: Duration) -> String {
    let days = age.as_secs_f64() / 86_400.0;
    if days.fract().abs() < f64::EPSILON {
        format!("{days:.0} day{}", if days == 1.0 { "" } else { "s" })
    } else {
        format!("{days:.1} days")
    }
}

/// Outcome for a configured minimum release age (`None`: not set).
pub fn release_age(setting: &str, age: Option<Duration>) -> Outcome {
    match age {
        None => Outcome::warn(format!(
            "{setting} is not set: new releases can be installed the moment they are published"
        )),
        Some(a) if a >= MIN_RELEASE_AGE => Outcome::pass(format!("{setting} is {}", days(a))),
        Some(a) => Outcome::warn(format!(
            "{setting} is {}, less than {}",
            days(a),
            days(MIN_RELEASE_AGE)
        )),
    }
}

/// Outcome for an exclude list that lets packages skip the release-age gate.
pub fn excluded(setting: &str, entries: &[String]) -> Option<Outcome> {
    (!entries.is_empty()).then(|| {
        Outcome::warn(format!(
            "{setting} exempts {} from the release-age gate",
            entries.join(", ")
        ))
    })
}
