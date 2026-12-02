//! Yarn: version, and the global config. Yarn 2+ ("Berry") reads ~/.yarnrc.yml; Yarn 1
//! ("Classic", what Homebrew installs) reads ~/.yarnrc and has no release-age gate at all.
//! Settings and defaults as defined by Yarn 4.19.

use super::pnpm::strings;
use super::{YARN, excluded, release_age, require, version_check};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;
use std::time::Duration;
use yaml_rust2::{Yaml, YamlLoader};

pub static CHECKS: &[Check] = &[
    Check {
        id: "node.yarn-version",
        category: Category::NodeSecurity,
        name: "Yarn version",
        rationale: "Yarn 1 (Classic) only gets critical fixes and has no protection against \
                    brand-new malicious releases. Yarn 4 blocks install scripts by default and \
                    has a minimum release age.",
        fix: "Switch to Yarn 4 with Corepack: `corepack enable && corepack use yarn@stable` in \
              your projects, and `brew uninstall yarn`.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: version,
    },
    Check {
        id: "node.yarn-settings",
        category: Category::NodeSecurity,
        name: "Yarn safety settings",
        rationale: "`enableScripts: false` stops install scripts, but git dependencies always run \
                    their pack scripts, so `approvedGitRepositories` must stay narrow. \
                    `npmMinimalAgeGate` (default 1 day) keeps brand-new versions out, and \
                    `npmPreapprovedPackages` exempts packages from it.",
        fix: "In ~/.yarnrc.yml: `enableScripts: false`, `npmMinimalAgeGate: 3d`; keep \
              `approvedGitRepositories` and `npmPreapprovedPackages` short and without wildcards. \
              Yarn 1: `yarn config set ignore-scripts true`, and move to Yarn 4.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: settings,
    },
];

/// Yarn 4's default for `npmMinimalAgeGate`.
const DEFAULT_AGE_GATE: Duration = Duration::from_secs(24 * 60 * 60);

fn version(ctx: &Ctx) -> Result<Outcome, Problem> {
    version_check(ctx, &YARN)
}

fn settings(ctx: &Ctx) -> Result<Outcome, Problem> {
    let yarn = require(ctx, &YARN)?;
    if yarn.major() < 2 {
        return classic(ctx);
    }
    let path = ctx.home().join(".yarnrc.yml");
    let shown = ctx.tilde(&path);
    let config = match ctx.read_file(&path)? {
        None => Yaml::Null,
        Some(text) => YamlLoader::load_from_str(&text)
            .map_err(|e| Problem::error(format!("cannot parse {shown}: {e}")))?
            .into_iter()
            .next()
            .unwrap_or(Yaml::Null),
    };
    let mut parts = Vec::new();

    // Default false since Yarn 4; only an explicit true turns scripts on.
    if config["enableScripts"].as_bool() == Some(true) {
        parts.push(Outcome::warn("enableScripts is true: install scripts run"));
    }
    let gate = match &config["npmMinimalAgeGate"] {
        Yaml::BadValue | Yaml::Null => Some(DEFAULT_AGE_GATE),
        Yaml::Integer(minutes) if *minutes >= 0 => {
            Some(Duration::from_secs(minutes.unsigned_abs() * 60))
        }
        Yaml::String(text) => Some(parse_duration(text).ok_or_else(|| {
            Problem::error(format!("{shown}: cannot read npmMinimalAgeGate '{text}'"))
        })?),
        _ => {
            return Err(Problem::error(format!(
                "{shown}: cannot read npmMinimalAgeGate"
            )));
        }
    };
    parts.push(release_age("npmMinimalAgeGate", gate));
    parts.extend(excluded(
        "npmPreapprovedPackages",
        &strings(&config["npmPreapprovedPackages"]),
    ));
    let wide: Vec<String> = strings(&config["approvedGitRepositories"])
        .into_iter()
        .filter(|pattern| pattern.contains('*'))
        .collect();
    if !wide.is_empty() {
        parts.push(Outcome::warn(format!(
            "approvedGitRepositories allows any repository matching {}; git dependencies run \
             their scripts even with enableScripts: false",
            wide.join(", ")
        )));
    }
    Ok(worst(parts))
}

/// Yarn 1: only `ignore-scripts` exists; there is no release-age gate.
fn classic(ctx: &Ctx) -> Result<Outcome, Problem> {
    let text = ctx
        .read_file(&ctx.home().join(".yarnrc"))?
        .unwrap_or_default();
    let ignored = text.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next().map(|k| k.trim_matches('"')) == Some("ignore-scripts")
            && words.next().map(|v| v.trim_matches('"')) == Some("true")
    });
    let mut parts = vec![Outcome::warn(
        "Yarn 1 has no minimum release age: new releases install immediately",
    )];
    if !ignored {
        parts.push(Outcome::warn(
            "install scripts run (no ignore-scripts true in ~/.yarnrc)",
        ));
    }
    Ok(worst(parts))
}

/// Yarn durations: a number with a unit (`ms`, `s`, `m`, `h`, `d`, `w`); a bare number is
/// minutes.
fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: f64 = number.parse().ok().filter(|n: &f64| *n >= 0.0)?;
    let seconds = match unit.trim() {
        "ms" => 0.001,
        "s" => 1.0,
        "" | "m" => 60.0,
        "h" => 3_600.0,
        "d" => 86_400.0,
        "w" => 604_800.0,
        _ => return None,
    };
    Some(Duration::from_secs_f64(number * seconds))
}
