//! pnpm: version, and the global config.yaml (pnpm 11+ keeps non-auth settings there, not
//! in ~/.npmrc). `minimumReleaseAge` is in minutes.

use super::{PNPM, excluded, release_age, require, version_check};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::{Ctx, Os};
use std::path::PathBuf;
use std::time::Duration;
use yaml_rust2::{Yaml, YamlLoader};

pub static CHECKS: &[Check] = &[
    Check {
        id: "node.pnpm-version",
        category: Category::NodeSecurity,
        name: "pnpm version",
        rationale: "Newer pnpm majors add and tighten supply-chain protections (release-age \
                    gates, trust policy, build approval); older majors miss them.",
        fix: "Upgrade pnpm: `brew upgrade pnpm`, or `pnpm self-update`.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: version,
    },
    Check {
        id: "node.pnpm-settings",
        category: Category::NodeSecurity,
        name: "pnpm safety settings",
        rationale: "`minimumReleaseAge` keeps brand-new (possibly malicious) versions out; \
                    `trustPolicy: no-downgrade` blocks a version whose trust level dropped, \
                    typically one published with a stolen token instead of trusted publishing. \
                    `dangerouslyAllowAllBuilds` runs every package's build scripts, and \
                    `minimumReleaseAgeExclude` punches holes in the age gate.",
        fix: "Run `pnpm config set minimumReleaseAge 4320 --location=global` (3 days, in \
              minutes) and `pnpm config set trustPolicy no-downgrade --location=global`; \
              remove `dangerouslyAllowAllBuilds` and exclude entries you don't need.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: settings,
    },
];

/// The global config.yaml locations, in the order pnpm looks.
fn config_files(ctx: &Ctx) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Some(xdg) = ctx.env("XDG_CONFIG_HOME") {
        files.push(PathBuf::from(xdg).join("pnpm/config.yaml"));
    }
    if *ctx.os() == Os::Macos {
        files.push(ctx.home().join("Library/Preferences/pnpm/config.yaml"));
    }
    files.push(ctx.home().join(".config/pnpm/config.yaml"));
    files
}

fn version(ctx: &Ctx) -> Result<Outcome, Problem> {
    version_check(ctx, &PNPM)
}

fn settings(ctx: &Ctx) -> Result<Outcome, Problem> {
    require(ctx, &PNPM)?;
    let mut config = Yaml::Null;
    let mut shown = "the global config.yaml".to_string();
    for path in config_files(ctx) {
        if let Some(text) = ctx.read_file(&path)? {
            shown = ctx.tilde(&path);
            config = YamlLoader::load_from_str(&text)
                .map_err(|e| Problem::error(format!("cannot parse {shown}: {e}")))?
                .into_iter()
                .next()
                .unwrap_or(Yaml::Null);
            break;
        }
    }
    let mut parts = Vec::new();

    let age = &config["minimumReleaseAge"];
    let minutes = match age {
        Yaml::BadValue | Yaml::Null => None,
        other => Some(other.as_i64().filter(|m| *m >= 0).ok_or_else(|| {
            Problem::error(format!(
                "{shown}: minimumReleaseAge is not a number of minutes"
            ))
        })?),
    };
    parts.push(release_age(
        "minimumReleaseAge",
        minutes.map(|m| Duration::from_secs(m.unsigned_abs() * 60)),
    ));
    parts.extend(excluded(
        "minimumReleaseAgeExclude",
        &strings(&config["minimumReleaseAgeExclude"]),
    ));

    parts.push(match config["trustPolicy"].as_str() {
        Some("no-downgrade") => Outcome::pass("trustPolicy is no-downgrade"),
        Some(other) => Outcome::warn(format!("trustPolicy is {other}, not no-downgrade")),
        None => Outcome::warn("trustPolicy is not set to no-downgrade"),
    });
    if config["dangerouslyAllowAllBuilds"].as_bool() == Some(true) {
        parts.push(Outcome::warn(
            "dangerouslyAllowAllBuilds runs every package's build scripts",
        ));
    }
    Ok(worst(parts))
}

/// The strings of a YAML list (or a single string).
pub(super) fn strings(value: &Yaml) -> Vec<String> {
    match value {
        Yaml::Array(items) => items
            .iter()
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect(),
        Yaml::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}
