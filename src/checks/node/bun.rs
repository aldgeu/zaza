//! Bun: version, and the global ~/.bunfig.toml `[install]` table. `minimumReleaseAge` is in
//! seconds.

use super::{BUN, excluded, release_age, require, version_check};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;
use std::path::PathBuf;
use std::time::Duration;
use toml::{Table, Value};

pub static CHECKS: &[Check] = &[
    Check {
        id: "node.bun-version",
        category: Category::NodeSecurity,
        name: "Bun version",
        rationale: "Older Bun majors miss the release-age gate and the Security Scanner API that \
                    checks packages before they are installed.",
        fix: "Upgrade Bun: `brew upgrade bun`, or `bun upgrade`.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: version,
    },
    Check {
        id: "node.bun-settings",
        category: Category::NodeSecurity,
        name: "Bun safety settings",
        rationale: "`minimumReleaseAge` keeps brand-new (possibly malicious) versions out and \
                    `ignoreScripts` stops install scripts; `minimumReleaseAgeExcludes` punches \
                    holes in the age gate. A security scanner (`[install.security]`) checks \
                    packages with a provider before they are installed.",
        fix: "In ~/.bunfig.toml under `[install]`: `minimumReleaseAge = 259200` (3 days, in \
              seconds; 604800 is 7) and `ignoreScripts = true`. Optionally add \
              `[install.security] scanner = \"<scanner package>\"`.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: settings,
    },
];

fn config_files(ctx: &Ctx) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Some(xdg) = ctx.env("XDG_CONFIG_HOME") {
        files.push(PathBuf::from(xdg).join(".bunfig.toml"));
    }
    files.push(ctx.home().join(".bunfig.toml"));
    files
}

fn version(ctx: &Ctx) -> Result<Outcome, Problem> {
    version_check(ctx, &BUN)
}

fn settings(ctx: &Ctx) -> Result<Outcome, Problem> {
    require(ctx, &BUN)?;
    let mut config = Table::new();
    let mut shown = "~/.bunfig.toml".to_string();
    for path in config_files(ctx) {
        if let Some(text) = ctx.read_file(&path)? {
            shown = ctx.tilde(&path);
            config = text
                .parse::<Table>()
                .map_err(|e| Problem::error(format!("cannot parse {shown}: {e}")))?;
            break;
        }
    }
    let install = config.get("install").and_then(Value::as_table);
    let get = |key: &str| install.and_then(|t| t.get(key));
    let mut parts = Vec::new();

    let age = match get("minimumReleaseAge") {
        None => None,
        Some(v) => Some(v.as_integer().filter(|s| *s >= 0).ok_or_else(|| {
            Problem::error(format!(
                "{shown}: install.minimumReleaseAge is not a number of seconds"
            ))
        })?),
    };
    parts.push(release_age(
        "install.minimumReleaseAge",
        age.map(|s| Duration::from_secs(s.unsigned_abs())),
    ));
    let excludes: Vec<String> = get("minimumReleaseAgeExcludes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    parts.extend(excluded("install.minimumReleaseAgeExcludes", &excludes));

    parts.push(
        if get("ignoreScripts").and_then(Value::as_bool) == Some(true) {
            Outcome::pass("install.ignoreScripts is true")
        } else {
            Outcome::warn("install.ignoreScripts is not true")
        },
    );
    let scanner = get("security")
        .and_then(Value::as_table)
        .and_then(|t| t.get("scanner"))
        .and_then(Value::as_str);
    parts.push(match scanner {
        Some(s) => Outcome::pass(format!("security scanner {s}")),
        None => Outcome::info("no security scanner configured ([install.security])"),
    });
    Ok(worst(parts))
}
