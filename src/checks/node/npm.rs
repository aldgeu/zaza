//! npm: version, and the user (~/.npmrc) and global ($PREFIX/etc/npmrc) config files.
//! The files are read directly: `npm config get min-release-age` printed `null` for a
//! configured value in some 11.x releases.

use super::{NPM, excluded, release_age, require, version_check};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;
use std::path::PathBuf;
use std::time::Duration;

pub static CHECKS: &[Check] = &[
    Check {
        id: "node.npm-version",
        category: Category::NodeSecurity,
        name: "npm version",
        rationale: "npm 12 blocks dependency install scripts and git dependencies by default; \
                    older majors run every package's install scripts unless told otherwise.",
        fix: "Upgrade npm: `npm install -g npm@latest`, or upgrade Node.js (`brew upgrade node`).",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: version,
    },
    Check {
        id: "node.npm-release-age",
        category: Category::NodeSecurity,
        name: "npm minimum release age",
        rationale: "`min-release-age` makes npm install only versions published at least that \
                    many days ago. Most malicious releases are caught and pulled within days, so \
                    a gate of 3 days or more keeps them off your machine, including when an AI \
                    agent runs the install. Exclude lists punch holes in that gate.",
        fix: "Run `npm config set min-release-age 3 --location=user` (7 is stricter), and remove \
              `min-release-age-exclude` entries you don't need, especially wildcards such as \
              `@yourorg/*`.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: release_age_check,
    },
    Check {
        id: "node.npm-scripts",
        category: Category::NodeSecurity,
        name: "npm install scripts",
        rationale: "Install scripts of dependencies are how most npm malware runs. npm 12 blocks \
                    them unless allowed per package; older npm runs them unless `ignore-scripts` \
                    is set. Global `allow-scripts`, `allow-git=all` or \
                    `dangerously-allow-all-scripts` widen that for every project.",
        fix: "npm 12: remove `allow-scripts`, `allow-git=all` and `dangerously-allow-all-scripts` \
              from ~/.npmrc and allow scripts per project in package.json (`allowScripts`). Older \
              npm: `npm config set ignore-scripts true --location=user`.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: scripts,
    },
    Check {
        id: "node.npm-tokens",
        category: Category::NodeSecurity,
        name: "npm tokens",
        rationale: "A registry token written into ~/.npmrc is plain text that any program you \
                    run, including AI agents and install scripts, can read and use to publish \
                    packages in your name.",
        fix: "Replace the value with an environment reference \
              (`//registry.npmjs.org/:_authToken=${NPM_TOKEN}`) filled from the keychain or a \
              password manager, or use trusted publishing from CI. Revoke the old token.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: tokens,
    },
    Check {
        id: "node.npm-registry",
        category: Category::NodeSecurity,
        name: "npm registry connection",
        rationale: "A registry over plain http:// or `strict-ssl=false` lets anyone on the \
                    network swap the packages you install.",
        fix: "Use an https:// registry and remove `strict-ssl=false` from your npmrc files.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: registry,
    },
];

/// One `key=value` line of an npmrc file.
struct Setting {
    /// The file, for messages (`~/.npmrc`).
    file: String,
    line: usize,
    key: String,
    value: String,
}

/// The global file's settings first, then the user file's, so later entries win.
struct Npmrc {
    settings: Vec<Setting>,
}

impl Npmrc {
    fn get(&self, key: &str) -> Option<&Setting> {
        self.settings.iter().rev().find(|s| s.key == key)
    }

    /// Every value of a list setting (`key[]=a` lines, or `key=a,b`).
    fn list(&self, key: &str) -> Vec<String> {
        let array_key = format!("{key}[]");
        self.settings
            .iter()
            .filter(|s| s.key == key || s.key == array_key)
            .flat_map(|s| s.value.split(',').map(|v| v.trim().to_string()))
            .filter(|v| !v.is_empty())
            .collect()
    }
}

/// The npmrc files npm reads outside projects: global first, then user.
fn files(ctx: &Ctx) -> Vec<PathBuf> {
    let mut files = Vec::new();
    match ctx.env("NPM_CONFIG_GLOBALCONFIG") {
        Some(global) => files.push(PathBuf::from(global)),
        None => {
            // npm lives in <prefix>/lib/node_modules/npm; its global config in <prefix>/etc/npmrc.
            for npm in ctx.find_program("npm", &[]) {
                let real = ctx.real_path(&npm).unwrap_or(npm);
                let text = real.to_string_lossy().into_owned();
                if let Some((prefix, _)) = text.split_once("/lib/node_modules/npm/") {
                    let global = PathBuf::from(prefix).join("etc/npmrc");
                    if !files.contains(&global) {
                        files.push(global);
                    }
                }
            }
        }
    }
    files.push(
        ctx.env("NPM_CONFIG_USERCONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| ctx.home().join(".npmrc")),
    );
    files
}

/// Reads the npmrc files. Skip when npm is not installed and there is no user npmrc.
fn load(ctx: &Ctx) -> Result<Npmrc, Problem> {
    let mut settings = Vec::new();
    let mut any_file = false;
    for path in files(ctx) {
        let Some(text) = ctx.read_file(&path)? else {
            continue;
        };
        any_file = true;
        let file = ctx.tilde(&path);
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                settings.push(Setting {
                    file: file.clone(),
                    line: i + 1,
                    key: key.trim().to_string(),
                    value: value.trim().trim_matches('"').to_string(),
                });
            }
        }
    }
    if !any_file && super::installed(ctx, &NPM)?.is_none() {
        return Err(Problem::skip("npm is not installed"));
    }
    Ok(Npmrc { settings })
}

fn version(ctx: &Ctx) -> Result<Outcome, Problem> {
    version_check(ctx, &NPM)
}

fn release_age_check(ctx: &Ctx) -> Result<Outcome, Problem> {
    require(ctx, &NPM)?;
    let rc = load(ctx)?;
    let mut parts = Vec::new();
    // min-release-age is a number of days.
    let age = match rc.get("min-release-age") {
        None => None,
        Some(s) => match s.value.parse::<f64>() {
            Ok(days) if days >= 0.0 => Some(Duration::from_secs_f64(days * 86_400.0)),
            _ => {
                return Err(Problem::error(format!(
                    "{} line {}: min-release-age is not a number of days",
                    s.file, s.line
                )));
            }
        },
    };
    parts.push(release_age("min-release-age", age));
    parts.extend(excluded(
        "min-release-age-exclude",
        &rc.list("min-release-age-exclude"),
    ));
    Ok(worst(parts))
}

fn scripts(ctx: &Ctx) -> Result<Outcome, Problem> {
    let npm = require(ctx, &NPM)?;
    let rc = load(ctx)?;
    let mut parts = Vec::new();
    let ignored = rc.get("ignore-scripts").is_some_and(|s| s.value == "true");
    if rc
        .get("dangerously-allow-all-scripts")
        .is_some_and(|s| s.value == "true")
    {
        parts.push(Outcome::warn(
            "dangerously-allow-all-scripts=true runs every package's install scripts",
        ));
    }
    let allowed = rc.list("allow-scripts");
    if !allowed.is_empty() && !ignored {
        parts.push(Outcome::warn(format!(
            "allow-scripts lets these run install scripts everywhere: {}",
            allowed.join(", ")
        )));
    }
    if let Some(s) = rc.get("allow-git")
        && s.value == "all"
    {
        parts.push(Outcome::warn(format!(
            "{} line {}: allow-git=all fetches git dependencies, which run their own scripts",
            s.file, s.line
        )));
    }
    if parts.is_empty() {
        parts.push(if ignored {
            Outcome::pass("install scripts are off (ignore-scripts=true)")
        } else if npm.major() >= 12 {
            Outcome::pass("npm 12 blocks dependency install scripts unless allowed per package")
        } else {
            Outcome::warn("packages run their install scripts on `npm install`")
        });
    }
    Ok(worst(parts))
}

fn tokens(ctx: &Ctx) -> Result<Outcome, Problem> {
    let rc = load(ctx)?;
    let mut found = Vec::new();
    for s in &rc.settings {
        let is_secret = ["_authToken", "_auth", "_password"]
            .iter()
            .any(|k| s.key == *k || s.key.ends_with(&format!(":{k}")));
        if is_secret && !s.value.is_empty() && !s.value.starts_with("${") {
            // The key names the registry (`//registry.npmjs.org/:_authToken`), not the token.
            found.push(format!("{} line {}: {}", s.file, s.line, s.key));
        }
    }
    Ok(if found.is_empty() {
        Outcome::pass("no tokens written in npmrc files")
    } else {
        Outcome::fail(format!("plain-text token in {}", found.join(", ")))
    })
}

fn registry(ctx: &Ctx) -> Result<Outcome, Problem> {
    let rc = load(ctx)?;
    let mut found = Vec::new();
    for s in &rc.settings {
        if (s.key == "registry" || s.key.ends_with(":registry")) && s.value.starts_with("http://") {
            found.push(format!(
                "{} line {}: {} uses http://",
                s.file, s.line, s.key
            ));
        }
        if s.key == "strict-ssl" && s.value == "false" {
            found.push(format!("{} line {}: strict-ssl=false", s.file, s.line));
        }
    }
    Ok(if found.is_empty() {
        Outcome::pass("registry over https with certificate checks")
    } else {
        Outcome::fail(found.join(", "))
    })
}
