//! NPM Security: the user's ~/.npmrc. Skipped when npm is not installed and there is no
//! ~/.npmrc.

use crate::checks::support::unix_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;

pub static CHECKS: &[Check] = &[
    Check {
        id: "npm.auth-token",
        category: Category::NpmSecurity,
        name: "npm tokens",
        rationale: "A registry token written into ~/.npmrc is plain text that any program you \
                    run, including AI agents and install scripts, can read and use to publish \
                    packages in your name.",
        fix: "Replace the value with an environment reference \
              (`//registry.npmjs.org/:_authToken=${NPM_TOKEN}`) filled from the keychain or a \
              password manager, or log in only when publishing. Revoke the old token.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: auth_token,
    },
    Check {
        id: "npm.ignore-scripts",
        category: Category::NpmSecurity,
        name: "npm install scripts",
        rationale: "By default every `npm install` runs the install scripts of every package and \
                    dependency, which is how most npm malware runs. AI agents install packages, \
                    sometimes with made-up names that attackers register (slopsquatting).",
        fix: "Run `npm config set ignore-scripts true --location=user` (writes ~/.npmrc), and allow scripts per project only for \
              packages that need them.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: ignore_scripts,
    },
    Check {
        id: "npm.registry",
        category: Category::NpmSecurity,
        name: "npm registry connection",
        rationale: "A registry over plain http:// or `strict-ssl=false` lets anyone on the \
                    network swap the packages you install.",
        fix: "Use an https:// registry and remove `strict-ssl=false` from ~/.npmrc.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: registry,
    },
];

/// `key = value` settings of ~/.npmrc with their line numbers. Comments start with `#` or `;`.
struct Npmrc {
    settings: Vec<(usize, String, String)>,
}

impl Npmrc {
    fn get(&self, key: &str) -> Option<&str> {
        self.settings
            .iter()
            .rev()
            .find(|(_, k, _)| k == key)
            .map(|(_, _, v)| v.as_str())
    }
}

fn load(ctx: &Ctx) -> Result<Npmrc, Problem> {
    unix_only(ctx)?;
    let text = ctx.read_file(&ctx.home().join(".npmrc"))?;
    if text.is_none() && ctx.find_program("npm", &[]).is_empty() {
        return Err(Problem::skip("npm is not installed"));
    }
    let settings = text
        .unwrap_or_default()
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let value = value.trim().trim_matches('"');
            Some((i + 1, key.trim().to_string(), value.to_string()))
        })
        .collect();
    Ok(Npmrc { settings })
}

fn auth_token(ctx: &Ctx) -> Result<Outcome, Problem> {
    let rc = load(ctx)?;
    let mut found = Vec::new();
    for (line, key, value) in &rc.settings {
        let is_secret = ["_authToken", "_auth", "_password"]
            .iter()
            .any(|s| key == s || key.ends_with(&format!(":{s}")));
        if is_secret && !value.is_empty() && !value.starts_with("${") {
            // The key names the registry (`//registry.npmjs.org/:_authToken`), not the token.
            found.push(format!("line {line}: {key}"));
        }
    }
    Ok(if found.is_empty() {
        Outcome::pass("no tokens written in ~/.npmrc")
    } else {
        Outcome::fail(format!(
            "plain-text token in ~/.npmrc: {}",
            found.join(", ")
        ))
    })
}

fn ignore_scripts(ctx: &Ctx) -> Result<Outcome, Problem> {
    let rc = load(ctx)?;
    Ok(match rc.get("ignore-scripts") {
        Some("true") => Outcome::pass("install scripts are off (ignore-scripts=true)"),
        _ => Outcome::warn("packages run their install scripts on `npm install`"),
    })
}

fn registry(ctx: &Ctx) -> Result<Outcome, Problem> {
    let rc = load(ctx)?;
    let mut found = Vec::new();
    for (line, key, value) in &rc.settings {
        if (key == "registry" || key.ends_with(":registry")) && value.starts_with("http://") {
            found.push(format!("line {line}: {key} uses http://"));
        }
        if key == "strict-ssl" && value == "false" {
            found.push(format!("line {line}: strict-ssl=false"));
        }
    }
    Ok(if found.is_empty() {
        Outcome::pass("registry over https with certificate checks")
    } else {
        Outcome::fail(format!("~/.npmrc {}", found.join(", ")))
    })
}
