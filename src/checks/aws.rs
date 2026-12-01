//! AWS Security: the shared credentials and config files of the AWS CLI and SDKs. Both can
//! hold access keys; `config` names profiles `[profile <name>]`.

use crate::checks::secret_names::literal_assignments;
use crate::checks::support::{startup_files, unix_only};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;
use std::path::PathBuf;

pub static CHECKS: &[Check] = &[
    Check {
        id: "aws.static-keys",
        category: Category::AwsSecurity,
        name: "AWS access keys",
        rationale: "Long-lived access keys (IDs starting with AKIA) stay valid until someone \
                    revokes them. In ~/.aws/credentials or ~/.aws/config any program you run, \
                    including AI agents, can read and reuse them. Short-lived credentials from \
                    IAM Identity Center (SSO) expire on their own.",
        fix: "Switch to `aws configure sso` (IAM Identity Center) or `credential_process` with a \
              password manager, then delete the keys from ~/.aws/credentials and ~/.aws/config \
              and deactivate them in IAM.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: static_keys,
    },
    Check {
        id: "aws.credentials-permissions",
        category: Category::AwsSecurity,
        name: "AWS file permissions",
        rationale: "A credentials file, or a config file holding keys, that other users can read \
                    exposes those keys to them.",
        fix: "Run `chmod 600 ~/.aws/credentials ~/.aws/config`.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: credentials_permissions,
    },
    Check {
        id: "aws.env-keys",
        category: Category::AwsSecurity,
        name: "AWS keys in the environment",
        rationale: "AWS keys written into ~/.zshrc or a similar file are plain text on disk and are \
                    exported to every program you start, including AI agents and the commands \
                    they run. zaza also looks at the environment it was started from. It names the \
                    variable and file, never the value.",
        fix: "Remove the AWS_* values from your shell startup files and use `aws configure sso` \
              or `aws-vault`/`credential_process` instead; then deactivate the keys in IAM.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: env_keys,
    },
];

/// Environment variables the AWS CLI and SDKs read credentials from.
const CREDENTIAL_VARIABLES: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// Keys whose values are credentials.
const SECRET_KEYS: &[&str] = &[
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Credentials,
    Config,
}

struct AwsFile {
    kind: Kind,
    path: PathBuf,
}

/// The credentials and config file; `None` when the user has no AWS configuration at all.
fn files(ctx: &Ctx) -> Result<Option<Vec<AwsFile>>, Problem> {
    unix_only(ctx)?;
    let dir = ctx.home().join(".aws");
    let credentials = ctx.env("AWS_SHARED_CREDENTIALS_FILE").map(PathBuf::from);
    let config = ctx.env("AWS_CONFIG_FILE").map(PathBuf::from);
    if credentials.is_none() && config.is_none() && !ctx.exists(&dir) {
        return Ok(None);
    }
    Ok(Some(vec![
        AwsFile {
            kind: Kind::Credentials,
            path: credentials.unwrap_or_else(|| dir.join("credentials")),
        },
        AwsFile {
            kind: Kind::Config,
            path: config.unwrap_or_else(|| dir.join("config")),
        },
    ]))
}

/// `(profile, key, value)` for every setting inside a profile section. In `config`,
/// sections other than `[default]` and `[profile …]` (sso-session, services) are skipped.
fn settings(text: &str, kind: Kind) -> Vec<(String, String, String)> {
    let mut profile: Option<String> = Some("default".into());
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let section = section.trim();
            profile = match kind {
                Kind::Credentials => Some(section.to_string()),
                Kind::Config if section == "default" => Some(section.to_string()),
                Kind::Config => section
                    .strip_prefix("profile ")
                    .map(|name| name.trim().to_string()),
            };
        } else if let (Some(p), Some((key, value))) = (&profile, line.split_once('=')) {
            out.push((p.clone(), key.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

fn static_keys(ctx: &Ctx) -> Result<Outcome, Problem> {
    let Some(files) = files(ctx)? else {
        return Err(Problem::skip("no AWS configuration (~/.aws)"));
    };
    // Only profile names are reported, never key IDs or secrets.
    let mut found = Vec::new();
    let mut read = Vec::new();
    for file in &files {
        let Some(text) = ctx.read_file(&file.path)? else {
            continue;
        };
        let shown = ctx.tilde(&file.path);
        let mut profiles: Vec<String> = Vec::new();
        for (profile, key, value) in settings(&text, file.kind) {
            if key == "aws_access_key_id"
                && value.starts_with("AKIA")
                && !profiles.contains(&profile)
            {
                profiles.push(profile);
            }
        }
        if !profiles.is_empty() {
            found.push(format!("{shown} (profile {})", profiles.join(", ")));
        }
        read.push(shown);
    }
    Ok(if !found.is_empty() {
        Outcome::warn(format!("long-lived access keys in {}", found.join("; ")))
    } else if read.is_empty() {
        Outcome::pass("no AWS credentials or config file")
    } else {
        Outcome::pass(format!("no long-lived access keys in {}", read.join(", ")))
    })
}

fn credentials_permissions(ctx: &Ctx) -> Result<Outcome, Problem> {
    let Some(files) = files(ctx)? else {
        return Err(Problem::skip("no AWS configuration (~/.aws)"));
    };
    let mut parts = Vec::new();
    for file in &files {
        let Some(mode) = ctx.mode(&file.path)? else {
            continue;
        };
        let shown = ctx.tilde(&file.path);
        // A config file without keys is not secret, and is often 644.
        let holds_secrets = match file.kind {
            Kind::Credentials => true,
            Kind::Config => ctx.read_file(&file.path)?.is_some_and(|text| {
                settings(&text, Kind::Config)
                    .iter()
                    .any(|(_, key, _)| SECRET_KEYS.contains(&key.as_str()))
            }),
        };
        parts.push(if holds_secrets && mode & 0o077 != 0 {
            Outcome::fail(format!("{shown} holds keys and is {mode:o}, should be 600"))
        } else {
            Outcome::pass(format!("{shown} is {mode:o}"))
        });
    }
    if parts.is_empty() {
        parts.push(Outcome::pass("no AWS credentials or config file"));
    }
    Ok(worst(parts))
}

fn env_keys(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let mut parts = Vec::new();
    let written = literal_assignments(&startup_files(ctx)?, |name| {
        CREDENTIAL_VARIABLES.contains(&name)
    });
    if !written.is_empty() {
        parts.push(Outcome::fail(format!(
            "AWS keys written in plain text: {}",
            written.join(", ")
        )));
    }
    // The environment zaza runs in is your shell's; only the key type is looked at.
    match ctx.env("AWS_ACCESS_KEY_ID") {
        Some(id) if id.starts_with("AKIA") => parts.push(Outcome::warn(
            "a long-lived access key (AKIA…) is set in your shell environment",
        )),
        Some(_) => parts.push(Outcome::pass(
            "temporary credentials in your shell environment",
        )),
        None => {}
    }
    if parts.is_empty() {
        parts.push(Outcome::pass(
            "no AWS keys in shell startup files or the environment",
        ));
    }
    Ok(worst(parts))
}
