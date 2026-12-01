//! AWS Security: the shared credentials file of the AWS CLI and SDKs.

use crate::checks::support::unix_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;
use std::path::PathBuf;

pub static CHECKS: &[Check] = &[
    Check {
        id: "aws.static-keys",
        category: Category::AwsSecurity,
        name: "AWS access keys",
        rationale: "Long-lived access keys (IDs starting with AKIA) stay valid until someone \
                    revokes them. In ~/.aws/credentials any program you run, including AI \
                    agents, can read and reuse them. Short-lived credentials from IAM Identity \
                    Center (SSO) expire on their own.",
        fix: "Switch to `aws configure sso` (IAM Identity Center) or `credential_process` with a \
              password manager, then delete the keys from ~/.aws/credentials and deactivate \
              them in IAM.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: static_keys,
    },
    Check {
        id: "aws.credentials-permissions",
        category: Category::AwsSecurity,
        name: "AWS credentials file permissions",
        rationale: "A credentials file readable by other users exposes its keys to them.",
        fix: "Run `chmod 600 ~/.aws/credentials`.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: credentials_permissions,
    },
];

/// The shared credentials file; `None` when the user has no AWS configuration at all.
fn credentials_file(ctx: &Ctx) -> Result<Option<PathBuf>, Problem> {
    unix_only(ctx)?;
    if let Some(custom) = ctx.env("AWS_SHARED_CREDENTIALS_FILE") {
        return Ok(Some(PathBuf::from(custom)));
    }
    let dir = ctx.home().join(".aws");
    Ok(ctx.exists(&dir).then(|| dir.join("credentials")))
}

fn static_keys(ctx: &Ctx) -> Result<Outcome, Problem> {
    let Some(path) = credentials_file(ctx)? else {
        return Err(Problem::skip("no AWS configuration (~/.aws)"));
    };
    let shown = ctx.tilde(&path);
    let Some(text) = ctx.read_file(&path)? else {
        return Ok(Outcome::pass(format!("no {shown}")));
    };
    // Only profile names are reported, never key IDs or secrets.
    let mut profile = String::from("default");
    let mut long_lived = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            profile = name.trim().to_string();
        } else if let Some((key, value)) = line.split_once('=')
            && key.trim() == "aws_access_key_id"
            && value.trim().starts_with("AKIA")
            && !long_lived.contains(&profile)
        {
            long_lived.push(profile.clone());
        }
    }
    Ok(if long_lived.is_empty() {
        Outcome::pass(format!("no long-lived access keys in {shown}"))
    } else {
        Outcome::warn(format!(
            "long-lived access keys in {shown}, profile(s): {}",
            long_lived.join(", ")
        ))
    })
}

fn credentials_permissions(ctx: &Ctx) -> Result<Outcome, Problem> {
    let Some(path) = credentials_file(ctx)? else {
        return Err(Problem::skip("no AWS configuration (~/.aws)"));
    };
    let shown = ctx.tilde(&path);
    Ok(match ctx.mode(&path)? {
        None => Outcome::pass(format!("no {shown}")),
        Some(mode) if mode & 0o077 != 0 => {
            Outcome::fail(format!("{shown} is {mode:o}, should be 600"))
        }
        Some(mode) => Outcome::pass(format!("{shown} is {mode:o}")),
    })
}
