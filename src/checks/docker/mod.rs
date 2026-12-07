//! Docker Security (macOS, Docker Desktop): the network exposure of the Docker API and
//! published ports (`network`), who can use the Docker socket and what running containers
//! may do (`containers`), and Docker Desktop's version, telemetry and stored registry
//! logins (`desktop`).

pub mod containers;
pub mod desktop;
pub mod network;

use crate::checks::support::macos_only;
use crate::engine::check::{Check, Problem};
use crate::engine::ctx::Ctx;
use serde_json::Value;
use std::path::PathBuf;

/// Every Docker check, in report order.
pub fn all() -> Vec<&'static Check> {
    network::CHECKS
        .iter()
        .chain(containers::CHECKS)
        .chain(desktop::CHECKS)
        .collect()
}

/// Where the docker CLI lives (Docker Desktop, Homebrew).
fn docker_cli(ctx: &Ctx) -> Option<String> {
    [
        PathBuf::from("/usr/local/bin/docker"),
        PathBuf::from("/opt/homebrew/bin/docker"),
        ctx.home().join(".docker/bin/docker"),
        PathBuf::from("/Applications/Docker.app/Contents/Resources/bin/docker"),
    ]
    .into_iter()
    .find(|p| ctx.exists(p))
    .map(|p| p.to_string_lossy().into_owned())
}

/// `~/.docker/daemon.json` parsed; `None` when it does not exist.
fn daemon_config(ctx: &Ctx) -> Result<Option<Value>, Problem> {
    let Some(text) = ctx.read_file(&ctx.home().join(".docker/daemon.json"))? else {
        return Ok(None);
    };
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| Problem::error(format!("cannot parse ~/.docker/daemon.json: {e}")))
}

/// The docker CLI (if found) and daemon config (if any); Skip when neither exists.
fn installed(ctx: &Ctx) -> Result<(Option<String>, Option<Value>), Problem> {
    macos_only(ctx)?;
    let cli = docker_cli(ctx);
    let config = daemon_config(ctx)?;
    if cli.is_none() && config.is_none() {
        return Err(Problem::skip("Docker is not installed"));
    }
    Ok((cli, config))
}

/// The docker CLI; Skip when Docker or its CLI is missing.
fn cli(ctx: &Ctx) -> Result<String, Problem> {
    installed(ctx)?
        .0
        .ok_or_else(|| Problem::skip("docker CLI not found"))
}

/// Runs a docker command that needs the engine; `None` when the engine is not running.
/// A socket that refuses us (another user's Docker, a sandbox) is a Skip, not "not running".
fn engine(ctx: &Ctx, cli: &str, args: &[&str]) -> Result<Option<String>, Problem> {
    let out = ctx.run(cli, args)?;
    if out.code == 0 {
        return Ok(Some(out.stdout));
    }
    if out.text().contains("permission denied") {
        return Err(Problem::skip("no permission to use the Docker socket"));
    }
    Ok(None)
}

/// `docker inspect` of every running container; `None` when the engine is not running.
fn running_containers(ctx: &Ctx, cli: &str) -> Result<Option<Vec<Value>>, Problem> {
    let Some(ids) = engine(ctx, cli, &["ps", "-q", "--no-trunc"])? else {
        return Ok(None);
    };
    inspect(ctx, cli, "inspect", &ids).map(Some)
}

/// `docker <command> <ids…>` parsed as a JSON array; no ids, no command.
fn inspect(ctx: &Ctx, cli: &str, command: &str, ids: &str) -> Result<Vec<Value>, Problem> {
    let mut args: Vec<&str> = command.split(' ').collect();
    let before = args.len();
    for id in ids.split_whitespace() {
        if !args.contains(&id) {
            args.push(id);
        }
    }
    if args.len() == before {
        return Ok(Vec::new());
    }
    let out = ctx.run_ok(cli, &args)?;
    match serde_json::from_str(&out.stdout) {
        Ok(Value::Array(items)) => Ok(items),
        _ => Err(Problem::error(format!(
            "`docker {command}` did not print a JSON array"
        ))),
    }
}
