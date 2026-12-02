//! Docker Security: which interfaces published container ports listen on, and whether the
//! Docker API is open without TLS. Covers Docker Desktop's ~/.docker/daemon.json.

use crate::checks::network::listeners;
use crate::checks::support::macos_only;
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::Ctx;
use serde_json::Value;
use std::path::PathBuf;

pub static CHECKS: &[Check] = &[
    Check {
        id: "docker.published-ports",
        category: Category::DockerSecurity,
        name: "Published container ports",
        rationale: "`docker run -p 5432:5432` listens on all interfaces unless you write \
                    `-p 127.0.0.1:5432:5432`, so a database or dev server in a container is \
                    reachable by everyone on the same network. Setting `\"ip\": \"127.0.0.1\"` in \
                    the daemon config makes localhost the default for every published port.",
        fix: "Docker Desktop → Settings → Docker Engine: add `\"ip\": \"127.0.0.1\"` and apply \
              (or edit ~/.docker/daemon.json). Restart containers that publish on 0.0.0.0, or \
              publish them as `127.0.0.1:<port>:<port>`.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: published_ports,
    },
    Check {
        id: "docker.tcp-daemon",
        category: Category::DockerSecurity,
        name: "Docker API without TLS",
        rationale: "The Docker API on tcp://…:2375 has no authentication: any program or web page \
                    that can reach it can start a privileged container, which amounts to full \
                    control of the Docker VM and the folders shared with it.",
        fix: "Docker Desktop → Settings → General: turn off \"Expose daemon on \
              tcp://localhost:2375 without TLS\", and remove `tcp://` entries from `hosts` in \
              ~/.docker/daemon.json.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: tcp_daemon,
    },
];

/// The unencrypted Docker API port.
const PLAIN_API_PORT: u16 = 2375;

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

fn installed(ctx: &Ctx) -> Result<(Option<String>, Option<Value>), Problem> {
    macos_only(ctx)?;
    let cli = docker_cli(ctx);
    let config = daemon_config(ctx)?;
    if cli.is_none() && config.is_none() {
        return Err(Problem::skip("Docker is not installed"));
    }
    Ok((cli, config))
}

// ---- docker.published-ports -------------------------------------------------------------

fn published_ports(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (cli, config) = installed(ctx)?;
    let mut parts = Vec::new();
    let default_ip = config
        .as_ref()
        .and_then(|c| c["ip"].as_str())
        .unwrap_or("0.0.0.0");
    parts.push(if is_all_interfaces(default_ip) {
        Outcome::warn(
            "published ports listen on all interfaces by default (no \"ip\": \"127.0.0.1\")",
        )
    } else {
        Outcome::pass(format!("published ports default to {default_ip}"))
    });

    match cli {
        None => parts.push(Outcome::info(
            "docker CLI not found; running containers not checked",
        )),
        Some(cli) => match ctx.run(&cli, &["ps", "--format", "{{.Ports}}"]) {
            Ok(out) if out.code == 0 => {
                let open = exposed_host_ports(&out.stdout);
                if !open.is_empty() {
                    parts.push(Outcome::fail(format!(
                        "running containers publish on all interfaces: port {}",
                        open.join(", ")
                    )));
                }
            }
            _ => parts.push(Outcome::info(
                "Docker is not running; running containers not checked",
            )),
        },
    }
    Ok(worst(parts))
}

fn is_all_interfaces(ip: &str) -> bool {
    matches!(ip, "0.0.0.0" | "::" | "[::]" | "")
}

/// Host ports bound to all interfaces, from `docker ps --format {{.Ports}}` lines like
/// `0.0.0.0:5432->5432/tcp, [::]:5432->5432/tcp, 127.0.0.1:8080->80/tcp`.
fn exposed_host_ports(text: &str) -> Vec<String> {
    let mut ports: Vec<String> = Vec::new();
    for mapping in text.lines().flat_map(|l| l.split(", ")) {
        let Some((host, _)) = mapping.trim().split_once("->") else {
            continue; // exposed in the container only, not published
        };
        let Some((ip, port)) = host.rsplit_once(':') else {
            continue;
        };
        if is_all_interfaces(ip) && !ports.iter().any(|p| p == port) {
            ports.push(port.to_string());
        }
    }
    ports
}

// ---- docker.tcp-daemon ------------------------------------------------------------------

fn tcp_daemon(ctx: &Ctx) -> Result<Outcome, Problem> {
    let (_, config) = installed(ctx)?;
    let mut parts = Vec::new();
    if let Some(config) = &config {
        let tls =
            config["tls"].as_bool() == Some(true) || config["tlsverify"].as_bool() == Some(true);
        let tcp_hosts = config["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|h| h.starts_with("tcp://"));
        if tcp_hosts && !tls {
            parts.push(Outcome::fail(
                "daemon.json opens the Docker API on TCP without TLS",
            ));
        }
    }
    if listeners(ctx)?
        .sockets
        .iter()
        .any(|l| l.port == PLAIN_API_PORT)
    {
        parts.push(Outcome::fail(format!(
            "something listens on port {PLAIN_API_PORT}, the Docker API without TLS"
        )));
    }
    if parts.is_empty() {
        parts.push(Outcome::pass("Docker API is not exposed over TCP"));
    }
    Ok(worst(parts))
}
