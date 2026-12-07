//! Docker Desktop itself: whether it has the latest security fixes, whether it sends usage
//! statistics, and whether registry logins sit in plain text in the docker CLI config.

use crate::checks::support::{file_name, macos_only};
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub static CHECKS: &[Check] = &[
    Check {
        id: "docker.desktop-version",
        category: Category::DockerSecurity,
        name: "Docker Desktop version",
        rationale: "Docker Desktop ships its own Linux kernel, engine and helpers, and fixes \
                    vulnerabilities in them almost every release (for example a kernel \
                    use-after-free and access tokens written to logs in late 2026).",
        fix: "Docker Desktop → Check for updates, or `brew upgrade --cask docker-desktop`.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: desktop_version,
    },
    Check {
        id: "docker.desktop-telemetry",
        category: Category::DockerSecurity,
        name: "Docker Desktop telemetry",
        rationale: "Docker Desktop sends usage statistics to Docker unless turned off.",
        fix: "Docker Desktop → Settings → General: turn off \"Send usage statistics\".",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: desktop_telemetry,
    },
    Check {
        id: "docker.credentials",
        category: Category::DockerSecurity,
        name: "Docker registry logins",
        rationale: "Without a credential store, `docker login` saves the registry password or \
                    token base64-encoded (not encrypted) in ~/.docker/config.json, readable by \
                    any program running as you.",
        fix: "Set `\"credsStore\": \"osxkeychain\"` (or `desktop`) in ~/.docker/config.json, run \
              `docker logout` and `docker login` again for each registry, and rotate the tokens.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: credentials,
    },
];

const APP: &str = "/Applications/Docker.app";

/// Releases below this miss security fixes that matter on a Mac: Fail. Bumped with each
/// zaza release in `.cargo/config.toml`.
const MIN: Version = version(env!("ZAZA_DOCKER_DESKTOP_MIN"));
/// The newest release this zaza knows of; anything older Warns.
const LATEST: Version = version(env!("ZAZA_DOCKER_DESKTOP_LATEST"));

type Version = (u32, u32, u32);

/// Parses `major.minor.patch` at compile time, so a bad value fails the build.
#[expect(
    clippy::panic,
    reason = "only evaluated in consts: a bad value fails the build, never a scan"
)]
const fn version(s: &str) -> Version {
    let mut rest = s.as_bytes();
    let (mut v, mut part, mut digits) = ((0u32, 0u32, 0u32), 0, 0);
    while let [b, tail @ ..] = rest {
        if *b == b'.' && digits > 0 && part < 2 {
            part += 1;
            digits = 0;
        } else if b.is_ascii_digit() {
            let d = (*b - b'0') as u32;
            match part {
                0 => v.0 = v.0 * 10 + d,
                1 => v.1 = v.1 * 10 + d,
                _ => v.2 = v.2 * 10 + d,
            }
            digits += 1;
        } else {
            panic!("ZAZA_DOCKER_DESKTOP_* must look like 4.101.0");
        }
        rest = tail;
    }
    if part != 2 || digits == 0 {
        panic!("ZAZA_DOCKER_DESKTOP_* must look like 4.101.0");
    }
    v
}

/// Parses a version as Docker.app reports it (`4.92.0`; a missing patch counts as 0).
fn parse_version(s: &str) -> Option<Version> {
    let mut parts = s.trim().split('.').map(|p| p.parse::<u32>().ok());
    let major = parts.next()??;
    let minor = parts.next()??;
    let patch = parts.next().unwrap_or(Some(0))?;
    parts.next().is_none().then_some((major, minor, patch))
}

fn shown((a, b, c): Version) -> String {
    format!("{a}.{b}.{c}")
}

// ---- docker.desktop-version -------------------------------------------------------------

fn desktop_version(ctx: &Ctx) -> Result<Outcome, Problem> {
    macos_only(ctx)?;
    if !ctx.exists(Path::new(APP)) {
        return Err(Problem::skip("Docker Desktop is not installed"));
    }
    let raw = ctx
        .defaults_read(
            &format!("{APP}/Contents/Info"),
            "CFBundleShortVersionString",
        )?
        .ok_or_else(|| Problem::error("Docker.app has no version in its Info.plist"))?;
    let v = parse_version(&raw)
        .ok_or_else(|| Problem::error(format!("unexpected Docker Desktop version {raw:?}")))?;
    Ok(if v < MIN {
        Outcome::fail(format!(
            "Docker Desktop {} misses security fixes (need {} or newer)",
            shown(v),
            shown(MIN)
        ))
    } else if v < LATEST {
        Outcome::warn(format!(
            "Docker Desktop {}; {} is available",
            shown(v),
            shown(LATEST)
        ))
    } else {
        Outcome::pass(format!("Docker Desktop {}", shown(v)))
    })
}

// ---- docker.desktop-telemetry -----------------------------------------------------------

fn desktop_telemetry(ctx: &Ctx) -> Result<Outcome, Problem> {
    macos_only(ctx)?;
    let dir = ctx.home().join("Library/Group Containers/group.com.docker");
    // Docker Desktop 4.3x+ writes settings-store.json (PascalCase keys); older ones settings.json.
    let files = [
        (dir.join("settings-store.json"), "AnalyticsEnabled"),
        (dir.join("settings.json"), "analyticsEnabled"),
    ];
    for (file, key) in &files {
        let Some(text) = ctx.read_file(file)? else {
            continue;
        };
        let name = file_name(file);
        let settings: Value = serde_json::from_str(&text)
            .map_err(|e| Problem::error(format!("cannot parse {name}: {e}")))?;
        return Ok(match settings.get(*key) {
            Some(Value::Bool(false)) => Outcome::pass("usage statistics off"),
            Some(Value::Bool(true)) => Outcome::warn("usage statistics on"),
            None | Some(Value::Null) => Outcome::warn("usage statistics on (the default)"),
            _ => return Err(Problem::error(format!("unexpected {key} in {name}"))),
        });
    }
    Err(Problem::skip("Docker Desktop settings not found"))
}

// ---- docker.credentials -----------------------------------------------------------------

fn credentials(ctx: &Ctx) -> Result<Outcome, Problem> {
    macos_only(ctx)?;
    let dir = ctx
        .env("DOCKER_CONFIG")
        .filter(|d| d.starts_with('/'))
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx.home().join(".docker"));
    let path = dir.join("config.json");
    let shown_path = ctx.tilde(&path);
    let Some(text) = ctx.read_file(&path)? else {
        return Err(Problem::skip(format!("no {shown_path}")));
    };
    let config: Value = serde_json::from_str(&text)
        .map_err(|e| Problem::error(format!("cannot parse {shown_path}: {e}")))?;
    // A login saved in the file has `auth` (base64 user:password) or `identitytoken`.
    let plain = config
        .get("auths")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, entry)| {
            ["auth", "identitytoken", "password"].iter().any(|k| {
                entry
                    .get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.is_empty())
            })
        })
        .count();
    Ok(match plain {
        0 => Outcome::pass(format!("no registry password in {shown_path}")),
        1 => Outcome::fail(format!(
            "1 registry login stored in plain text in {shown_path}"
        )),
        n => Outcome::fail(format!(
            "{n} registry logins stored in plain text in {shown_path}"
        )),
    })
}
