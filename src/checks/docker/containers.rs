//! Docker containers: who can use the Docker socket, and what running containers may do
//! (privileges, mounts, root user, image age). Docker Desktop runs the engine as root in a
//! Linux VM; anything that reaches the socket controls that VM and the folders shared with it.

use super::{cli, engine, inspect, installed, running_containers};
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub static CHECKS: &[Check] = &[
    Check {
        id: "docker.socket-access",
        category: Category::DockerSecurity,
        name: "Docker socket permissions",
        rationale: "Whoever can write to the Docker socket can start a privileged container, \
                    which means root in the Docker VM and access to every folder shared with it. \
                    On macOS every user is in the `staff` group, so a group-writable socket is \
                    open to all local users.",
        fix: "Run `chmod go-w` on the socket listed, and restart Docker Desktop.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: socket_access,
    },
    Check {
        id: "docker.risky-containers",
        category: Category::DockerSecurity,
        name: "Risky running containers",
        rationale: "A privileged container, or one with the Docker socket mounted, can take over \
                    the Docker VM. Host networking, extra capabilities or your whole home folder \
                    shared with a container give it far more than it usually needs.",
        fix: "Restart the container without `--privileged`, `-v /var/run/docker.sock:…`, \
              `--network host`, `--pid host` or `--cap-add`, and share only the project folder \
              it needs (`docker ps` lists the running containers).",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: risky_containers,
    },
    Check {
        id: "docker.root-containers",
        category: Category::DockerSecurity,
        name: "Containers running as root",
        rationale: "Most images run as root unless they set a `USER`. Root in a container is \
                    not root on the Mac, but a container escape or a shared folder then acts \
                    with root rights in the VM.",
        fix: "Prefer images that set a non-root `USER`, or run them with `--user <uid>:<gid>`.",
        gates: &[],
        sudo_commands: &[],
        run: root_containers,
    },
    Check {
        id: "docker.old-images",
        category: Category::DockerSecurity,
        name: "Old container images",
        rationale: "An image is a snapshot of an operating system and its packages; one built \
                    months ago lacks every security fix since. Old images also stay ready to \
                    run again.",
        fix: "Pull or rebuild the images you still use, and remove unused old ones with \
              `docker image prune -a --filter until=2160h` (unused and older than 90 days).",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: old_images,
    },
];

/// An image older than this misses security fixes.
const MAX_IMAGE_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

const NOT_RUNNING: &str = "Docker is not running; containers not checked";

// ---- docker.socket-access ---------------------------------------------------------------

fn socket_access(ctx: &Ctx) -> Result<Outcome, Problem> {
    installed(ctx)?;
    let sockets = [
        ctx.home().join(".docker/run/docker.sock"),
        PathBuf::from("/var/run/docker.sock"),
    ];
    let mut found = false;
    let mut open = Vec::new();
    for socket in &sockets {
        let Some(mode) = ctx.mode(socket)? else {
            continue;
        };
        found = true;
        if mode & 0o022 != 0 {
            open.push(format!("{} ({mode:o})", ctx.tilde(socket)));
        }
    }
    if !found {
        return Err(Problem::skip("no Docker socket (Docker is not running)"));
    }
    Ok(if open.is_empty() {
        Outcome::pass("only you can use the Docker socket")
    } else {
        Outcome::fail(format!("writable by other users: {}", open.join(", ")))
    })
}

// ---- docker.risky-containers ------------------------------------------------------------

fn risky_containers(ctx: &Ctx) -> Result<Outcome, Problem> {
    let cli = cli(ctx)?;
    let Some(containers) = running_containers(ctx, &cli)? else {
        return Ok(Outcome::info(NOT_RUNNING));
    };
    if containers.is_empty() {
        return Ok(Outcome::pass("no running containers"));
    }
    // (reason, is it a Fail, how many containers)
    let mut reasons: Vec<(&str, bool, usize)> = vec![
        ("privileged", true, 0),
        ("Docker socket mounted", true, 0),
        ("host network", false, 0),
        ("host process namespace", false, 0),
        ("extra capabilities", false, 0),
        ("home folder or disk shared", false, 0),
    ];
    for c in &containers {
        let host = &c["HostConfig"];
        let mounts = c["Mounts"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let flags = [
            host["Privileged"].as_bool() == Some(true),
            mounts.iter().any(mounts_docker_socket),
            host["NetworkMode"].as_str() == Some("host"),
            host["PidMode"].as_str() == Some("host"),
            host["CapAdd"]
                .as_array()
                .is_some_and(|caps| !caps.is_empty()),
            mounts.iter().any(|m| shares_too_much(ctx.home(), m)),
        ];
        for (reason, flag) in reasons.iter_mut().zip(flags) {
            if flag {
                reason.2 += 1;
            }
        }
    }
    // One detail with every reason, Fail reasons first; the worst one sets the status.
    let found: Vec<&(&str, bool, usize)> = reasons.iter().filter(|(_, _, n)| *n > 0).collect();
    if found.is_empty() {
        return Ok(Outcome::pass(format!(
            "{} running, none privileged or with risky mounts",
            containers.len()
        )));
    }
    let detail = format!(
        "running containers: {}",
        found
            .iter()
            .map(|(r, _, n)| format!("{r} ({n})"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(if found.iter().any(|(_, fail, _)| *fail) {
        Outcome::fail(detail)
    } else {
        Outcome::warn(detail)
    })
}

fn mounts_docker_socket(mount: &Value) -> bool {
    ["Source", "Destination"]
        .iter()
        .filter_map(|k| mount[*k].as_str())
        .any(|p| p.ends_with("/docker.sock"))
}

/// A bind mount of `/`, `/Users` or the home folder itself (Docker Desktop shows the Mac path).
fn shares_too_much(home: &Path, mount: &Value) -> bool {
    if mount["Type"].as_str() != Some("bind") {
        return false;
    }
    let Some(source) = mount["Source"].as_str() else {
        return false;
    };
    let source = Path::new(source.trim_end_matches('/'));
    source.as_os_str().is_empty()
        || source == Path::new("/Users")
        || source == home
        || source == Path::new("/host_mnt").join(home.strip_prefix("/").unwrap_or(home))
}

// ---- docker.root-containers -------------------------------------------------------------

fn root_containers(ctx: &Ctx) -> Result<Outcome, Problem> {
    let cli = cli(ctx)?;
    let Some(containers) = running_containers(ctx, &cli)? else {
        return Ok(Outcome::info(NOT_RUNNING));
    };
    let root = containers
        .iter()
        .filter(|c| {
            runs_as_root(
                c.pointer("/Config/User")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )
        })
        .count();
    Ok(match (root, containers.len()) {
        (_, 0) => Outcome::pass("no running containers"),
        (0, n) => Outcome::pass(format!("none of {n} running containers runs as root")),
        (r, n) => Outcome::info(format!("{r} of {n} running containers run as root")),
    })
}

/// `Config.User` is empty (the image default, root) or names root by name or uid 0.
fn runs_as_root(user: &str) -> bool {
    let name = user.split(':').next().unwrap_or("").trim();
    matches!(name, "" | "root" | "0")
}

// ---- docker.old-images ------------------------------------------------------------------

fn old_images(ctx: &Ctx) -> Result<Outcome, Problem> {
    let cli = cli(ctx)?;
    let Some(ids) = engine(ctx, &cli, &["image", "ls", "-q", "--no-trunc"])? else {
        return Ok(Outcome::info("Docker is not running; images not checked"));
    };
    let images = inspect(ctx, &cli, "image inspect", &ids)?;
    let in_use: Vec<String> = running_containers(ctx, &cli)?
        .unwrap_or_default()
        .iter()
        .filter_map(|c| c["Image"].as_str().map(str::to_string))
        .collect();
    let now = ctx.now();
    let mut old = 0;
    let mut old_in_use = 0;
    for image in &images {
        let created = image["Created"]
            .as_str()
            .ok_or_else(|| Problem::error("`docker image inspect` has no Created date"))?;
        // Reproducible builds set the date to 1970 or year 1; their age is unknown.
        let Some(created) = parse_rfc3339(created).filter(|t| *t > year_2000()) else {
            continue;
        };
        if now.duration_since(created).unwrap_or_default() > MAX_IMAGE_AGE {
            old += 1;
            if image["Id"]
                .as_str()
                .is_some_and(|id| in_use.iter().any(|u| u == id))
            {
                old_in_use += 1;
            }
        }
    }
    let days = MAX_IMAGE_AGE.as_secs() / (24 * 60 * 60);
    Ok(match old {
        0 => Outcome::pass(format!(
            "{} images, none older than {days} days",
            images.len()
        )),
        n => {
            let plural = if n == 1 { "image" } else { "images" };
            let use_note = match old_in_use {
                0 => String::new(),
                u => format!(", {u} used by a running container"),
            };
            Outcome::warn(format!(
                "{n} {plural} older than {days} days{use_note}; remove unused ones with \
                 `docker image prune -a --filter until=2160h`"
            ))
        }
    })
}

fn year_2000() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(946_684_800)
}

/// Parses an RFC 3339 time as Docker prints it (`2026-08-01T12:34:56.123456789Z`, or with a
/// `+02:00` offset). Fractions are ignored. `None` for anything else, including years
/// before 1970.
pub(crate) fn parse_rfc3339(s: &str) -> Option<SystemTime> {
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(range)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, min, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if s.get(4..5)? != "-" || s.get(7..8)? != "-" || !matches!(s.get(10..11)?, "T" | "t" | " ") {
        return None;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let rest = s.get(19..)?;
    let zone = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = match zone {
        "Z" | "z" => 0,
        _ => {
            let sign = match zone.get(0..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            let h: i64 = zone.get(1..3)?.parse().ok()?;
            let m: i64 = zone.get(4..6)?.parse().ok()?;
            if zone.get(3..4)? != ":" || zone.len() != 6 {
                return None;
            }
            sign * (h * 3600 + m * 60)
        }
    };
    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec - offset;
    u64::try_from(secs)
        .ok()
        .map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
