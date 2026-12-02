//! Network Security: services listening on the network, plain-text network credentials.

use crate::checks::support::{macos_only, unix_only};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::{Ctx, unexpected};
use std::collections::BTreeMap;

const NETSTAT: &str = "/usr/sbin/netstat";
const LSOF: &str = "/usr/sbin/lsof";

pub static CHECKS: &[Check] = &[
    Check {
        id: "net.listening-ports",
        category: Category::NetworkSecurity,
        name: "Listening ports",
        rationale: "A service listening on all interfaces can be reached by everyone on the same \
                    network (office, café, hotel Wi-Fi): dev servers, databases in Docker, local \
                    AI model servers and MCP servers often have no authentication at all.",
        fix: "Bind the service to 127.0.0.1 (for Docker: `-p 127.0.0.1:8080:80`), stop it when \
              you don't need it, or keep the macOS Firewall on so it blocks incoming connections.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: listening_ports,
    },
    Check {
        id: "net.netrc",
        category: Category::NetworkSecurity,
        name: "~/.netrc",
        rationale: "~/.netrc holds logins for curl, git, ftp and other tools in plain text; any \
                    program you run, including AI agents, can read it.",
        fix: "Move the passwords into the keychain or a credential helper and delete them from \
              ~/.netrc; keep the file at `chmod 600`. Revoke tokens that were stored there.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: netrc,
    },
];

// ---- net.listening-ports ----------------------------------------------------------------

/// macOS daemons that listen on all interfaces by design. They are reported as Info: the
/// sharing services behind most of them have their own check (`os.sharing`).
const APPLE_DAEMONS: &[&str] = &[
    "rapportd",
    "ControlCenter",
    "mDNSResponder",
    "sharingd",
    "launchd",
    "AirPlayXPCHelper",
    "screensharingd",
    "smbd",
    "sshd",
    "cupsd",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listener {
    pub port: u16,
    /// Reachable from other machines: not bound to a loopback address.
    pub exposed: bool,
    pub process: Option<String>,
}

/// Every listening TCP socket, from `netstat` and `lsof` combined. `netstat -anv` sees all
/// users' sockets without sudo, but some macOS versions give it no output when its parent is
/// not an Apple-signed binary (a locally built zaza). `lsof` always works but sees only your
/// own processes without sudo. `complete` is false when netstat gave nothing.
pub(crate) struct Listeners {
    pub sockets: Vec<Listener>,
    pub complete: bool,
}

pub(crate) fn listeners(ctx: &Ctx) -> Result<Listeners, Problem> {
    let netstat = ctx.run_ok(NETSTAT, &["-anv", "-p", "tcp"])?;
    let complete = netstat.stdout.contains("Local Address");
    let from_lsof = ctx
        .run(
            LSOF,
            &["+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"],
        )
        .ok()
        .filter(|out| out.code == 0 || !out.stdout.is_empty())
        .map(|out| parse_lsof(&out.stdout));
    if !complete && from_lsof.is_none() {
        return Err(unexpected(NETSTAT, &netstat, "no output"));
    }
    // lsof first: its process names are complete, netstat truncates them.
    let mut sockets = from_lsof.unwrap_or_default();
    sockets.extend(parse_netstat(&netstat.stdout));
    Ok(Listeners { sockets, complete })
}

fn listening_ports(ctx: &Ctx) -> Result<Outcome, Problem> {
    macos_only(ctx)?;
    let Listeners { sockets, complete } = listeners(ctx)?;

    // One entry per port: exposed if any of its sockets is; the first name found wins.
    let mut ports: BTreeMap<u16, (bool, Option<String>)> = BTreeMap::new();
    for l in sockets {
        let entry = ports.entry(l.port).or_insert((false, None));
        entry.0 |= l.exposed;
        if entry.1.is_none() {
            entry.1 = l.process;
        }
    }
    let total = ports.len();
    let mut apps = Vec::new();
    let mut system = Vec::new();
    for (port, (exposed, process)) in ports {
        if !exposed {
            continue;
        }
        let label = match &process {
            Some(name) => format!("{port} ({name})"),
            None => port.to_string(),
        };
        if process
            .as_deref()
            .is_some_and(|p| APPLE_DAEMONS.contains(&p))
        {
            system.push(label);
        } else {
            apps.push(label);
        }
    }
    let scope = if complete {
        ""
    } else {
        " (your own processes only: netstat gave no output)"
    };
    let mut parts = Vec::new();
    if !apps.is_empty() {
        parts.push(Outcome::warn(format!(
            "reachable from the network: {}{scope}",
            apps.join(", ")
        )));
    }
    if !system.is_empty() {
        parts.push(Outcome::info(format!(
            "macOS services on the network: {}{scope}",
            system.join(", ")
        )));
    }
    if parts.is_empty() {
        parts.push(Outcome::pass(format!(
            "{total} listening port(s), all on this Mac only (localhost){scope}"
        )));
    }
    Ok(worst(parts))
}

/// LISTEN lines of `netstat -anv -p tcp`, e.g.
/// `tcp4  0  0  *.5000  *.*  LISTEN  0  0  131072  131072  ControlCenter:612  …`.
pub(crate) fn parse_netstat(text: &str) -> Vec<Listener> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            if !words.first()?.starts_with("tcp") || words.get(5) != Some(&"LISTEN") {
                return None;
            }
            let (address, port) = words.get(3)?.rsplit_once('.')?;
            Some(Listener {
                port: port.parse().ok()?,
                exposed: !is_loopback(address),
                process: netstat_process(&words),
            })
        })
        .collect()
}

/// The `name:pid` column after the four numeric columns rxbytes, txbytes, rhiwat, shiwat.
/// Names may contain spaces (`Google Chrome He:39363`), so the words up to the first one
/// ending in `:<pid>` are joined.
fn netstat_process(words: &[&str]) -> Option<String> {
    let rest = words.get(10..)?;
    let end = rest.iter().position(|w| {
        w.rsplit_once(':')
            .is_some_and(|(_, pid)| !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()))
    })?;
    let mut name = rest.get(..=end)?.join(" ");
    name.truncate(name.rfind(':')?);
    (!name.is_empty()).then_some(name)
}

/// `lsof -F cn` output: `c<command>` starts a process, `n<address>:<port>` per socket.
fn parse_lsof(text: &str) -> Vec<Listener> {
    let mut sockets = Vec::new();
    let mut command: Option<String> = None;
    for line in text.lines() {
        if let Some(c) = line.strip_prefix('c') {
            command = Some(c.to_string());
        } else if let Some(name) = line.strip_prefix('n')
            && let Some((address, port)) = name.rsplit_once(':')
            && let Ok(port) = port.parse()
        {
            let address = address.trim_start_matches('[').trim_end_matches(']');
            sockets.push(Listener {
                port,
                exposed: !is_loopback(address),
                process: command.clone(),
            });
        }
    }
    sockets
}

fn is_loopback(address: &str) -> bool {
    address.starts_with("127.")
        || address == "::1"
        || address == "localhost"
        || address.ends_with("%lo0")
}

// ---- net.netrc ------------------------------------------------------------------------

fn netrc(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let path = ctx.home().join(".netrc");
    let Some(text) = ctx.read_file(&path)? else {
        return Ok(Outcome::pass("no ~/.netrc"));
    };
    let mut parts = Vec::new();
    // Only the keyword is looked for; the values are never kept or shown.
    let passwords = text.split_whitespace().filter(|w| *w == "password").count();
    if passwords > 0 {
        parts.push(Outcome::fail(format!(
            "~/.netrc holds {passwords} password(s) in plain text"
        )));
    }
    if let Some(mode) = ctx.mode(&path)?
        && mode & 0o077 != 0
    {
        parts.push(Outcome::fail(format!(
            "~/.netrc is {mode:o}, should be 600"
        )));
    }
    if parts.is_empty() {
        parts.push(Outcome::info("~/.netrc exists, without passwords"));
    }
    Ok(worst(parts))
}
