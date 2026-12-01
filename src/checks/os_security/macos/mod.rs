//! macOS OS Security checks. Every command here was verified to work without sudo.

pub mod privacy;
pub mod sharing;

use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::{Ctx, unexpected};
use std::time::Duration;

const SW_VERS: &str = "/usr/bin/sw_vers";
const SOFTWAREUPDATE: &str = "/usr/sbin/softwareupdate";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SPCTL: &str = "/usr/sbin/spctl";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";
const FDESETUP: &str = "/usr/bin/fdesetup";
const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const SYSADMINCTL: &str = "/usr/sbin/sysadminctl";

const SOFTWARE_UPDATE_PREFS: &str = "/Library/Preferences/com.apple.SoftwareUpdate";
const LOGIN_WINDOW_PREFS: &str = "/Library/Preferences/com.apple.loginwindow";
const XPROTECT_INFO: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";

/// Latest macOS major version known to this build (see `.cargo/config.toml`).
pub const LATEST_MACOS_MAJOR: &str = env!("ZAZA_LATEST_MACOS_MAJOR");

/// Parsed at compile time, so a bad value fails the build instead of a scan.
const LATEST_MAJOR: u32 = match u32::from_str_radix(LATEST_MACOS_MAJOR, 10) {
    Ok(v) => v,
    Err(_) => panic!("ZAZA_LATEST_MACOS_MAJOR must be a number"),
};

/// `softwareupdate --list` asks Apple's servers and can be slow.
const SOFTWAREUPDATE_TIMEOUT: Duration = Duration::from_secs(90);

/// The core macOS checks; `all()` adds sharing and privacy.
pub static CHECKS: &[Check] = &[
    Check {
        id: "os.version",
        category: Category::OsSecurity,
        name: "macOS version",
        rationale: "Apple fixes actively exploited vulnerabilities in minor and patch releases, \
                    and only fully supports the latest major version.",
        fix: "System Settings → General → Software Update: install pending updates and upgrade \
              to the latest macOS.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: version,
    },
    Check {
        id: "os.auto-updates",
        category: Category::OsSecurity,
        name: "Automatic updates",
        rationale: "Security responses and XProtect data only arrive quickly when automatic \
                    updates are on.",
        fix: "System Settings → General → Software Update → Automatic Updates: turn everything on.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: auto_updates,
    },
    Check {
        id: "os.default-security",
        category: Category::OsSecurity,
        name: "Built-in protections",
        rationale: "System Integrity Protection, the signed system volume, Gatekeeper, XProtect and \
                    Secure Boot stop malware from modifying macOS or running unsigned code.",
        fix: "Re-enable the protection that is off. SIP, the signed system volume and Secure Boot \
              are changed from macOS Recovery; Gatekeeper with `sudo spctl --global-enable`.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: default_security,
    },
    Check {
        id: "os.disk-encryption",
        category: Category::OsSecurity,
        name: "FileVault",
        rationale: "Without disk encryption anyone with the laptop can read all data, \
                    including credentials and source code.",
        fix: "System Settings → Privacy & Security → FileVault: turn on.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: disk_encryption,
    },
    Check {
        id: "os.firewall",
        category: Category::OsSecurity,
        name: "Firewall",
        rationale: "The Firewall blocks unsolicited incoming connections, for example to dev \
                    servers and local AI model servers; Stealth Mode hides the Mac from scans.",
        fix: "System Settings → Network → Firewall: turn on, and enable Stealth Mode in Options.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: firewall,
    },
    Check {
        id: "os.login",
        category: Category::OsSecurity,
        name: "Login and screen lock",
        rationale: "Automatic login or a missing screen lock gives anyone at the keyboard your \
                    session, including unlocked AI agents and terminals.",
        fix: "System Settings → Users & Groups: turn off automatic login. System Settings → Lock \
              Screen: require a password immediately (at most 5 minutes) after sleep or screen saver.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: login,
    },
    Check {
        id: "os.airdrop",
        category: Category::OsSecurity,
        name: "AirDrop",
        rationale: "AirDrop open to everyone lets strangers nearby send files to your Mac.",
        fix: "Control Centre → AirDrop: choose Contacts Only or turn it off.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: airdrop,
    },
];

/// Every macOS check, in report order.
pub fn all() -> Vec<&'static Check> {
    CHECKS
        .iter()
        .chain(sharing::CHECKS)
        .chain(privacy::CHECKS)
        .collect()
}

// ---- os.version -------------------------------------------------------------------------

type Version = (u32, u32, u32);

fn parse_version(s: &str) -> Option<Version> {
    let numeric: String = s
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = numeric.split('.').filter(|p| !p.is_empty());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    let patch = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    Some((major, minor, patch))
}

fn version(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run_ok(SW_VERS, &["-productVersion"])?;
    let raw = out.stdout.trim();
    let installed =
        parse_version(raw).ok_or_else(|| unexpected(SW_VERS, &out, "unexpected version"))?;
    let latest = LATEST_MAJOR;

    let mut parts = vec![match latest.checked_sub(installed.0) {
        None => Outcome::info(format!(
            "macOS {raw} is newer than this zaza knows (latest known: {latest})"
        )),
        Some(0) => Outcome::pass(format!("macOS {raw} is on latest major")),
        Some(1) => Outcome::warn(format!(
            "macOS {raw} is one major version behind ({latest})"
        )),
        Some(n) => Outcome::fail(format!(
            "macOS {raw} is {n} major versions behind ({latest})"
        )),
    }];

    match ctx.run_with_timeout(SOFTWAREUPDATE, &["--list"], SOFTWAREUPDATE_TIMEOUT) {
        Ok(out) if out.code == 0 => parts.push(pending_updates(installed, &out.text())),
        Ok(out) => parts.push(Outcome::info(format!(
            "could not check for updates (softwareupdate exit {})",
            out.code
        ))),
        Err(Problem::Skip(m)) | Err(Problem::Error { message: m, .. }) => {
            parts.push(Outcome::info(format!("could not check for updates: {m}")))
        }
    }
    // Latest major and nothing pending: one message instead of two joined passes.
    if parts.iter().all(|p| p.status == Status::Pass) {
        return Ok(Outcome::pass(format!("macOS {raw} is up to date")));
    }
    Ok(worst(parts))
}

/// Classifies `softwareupdate --list` output against the installed version.
fn pending_updates(installed: Version, text: &str) -> Outcome {
    let mut minor = None;
    let mut patch = None;
    for line in text.lines().filter(|l| l.contains("Title: macOS")) {
        let Some(raw) = line
            .split("Version: ")
            .nth(1)
            .map(|rest| rest.split(',').next().unwrap_or("").trim())
        else {
            continue;
        };
        let Some(v) = parse_version(raw) else {
            continue;
        };
        if v.0 != installed.0 {
            continue; // a different major is an upgrade, handled by the major rule
        }
        if v.1 > installed.1 {
            minor = Some(raw.to_string());
        } else if v > installed || (v == installed && raw.contains('(')) {
            patch = Some(raw.to_string()); // includes Rapid Security Responses like "27.2 (a)"
        }
    }
    match (minor, patch) {
        (Some(v), _) => Outcome::fail(format!("minor update macOS {v} is available")),
        (None, Some(v)) => Outcome::warn(format!("patch update macOS {v} is available")),
        (None, None) => Outcome::pass("no macOS updates pending"),
    }
}

// ---- os.auto-updates --------------------------------------------------------------------

fn auto_updates(ctx: &Ctx) -> Result<Outcome, Problem> {
    let mut off = Vec::new();
    let schedule = ctx.run_ok(SOFTWAREUPDATE, &["--schedule"])?;
    let text = schedule.text().to_lowercase();
    if text.contains("turned off") || text.contains("is off") {
        off.push("checking for updates");
    } else if !(text.contains("turned on") || text.contains("is on")) {
        return Err(unexpected(SOFTWAREUPDATE, &schedule, "unexpected output"));
    }
    for (key, label) in [
        ("AutomaticDownload", "downloading updates"),
        (
            "AutomaticallyInstallMacOSUpdates",
            "installing macOS updates",
        ),
        ("CriticalUpdateInstall", "installing security responses"),
        ("ConfigDataInstall", "installing XProtect and system data"),
    ] {
        // A missing key means the macOS default; only an explicit 0 counts as off.
        if ctx.defaults_read(SOFTWARE_UPDATE_PREFS, key)?.as_deref() == Some("0") {
            off.push(label);
        }
    }
    Ok(if off.is_empty() {
        Outcome::pass("automatic updates are on")
    } else {
        Outcome::warn(format!("automatic {} off", off.join(", ")))
    })
}

// ---- os.default-security ----------------------------------------------------------------

fn default_security(ctx: &Ctx) -> Result<Outcome, Problem> {
    let parts = vec![
        part(sip(ctx)),
        part(ssv(ctx)),
        part(gatekeeper(ctx)),
        part(xprotect(ctx)),
        part(secure_boot(ctx)),
    ];
    Ok(worst(parts))
}

/// Turns one sub-check's problem into a partial outcome, so one failure doesn't hide others.
pub(crate) fn part(result: Result<Outcome, Problem>) -> Outcome {
    match result {
        Ok(o) => o,
        Err(Problem::Skip(m)) => Outcome::info(m),
        Err(Problem::Error { message, .. }) => Outcome::new(Status::Error, message),
    }
}

fn sip(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run(CSRUTIL, &["status"])?;
    let text = out.text();
    if text.contains("status: enabled.") {
        Ok(Outcome::pass("SIP on"))
    } else if text.contains("status: disabled") || text.contains("Custom Configuration") {
        Ok(Outcome::fail(
            "System Integrity Protection is off or partly off",
        ))
    } else {
        Err(unexpected(CSRUTIL, &out, "unexpected output"))
    }
}

fn ssv(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run(CSRUTIL, &["authenticated-root", "status"])?;
    let text = out.text();
    if text.contains("Authenticated Root status: enabled") {
        Ok(Outcome::pass("SSV on"))
    } else if text.contains("Authenticated Root status: disabled") {
        Ok(Outcome::fail("SSV is off"))
    } else {
        Err(unexpected(CSRUTIL, &out, "unexpected output"))
    }
}

fn gatekeeper(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run(SPCTL, &["--status"])?;
    let text = out.text();
    if text.contains("assessments enabled") {
        Ok(Outcome::pass("Gatekeeper on"))
    } else if text.contains("assessments disabled") {
        Ok(Outcome::fail("Gatekeeper is off"))
    } else {
        Err(unexpected(SPCTL, &out, "unexpected output"))
    }
}

fn xprotect(ctx: &Ctx) -> Result<Outcome, Problem> {
    match ctx.defaults_read(XPROTECT_INFO, "CFBundleShortVersionString")? {
        Some(v) => Ok(Outcome::pass(format!("XProtect {v}"))),
        None => Ok(Outcome::fail("XProtect is missing")),
    }
}

fn secure_boot(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run_ok(SYSTEM_PROFILER, &["-json", "SPiBridgeDataType"])?;
    let json: serde_json::Value = serde_json::from_str(&out.stdout)
        .map_err(|_| unexpected(SYSTEM_PROFILER, &out, "invalid JSON"))?;
    let policy = json
        .get("SPiBridgeDataType")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| items.iter().find_map(|i| i["ibridge_secure_boot"].as_str()));
    Ok(match policy {
        Some("Full Security") => Outcome::pass("Secure Boot: Full Security"),
        Some(other) => Outcome::fail(format!("Secure Boot: {other}")),
        None => Outcome::info("Secure Boot not reported (Intel Mac without T2 chip)"),
    })
}

// ---- os.disk-encryption -----------------------------------------------------------------

fn disk_encryption(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run_ok(FDESETUP, &["status"])?;
    let text = out.text();
    if text.contains("FileVault is On.") {
        Ok(Outcome::pass("FileVault is on"))
    } else if text.contains("in progress") {
        Ok(Outcome::warn(
            "FileVault encryption or decryption is in progress",
        ))
    } else if text.contains("FileVault is Off.") {
        Ok(Outcome::fail("FileVault is off"))
    } else {
        Err(unexpected(FDESETUP, &out, "unexpected output"))
    }
}

// ---- os.Firewall ------------------------------------------------------------------------

fn firewall(ctx: &Ctx) -> Result<Outcome, Problem> {
    let global = ctx.run_ok(SOCKETFILTERFW, &["--getglobalstate"])?;
    let text = global.text().to_lowercase();
    if text.contains("disabled") || text.contains("state = 0") {
        return Ok(Outcome::fail("Firewall is off"));
    }
    if !text.contains("enabled") {
        return Err(unexpected(SOCKETFILTERFW, &global, "unexpected output"));
    }
    let stealth = ctx.run_ok(SOCKETFILTERFW, &["--getstealthmode"])?;
    let text = stealth.text().to_lowercase();
    if text.contains("stealth mode is on") || text.contains("stealth mode enabled") {
        Ok(Outcome::pass("Firewall and Stealth Mode are on"))
    } else if text.contains("stealth mode is off") || text.contains("stealth mode disabled") {
        Ok(Outcome::warn("Firewall is on, Stealth Mode is off"))
    } else {
        Err(unexpected(SOCKETFILTERFW, &stealth, "unexpected output"))
    }
}

// ---- os.login ---------------------------------------------------------------------------

const MAX_SCREEN_LOCK_DELAY_SECS: u32 = 300;

fn login(ctx: &Ctx) -> Result<Outcome, Problem> {
    let mut parts = Vec::new();
    // Report only that auto-login is on, never the user name.
    if ctx
        .defaults_read(LOGIN_WINDOW_PREFS, "autoLoginUser")?
        .is_some()
    {
        parts.push(Outcome::fail("automatic login is on"));
    }
    let out = ctx.run(SYSADMINCTL, &["-screenLock", "status"])?;
    let text = out.text();
    parts.push(if text.contains("screenLock is off") {
        Outcome::fail("screen lock is off")
    } else if text.contains("delay is immediate") {
        Outcome::pass("screen locks immediately")
    } else if let Some(secs) = text
        .split("delay is ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse::<u32>().ok())
    {
        if secs <= MAX_SCREEN_LOCK_DELAY_SECS {
            Outcome::pass(format!("screen locks after {secs} s"))
        } else {
            Outcome::warn(format!("screen locks only after {} min", secs.div_ceil(60)))
        }
    } else {
        return Err(unexpected(SYSADMINCTL, &out, "unexpected output"));
    });
    if parts.iter().all(|p| p.status == Status::Pass) {
        parts.insert(0, Outcome::pass("no automatic login"));
    }
    Ok(worst(parts))
}

// ---- os.airdrop -------------------------------------------------------------------------

fn airdrop(ctx: &Ctx) -> Result<Outcome, Problem> {
    let mode = ctx.defaults_read("com.apple.sharingd", "DiscoverableMode")?;
    match mode.as_deref() {
        None => Ok(Outcome::pass("AirDrop: Contacts Only (default)")),
        Some("Off") => Ok(Outcome::pass("AirDrop is off")),
        Some("Contacts Only") => Ok(Outcome::pass("AirDrop: Contacts Only")),
        Some("Everyone") => Ok(Outcome::fail("AirDrop is visible to everyone")),
        Some(other) => Err(Problem::error(format!("unexpected AirDrop mode '{other}'"))),
    }
}
