//! os.sharing: the services under System Settings → General → Sharing, plus AirPlay Receiver.
//! Each is read without sudo: launchd jobs that only exist while a service is on,
//! preference files, and Apple's own status tools.

use super::part;
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::{Ctx, unexpected};
use std::path::Path;

const LAUNCHCTL: &str = "/bin/launchctl";
const CUPSCTL: &str = "/usr/sbin/cupsctl";
const ASSET_CACHE: &str = "/usr/bin/AssetCacheManagerUtil";
const REMOTE_MANAGEMENT_FLAG: &str =
    "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd";

pub static CHECKS: &[Check] = &[Check {
    id: "os.sharing",
    category: Category::OsSecurity,
    name: "Sharing services",
    rationale: "Every sharing service is a way into the Mac over the network: remote login, \
                screen control, files, printers, media, internet connection. On a laptop that \
                joins other people's networks they should all be off unless you use them right \
                now. AirPlay Receiver is on by default and limited to your own devices, so it \
                only warns.",
    fix: "System Settings → General → Sharing: turn off every service you don't use. \
          AirPlay Receiver: System Settings → General → AirDrop & Handoff.",
    gates: &[Status::Fail, Status::Warn],
    sudo_commands: &[],
    run: sharing,
}];

/// Services backed by a launchd job that is loaded only while the service is on.
const LAUNCHD_SERVICES: &[(&str, &str)] = &[
    ("com.openssh.sshd", "Remote Login (SSH)"),
    ("com.apple.screensharing", "Screen Sharing"),
    ("com.apple.smbd", "File Sharing"),
    ("com.apple.AEServer", "Remote Apple Events"),
];

fn sharing(ctx: &Ctx) -> Result<Outcome, Problem> {
    let mut parts: Vec<Outcome> = LAUNCHD_SERVICES
        .iter()
        .map(|(job, name)| part(launchd_service(ctx, job, name)))
        .collect();
    parts.extend(
        [
            remote_management(ctx),
            internet_sharing(ctx),
            printer_sharing(ctx),
            media_sharing(ctx),
            bluetooth_sharing(ctx),
            content_caching(ctx),
            airplay_receiver(ctx),
        ]
        .into_iter()
        .map(part),
    );
    let on: Vec<Outcome> = parts
        .iter()
        .filter(|p| p.status != Status::Pass)
        .cloned()
        .collect();
    if on.is_empty() {
        return Ok(Outcome::pass("all sharing services are off"));
    }
    Ok(worst(on))
}

fn off(name: &str) -> Outcome {
    Outcome::pass(format!("{name} is off"))
}

fn on(name: &str) -> Outcome {
    Outcome::fail(format!("{name} is on"))
}

fn launchd_service(ctx: &Ctx, job: &str, name: &str) -> Result<Outcome, Problem> {
    let out = ctx.run(LAUNCHCTL, &["print", &format!("system/{job}")])?;
    match out.code {
        0 => Ok(on(name)),
        // 113: "Could not find service" in the system domain.
        113 => Ok(off(name)),
        _ => Err(unexpected(LAUNCHCTL, &out, "unexpected exit code")),
    }
}

fn remote_management(ctx: &Ctx) -> Result<Outcome, Problem> {
    let name = "Remote Management";
    Ok(match ctx.read_file(Path::new(REMOTE_MANAGEMENT_FLAG))? {
        Some(text) if text.trim() == "enabled" => on(name),
        _ => off(name),
    })
}

fn internet_sharing(ctx: &Ctx) -> Result<Outcome, Problem> {
    let name = "Internet Sharing";
    let nat = ctx.defaults_read(
        "/Library/Preferences/SystemConfiguration/com.apple.nat",
        "NAT",
    )?;
    Ok(match nat {
        Some(dict) if dict.contains("Enabled = 1;") => on(name),
        _ => off(name),
    })
}

fn printer_sharing(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run_ok(CUPSCTL, &[])?;
    let text = out.text();
    if text.contains("_share_printers=1") {
        Ok(on("Printer Sharing"))
    } else if text.contains("_share_printers=0") {
        Ok(off("Printer Sharing"))
    } else {
        Err(unexpected(CUPSCTL, &out, "unexpected output"))
    }
}

fn media_sharing(ctx: &Ctx) -> Result<Outcome, Problem> {
    let mut enabled = false;
    for key in ["home-sharing-enabled", "public-sharing-enabled"] {
        enabled |= ctx
            .defaults_read("com.apple.amp.mediasharingd", key)?
            .as_deref()
            == Some("1");
    }
    Ok(if enabled {
        on("Media Sharing")
    } else {
        off("Media Sharing")
    })
}

fn bluetooth_sharing(ctx: &Ctx) -> Result<Outcome, Problem> {
    let value = ctx.defaults_read_host("com.apple.Bluetooth", "PrefKeyServicesEnabled")?;
    Ok(if value.as_deref() == Some("1") {
        on("Bluetooth Sharing")
    } else {
        off("Bluetooth Sharing")
    })
}

fn content_caching(ctx: &Ctx) -> Result<Outcome, Problem> {
    let out = ctx.run(ASSET_CACHE, &["status"])?;
    let text = out.text();
    if text.contains("Activated: true") {
        Ok(on("Content Caching"))
    } else if text.contains("Activated: false") {
        Ok(off("Content Caching"))
    } else {
        Err(unexpected(ASSET_CACHE, &out, "unexpected output"))
    }
}

/// On by default since macOS 12. Which devices may use it (your own, the network, everyone)
/// is not read yet, so "on" is a Warn.
fn airplay_receiver(ctx: &Ctx) -> Result<Outcome, Problem> {
    // Apple's own key name is misspelled ("Reciever"); newer macOS writes both spellings.
    let mut value = None;
    for key in ["AirplayRecieverEnabled", "AirplayReceiverEnabled"] {
        if value.is_none() {
            value = ctx.defaults_read_host("com.apple.controlcenter", key)?;
        }
    }
    Ok(match value.as_deref() {
        Some("0") => off("AirPlay Receiver"),
        Some("1") => Outcome::warn("AirPlay Receiver is on"),
        _ => Outcome::warn("AirPlay Receiver is on (macOS default)"),
    })
}
