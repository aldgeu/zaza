//! OS Security. Checks differ completely per OS family, so each family has its own file.
//! The OS is chosen at runtime (not with `cfg`) so every family's checks compile and are
//! tested on any CI runner against recorded output.

mod macos;

use crate::engine::check::{Category, Check, Outcome, Problem};
use crate::engine::ctx::{Ctx, Os};
use std::path::Path;

pub fn all() -> Vec<&'static Check> {
    let mut checks = vec![&PLATFORM];
    checks.extend(macos::CHECKS);
    checks
}

pub fn for_os(os: &Os) -> Vec<&'static Check> {
    let mut checks = vec![&PLATFORM];
    match os {
        Os::Macos => checks.extend(macos::CHECKS),
        _ => checks.push(&NOT_YET),
    }
    checks
}

pub static PLATFORM: Check = Check {
    id: "os.platform",
    category: Category::OsSecurity,
    name: "Platform",
    rationale: "Which operating system and version zaza is checking.",
    fix: "Nothing to fix.",
    gates: &[],
    sudo_commands: &[],
    run: platform,
};

static NOT_YET: Check = Check {
    id: "os.unsupported",
    category: Category::OsSecurity,
    name: "OS checks",
    rationale: "OS Security checks exist for macOS only so far.",
    fix: "Nothing to fix.",
    gates: &[],
    sudo_commands: &[],
    run: |_| Ok(Outcome::skip("OS Security checks are macOS only for now")),
};

fn platform(ctx: &Ctx) -> Result<Outcome, Problem> {
    let arch = ctx.arch();
    let name = match ctx.os() {
        Os::Macos => {
            let out = ctx.run_ok("/usr/bin/sw_vers", &["-productVersion"])?;
            format!("macOS {}", out.stdout.trim())
        }
        Os::Linux => ctx
            .read_file(Path::new("/etc/os-release"))?
            .and_then(|text| {
                text.lines()
                    .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                    .map(|v| v.trim_matches('"').to_string())
            })
            .unwrap_or_else(|| "Linux".to_string()),
        other => other.name().to_string(),
    };
    Ok(Outcome::info(format!("{name} ({arch})")))
}
