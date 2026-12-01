//! os.privacy-permissions: how many apps hold each sensitive Privacy & Security permission.
//! Reads the same databases as `--list-permissions`, which lists the apps by name.

use crate::engine::check::{Category, Check, Outcome, Problem};
use crate::engine::ctx::Ctx;
use crate::permissions;

pub static CHECKS: &[Check] = &[Check {
    id: "os.privacy-permissions",
    category: Category::OsSecurity,
    name: "Privacy permissions",
    rationale: "Apps with Full Disk Access, Accessibility, Screen Recording or Input Monitoring \
                can read everything or control the Mac. A terminal or IDE that holds them passes \
                them on to everything it starts, including AI agents. Fewer is better.",
    fix: "Run `zaza --list-permissions` to see the apps, then remove the ones you don't need in \
          System Settings → Privacy & Security.",
    gates: &[],
    sudo_commands: &[],
    run: privacy_permissions,
}];

/// The permissions counted, in report order.
const COUNTED: &[&str] = &[
    "Full Disk Access",
    "Accessibility",
    "Screen Recording",
    "Input Monitoring",
    "Automation",
    "Developer Tools",
    "Camera",
    "Microphone",
];

fn privacy_permissions(ctx: &Ctx) -> Result<Outcome, Problem> {
    let grants = permissions::grants(ctx).map_err(|_| {
        Problem::skip(
            "needs Full Disk Access for your terminal (System Settings → Privacy & Security → \
             Full Disk Access)",
        )
    })?;
    let counts: Vec<String> = COUNTED
        .iter()
        .map(|permission| {
            let apps = grants
                .values()
                .filter(|labels| {
                    labels
                        .iter()
                        .any(|l| l.strip_suffix(" (limited)").unwrap_or(l) == *permission)
                })
                .count();
            format!("{permission} {apps}")
        })
        .collect();
    Ok(Outcome::info(format!(
        "apps per permission: {}",
        counts.join(", ")
    )))
}
