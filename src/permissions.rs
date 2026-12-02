//! `--list-permissions`: which apps hold Privacy & Security (TCC) permissions. Read-only.

use crate::engine::ctx::{Ctx, Os};
use std::collections::BTreeMap;

const SQLITE3: &str = "/usr/bin/sqlite3";
const SYSTEM_DB: &str = "/Library/Application Support/com.apple.TCC/TCC.db";
const USER_DB: &str = "Library/Application Support/com.apple.TCC/TCC.db";
const QUERY: &str = "SELECT client, service, auth_value FROM access WHERE auth_value > 0;";

/// Granted permissions per app (bundle id or path), each a readable label such as
/// "Full Disk Access" or "Camera (limited)". Without Full Disk Access for the terminal the
/// databases cannot be read and the error explains where to grant it.
pub fn grants(ctx: &Ctx) -> Result<BTreeMap<String, Vec<String>>, String> {
    if *ctx.os() != Os::Macos {
        return Err("--list-permissions is macOS only".into());
    }
    let user_db = ctx.home().join(USER_DB);
    let mut apps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for db in [
        user_db.to_string_lossy().into_owned(),
        SYSTEM_DB.to_string(),
    ] {
        let out = ctx
            .run(SQLITE3, &["-readonly", "-separator", "|", &db, QUERY])
            .map_err(|p| p.to_string())?;
        if out.code != 0 {
            return Err(format!(
                "Cannot read the privacy database ({}).\n\
                 macOS protects it: give your terminal app Full Disk Access in\n\
                 System Settings → Privacy & Security → Full Disk Access, then run this again.\n\
                 zaza only reads the database; it never changes permissions.",
                ctx.tilde(std::path::Path::new(&db))
            ));
        }
        for line in out.stdout.lines() {
            let mut cols = line.split('|');
            let (Some(client), Some(service), Some(auth)) = (cols.next(), cols.next(), cols.next())
            else {
                continue;
            };
            let mut label = service_label(service);
            if auth == "3" {
                label.push_str(" (limited)");
            }
            let entry = apps.entry(client.to_string()).or_default();
            if !entry.contains(&label) {
                entry.push(label);
            }
        }
    }
    Ok(apps)
}

/// Returns the report text, or an explanation of why it could not be read.
pub fn list(ctx: &Ctx) -> Result<String, String> {
    let apps = grants(ctx)?;
    let (apple, others): (Vec<_>, Vec<_>) = apps.into_iter().partition(|(c, _)| is_apple(c));
    let mut text = String::from(
        "Apps with Privacy & Security permissions (read-only; zaza changes nothing)\n",
    );
    for (title, group) in [("Non-Apple apps", others), ("Apple apps", apple)] {
        text.push_str(&format!("\n{title} ({})\n", group.len()));
        if group.is_empty() {
            text.push_str("  none\n");
        }
        for (client, services) in group {
            text.push_str(&format!("  {client:<45} {}\n", services.join(", ")));
        }
    }
    Ok(text)
}

fn is_apple(client: &str) -> bool {
    client.starts_with("com.apple.")
        || client.starts_with("/System/")
        || client.starts_with("/usr/")
}

fn service_label(service: &str) -> String {
    let name = service.strip_prefix("kTCCService").unwrap_or(service);
    match name {
        "SystemPolicyAllFiles" => "Full Disk Access",
        "Accessibility" => "Accessibility",
        "ScreenCapture" => "Screen Recording",
        "ListenEvent" => "Input Monitoring",
        "PostEvent" => "Keyboard/mouse control",
        "AppleEvents" => "Automation",
        "Camera" => "Camera",
        "Microphone" => "Microphone",
        "SystemPolicyDocumentsFolder" => "Documents folder",
        "SystemPolicyDesktopFolder" => "Desktop folder",
        "SystemPolicyDownloadsFolder" => "Downloads folder",
        "SystemPolicyNetworkVolumes" => "Network volumes",
        "SystemPolicyRemovableVolumes" => "Removable volumes",
        "SystemPolicySysAdminFiles" => "Administer files",
        "SystemPolicyAppBundles" => "App Management",
        "DeveloperTool" => "Developer Tools",
        "AddressBook" => "Contacts",
        "Calendar" => "Calendars",
        "Reminders" => "Reminders",
        "Photos" => "Photos",
        "BluetoothAlways" => "Bluetooth",
        "MediaLibrary" => "Media & Apple Music",
        other => other,
    }
    .to_string()
}
