//! External tools zaza runs, and how to get them. Feeds skip hints and `--install`.

use std::path::Path;

pub struct Tool {
    pub path: &'static str,
    pub used_for: &'static str,
    pub install: Install,
}

pub enum Install {
    /// Part of macOS; cannot be installed separately.
    MacosBuiltIn,
    /// Ships with the OS on macOS and most Linux distributions.
    OsBuiltIn,
    /// Install with Homebrew (`brew install <formula>`).
    #[allow(dead_code)] // no check needs a Homebrew tool yet
    Brew(&'static str),
}

pub const TOOLS: &[Tool] = &[
    macos("/usr/bin/sw_vers", "macOS version"),
    macos(
        "/usr/sbin/softwareupdate",
        "pending macOS updates, update schedule",
    ),
    macos(
        "/usr/bin/csrutil",
        "System Integrity Protection, signed system volume",
    ),
    macos("/usr/sbin/spctl", "Gatekeeper"),
    macos("/usr/sbin/system_profiler", "Secure Boot"),
    macos("/usr/bin/fdesetup", "FileVault"),
    macos(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        "firewall, stealth mode",
    ),
    macos("/usr/sbin/sysadminctl", "screen lock"),
    macos(
        "/usr/bin/defaults",
        "macOS settings (updates, auto-login, AirDrop, XProtect)",
    ),
    macos("/usr/bin/dscl", "login shell"),
    macos(
        "/usr/bin/sqlite3",
        "privacy permissions (reads the privacy database)",
    ),
    macos("/usr/sbin/netstat", "listening ports, Docker API port"),
    macos(
        "/usr/sbin/lsof",
        "names of processes behind listening ports",
    ),
    macos(
        "/bin/launchctl",
        "sharing services (SSH, Screen and File Sharing)",
    ),
    macos("/usr/sbin/cupsctl", "Printer Sharing"),
    macos("/usr/bin/AssetCacheManagerUtil", "Content Caching"),
    macos(
        "/usr/bin/xcode-select",
        "whether /usr/bin/git can run (Command Line Tools)",
    ),
    Tool {
        path: "/usr/bin/git",
        used_for: "git credential helpers (Homebrew git is used when installed)",
        install: Install::OsBuiltIn,
    },
    Tool {
        path: "/usr/bin/sudo",
        used_for: "sudo session and timeout",
        install: Install::OsBuiltIn,
    },
    Tool {
        path: "/usr/bin/id",
        used_for: "detect running as root",
        install: Install::OsBuiltIn,
    },
    Tool {
        path: "/usr/bin/true",
        used_for: "sudo session check",
        install: Install::OsBuiltIn,
    },
];

const fn macos(path: &'static str, used_for: &'static str) -> Tool {
    Tool {
        path,
        used_for,
        install: Install::MacosBuiltIn,
    }
}

/// Skip message for a program that is not installed.
pub fn missing_hint(program: &str) -> String {
    let name = program.rsplit('/').next().unwrap_or(program);
    match TOOLS.iter().find(|t| t.path == program).map(|t| &t.install) {
        Some(Install::Brew(formula)) => {
            format!("{name} not found; install it with `brew install {formula}`")
        }
        Some(Install::MacosBuiltIn) => format!("{name} not found; it ships with macOS"),
        _ => format!("{name} not found at {program}"),
    }
}

/// Text for `zaza --install` / `--init`. zaza never installs anything itself.
pub fn install_text(exists: impl Fn(&Path) -> bool) -> String {
    let mut out = String::from("Tools zaza uses (zaza installs nothing itself):\n\n");
    let mut to_install = Vec::new();
    for tool in TOOLS {
        let found = exists(Path::new(tool.path));
        let how = match tool.install {
            Install::MacosBuiltIn => "ships with macOS".to_string(),
            Install::OsBuiltIn => "ships with the OS".to_string(),
            Install::Brew(f) => format!("brew install {f}"),
        };
        if let (false, Install::Brew(f)) = (found, &tool.install) {
            to_install.push(*f);
        }
        out.push_str(&format!(
            "  {} {:<50} {} ({})\n",
            if found { "✓" } else { "✗" },
            tool.path,
            tool.used_for,
            how
        ));
    }
    out.push('\n');
    if to_install.is_empty() {
        out.push_str("Nothing to install with Homebrew.\n");
    } else {
        out.push_str(&format!("Run:\n  brew install {}\n", to_install.join(" ")));
    }
    out
}
