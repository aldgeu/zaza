//! Small helpers shared by several check categories.

use crate::engine::check::{Outcome, Problem, worst};
use crate::engine::ctx::{Ctx, Os};
use std::path::{Path, PathBuf};

pub fn unix_only(ctx: &Ctx) -> Result<(), Problem> {
    match ctx.os() {
        Os::Macos | Os::Linux => Ok(()),
        _ => Err(Problem::skip("only checked on macOS and Linux")),
    }
}

pub fn macos_only(ctx: &Ctx) -> Result<(), Problem> {
    match ctx.os() {
        Os::Macos => Ok(()),
        _ => Err(Problem::skip("only checked on macOS for now")),
    }
}

/// The last path component as text.
pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Where Homebrew keeps the packages it installed. A program whose real path is below one
/// of these is managed by Homebrew; `/opt/homebrew/bin` alone is not enough, because global
/// npm packages link into it too.
const BREW_PACKAGE_DIRS: &[&str] = &[
    "/opt/homebrew/Cellar/",
    "/opt/homebrew/Caskroom/",
    "/usr/local/Cellar/",
    "/usr/local/Caskroom/",
    "/home/linuxbrew/.linuxbrew/Cellar/",
    "/home/linuxbrew/.linuxbrew/Caskroom/",
];

/// Reports how `program` was installed: Pass for Homebrew, Warn for anything else, Info
/// when it is not installed. Looks in `$PATH` and the usual install folders; executes nothing.
pub fn install_source(ctx: &Ctx, program: &str, home_dirs: &[&str]) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let mut extra: Vec<PathBuf> = home_dirs.iter().map(|d| ctx.home().join(d)).collect();
    extra.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));

    let mut seen: Vec<PathBuf> = Vec::new();
    let mut parts = Vec::new();
    for found in ctx.find_program(program, &extra) {
        let real = ctx.real_path(&found).unwrap_or_else(|| found.clone());
        if seen.contains(&real) {
            continue;
        }
        seen.push(real.clone());
        let shown = ctx.tilde(&found);
        let real_text = real.to_string_lossy();
        parts.push(
            if BREW_PACKAGE_DIRS.iter().any(|d| real_text.starts_with(d)) {
                Outcome::pass(format!("installed with Homebrew ({shown})"))
            } else if real_text.contains("/node_modules/") {
                Outcome::warn(format!("installed with npm, not Homebrew ({shown})"))
            } else {
                Outcome::warn(format!("installed outside Homebrew ({shown})"))
            },
        );
    }
    if parts.is_empty() {
        return Ok(Outcome::info("not installed"));
    }
    Ok(worst(parts))
}

// ---- shell startup files ----------------------------------------------------------------

/// Startup files of zsh, bash, POSIX sh and fish, relative to the home directory. All are
/// read whatever the login shell is: people switch shells and keep the old files.
pub const STARTUP_FILES: &[&str] = &[
    ".zshenv",
    ".zprofile",
    ".zshrc",
    ".zlogin",
    ".bash_profile",
    ".bash_login",
    ".bashrc",
    ".profile",
    ".config/fish/config.fish",
];

/// The startup files that exist, as `(path relative to home, contents)`.
pub fn startup_files(ctx: &Ctx) -> Result<Vec<(&'static str, String)>, Problem> {
    let mut files = Vec::new();
    for rel in STARTUP_FILES {
        if let Some(text) = ctx.read_file(&ctx.home().join(rel))? {
            files.push((*rel, text));
        }
    }
    Ok(files)
}
