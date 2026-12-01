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

/// `~/<file> line <n>: <NAME>` for every variable `wanted` accepts that a startup file sets
/// to a literal value. The value itself is never returned.
pub fn literal_assignments(
    files: &[(&'static str, String)],
    wanted: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut found = Vec::new();
    for (rel, text) in files {
        for (index, line) in text.lines().enumerate() {
            for name in literal_names(line) {
                if wanted(name) {
                    found.push(format!("~/{rel} line {}: {name}", index + 1));
                }
            }
        }
    }
    found
}

/// Names of variables that `line` sets to a literal value. Values filled in at runtime
/// (`$(...)`, `${...}`, `$VAR`, backticks, fish `(...)`) do not count.
fn literal_names(line: &str) -> Vec<&str> {
    let line = line.trim();
    if line.starts_with('#') {
        return Vec::new();
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    match words.as_slice() {
        // fish: set [-gx …] NAME VALUE
        ["set", rest @ ..] => {
            let mut rest = rest.iter().skip_while(|w| w.starts_with('-'));
            if let (Some(name), Some(value)) = (rest.next(), rest.next()) {
                pairs.push((*name, *value));
            }
        }
        ["launchctl", "setenv", name, value, ..] => pairs.push((*name, *value)),
        // sh, bash, zsh: [export|typeset -x|declare -x …] NAME=VALUE …
        _ => pairs.extend(words.iter().filter_map(|w| w.split_once('='))),
    }
    pairs
        .into_iter()
        .filter(|(name, value)| is_variable_name(name) && is_literal(value))
        .map(|(name, _)| name)
        .collect()
}

fn is_variable_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_literal(value: &str) -> bool {
    let value = value.trim_start_matches(['"', '\'']);
    !value.is_empty() && !value.starts_with(['$', '`', '(']) && !matches!(value, "\"" | "'" | ";")
}
