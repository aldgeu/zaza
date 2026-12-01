//! Shell Security: login shell, sudo behaviour, SSH keys and their permissions,
//! secrets in shell startup files.

use crate::checks::support::{file_name, unix_only};
use crate::engine::check::{Category, Check, Outcome, Problem, Status, worst};
use crate::engine::ctx::{Ctx, Os, Sudo, unexpected};
use std::path::Path;

const DSCL: &str = "/usr/bin/dscl";
const SUDO: &str = "/usr/bin/sudo";
const TRUE: &str = "/usr/bin/true";

pub static CHECKS: &[Check] = &[
    Check {
        id: "shell.login-shell",
        category: Category::ShellSecurity,
        name: "Login shell",
        rationale: "Which shell starts your terminal sessions, and so which startup files apply.",
        fix: "Nothing to fix.",
        gates: &[],
        sudo_commands: &[],
        run: login_shell,
    },
    Check {
        id: "shell.sudo-session",
        category: Category::ShellSecurity,
        name: "sudo session",
        rationale: "While sudo works without a password, any process you run, including an AI \
                    agent or a malicious install script, can become root silently.",
        fix: "Run `sudo -k` to end the session; set the sudo timeout to 0 and remove NOPASSWD rules.",
        gates: &[Status::Warn],
        sudo_commands: &[],
        run: sudo_session,
    },
    Check {
        id: "shell.sudo-timeout",
        category: Category::ShellSecurity,
        name: "sudo timeout",
        rationale: "With a timeout above 0, sudo keeps you authenticated for minutes after each \
                    use; anything running in your terminal during that window can use it.",
        fix: "Run `sudo visudo -f /etc/sudoers.d/timeout` and add `Defaults timestamp_timeout=0`.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[&[SUDO, "-V"]],
        run: sudo_timeout,
    },
    Check {
        id: "shell.ssh-permissions",
        category: Category::ShellSecurity,
        name: "SSH directory permissions",
        rationale: "Private keys readable by other users can be stolen; ssh refuses keys and \
                    config that others can write.",
        fix: "Run `chmod 700 ~/.ssh` and `chmod 600` on each private key.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: ssh_permissions,
    },
    Check {
        id: "shell.ssh-keys",
        category: Category::ShellSecurity,
        name: "SSH key passphrases",
        rationale: "A private key without a passphrase works for anyone who can read the file: \
                    malware, a compromised dependency or an AI agent with file access can copy it \
                    and use it elsewhere. zaza reads only the first 200 bytes of each file, enough \
                    to see whether the key is encrypted; it never decodes the key itself.",
        fix: "Add a passphrase with `ssh-keygen -p -f ~/.ssh/<key>` and let the macOS keychain \
              remember it (`UseKeychain yes` and `AddKeysToAgent yes` in ~/.ssh/config), or move \
              the key into a hardware-backed agent such as Secure Enclave or a password manager.",
        gates: &[Status::Fail, Status::Warn],
        sudo_commands: &[],
        run: ssh_keys,
    },
    Check {
        id: "shell.exported-secrets",
        category: Category::ShellSecurity,
        name: "Secrets in shell startup files",
        rationale: "An API key written into ~/.zshrc or a similar file is plain text on disk and \
                    is exported to every program you start, including AI agents and the commands \
                    they run. All common shells' startup files are checked, not only your login \
                    shell's. zaza reports the file, line and variable name, never the value.",
        fix: "Remove the value from the file and load it when needed instead, e.g. \
              `export OPENAI_API_KEY=\"$(security find-generic-password -s openai -w)\"` \
              (macOS keychain) or a password manager CLI such as `op read`. Then rotate the key: \
              assume it has been read.",
        gates: &[Status::Fail],
        sudo_commands: &[],
        run: exported_secrets,
    },
];

fn login_shell(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    if *ctx.os() == Os::Macos
        && let Some(user) = ctx.env("USER")
    {
        let out = ctx.run(
            DSCL,
            &[".", "-read", &format!("/Users/{user}"), "UserShell"],
        )?;
        if let Some(shell) = out.stdout.trim().strip_prefix("UserShell:") {
            return Ok(describe_shell(shell.trim()));
        }
    }
    match ctx.env("SHELL") {
        Some(shell) => Ok(describe_shell(&shell)),
        None => Ok(Outcome::info("login shell unknown")),
    }
}

fn describe_shell(path: &str) -> Outcome {
    let name = path.rsplit('/').next().unwrap_or(path);
    Outcome::info(format!("{name} ({path})"))
}

fn sudo_session(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    if *ctx.sudo() == Sudo::Root {
        return Ok(Outcome::info("zaza itself runs as root"));
    }
    // -n never prompts: exit 0 means sudo currently needs no password.
    let out = ctx.run(SUDO, &["-n", TRUE])?;
    if out.code == 0 {
        return Ok(Outcome::warn(
            "sudo works without a password right now (cached session or NOPASSWD)",
        ));
    }
    if out.text().contains("password is required") {
        Ok(Outcome::pass("no active sudo session"))
    } else {
        Err(unexpected(SUDO, &out, "unexpected output"))
    }
}

fn sudo_timeout(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    // `sudo -V` lists the effective defaults only when run as root.
    let out = ctx.run_sudo(SUDO, &["-V"])?;
    let minutes = out
        .text()
        .lines()
        .find_map(|l| l.trim().strip_prefix("Authentication timestamp timeout:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse::<f64>().ok())
        .ok_or_else(|| unexpected(SUDO, &out, "no timestamp timeout in output"))?;
    Ok(if minutes == 0.0 {
        Outcome::pass("sudo asks for the password every time")
    } else if minutes < 0.0 {
        Outcome::fail("sudo authentication never expires")
    } else {
        Outcome::warn(format!("sudo stays authenticated for {minutes} minutes"))
    })
}

fn ssh_permissions(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let dir = ctx.home().join(".ssh");
    let Some(dir_mode) = ctx.mode(&dir)? else {
        return Ok(Outcome::pass("no ~/.ssh directory"));
    };
    let mut parts = Vec::new();
    if dir_mode & 0o077 != 0 {
        parts.push(Outcome::fail(format!(
            "~/.ssh is {dir_mode:o}, should be 700"
        )));
    }
    for file in ctx.list_files(&dir)? {
        let name = file_name(&file);
        let Some(mode) = ctx.mode(&file)? else {
            continue;
        };
        if is_private_key_name(&name) || private_key(ctx, &file)?.is_some() {
            if mode & 0o077 != 0 {
                parts.push(Outcome::fail(format!(
                    "~/.ssh/{name} is {mode:o}, should be 600"
                )));
            }
        } else if mode & 0o022 != 0 {
            parts.push(Outcome::fail(format!(
                "~/.ssh/{name} is writable by others ({mode:o})"
            )));
        }
    }
    if parts.is_empty() {
        parts.push(Outcome::pass(format!(
            "~/.ssh is {dir_mode:o} and private keys are private"
        )));
    }
    Ok(worst(parts))
}

/// Names that are private keys by convention, even when their contents are unreadable.
fn is_private_key_name(name: &str) -> bool {
    !name.ends_with(".pub")
        && (name.starts_with("id_") || name.ends_with(".pem") || name.ends_with(".key"))
}

// ---- shell.ssh-keys ---------------------------------------------------------------------

/// Enough for the first line and the start of the second of every key format below.
const KEY_HEAD_BYTES: usize = 200;

/// The first line of a PEM-style key is `-----BEGIN <kind> PRIVATE KEY-----`. Kept in two
/// parts so this source file does not look like a key to secret scanners.
const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_PRIVATE_KEY: &str = "PRIVATE KEY-----";

/// The base64 text every OpenSSH key without a passphrase starts with: the format name
/// `openssh-key-v1` followed by cipher `none`. Any other start means the key is encrypted.
const OPENSSH_UNENCRYPTED: &str = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9u";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyProtection {
    Passphrase,
    NoPassphrase,
    /// A private key in a format zaza cannot judge from its first bytes.
    Unknown,
}

/// Reads the first bytes of `path`; `Some` when it is a private key. Never reads further.
fn private_key(ctx: &Ctx, path: &Path) -> Result<Option<KeyProtection>, Problem> {
    Ok(ctx
        .read_head(path, KEY_HEAD_BYTES)?
        .and_then(|head| key_protection(&String::from_utf8_lossy(&head))))
}

/// Judges a key from its first bytes; `None` when they are not a private key.
fn key_protection(head: &str) -> Option<KeyProtection> {
    let mut lines = head.lines().map(|l| l.trim_end_matches('\r'));
    let kind = lines
        .next()?
        .trim()
        .strip_prefix(PEM_BEGIN)?
        .strip_suffix(PEM_PRIVATE_KEY)?
        .trim();
    Some(match kind {
        // PKCS#8: the header itself says whether the key is encrypted.
        "ENCRYPTED" => KeyProtection::Passphrase,
        "" => KeyProtection::NoPassphrase,
        "OPENSSH" => match lines.next() {
            Some(l) if l.starts_with(OPENSSH_UNENCRYPTED) => KeyProtection::NoPassphrase,
            Some(l) if l.len() >= OPENSSH_UNENCRYPTED.len() => KeyProtection::Passphrase,
            _ => KeyProtection::Unknown,
        },
        // Traditional PEM (RSA, EC, DSA): an encrypted key has a Proc-Type header line.
        _ if lines.any(|l| l.trim() == "Proc-Type: 4,ENCRYPTED") => KeyProtection::Passphrase,
        _ => KeyProtection::NoPassphrase,
    })
}

fn ssh_keys(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let dir = ctx.home().join(".ssh");
    let mut parts = Vec::new();
    let mut protected = 0;
    for file in ctx.list_files(&dir)? {
        let name = file_name(&file);
        if name.ends_with(".pub") {
            continue;
        }
        match private_key(ctx, &file)? {
            None => {}
            Some(KeyProtection::Passphrase) => protected += 1,
            Some(KeyProtection::NoPassphrase) if name.starts_with("id_") => {
                parts.push(Outcome::fail(format!("~/.ssh/{name} has no passphrase")))
            }
            Some(KeyProtection::NoPassphrase) => {
                parts.push(Outcome::warn(format!("~/.ssh/{name} has no passphrase")))
            }
            Some(KeyProtection::Unknown) => parts.push(Outcome::info(format!(
                "~/.ssh/{name}: cannot tell whether it has a passphrase"
            ))),
        }
    }
    if parts.is_empty() {
        return Ok(Outcome::pass(match protected {
            0 if uses_key_agent(ctx)? => {
                "no key files in ~/.ssh; keys come from an agent (IdentityAgent)".to_string()
            }
            0 => "no private keys in ~/.ssh".to_string(),
            1 => "1 private key, with a passphrase".to_string(),
            n => format!("{n} private keys, all with a passphrase"),
        }));
    }
    Ok(worst(parts))
}

/// Whether ~/.ssh/config hands key handling to an agent (Secure Enclave, password manager).
fn uses_key_agent(ctx: &Ctx) -> Result<bool, Problem> {
    Ok(ctx
        .read_file(&ctx.home().join(".ssh/config"))?
        .is_some_and(|text| {
            text.lines()
                .any(|l| l.trim_start().to_lowercase().starts_with("identityagent"))
        }))
}

// ---- shell.exported-secrets -------------------------------------------------------------

/// Startup files of zsh, bash, POSIX sh and fish, relative to the home directory.
const STARTUP_FILES: &[&str] = &[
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

/// Variable names that hold a secret, matched by suffix. Extend this list for new kinds.
const SECRET_NAME_SUFFIXES: &[&str] = &["_API_KEY"];

fn exported_secrets(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let mut found = Vec::new();
    let mut scanned = 0;
    for rel in STARTUP_FILES {
        let path = ctx.home().join(rel);
        let Some(text) = ctx.read_file(&path)? else {
            continue;
        };
        scanned += 1;
        for (index, line) in text.lines().enumerate() {
            for name in literal_secret_names(line) {
                found.push(format!("~/{rel} line {}: {name}", index + 1));
            }
        }
    }
    Ok(if !found.is_empty() {
        Outcome::fail(format!(
            "secret written in plain text: {}",
            found.join(", ")
        ))
    } else if scanned == 0 {
        Outcome::pass("no shell startup files")
    } else {
        Outcome::pass(format!(
            "no API keys written in {scanned} shell startup file(s)"
        ))
    })
}

/// Names of secret variables that `line` sets to a literal value. Values filled in at
/// runtime (`$(...)`, `${...}`, `$VAR`, backticks, fish `(...)`) are fine.
fn literal_secret_names(line: &str) -> Vec<&str> {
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
        .filter(|(name, value)| is_secret_name(name) && is_literal(value))
        .map(|(name, _)| name)
        .collect()
}

fn is_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && SECRET_NAME_SUFFIXES.iter().any(|s| name.ends_with(s))
}

fn is_literal(value: &str) -> bool {
    let value = value.trim_start_matches(['"', '\'']);
    !value.is_empty() && !value.starts_with(['$', '`', '(']) && !matches!(value, "\"" | "'" | ";")
}
