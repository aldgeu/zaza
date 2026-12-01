//! Shell Security: login shell, Homebrew, sudo behaviour, SSH directory permissions.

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
        id: "shell.homebrew",
        category: Category::ShellSecurity,
        name: "Homebrew",
        rationale: "Whether Homebrew is installed, and where.",
        fix: "Nothing to fix.",
        gates: &[],
        sudo_commands: &[],
        run: homebrew,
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
];

fn unix_only(ctx: &Ctx) -> Result<(), Problem> {
    match ctx.os() {
        Os::Macos | Os::Linux => Ok(()),
        _ => Err(Problem::skip("only checked on macOS and Linux")),
    }
}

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

fn homebrew(ctx: &Ctx) -> Result<Outcome, Problem> {
    let candidates: &[&str] = match ctx.os() {
        Os::Macos => &["/opt/homebrew", "/usr/local"],
        Os::Linux => &["/home/linuxbrew/.linuxbrew"],
        _ => return Err(Problem::skip("Homebrew runs on macOS and Linux only")),
    };
    for prefix in candidates {
        if ctx.exists(&Path::new(prefix).join("bin/brew")) {
            return Ok(Outcome::info(format!("installed in {prefix}")));
        }
    }
    Ok(Outcome::info("not installed"))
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
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Some(mode) = ctx.mode(&file)? else {
            continue;
        };
        if is_private_key_name(&name) {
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

/// Decided by name only: zaza never opens key files.
fn is_private_key_name(name: &str) -> bool {
    !name.ends_with(".pub")
        && (name.starts_with("id_") || name.ends_with(".pem") || name.ends_with(".key"))
}
