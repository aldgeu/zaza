// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use std::collections::BTreeMap;
use zaza::engine::check::Status;
use zaza::engine::ctx::{CmdOutput, Ctx, Os, Sudo};

// ---- shell.login-shell ------------------------------------------------------------------

#[test]
fn login_shell_on_macos_comes_from_directory_services() {
    let ctx = mac().with_env("USER", "dev").with_command(
        "/usr/bin/dscl . -read /Users/dev UserShell",
        0,
        "UserShell: /bin/zsh\n",
        "",
    );
    let o = run("shell.login-shell", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "zsh (/bin/zsh)");
}

#[test]
fn login_shell_falls_back_to_shell_variable() {
    let ctx = Ctx::fake(Os::Linux).with_env("SHELL", "/usr/bin/fish");
    assert_eq!(
        run("shell.login-shell", &ctx).detail,
        "fish (/usr/bin/fish)"
    );
}

// ---- shell.homebrew ---------------------------------------------------------------------

#[test]
fn homebrew_location_or_absent() {
    let ctx = mac().with_program("/opt/homebrew/bin/brew");
    assert_eq!(
        run("shell.homebrew", &ctx).detail,
        "installed in /opt/homebrew"
    );
    let o = run("shell.homebrew", &mac());
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "not installed");
}

// ---- shell.sudo-session -----------------------------------------------------------------

const SUDO_TRUE: &str = "/usr/bin/sudo -n /usr/bin/true";

#[test]
fn sudo_session_states() {
    let ctx = mac().with_command(SUDO_TRUE, 1, "", "sudo: a password is required\n");
    assert_status(&run("shell.sudo-session", &ctx), Status::Pass);
    let ctx = mac().with_command(SUDO_TRUE, 0, "", "");
    assert_status(&run("shell.sudo-session", &ctx), Status::Warn);
    let ctx = mac().with_sudo(Sudo::Root);
    assert_status(&run("shell.sudo-session", &ctx), Status::Info);
}

// ---- shell.sudo-timeout -----------------------------------------------------------------

fn sudo_v(minutes: &str) -> String {
    format!(
        "Sudo version 1.9.0\nSudoers policy plugin version 1.9.0\n\
         Authentication timestamp timeout: {minutes} minutes\n"
    )
}

/// Sudo granted, with `sudo -V` recorded by the batch.
fn granted(sudo_v_output: &str) -> Ctx {
    let out = CmdOutput {
        code: 0,
        stdout: sudo_v_output.into(),
        stderr: String::new(),
    };
    mac().with_sudo(Sudo::Granted(BTreeMap::from([(
        "/usr/bin/sudo -V".to_string(),
        out,
    )])))
}

#[test]
fn sudo_timeout_via_granted_sudo() {
    let check = |minutes: &str| run("shell.sudo-timeout", &granted(&sudo_v(minutes)));
    assert_status(&check("0.0"), Status::Pass);
    assert_status(&check("5.0"), Status::Warn);
    assert_status(&check("-1.0"), Status::Fail);
}

#[test]
fn sudo_timeout_as_root_runs_directly() {
    let ctx = mac()
        .with_sudo(Sudo::Root)
        .with_command("/usr/bin/sudo -V", 0, &sudo_v("0.0"), "");
    assert_status(&run("shell.sudo-timeout", &ctx), Status::Pass);
}

#[test]
fn sudo_timeout_without_sudo_is_skipped() {
    let ctx = mac().with_sudo(Sudo::Unavailable("skipped with --no-sudo".into()));
    let o = run("shell.sudo-timeout", &ctx);
    assert_status(&o, Status::Skip);
    assert!(o.detail.contains("--no-sudo"));
}

#[test]
fn sudo_timeout_unparseable_is_error() {
    assert_status(
        &run("shell.sudo-timeout", &granted("Sudo version 2\n")),
        Status::Error,
    );
}

// ---- shell.ssh-permissions --------------------------------------------------------------

const SSH: &str = "/home/test/.ssh";

fn ssh(dir_mode: u32, files: &[(&str, u32)]) -> zaza::engine::check::Outcome {
    let mut ctx = mac().with_dir(SSH, dir_mode);
    for (name, mode) in files {
        // Contents are irrelevant: zaza never opens key files.
        ctx = ctx.with_file_mode(&format!("{SSH}/{name}"), "", *mode);
    }
    run("shell.ssh-permissions", &ctx)
}

#[test]
fn ssh_private_setup_passes() {
    let o = ssh(
        0o700,
        &[
            ("id_ed25519", 0o600),
            ("id_ed25519.pub", 0o644),
            ("known_hosts", 0o644),
            ("config", 0o644),
        ],
    );
    assert_status(&o, Status::Pass);
}

#[test]
fn ssh_problems_fail() {
    assert_status(&ssh(0o755, &[]), Status::Fail);
    let o = ssh(0o700, &[("id_rsa", 0o644)]);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("~/.ssh/id_rsa is 644"), "{}", o.detail);
    assert_status(&ssh(0o700, &[("config", 0o666)]), Status::Fail);
    assert_status(&ssh(0o700, &[("deploy.pem", 0o640)]), Status::Fail);
}

#[test]
fn ssh_missing_dir_passes_and_windows_skips() {
    assert_status(&run("shell.ssh-permissions", &mac()), Status::Pass);
    assert_status(
        &run("shell.ssh-permissions", &Ctx::fake(Os::Windows)),
        Status::Skip,
    );
}
