//! The scan engine: ordering, the sudo flow, the --fail-on threshold.

// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use zaza::check::{Outcome, Status};
use zaza::cli::FailOn;
use zaza::ctx::{Ctx, Os};
use zaza::report::CheckResult;

const SUDO_V: &str = "Authentication timestamp timeout: 0.0 minutes\n";

/// A Linux machine with just enough recorded output for every Linux check.
fn linux() -> Ctx {
    Ctx::fake(Os::Linux)
        .with_env("SHELL", "/bin/bash")
        .with_command("/usr/bin/id -u", 0, "1000\n", "")
        .with_command(
            "/usr/bin/sudo -n /usr/bin/true",
            1,
            "",
            "sudo: a password is required\n",
        )
        .with_command("/usr/bin/sudo -n /usr/bin/sudo -V", 0, SUDO_V, "")
}

fn status_of(results: &[CheckResult], id: &str) -> Outcome {
    results
        .iter()
        .find(|r| r.check.id == id)
        .unwrap_or_else(|| panic!("no result for {id}"))
        .outcome
        .clone()
}

#[test]
fn results_follow_report_order() {
    let results = zaza::scan(linux(), true, false);
    let ids: Vec<_> = results.iter().map(|r| r.check.id).collect();
    let expected: Vec<_> = zaza::checks::for_os(&Os::Linux)
        .iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids, expected);
}

#[test]
fn no_sudo_flag_skips_sudo_checks() {
    let results = zaza::scan(linux().with_sudo_prompt(true), true, true);
    let o = status_of(&results, "shell.sudo-timeout");
    assert_eq!(o.status, Status::Skip);
    assert!(o.detail.contains("--no-sudo"));
}

#[test]
fn without_terminal_sudo_checks_are_skipped() {
    let results = zaza::scan(linux().with_sudo_prompt(true), false, false);
    let o = status_of(&results, "shell.sudo-timeout");
    assert_eq!(o.status, Status::Skip);
    assert!(o.detail.contains("no terminal"));
}

#[test]
fn granted_sudo_runs_sudo_checks() {
    let results = zaza::scan(linux().with_sudo_prompt(true), false, true);
    assert_eq!(
        status_of(&results, "shell.sudo-timeout").status,
        Status::Pass
    );
}

#[test]
fn cancelled_sudo_prompt_skips_and_continues() {
    let results = zaza::scan(linux().with_sudo_prompt(false), false, true);
    let o = status_of(&results, "shell.sudo-timeout");
    assert_eq!(o.status, Status::Skip);
    assert!(o.detail.contains("cancelled"));
    assert_eq!(
        status_of(&results, "shell.sudo-session").status,
        Status::Pass
    );
}

#[test]
fn running_as_root_runs_sudo_checks_directly() {
    let ctx = linux()
        .with_command("/usr/bin/id -u", 0, "0\n", "")
        .with_command("/usr/bin/sudo -V", 0, SUDO_V, "");
    let results = zaza::scan(ctx, false, false);
    assert_eq!(
        status_of(&results, "shell.sudo-timeout").status,
        Status::Pass
    );
    assert_eq!(
        status_of(&results, "shell.sudo-session").status,
        Status::Info
    );
}

fn result(id: &str, status: Status) -> CheckResult {
    CheckResult {
        check: zaza::checks::find(id).unwrap(),
        outcome: Outcome::new(status, "x"),
    }
}

#[test]
fn fail_on_thresholds() {
    let pass = [result("os.firewall", Status::Pass)];
    let warn = [result("os.firewall", Status::Warn)];
    let error = [result("os.firewall", Status::Error)];
    let fail = [result("os.firewall", Status::Fail)];
    assert!(!zaza::fails(&pass, FailOn::Warn));
    assert!(!zaza::fails(&warn, FailOn::Fail));
    assert!(zaza::fails(&warn, FailOn::Warn));
    assert!(
        !zaza::fails(&error, FailOn::Fail),
        "errors count like warnings"
    );
    assert!(zaza::fails(&error, FailOn::Warn));
    assert!(zaza::fails(&fail, FailOn::Fail));
}
