//! The scan engine: ordering, the sudo flow, the --fail-on threshold.

// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use zaza::cli::FailOn;
use zaza::engine::check::{Outcome, Status};
use zaza::engine::ctx::{Ctx, Os};
use zaza::output::report::CheckResult;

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
        .with_command("/usr/bin/sudo -V", 0, SUDO_V, "")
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

// ---- the sudo batch ---------------------------------------------------------------------

const MARKER: &str = "ZAZA-0123456789abcdef";

#[test]
fn sudo_batch_output_is_split_per_command() {
    let stdout = format!(
        "{MARKER} 0 begin\nfirst\nline two\n\n{MARKER} 0 end 0\n\
         {MARKER} 1 begin\nno newline\n{MARKER} 1 end 3\n"
    );
    let outputs = zaza::engine::sudo::parse_batch(MARKER, 2, &stdout).unwrap();
    assert_eq!(outputs[0].stdout, "first\nline two\n");
    assert_eq!(outputs[0].code, 0);
    assert_eq!(outputs[1].stdout, "no newline");
    assert_eq!(outputs[1].code, 3);
}

#[test]
fn sudo_batch_without_markers_is_rejected() {
    // sudo failed before the script ran, or output from a different marker.
    assert!(zaza::engine::sudo::parse_batch(MARKER, 1, "").is_none());
    let other = "ZAZA-ffffffffffffffff 0 begin\nx\n\nZAZA-ffffffffffffffff 0 end 0\n";
    assert!(zaza::engine::sudo::parse_batch(MARKER, 1, other).is_none());
    let cut = format!("{MARKER} 0 begin\npartial");
    assert!(zaza::engine::sudo::parse_batch(MARKER, 1, &cut).is_none());
}

#[test]
fn sudo_batch_script_runs_each_command_verbatim() {
    // Runs the script with a plain /bin/sh (no sudo) to check quoting and exit codes.
    let commands: &[&[&str]] = &[
        &["/bin/sh", "-c", "echo \"it's $0\"; echo err >&2", "a b"],
        &["/bin/sh", "-c", "exit 3"],
    ];
    let marker = zaza::engine::sudo::new_marker();
    let script = zaza::engine::sudo::batch_script(&marker, commands);
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let outputs = zaza::engine::sudo::parse_batch(&marker, commands.len(), &stdout).unwrap();
    assert_eq!(outputs[0].stdout, "it's a b\nerr\n");
    assert_eq!(outputs[0].code, 0);
    assert_eq!(outputs[1].stdout, "");
    assert_eq!(outputs[1].code, 3);
}

#[test]
fn sudo_markers_differ_per_run() {
    assert_ne!(
        zaza::engine::sudo::new_marker(),
        zaza::engine::sudo::new_marker()
    );
}
