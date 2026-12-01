//! End-to-end tests of the command-line surface. They never run a real scan
//! (that would inspect the test machine); scans are tested in engine.rs with a fake machine.

use clap::CommandFactory;
use std::process::{Command, Output};

fn zaza(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zaza"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run zaza")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn clap_definition_is_valid() {
    zaza::cli::Cli::command().debug_assert();
}

#[test]
fn version() {
    let o = zaza(&["--version"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        stdout(&o).trim(),
        format!("zaza {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_lists_actions() {
    let o = zaza(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    for flag in [
        "[DIR]",
        "--install",
        "--init",
        "--list-permissions",
        "--list-checks",
        "--explain",
        "--json",
        "--fail-on",
        "--no-sudo",
    ] {
        assert!(out.contains(flag), "help is missing {flag}:\n{out}");
    }
}

#[test]
fn list_checks_shows_every_check() {
    let o = zaza(&["--list-checks"]);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    for check in zaza::checks::all() {
        assert!(out.contains(check.id), "missing {}", check.id);
    }
}

#[test]
fn explain_known_and_unknown() {
    let o = zaza(&["--explain", "os.firewall"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains("Fix: "));
    assert_eq!(zaza(&["--explain", "nope"]).status.code(), Some(2));
}

#[test]
fn install_and_init_print_instructions_only() {
    for flag in ["--install", "--init"] {
        let o = zaza(&[flag]);
        assert_eq!(o.status.code(), Some(0));
        assert!(stdout(&o).contains("zaza installs nothing itself"));
    }
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        &[".", "--install"][..],
        &["--list-checks", "--install"],
        &["--fail-on", "maybe"],
        &["--color", "pink"],
        &["--explain"],
        &["/definitely/not/a/dir"],
    ] {
        assert_eq!(zaza(args).status.code(), Some(2), "args: {args:?}");
    }
}

#[test]
fn every_check_id_is_unique_and_namespaced() {
    let mut ids: Vec<_> = zaza::checks::all().iter().map(|c| c.id).collect();
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), n, "duplicate check ids");
    assert!(
        ids.iter()
            .all(|id| id.starts_with("os.") || id.starts_with("shell.") || id.starts_with("ai."))
    );
}
