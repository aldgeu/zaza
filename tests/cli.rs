//! End-to-end tests of the command-line surface. They never run a real scan
//! (that would inspect the test machine); scans are tested in engine.rs with a fake machine.

// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
        let line = out
            .lines()
            .find(|l| l.contains(check.id))
            .unwrap_or_else(|| panic!("missing {}", check.id));
        assert!(line.contains(check.name), "{}: no name", check.id);
        let gate = match check.gates {
            [] => "info".to_string(),
            gates => gates
                .iter()
                .map(|s| s.label())
                .collect::<Vec<_>>()
                .join("/"),
        };
        assert!(line.contains(&gate), "{}: expected gate {gate}", check.id);
        assert!(
            out.contains(check.rationale),
            "{}: no description",
            check.id
        );
    }
    assert!(!out.contains('\x1b'), "NO_COLOR output must be plain");
}

#[test]
fn list_checks_colours_name_bold_and_gate_by_status() {
    let o = zaza(&["--list-checks", "--color", "always"]);
    let out = stdout(&o);
    assert!(out.contains("\x1b[1mmacOS version"));
    assert!(out.contains("\x1b[1m\x1b[31mfail\x1b[0m/\x1b[1m\x1b[33mwarn\x1b[0m"));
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
}

#[test]
fn every_check_id_prefix_matches_its_section() {
    use zaza::engine::check::Category;
    for c in zaza::checks::all() {
        let prefix = match c.category {
            Category::OsSecurity => "os.",
            Category::ShellSecurity => "shell.",
            Category::NetworkSecurity => "net.",
            Category::GitGlobalSecurity => "git-global.",
            Category::GitLocalSecurity => "git-local.",
            Category::BrewSecurity => "brew.",
            Category::NpmSecurity => "npm.",
            Category::DockerSecurity => "docker.",
            Category::AwsSecurity => "aws.",
            Category::ClaudeCodeSecurity => "claude-code.",
            Category::CodexSecurity => "codex.",
            Category::SecurityTooling => "tooling.",
        };
        assert!(
            c.id.starts_with(prefix),
            "{} should start with {prefix}",
            c.id
        );
    }
}

#[test]
fn help_has_no_banner_or_escape_codes_without_colour() {
    let o = zaza(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    assert!(!out.contains('\x1b'));
    assert!(!out.contains("░██"));
}

#[test]
fn help_banner_follows_the_color_flag() {
    let o = zaza(&["--color", "always", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    // The coloured banner styles each character, so look for its 24-bit colour codes.
    assert!(stdout(&o).contains("\x1b[38;2;"));
    let o = zaza(&["--help", "--color=never"]);
    assert!(!stdout(&o).contains('\x1b'));
}
