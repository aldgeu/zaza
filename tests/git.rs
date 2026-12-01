// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::Ctx;

const GIT: &str = "/opt/homebrew/bin/git";
const HELPERS: &str = r"config --show-scope --get-regexp ^credential\..*helper$";

fn global(stdout: &str, code: i32) -> Ctx {
    mac().with_command(&format!("{GIT} -C / {HELPERS}"), code, stdout, "")
}

// ---- git-global.credential-store --------------------------------------------------------

#[test]
fn keychain_helper_passes_and_custom_commands_are_not_shown() {
    let o = run(
        "git-global.credential-store",
        &global(
            "system\tcredential.helper osxkeychain\n\
             global\tcredential.https://github.com.helper \n\
             global\tcredential.https://github.com.helper !/opt/homebrew/bin/gh auth git-credential\n",
            0,
        ),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "credential helper: osxkeychain, a custom command");
}

#[test]
fn store_helper_fails() {
    let o = run(
        "git-global.credential-store",
        &global("global\tcredential.helper store\n", 0),
    );
    assert_status(&o, Status::Fail);
    assert_eq!(o.detail, "global config: credential.helper=store");
}

#[test]
fn store_with_credentials_in_the_url_key_hides_them() {
    let o = run(
        "git-global.credential-store",
        &global(
            "global\tcredential.https://dev:EXAMPLE_TOKEN@git.example.com.helper store --file /tmp/x\n",
            0,
        ),
    );
    assert_status(&o, Status::Fail);
    assert!(!o.detail.contains("EXAMPLE_TOKEN"), "{}", o.detail);
    assert!(o.detail.contains("…@git.example.com"), "{}", o.detail);
}

#[test]
fn store_cleared_by_an_empty_value_passes() {
    let o = run(
        "git-global.credential-store",
        &global(
            "system\tcredential.helper store\nglobal\tcredential.helper \nglobal\tcredential.helper osxkeychain\n",
            0,
        ),
    );
    assert_status(&o, Status::Pass);
}

#[test]
fn leftover_credentials_file_fails() {
    let ctx = global("", 1).with_file("/home/test/.git-credentials", "EXAMPLE");
    let o = run("git-global.credential-store", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "~/.git-credentials exists (plain-text credentials)"
    );
}

#[test]
fn local_settings_do_not_count_as_global() {
    let o = run(
        "git-global.credential-store",
        &global("local\tcredential.helper store\n", 0),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "no credential helper set");
}

#[test]
fn macos_git_stub_is_not_run_without_command_line_tools() {
    let ctx = mac().with_program("/usr/bin/git").with_command(
        "/usr/bin/xcode-select -p",
        2,
        "",
        "error: unable to get active developer directory",
    );
    let o = run("git-global.credential-store", &ctx);
    assert_status(&o, Status::Skip);
    assert!(o.detail.contains("xcode-select --install"), "{}", o.detail);
}

// ---- git-local.credential-store ---------------------------------------------------------

const PROJECT: &str = "/home/test/project";

fn local(repo_code: i32, repo_err: &str, stdout: &str) -> Ctx {
    mac()
        .with_command(
            &format!("{GIT} -C {PROJECT} rev-parse --git-dir"),
            repo_code,
            ".git\n",
            repo_err,
        )
        .with_command(&format!("{GIT} -C {PROJECT} {HELPERS}"), 0, stdout, "")
}

#[test]
fn local_store_fails_and_global_store_is_not_repeated() {
    let o = run(
        "git-local.credential-store",
        &local(
            0,
            "",
            "global\tcredential.helper store\nlocal\tcredential.helper store\n",
        ),
    );
    assert_status(&o, Status::Fail);
    assert_eq!(o.detail, "repository config: credential.helper=store");
    let o = run(
        "git-local.credential-store",
        &local(0, "", "global\tcredential.helper store\n"),
    );
    assert_status(&o, Status::Pass);
}

#[test]
fn not_a_repository_or_foreign_owner_skips() {
    let o = run(
        "git-local.credential-store",
        &local(128, "fatal: not a git repository", ""),
    );
    assert_status(&o, Status::Skip);
    assert_eq!(o.detail, "not a git repository");
    let o = run(
        "git-local.credential-store",
        &local(128, "fatal: detected dubious ownership in repository", ""),
    );
    assert_status(&o, Status::Skip);
    assert!(o.detail.contains("another user"), "{}", o.detail);
}
