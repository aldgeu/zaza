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
        "git.credential-store",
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
        "git.credential-store",
        &global("global\tcredential.helper store\n", 0),
    );
    assert_status(&o, Status::Fail);
    assert_eq!(o.detail, "global config: credential.helper=store");
}

#[test]
fn store_with_credentials_in_the_url_key_hides_them() {
    let o = run(
        "git.credential-store",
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
        "git.credential-store",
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
    let o = run("git.credential-store", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "~/.git-credentials exists (plain-text credentials)"
    );
}

#[test]
fn local_settings_do_not_count_as_global() {
    let o = run(
        "git.credential-store",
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
    let o = run("git.credential-store", &ctx);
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

// ---- git.hooks-path ---------------------------------------------------------------------

const HOOKS: &str = r"config --show-scope --get-regexp ^core\.hookspath$";

fn hooks(stdout: &str) -> Ctx {
    let code = if stdout.is_empty() { 1 } else { 0 };
    mac().with_command(&format!("{GIT} -C / {HOOKS}"), code, stdout, "")
}

#[test]
fn hooks_path_states() {
    assert_status(&run("git.hooks-path", &hooks("")), Status::Pass);
    let ctx = hooks("global\tcore.hookspath ~/.githooks\n").with_dir("/home/test/.githooks", 0o700);
    let o = run("git.hooks-path", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(
        o.detail,
        "every repository runs the hooks in ~/.githooks (global config)"
    );
    let ctx = hooks("global\tcore.hookspath /home/test/.githooks\n")
        .with_dir("/home/test/.githooks", 0o777);
    assert_status(&run("git.hooks-path", &ctx), Status::Fail);
    let o = run(
        "git.hooks-path",
        &hooks("global\tcore.hookspath ~/.githooks\n"),
    );
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains("does not exist"), "{}", o.detail);
    assert_status(
        &run("git.hooks-path", &hooks("global\tcore.hookspath .hooks\n")),
        Status::Warn,
    );
    // A repository's own hooks path is not a global setting.
    assert_status(
        &run("git.hooks-path", &hooks("local\tcore.hookspath .hooks\n")),
        Status::Pass,
    );
}

// ---- git.gh-token / git.gh-telemetry ----------------------------------------------------

const GH: &str = "/opt/homebrew/bin/gh";

fn gh_auth(json: &str) -> Ctx {
    mac().with_command(&format!("{GH} auth status --json hosts"), 0, json, "")
}

/// The shape `gh auth status --json hosts` prints (gh 2.106), login replaced.
fn account(source: &str, refreshable: bool, active: bool) -> String {
    account_with_scopes(source, refreshable, active, "gist, read:org, repo")
}

fn account_with_scopes(source: &str, refreshable: bool, active: bool, scopes: &str) -> String {
    format!(
        r#"{{"active":{active},"gitProtocol":"https","host":"github.com","login":"octocat",
            "refreshable":{refreshable},"scopes":"{scopes}","state":"success",
            "tokenSource":"{source}"}}"#
    )
}

#[test]
fn gh_keyring_with_expiring_token_passes_without_naming_the_account() {
    let o = run(
        "git.gh-token",
        &gh_auth(&format!(
            r#"{{"hosts":{{"github.com":[{}]}}}}"#,
            account("keyring", true, true)
        )),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(
        o.detail,
        "github.com (active account): token in the keychain"
    );
    assert!(!o.detail.contains("octocat"));
}

#[test]
fn gh_plain_text_token_fails_and_non_expiring_warns() {
    let o = run(
        "git.gh-token",
        &gh_auth(&format!(
            r#"{{"hosts":{{"github.com":[{}]}}}}"#,
            account("oauth_token", true, true)
        )),
    );
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("plain text"), "{}", o.detail);
    let o = run(
        "git.gh-token",
        &gh_auth(&format!(
            r#"{{"hosts":{{"github.com":[{},{}]}}}}"#,
            account("keyring", false, true),
            account("keyring", true, false)
        )),
    );
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "github.com (active account): token does not expire"
    );
}

#[test]
fn gh_not_logged_in_or_missing() {
    assert_status(
        &run("git.gh-token", &gh_auth(r#"{"hosts":{}}"#)),
        Status::Info,
    );
    assert_status(&run("git.gh-token", &mac()), Status::Skip);
    assert_status(&run("git.gh-telemetry", &mac()), Status::Skip);
}

fn gh_config(telemetry: &str) -> Ctx {
    mac().with_command(
        &format!("{GH} config list"),
        0,
        &format!("git_protocol=https\nprompt=enabled\nexpiring_credentials=disabled\ntelemetry={telemetry}\n"),
        "",
    )
}

#[test]
fn gh_telemetry() {
    let o = run("git.gh-telemetry", &gh_config("enabled"));
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "telemetry is enabled");
    assert_status(
        &run("git.gh-telemetry", &gh_config("disabled")),
        Status::Pass,
    );
    assert_status(&run("git.gh-telemetry", &gh_config("log")), Status::Pass);
    let ctx = gh_config("enabled").with_env("DO_NOT_TRACK", "1");
    assert_status(&run("git.gh-telemetry", &ctx), Status::Pass);
}

#[test]
fn gh_workflow_scope_fails() {
    let o = run(
        "git.gh-token",
        &gh_auth(&format!(
            r#"{{"hosts":{{"github.com":[{}]}}}}"#,
            account_with_scopes("keyring", true, true, "gist, read:org, repo, workflow")
        )),
    );
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "github.com (active account): token has the workflow scope (can change GitHub Actions workflows)"
    );
    let fix = zaza::checks::find("git.gh-token").unwrap().fix;
    assert!(
        fix.contains("gh auth refresh --remove-scopes workflow"),
        "{fix}"
    );
}
