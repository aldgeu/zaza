// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;

const USER_SETTINGS: &str = "/home/test/.claude/settings.json";
const PROJECT_SETTINGS: &str = "/home/test/project/.claude/settings.json";
const PROJECT_LOCAL: &str = "/home/test/project/.claude/settings.local.json";

#[test]
fn risky_user_settings_fail_with_every_finding_named() {
    let ctx = mac().with_file(USER_SETTINGS, &fixture("claude_code/bypass.json"));
    let o = run("claude-code.user-settings", &ctx);
    assert_status(&o, Status::Fail);
    for needle in ["bypassPermissions", "Bash(curl:*)", "Bash(*)"] {
        assert!(o.detail.contains(needle), "missing {needle}: {}", o.detail);
    }
    assert!(!o.detail.contains("git status"), "narrow rules are fine");
}

#[test]
fn safe_settings_pass() {
    let ctx = mac().with_file(USER_SETTINGS, &fixture("claude_code/safe.json"));
    assert_status(&run("claude-code.user-settings", &ctx), Status::Pass);
}

#[test]
fn missing_settings_is_info() {
    assert_status(&run("claude-code.user-settings", &mac()), Status::Info);
    assert_status(&run("claude-code.project-settings", &mac()), Status::Info);
}

#[test]
fn invalid_json_is_error() {
    let ctx = mac().with_file(USER_SETTINGS, "{ not json");
    assert_status(&run("claude-code.user-settings", &ctx), Status::Error);
}

#[test]
fn project_check_reads_shared_and_local_settings() {
    let ctx = mac()
        .with_file(PROJECT_SETTINGS, &fixture("claude_code/safe.json"))
        .with_file(PROJECT_LOCAL, r#"{ "enableAllProjectMcpServers": true }"#);
    let o = run("claude-code.project-settings", &ctx);
    assert_status(&o, Status::Warn);
    assert!(
        o.detail.contains(".claude/settings.local.json"),
        "{}",
        o.detail
    );
}

// ---- claude-code.install ----------------------------------------------------------------

#[test]
fn claude_from_homebrew_cask_passes() {
    let ctx = mac()
        .with_env("PATH", "/usr/bin:/opt/homebrew/bin")
        .with_symlink(
            "/opt/homebrew/bin/claude",
            "/opt/homebrew/Caskroom/claude-code/2.1.0/claude",
        )
        .with_program("/opt/homebrew/Caskroom/claude-code/2.1.0/claude");
    let o = run("claude-code.install", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(
        o.detail,
        "installed with Homebrew (/opt/homebrew/bin/claude)"
    );
}

#[test]
fn claude_from_npm_under_the_homebrew_prefix_warns() {
    // Global npm packages link into /opt/homebrew/bin too; the real path tells them apart.
    let target = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js";
    let ctx = mac()
        .with_symlink("/opt/homebrew/bin/claude", target)
        .with_program(target);
    let o = run("claude-code.install", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "installed with npm, not Homebrew (/opt/homebrew/bin/claude)"
    );
}

#[test]
fn claude_native_installer_warns_and_hides_the_home_path() {
    let ctx = mac()
        .with_symlink(
            "/home/test/.local/bin/claude",
            "/home/test/.local/share/claude/versions/2.1.0",
        )
        .with_program("/home/test/.local/share/claude/versions/2.1.0");
    let o = run("claude-code.install", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "installed outside Homebrew (~/.local/bin/claude)");
}

#[test]
fn claude_not_installed_is_info() {
    assert_status(&run("claude-code.install", &mac()), Status::Info);
}
