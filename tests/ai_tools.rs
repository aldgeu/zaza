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
    let ctx = mac().with_file(USER_SETTINGS, &fixture("ai_tools/claude_code/bypass.json"));
    let o = run("ai.claude-code-user", &ctx);
    assert_status(&o, Status::Fail);
    for needle in ["bypassPermissions", "Bash(curl:*)", "Bash(*)"] {
        assert!(o.detail.contains(needle), "missing {needle}: {}", o.detail);
    }
    assert!(!o.detail.contains("git status"), "narrow rules are fine");
}

#[test]
fn safe_settings_pass() {
    let ctx = mac().with_file(USER_SETTINGS, &fixture("ai_tools/claude_code/safe.json"));
    assert_status(&run("ai.claude-code-user", &ctx), Status::Pass);
}

#[test]
fn missing_settings_is_info() {
    assert_status(&run("ai.claude-code-user", &mac()), Status::Info);
    assert_status(&run("ai.claude-code-project", &mac()), Status::Info);
}

#[test]
fn invalid_json_is_error() {
    let ctx = mac().with_file(USER_SETTINGS, "{ not json");
    assert_status(&run("ai.claude-code-user", &ctx), Status::Error);
}

#[test]
fn project_check_reads_shared_and_local_settings() {
    let ctx = mac()
        .with_file(PROJECT_SETTINGS, &fixture("ai_tools/claude_code/safe.json"))
        .with_file(PROJECT_LOCAL, r#"{ "enableAllProjectMcpServers": true }"#);
    let o = run("ai.claude-code-project", &ctx);
    assert_status(&o, Status::Warn);
    assert!(
        o.detail.contains(".claude/settings.local.json"),
        "{}",
        o.detail
    );
}
