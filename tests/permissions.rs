// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::ctx::{Ctx, Os};

const QUERY: &str = "SELECT client, service, auth_value FROM access WHERE auth_value > 0;";
const USER_DB: &str = "/home/test/Library/Application Support/com.apple.TCC/TCC.db";
const SYSTEM_DB: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

fn sqlite(db: &str) -> String {
    format!("/usr/bin/sqlite3 -readonly -separator | {db} {QUERY}")
}

#[test]
fn lists_non_apple_apps_first_with_readable_names() {
    let ctx = mac()
        .with_command(
            &sqlite(USER_DB),
            0,
            &fixture("permissions/tcc_user.stdout"),
            "",
        )
        .with_command(
            &sqlite(SYSTEM_DB),
            0,
            &fixture("permissions/tcc_system.stdout"),
            "",
        );
    let text = zaza::permissions::list(&ctx).unwrap();
    let non_apple = text.find("Non-Apple apps (3)").expect(&text);
    let apple = text.find("Apple apps (1)").expect(&text);
    assert!(non_apple < apple);
    assert!(text.contains("Full Disk Access, Accessibility"), "{text}");
    assert!(text.contains("Photos (limited)"), "{text}");
    assert_eq!(
        text.matches("com.example.editor").count(),
        1,
        "apps are merged across both databases"
    );
}

#[test]
fn without_full_disk_access_explains_how_to_grant_it() {
    let ctx = mac().with_command(
        &sqlite(USER_DB),
        1,
        "",
        "Error: unable to open database: authorization denied\n",
    );
    let err = zaza::permissions::list(&ctx).unwrap_err();
    assert!(err.contains("Full Disk Access"), "{err}");
    assert!(err.contains("never changes permissions"), "{err}");
}

#[test]
fn macos_only() {
    assert!(zaza::permissions::list(&Ctx::fake(Os::Linux)).is_err());
}
