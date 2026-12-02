// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use std::time::{Duration, SystemTime};
use zaza::engine::check::Status;
use zaza::engine::ctx::{Ctx, Os};

const FETCH_HEAD: &str = "/opt/homebrew/.git/FETCH_HEAD";
const NAMES: &str = "/home/test/Library/Caches/Homebrew/api/formula_names.txt";

fn days_ago(ctx: &Ctx, days: u64) -> SystemTime {
    ctx.now() - Duration::from_secs(days * 24 * 60 * 60)
}

fn brew() -> Ctx {
    mac().with_program("/opt/homebrew/bin/brew")
}

// ---- brew.install -----------------------------------------------------------------------

#[test]
fn install_location_or_absent() {
    assert_eq!(
        run("brew.install", &brew()).detail,
        "installed in /opt/homebrew"
    );
    let o = run("brew.install", &mac());
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "not installed");
}

// ---- brew.last-update -------------------------------------------------------------------

#[test]
fn updated_this_week_passes() {
    let ctx = brew();
    let t = days_ago(&ctx, 2);
    let o = run("brew.last-update", &ctx.with_modified(FETCH_HEAD, t));
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "package list updated 2 days ago");
}

#[test]
fn older_than_a_week_warns_and_the_newest_file_counts() {
    let ctx = brew();
    let (old, older) = (days_ago(&ctx, 9), days_ago(&ctx, 30));
    let o = run(
        "brew.last-update",
        &ctx.with_modified(FETCH_HEAD, older)
            .with_modified(NAMES, old),
    );
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "package list last updated 9 days ago");
}

#[test]
fn never_updated_warns() {
    assert_status(&run("brew.last-update", &brew()), Status::Warn);
}

#[test]
fn no_homebrew_or_not_macos_skips() {
    assert_status(&run("brew.last-update", &mac()), Status::Skip);
    assert_status(
        &run("brew.last-update", &Ctx::fake(Os::Linux)),
        Status::Skip,
    );
}
