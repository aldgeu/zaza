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

// ---- brew.prefix-writable ---------------------------------------------------------------

#[test]
fn standard_permissions_pass() {
    let ctx = brew()
        .with_dir("/opt/homebrew", 0o775)
        .with_dir("/opt/homebrew/bin", 0o775);
    assert_status(&run("brew.prefix-writable", &ctx), Status::Pass);
}

#[test]
fn world_writable_bin_fails() {
    let ctx = brew()
        .with_dir("/opt/homebrew", 0o775)
        .with_dir("/opt/homebrew/bin", 0o777);
    let o = run("brew.prefix-writable", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(o.detail, "writable by every user: /opt/homebrew/bin (777)");
}

#[test]
fn intel_repository_is_checked_too() {
    let ctx = mac()
        .with_program("/usr/local/bin/brew")
        .with_dir("/usr/local/Homebrew", 0o777);
    let o = run("brew.prefix-writable", &ctx);
    assert_status(&o, Status::Fail);
    assert!(
        o.detail.contains("/usr/local/Homebrew (777)"),
        "{}",
        o.detail
    );
}

// ---- brew.third-party-taps --------------------------------------------------------------

const TAPS: &str = "/opt/homebrew/Library/Taps";

#[test]
fn only_official_taps_pass() {
    let ctx = brew()
        .with_dir(&format!("{TAPS}/homebrew"), 0o755)
        .with_dir(&format!("{TAPS}/homebrew/homebrew-core"), 0o755);
    assert_status(&run("brew.third-party-taps", &ctx), Status::Pass);
    assert_status(&run("brew.third-party-taps", &brew()), Status::Pass);
}

#[test]
fn third_party_taps_are_counted_not_named() {
    let ctx = brew()
        .with_dir(&format!("{TAPS}/homebrew"), 0o755)
        .with_dir(&format!("{TAPS}/homebrew/homebrew-cask"), 0o755)
        .with_dir(&format!("{TAPS}/example-org"), 0o755)
        .with_dir(&format!("{TAPS}/example-org/homebrew-tap"), 0o755)
        .with_dir(&format!("{TAPS}/example-org/homebrew-tools"), 0o755);
    let o = run("brew.third-party-taps", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "2 third-party taps (`brew tap` lists them)");
    assert!(!o.detail.contains("example-org"));
}

// ---- brew.cask-quarantine ---------------------------------------------------------------

#[test]
fn cask_opts_without_no_quarantine_pass() {
    let ctx = brew().with_env("HOMEBREW_CASK_OPTS", "--appdir=/Applications");
    assert_status(&run("brew.cask-quarantine", &ctx), Status::Pass);
}

#[test]
fn no_quarantine_in_environment_or_env_file_fails() {
    let ctx = brew().with_env(
        "HOMEBREW_CASK_OPTS",
        "--appdir=/Applications --no-quarantine",
    );
    let o = run("brew.cask-quarantine", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "HOMEBREW_CASK_OPTS has --no-quarantine (environment)"
    );

    let ctx = brew().with_file(
        "/home/test/.homebrew/brew.env",
        "# options\nexport HOMEBREW_CASK_OPTS=\"--no-quarantine\"\n",
    );
    let o = run("brew.cask-quarantine", &ctx);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("~/.homebrew/brew.env"), "{}", o.detail);
}

// ---- brew.analytics ---------------------------------------------------------------------

#[test]
fn analytics_on_by_default_warns() {
    assert_status(&run("brew.analytics", &brew()), Status::Warn);
}

#[test]
fn analytics_off_via_env_or_brew_analytics_off_passes() {
    let o = run(
        "brew.analytics",
        &brew().with_env("HOMEBREW_NO_ANALYTICS", "1"),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(
        o.detail,
        "analytics off (HOMEBREW_NO_ANALYTICS in environment)"
    );

    let ctx = brew().with_file(
        "/opt/homebrew/.git/config",
        "[core]\n\tbare = false\n[homebrew]\n\tanalyticsdisabled = true\n",
    );
    let o = run("brew.analytics", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "analytics off (`brew analytics off`)");
}

#[test]
fn falsy_values_do_not_count() {
    let ctx = brew().with_env("HOMEBREW_NO_ANALYTICS", "false").with_file(
        "/opt/homebrew/.git/config",
        "[homebrew]\n\tanalyticsdisabled = false\n",
    );
    assert_status(&run("brew.analytics", &ctx), Status::Warn);
}

// ---- brew.insecure-env ------------------------------------------------------------------

#[test]
fn no_insecure_setting_passes() {
    assert_status(&run("brew.insecure-env", &brew()), Status::Pass);
}

#[test]
fn attestations_off_in_prefix_env_file_warns() {
    let ctx = brew().with_file(
        "/opt/homebrew/etc/homebrew/brew.env",
        "HOMEBREW_NO_VERIFY_ATTESTATIONS=1\n",
    );
    let o = run("brew.insecure-env", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "HOMEBREW_NO_VERIFY_ATTESTATIONS is set (/opt/homebrew/etc/homebrew/brew.env)"
    );
}

#[test]
fn new_checks_skip_without_homebrew() {
    for id in [
        "brew.prefix-writable",
        "brew.third-party-taps",
        "brew.cask-quarantine",
        "brew.analytics",
        "brew.insecure-env",
    ] {
        assert_status(&run(id, &mac()), Status::Skip);
        assert_status(&run(id, &Ctx::fake(Os::Linux)), Status::Skip);
    }
}
