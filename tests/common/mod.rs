//! Shared test helpers. Each `tests/*.rs` file includes this with `mod common;`.
#![allow(dead_code)]

use zaza::engine::check::{Outcome, Status};
use zaza::engine::ctx::{Ctx, Os};

/// Runs one check by id against a fake machine, the same way `zaza` does.
pub fn run(id: &str, ctx: &Ctx) -> Outcome {
    let check = zaza::checks::find(id).unwrap_or_else(|| panic!("no check {id}"));
    zaza::evaluate(check, ctx)
}

#[track_caller]
pub fn assert_status(outcome: &Outcome, status: Status) {
    assert_eq!(outcome.status, status, "detail: {}", outcome.detail);
}

/// Reads `tests/fixtures/<rel>`.
pub fn fixture(rel: &str) -> String {
    let path = format!("{}/tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn mac() -> Ctx {
    Ctx::fake(Os::Macos)
}

pub fn latest_major() -> u32 {
    env!("ZAZA_LATEST_MACOS_MAJOR").parse().unwrap()
}

/// What `defaults read` prints for a key that does not exist.
pub fn defaults_missing(ctx: Ctx, domain: &str, key: &str) -> Ctx {
    ctx.with_command(
        &format!("/usr/bin/defaults read {domain} {key}"),
        1,
        "",
        &format!("Error: Could not find key '{key}' in domain '{domain}'.\n"),
    )
}

pub fn defaults(ctx: Ctx, domain: &str, key: &str, value: &str) -> Ctx {
    ctx.with_command(
        &format!("/usr/bin/defaults read {domain} {key}"),
        0,
        &format!("{value}\n"),
        "",
    )
}
