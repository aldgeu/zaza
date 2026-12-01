// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::Ctx;

const NPMRC: &str = "/home/test/.npmrc";

fn npmrc(text: &str) -> Ctx {
    mac().with_file(NPMRC, text)
}

#[test]
fn plain_text_token_fails_without_showing_it() {
    let o = run(
        "npm.auth-token",
        &npmrc(
            "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_EXAMPLE\n",
        ),
    );
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "plain-text token in ~/.npmrc: line 2: //registry.npmjs.org/:_authToken"
    );
}

#[test]
fn token_from_environment_passes() {
    let o = run(
        "npm.auth-token",
        &npmrc("//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n; _auth=old\n"),
    );
    assert_status(&o, Status::Pass);
}

#[test]
fn install_scripts_warn_unless_ignored() {
    assert_status(&run("npm.ignore-scripts", &npmrc("")), Status::Warn);
    assert_status(
        &run("npm.ignore-scripts", &npmrc("ignore-scripts=true\n")),
        Status::Pass,
    );
    // npm installed but no ~/.npmrc: npm's default runs scripts.
    let ctx = mac()
        .with_env("PATH", "/opt/homebrew/bin")
        .with_program("/opt/homebrew/bin/npm");
    assert_status(&run("npm.ignore-scripts", &ctx), Status::Warn);
}

#[test]
fn insecure_registry_fails() {
    let o = run(
        "npm.registry",
        &npmrc("registry=http://registry.example.com/\nstrict-ssl=false\n"),
    );
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("http://"), "{}", o.detail);
    assert!(o.detail.contains("strict-ssl=false"), "{}", o.detail);
    assert_status(
        &run(
            "npm.registry",
            &npmrc("@corp:registry=https://npm.example.com/\n"),
        ),
        Status::Pass,
    );
}

#[test]
fn no_npm_skips() {
    for id in ["npm.auth-token", "npm.ignore-scripts", "npm.registry"] {
        assert_status(&run(id, &mac()), Status::Skip);
    }
}
