// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;

#[test]
fn codex_install_source() {
    let cask = "/opt/homebrew/Caskroom/codex/0.50.0/codex-aarch64-apple-darwin";
    let ctx = mac()
        .with_symlink("/opt/homebrew/bin/codex", cask)
        .with_program(cask);
    assert_status(&run("codex.install", &ctx), Status::Pass);

    let npm = "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js";
    let ctx = mac()
        .with_symlink("/opt/homebrew/bin/codex", npm)
        .with_program(npm);
    assert_status(&run("codex.install", &ctx), Status::Warn);

    assert_status(&run("codex.install", &mac()), Status::Info);
}

#[test]
fn two_installs_are_both_reported() {
    let cask = "/opt/homebrew/Caskroom/codex/0.50.0/codex";
    let ctx = mac()
        .with_env("PATH", "/home/test/.local/bin:/opt/homebrew/bin")
        .with_program("/home/test/.local/bin/codex")
        .with_symlink("/opt/homebrew/bin/codex", cask)
        .with_program(cask);
    let o = run("codex.install", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "installed outside Homebrew (~/.local/bin/codex)");
}
