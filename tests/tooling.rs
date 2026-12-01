// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::Ctx;

const BIN: &str = "/home/test/.safe-chain/bin/safe-chain";

fn installed() -> Ctx {
    mac().with_program(BIN)
}

#[test]
fn safe_chain_installed_and_loaded_passes() {
    let ctx = installed()
        .with_file(
            "/home/test/.zshrc",
            "source ~/.safe-chain/scripts/init-posix.sh # Safe-chain Zsh initialization script\n",
        )
        .with_file(
            "/home/test/.config/fish/config.fish",
            "source ~/.safe-chain/scripts/init-fish.fish\n",
        );
    let o = run("tooling.safe-chain", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(
        o.detail,
        "installed, loaded in ~/.zshrc, ~/.config/fish/config.fish"
    );
}

#[test]
fn safe_chain_installed_but_not_loaded_warns() {
    let ctx = installed().with_file(
        "/home/test/.zshrc",
        "# source ~/.safe-chain/scripts/init-posix.sh\n",
    );
    let o = run("tooling.safe-chain", &ctx);
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains("safe-chain setup"), "{}", o.detail);
}

#[test]
fn safe_chain_on_path_counts_as_installed() {
    let ctx = mac()
        .with_env("PATH", "/opt/homebrew/bin")
        .with_program("/opt/homebrew/bin/safe-chain")
        .with_file(
            "/home/test/.bashrc",
            "source ~/.safe-chain/scripts/init-posix.sh\n",
        );
    assert_status(&run("tooling.safe-chain", &ctx), Status::Pass);
}

#[test]
fn safe_chain_missing_warns() {
    let o = run("tooling.safe-chain", &mac());
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "not installed");
}
