// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::Ctx;

const AWS: &str = "/home/test/.aws";
const CREDENTIALS: &str = "/home/test/.aws/credentials";

fn credentials(text: &str, mode: u32) -> Ctx {
    mac()
        .with_dir(AWS, 0o700)
        .with_file_mode(CREDENTIALS, text, mode)
}

#[test]
fn long_lived_keys_warn_with_profile_names_only() {
    let ctx = credentials(
        "[default]\naws_access_key_id = AKIAEXAMPLEEXAMPLE00\naws_secret_access_key = EXAMPLE\n\n\
         [temp]\naws_access_key_id=ASIAEXAMPLEEXAMPLE00\naws_session_token=EXAMPLE\n\n\
         [prod]\naws_access_key_id=AKIAEXAMPLEEXAMPLE01\n",
        0o600,
    );
    let o = run("aws.static-keys", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "long-lived access keys in ~/.aws/credentials, profile(s): default, prod"
    );
}

#[test]
fn sso_only_passes() {
    let ctx = credentials("[temp]\naws_access_key_id=ASIAEXAMPLEEXAMPLE00\n", 0o600);
    assert_status(&run("aws.static-keys", &ctx), Status::Pass);
    let ctx = mac().with_dir(AWS, 0o700);
    assert_status(&run("aws.static-keys", &ctx), Status::Pass);
}

#[test]
fn credentials_permissions() {
    assert_status(
        &run("aws.credentials-permissions", &credentials("", 0o644)),
        Status::Fail,
    );
    assert_status(
        &run("aws.credentials-permissions", &credentials("", 0o600)),
        Status::Pass,
    );
}

#[test]
fn no_aws_config_skips() {
    assert_status(&run("aws.static-keys", &mac()), Status::Skip);
    assert_status(&run("aws.credentials-permissions", &mac()), Status::Skip);
}
