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
        "long-lived access keys in ~/.aws/credentials (profile default, prod)"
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

// ---- ~/.aws/config ----------------------------------------------------------------------

const CONFIG: &str = "/home/test/.aws/config";

#[test]
fn keys_in_config_are_found_with_profile_names() {
    let ctx = mac().with_dir(AWS, 0o700).with_file_mode(
        CONFIG,
        "[default]\nregion = eu-west-1\n\n[profile ci]\naws_access_key_id = AKIAEXAMPLEEXAMPLE02\n\
         aws_secret_access_key = EXAMPLE\n\n[sso-session corp]\nsso_region = eu-west-1\n",
        0o600,
    );
    let o = run("aws.static-keys", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "long-lived access keys in ~/.aws/config (profile ci)"
    );
    assert!(!o.detail.contains("AKIA"), "{}", o.detail);
}

#[test]
fn both_files_are_reported() {
    let ctx = credentials("[default]\naws_access_key_id=AKIAEXAMPLEEXAMPLE00\n", 0o600)
        .with_file_mode(
            CONFIG,
            "[profile prod]\naws_access_key_id=AKIAEXAMPLEEXAMPLE01\n",
            0o600,
        );
    assert_eq!(
        run("aws.static-keys", &ctx).detail,
        "long-lived access keys in ~/.aws/credentials (profile default); ~/.aws/config (profile prod)"
    );
}

#[test]
fn sso_config_passes_and_may_be_world_readable() {
    let ctx = mac().with_dir(AWS, 0o700).with_file_mode(
        CONFIG,
        "[profile dev]\nsso_session = corp\nsso_account_id = 000000000000\n",
        0o644,
    );
    let o = run("aws.static-keys", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "no long-lived access keys in ~/.aws/config");
    assert_status(&run("aws.credentials-permissions", &ctx), Status::Pass);
}

#[test]
fn readable_config_with_keys_fails() {
    let ctx = mac().with_dir(AWS, 0o700).with_file_mode(
        CONFIG,
        "[profile ci]\naws_secret_access_key = EXAMPLE\n",
        0o644,
    );
    let o = run("aws.credentials-permissions", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "~/.aws/config holds keys and is 644, should be 600"
    );
}

#[test]
fn custom_file_locations_are_used() {
    let ctx = mac()
        .with_env("AWS_CONFIG_FILE", "/home/test/work/aws-config")
        .with_file_mode(
            "/home/test/work/aws-config",
            "[profile ci]\naws_access_key_id=AKIAEXAMPLEEXAMPLE03\n",
            0o600,
        );
    let o = run("aws.static-keys", &ctx);
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains("~/work/aws-config"), "{}", o.detail);
}

// ---- aws.env-keys -----------------------------------------------------------------------

#[test]
fn keys_in_startup_files_fail_by_name_only() {
    let ctx = mac().with_file(
        "/home/test/.zshrc",
        "export AWS_REGION=eu-west-1\nexport AWS_ACCESS_KEY_ID=AKIAEXAMPLEEXAMPLE00\n\
         export AWS_SECRET_ACCESS_KEY=EXAMPLE\n",
    );
    let o = run("aws.env-keys", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "AWS keys written in plain text: ~/.zshrc line 2: AWS_ACCESS_KEY_ID, \
         ~/.zshrc line 3: AWS_SECRET_ACCESS_KEY"
    );
    assert!(!o.detail.contains("AKIAEX"), "{}", o.detail);
}

#[test]
fn long_lived_key_in_the_environment_warns() {
    let ctx = mac().with_env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLEEXAMPLE00");
    let o = run("aws.env-keys", &ctx);
    assert_status(&o, Status::Warn);
    assert!(!o.detail.contains("EXAMPLE"), "{}", o.detail);
    let ctx = mac().with_env("AWS_ACCESS_KEY_ID", "ASIAEXAMPLEEXAMPLE00");
    assert_status(&run("aws.env-keys", &ctx), Status::Pass);
}

#[test]
fn env_keys_run_without_aws_config_and_pass_when_clean() {
    let ctx = mac().with_file(
        "/home/test/.bashrc",
        "export AWS_PROFILE=dev\nexport AWS_SECRET_ACCESS_KEY=$(op read op://dev/aws/secret)\n",
    );
    let o = run("aws.env-keys", &ctx);
    assert_status(&o, Status::Pass);
}
