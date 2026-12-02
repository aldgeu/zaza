// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::Ctx;

const BIN: &str = "/opt/homebrew/bin";

// ---- npm --------------------------------------------------------------------------------

const NPM_CLI: &str = "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js";
const USER_NPMRC: &str = "/home/test/.npmrc";
const GLOBAL_NPMRC: &str = "/opt/homebrew/etc/npmrc";

/// npm as Homebrew's node installs it: a symlink into lib/node_modules, version in package.json.
fn npm(version: &str) -> Ctx {
    mac()
        .with_env("PATH", BIN)
        .with_symlink(&format!("{BIN}/npm"), NPM_CLI)
        .with_program(NPM_CLI)
        .with_file(
            "/opt/homebrew/lib/node_modules/npm/package.json",
            &format!(r#"{{"name": "npm", "version": "{version}"}}"#),
        )
}

#[test]
fn npm_below_latest_major_fails_and_latest_passes() {
    let o = run("node.npm-version", &npm("11.21.3"));
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "npm 11.21.3 is below the latest major version (12)"
    );
    let o = run("node.npm-version", &npm("12.2.3"));
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "npm 12.2.3 (latest major)");
    assert_status(&run("node.npm-version", &mac()), Status::Info);
}

#[test]
fn npm_release_age_in_days() {
    let ctx = npm("12.2.3").with_file(USER_NPMRC, "min-release-age=3\n");
    let o = run("node.npm-release-age", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "min-release-age is 3 days");
    let ctx = npm("12.2.3").with_file(USER_NPMRC, "min-release-age=1\n");
    assert_status(&run("node.npm-release-age", &ctx), Status::Warn);
    assert_status(&run("node.npm-release-age", &npm("12.2.3")), Status::Warn);
}

#[test]
fn npm_user_file_overrides_global_and_excludes_warn() {
    let ctx = npm("12.2.3")
        .with_file(GLOBAL_NPMRC, "min-release-age=0\n")
        .with_file(
            USER_NPMRC,
            "min-release-age=7\nmin-release-age-exclude[]=@myorg/*\n",
        );
    let o = run("node.npm-release-age", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "min-release-age-exclude exempts @myorg/* from the release-age gate"
    );
}

#[test]
fn npm_12_scripts_pass_unless_weakened() {
    assert_status(&run("node.npm-scripts", &npm("12.2.3")), Status::Pass);
    let ctx = npm("12.2.3").with_file(USER_NPMRC, "allow-git=all\nallow-scripts=esbuild,sharp\n");
    let o = run("node.npm-scripts", &ctx);
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains("allow-git=all"), "{}", o.detail);
    assert!(o.detail.contains("esbuild, sharp"), "{}", o.detail);
    let ctx = npm("12.2.3").with_file(GLOBAL_NPMRC, "dangerously-allow-all-scripts=true\n");
    assert_status(&run("node.npm-scripts", &ctx), Status::Warn);
}

#[test]
fn npm_11_needs_ignore_scripts() {
    assert_status(&run("node.npm-scripts", &npm("11.21.3")), Status::Warn);
    let ctx = npm("11.21.3").with_file(USER_NPMRC, "ignore-scripts=true\n");
    assert_status(&run("node.npm-scripts", &ctx), Status::Pass);
}

#[test]
fn npm_tokens_in_either_file_fail_without_showing_them() {
    let ctx = npm("12.2.3").with_file(
        GLOBAL_NPMRC,
        "//registry.npmjs.org/:_authToken=npm_EXAMPLE\n",
    );
    let o = run("node.npm-tokens", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "plain-text token in /opt/homebrew/etc/npmrc line 1: //registry.npmjs.org/:_authToken"
    );
    let ctx = npm("12.2.3").with_file(
        USER_NPMRC,
        "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
    );
    assert_status(&run("node.npm-tokens", &ctx), Status::Pass);
}

#[test]
fn npm_insecure_registry_fails() {
    let ctx = npm("12.2.3").with_file(
        USER_NPMRC,
        "registry=http://registry.example.com/\nstrict-ssl=false\n",
    );
    let o = run("node.npm-registry", &ctx);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("strict-ssl=false"), "{}", o.detail);
}

#[test]
fn npm_absent_skips_its_settings() {
    for id in [
        "node.npm-release-age",
        "node.npm-scripts",
        "node.npm-tokens",
        "node.npm-registry",
    ] {
        assert_status(&run(id, &mac()), Status::Skip);
    }
}

// ---- pnpm -------------------------------------------------------------------------------

const PNPM_CONFIG: &str = "/home/test/Library/Preferences/pnpm/config.yaml";

fn pnpm(version: &str) -> Ctx {
    let real = format!("/opt/homebrew/Cellar/pnpm/{version}/bin/pnpm");
    mac()
        .with_env("PATH", BIN)
        .with_symlink(&format!("{BIN}/pnpm"), &real)
        .with_program(&real)
}

#[test]
fn pnpm_version_from_the_homebrew_path() {
    assert_status(&run("node.pnpm-version", &pnpm("12.25.1")), Status::Pass);
    let o = run("node.pnpm-version", &pnpm("10.18.0"));
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("pnpm 10.18.0"), "{}", o.detail);
}

#[test]
fn pnpm_safe_settings_pass() {
    // As written by `pnpm config set … --location=global` (recorded with pnpm 12.25.1).
    let ctx = pnpm("12.25.1").with_file(
        PNPM_CONFIG,
        "minimumReleaseAge: 4320\ntrustPolicy: no-downgrade\n",
    );
    let o = run("node.pnpm-settings", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(
        o.detail,
        "minimumReleaseAge is 3 days; trustPolicy is no-downgrade"
    );
}

#[test]
fn pnpm_weak_settings_warn() {
    let ctx = pnpm("12.25.1").with_file(
        PNPM_CONFIG,
        "minimumReleaseAge: 0\ndangerouslyAllowAllBuilds: true\nminimumReleaseAgeExclude:\n  - '@myorg/*'\n",
    );
    let o = run("node.pnpm-settings", &ctx);
    assert_status(&o, Status::Warn);
    for needle in [
        "minimumReleaseAge is 0 days",
        "@myorg/*",
        "trustPolicy",
        "dangerouslyAllowAllBuilds",
    ] {
        assert!(o.detail.contains(needle), "missing {needle}: {}", o.detail);
    }
    assert_status(&run("node.pnpm-settings", &pnpm("12.25.1")), Status::Warn);
}

#[test]
fn pnpm_broken_yaml_is_an_error_not_a_pass() {
    let ctx = pnpm("12.25.1").with_file(PNPM_CONFIG, "minimumReleaseAge: [4320\n");
    assert_status(&run("node.pnpm-settings", &ctx), Status::Error);
}

// ---- yarn -------------------------------------------------------------------------------

const YARNRC_YML: &str = "/home/test/.yarnrc.yml";

fn yarn_classic() -> Ctx {
    let real = "/opt/homebrew/Cellar/yarn/1.22.22/bin/yarn";
    mac()
        .with_env("PATH", BIN)
        .with_symlink(&format!("{BIN}/yarn"), real)
        .with_program(real)
}

/// Yarn 4 through Corepack: the shim has no Yarn package.json, so `yarn --version` is asked.
fn yarn_berry() -> Ctx {
    let shim = "/opt/homebrew/lib/node_modules/corepack/shims/yarn";
    mac()
        .with_env("PATH", BIN)
        .with_symlink(&format!("{BIN}/yarn"), shim)
        .with_program(shim)
        .with_command(&format!("{BIN}/yarn --version"), 0, "4.19.0\n", "")
}

#[test]
fn yarn_1_fails_the_version_check() {
    let o = run("node.yarn-version", &yarn_classic());
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "yarn 1.22.22 is below the latest major version (4)"
    );
    assert_status(&run("node.yarn-version", &yarn_berry()), Status::Pass);
}

#[test]
fn yarn_1_settings_warn_about_the_missing_age_gate() {
    let ctx = yarn_classic().with_file(
        "/home/test/.yarnrc",
        "# yarn lockfile v1\n\n\nignore-scripts true\n",
    );
    let o = run("node.yarn-settings", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "Yarn 1 has no minimum release age: new releases install immediately"
    );
}

#[test]
fn yarn_4_default_age_gate_is_too_short() {
    let o = run("node.yarn-settings", &yarn_berry());
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "npmMinimalAgeGate is 1 day, less than 3 days");
}

#[test]
fn yarn_4_durations_and_lists() {
    for gate in ["3d", "4320", "72h", "1w"] {
        let ctx = yarn_berry().with_file(YARNRC_YML, &format!("npmMinimalAgeGate: {gate}\n"));
        assert_status(&run("node.yarn-settings", &ctx), Status::Pass);
    }
    let ctx = yarn_berry().with_file(
        YARNRC_YML,
        "enableScripts: true\nnpmMinimalAgeGate: 3d\nnpmPreapprovedPackages: ['@myorg/*']\n\
         approvedGitRepositories:\n  - 'https://github.com/**'\n",
    );
    let o = run("node.yarn-settings", &ctx);
    assert_status(&o, Status::Warn);
    for needle in ["enableScripts is true", "@myorg/*", "https://github.com/**"] {
        assert!(o.detail.contains(needle), "missing {needle}: {}", o.detail);
    }
}

// ---- bun --------------------------------------------------------------------------------

const BUNFIG: &str = "/home/test/.bunfig.toml";

/// Bun's own installer: a native binary in ~/.bun/bin, so `bun --version` is asked.
fn bun() -> Ctx {
    mac().with_program("/home/test/.bun/bin/bun").with_command(
        "/home/test/.bun/bin/bun --version",
        0,
        "1.4.5\n",
        "",
    )
}

#[test]
fn bun_version_from_its_own_output() {
    let o = run("node.bun-version", &bun());
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "bun 1.4.5 (latest major)");
}

#[test]
fn bun_safe_settings_pass_and_a_missing_scanner_is_info() {
    let ctx = bun().with_file(
        BUNFIG,
        "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n",
    );
    let o = run("node.bun-settings", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(
        o.detail,
        "no security scanner configured ([install.security])"
    );
    let ctx = bun().with_file(
        BUNFIG,
        "[install]\nminimumReleaseAge = 259200\nignoreScripts = true\n\n[install.security]\nscanner = \"@example/bun-scanner\"\n",
    );
    assert_status(&run("node.bun-settings", &ctx), Status::Pass);
}

#[test]
fn bun_weak_settings_warn() {
    let ctx = bun().with_file(
        BUNFIG,
        "[install]\nminimumReleaseAge = 3600\nminimumReleaseAgeExcludes = [\"@myorg/*\"]\n",
    );
    let o = run("node.bun-settings", &ctx);
    assert_status(&o, Status::Warn);
    for needle in ["0.0 days", "@myorg/*", "ignoreScripts"] {
        assert!(o.detail.contains(needle), "missing {needle}: {}", o.detail);
    }
    assert_status(&run("node.bun-settings", &bun()), Status::Warn);
    let ctx = bun().with_file(BUNFIG, "[install\n");
    assert_status(&run("node.bun-settings", &ctx), Status::Error);
}

#[test]
fn absent_tools_skip_their_settings() {
    for id in [
        "node.pnpm-settings",
        "node.yarn-settings",
        "node.bun-settings",
    ] {
        assert_status(&run(id, &mac()), Status::Skip);
    }
}
