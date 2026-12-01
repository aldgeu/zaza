// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::{Ctx, Os};

const SW_VERS: &str = "/usr/bin/sw_vers -productVersion";
const SU_LIST: &str = "/usr/sbin/softwareupdate --list";
const SU_PREFS: &str = "/Library/Preferences/com.apple.SoftwareUpdate";
const XPROTECT: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";

// ---- os.platform ------------------------------------------------------------------------

#[test]
fn platform_macos_shows_version_and_arch() {
    let ctx = mac().with_command(SW_VERS, 0, "27.2.1\n", "");
    let o = run("os.platform", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "macOS 27.2.1 (arm64)");
}

#[test]
fn platform_linux_reads_os_release() {
    let ctx = Ctx::fake(Os::Linux).with_file(
        "/etc/os-release",
        "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
    );
    assert_eq!(run("os.platform", &ctx).detail, "Ubuntu 24.04 LTS (arm64)");
}

#[test]
fn non_macos_gets_one_skip_instead_of_mac_checks() {
    let ids: Vec<_> = zaza::checks::os_security::for_os(&Os::Linux)
        .iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids, ["os.platform", "os.unsupported"]);
}

// ---- os.version -------------------------------------------------------------------------

fn version_ctx(installed: &str, updates_fixture: &str) -> Ctx {
    let stdout = fixture(&format!("os_security/macos/{updates_fixture}.stdout"))
        .replace("{MAJOR}", &latest_major().to_string());
    mac()
        .with_command(SW_VERS, 0, &format!("{installed}\n"), "")
        .with_command(SU_LIST, 0, &stdout, "")
}

fn latest(minor_patch: &str) -> String {
    format!("{}.{minor_patch}", latest_major())
}

#[test]
fn version_latest_without_updates_passes() {
    let o = run(
        "os.version",
        &version_ctx(&latest("2.1"), "softwareupdate_list_none"),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, format!("macOS {} is up to date", latest("2.1")));
}

#[test]
fn version_one_major_behind_warns() {
    let installed = format!("{}.6", latest_major() - 1);
    let o = run(
        "os.version",
        &version_ctx(&installed, "softwareupdate_list_none"),
    );
    assert_status(&o, Status::Warn);
}

#[test]
fn version_two_majors_behind_fails() {
    let installed = format!("{}.7.1", latest_major() - 2);
    let o = run(
        "os.version",
        &version_ctx(&installed, "softwareupdate_list_none"),
    );
    assert_status(&o, Status::Fail);
}

#[test]
fn version_minor_update_available_fails() {
    let o = run(
        "os.version",
        &version_ctx(&latest("2.1"), "softwareupdate_list_minor"),
    );
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains(&latest("3")), "{}", o.detail);
}

#[test]
fn version_patch_update_available_warns() {
    let o = run(
        "os.version",
        &version_ctx(&latest("2.1"), "softwareupdate_list_patch"),
    );
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains(&latest("2.2")), "{}", o.detail);
}

#[test]
fn version_newer_major_than_known_is_info() {
    let installed = format!("{}.0", latest_major() + 1);
    let o = run(
        "os.version",
        &version_ctx(&installed, "softwareupdate_list_none"),
    );
    assert_status(&o, Status::Info);
}

#[test]
fn version_softwareupdate_failure_is_info_not_pass() {
    let ctx = mac()
        .with_command(SW_VERS, 0, &format!("{}\n", latest("2")), "")
        .with_command(
            SU_LIST,
            1,
            "",
            "Can't connect to the Apple Software Update server.\n",
        );
    let o = run("os.version", &ctx);
    assert_status(&o, Status::Info);
    assert!(o.detail.contains("could not check for updates"));
}

#[test]
fn version_garbage_output_is_error() {
    let ctx = mac()
        .with_command(SW_VERS, 0, "who knows\n", "")
        .with_command(SU_LIST, 0, "", "");
    assert_status(&run("os.version", &ctx), Status::Error);
}

// ---- os.auto-updates --------------------------------------------------------------------

const AUTO_KEYS: [&str; 4] = [
    "AutomaticDownload",
    "AutomaticallyInstallMacOSUpdates",
    "CriticalUpdateInstall",
    "ConfigDataInstall",
];

fn auto_updates_ctx(schedule: &str, off_key: Option<&str>) -> Ctx {
    let mut ctx = mac().with_command("/usr/sbin/softwareupdate --schedule", 0, schedule, "");
    for key in AUTO_KEYS {
        ctx = match off_key {
            Some(k) if k == key => defaults(ctx, SU_PREFS, key, "0"),
            _ => defaults_missing(ctx, SU_PREFS, key),
        };
    }
    ctx
}

#[test]
fn auto_updates_on_passes() {
    let ctx = auto_updates_ctx("Automatic checking for updates is turned on\n", None);
    assert_status(&run("os.auto-updates", &ctx), Status::Pass);
}

#[test]
fn auto_updates_explicitly_off_warns() {
    let ctx = auto_updates_ctx(
        "Automatic checking for updates is turned on\n",
        Some("CriticalUpdateInstall"),
    );
    let o = run("os.auto-updates", &ctx);
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains("security responses"));
}

#[test]
fn auto_updates_schedule_off_warns() {
    let ctx = auto_updates_ctx("Automatic checking for updates is turned off\n", None);
    assert_status(&run("os.auto-updates", &ctx), Status::Warn);
}

// ---- os.default-security ----------------------------------------------------------------

struct Protections<'a> {
    sip: &'a str,
    ssv: &'a str,
    gatekeeper: &'a str,
    secure_boot_fixture: &'a str,
}

const ALL_ON: Protections = Protections {
    sip: "System Integrity Protection status: enabled.\n",
    ssv: "Authenticated Root status: enabled\n",
    gatekeeper: "assessments enabled\n",
    secure_boot_fixture: "system_profiler_ibridge_full_security.json",
};

fn protections_ctx(p: Protections) -> Ctx {
    let ctx = mac()
        .with_command("/usr/bin/csrutil status", 0, p.sip, "")
        .with_command("/usr/bin/csrutil authenticated-root status", 0, p.ssv, "")
        .with_command("/usr/sbin/spctl --status", 0, p.gatekeeper, "")
        .with_command(
            "/usr/sbin/system_profiler -json SPiBridgeDataType",
            0,
            &fixture(&format!("os_security/macos/{}", p.secure_boot_fixture)),
            "",
        );
    defaults(ctx, XPROTECT, "CFBundleShortVersionString", "5377")
}

#[test]
fn default_security_all_on_passes() {
    let o = run("os.default-security", &protections_ctx(ALL_ON));
    assert_status(&o, Status::Pass);
    assert!(
        o.detail.contains("Secure Boot: Full Security"),
        "{}",
        o.detail
    );
    assert!(o.detail.contains("XProtect 5377"), "{}", o.detail);
}

#[test]
fn default_security_sip_off_fails() {
    let ctx = protections_ctx(Protections {
        sip: "System Integrity Protection status: disabled.\n",
        ..ALL_ON
    });
    assert_status(&run("os.default-security", &ctx), Status::Fail);
}

#[test]
fn default_security_sip_custom_configuration_fails() {
    let ctx = protections_ctx(Protections {
        sip: "System Integrity Protection status: enabled (Custom Configuration).\n",
        ..ALL_ON
    });
    assert_status(&run("os.default-security", &ctx), Status::Fail);
}

#[test]
fn default_security_gatekeeper_off_fails() {
    let ctx = protections_ctx(Protections {
        gatekeeper: "assessments disabled\n",
        ..ALL_ON
    });
    assert_status(&run("os.default-security", &ctx), Status::Fail);
}

#[test]
fn default_security_reduced_secure_boot_fails() {
    let ctx = protections_ctx(Protections {
        secure_boot_fixture: "system_profiler_ibridge_reduced_security.json",
        ..ALL_ON
    });
    let o = run("os.default-security", &ctx);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("Reduced Security"));
}

#[test]
fn default_security_unknown_output_is_error_but_failures_still_win() {
    let ctx = protections_ctx(Protections {
        ssv: "something new\n",
        ..ALL_ON
    });
    assert_status(&run("os.default-security", &ctx), Status::Error);
    let ctx = protections_ctx(Protections {
        ssv: "something new\n",
        gatekeeper: "assessments disabled\n",
        ..ALL_ON
    });
    assert_status(&run("os.default-security", &ctx), Status::Fail);
}

// ---- os.disk-encryption -----------------------------------------------------------------

fn filevault(stdout: &str) -> zaza::engine::check::Outcome {
    run(
        "os.disk-encryption",
        &mac().with_command("/usr/bin/fdesetup status", 0, stdout, ""),
    )
}

#[test]
fn filevault_states() {
    assert_status(&filevault("FileVault is On.\n"), Status::Pass);
    assert_status(&filevault("FileVault is Off.\n"), Status::Fail);
    assert_status(
        &filevault("FileVault is Off.\nEncryption in progress: Percent completed = 12.3\n"),
        Status::Warn,
    );
    assert_status(&filevault("Something unexpected\n"), Status::Error);
}

// ---- os.firewall ------------------------------------------------------------------------

const FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

fn firewall(global: &str, stealth: &str) -> zaza::engine::check::Outcome {
    let ctx = mac()
        .with_command(&format!("{FW} --getglobalstate"), 0, global, "")
        .with_command(&format!("{FW} --getstealthmode"), 0, stealth, "");
    run("os.firewall", &ctx)
}

#[test]
fn firewall_states() {
    let on = "Firewall is enabled. (State = 1)\n";
    assert_status(&firewall(on, "Firewall stealth mode is on\n"), Status::Pass);
    assert_status(
        &firewall(on, "Firewall stealth mode is off\n"),
        Status::Warn,
    );
    assert_status(
        &firewall("Firewall is disabled. (State = 0)\n", ""),
        Status::Fail,
    );
    assert_status(&firewall("???\n", ""), Status::Error);
}

// ---- os.login ---------------------------------------------------------------------------

const LOGINWINDOW: &str = "/Library/Preferences/com.apple.loginwindow";

fn login(auto_login: bool, screen_lock: &str) -> zaza::engine::check::Outcome {
    let ctx = mac().with_command(
        "/usr/sbin/sysadminctl -screenLock status",
        0,
        "",
        screen_lock,
    );
    let ctx = if auto_login {
        defaults(ctx, LOGINWINDOW, "autoLoginUser", "someone")
    } else {
        defaults_missing(ctx, LOGINWINDOW, "autoLoginUser")
    };
    run("os.login", &ctx)
}

#[test]
fn login_states() {
    let immediate = "2026-01-01 00:00:00.000 sysadminctl[1:2] screenLock delay is immediate\n";
    assert_status(&login(false, immediate), Status::Pass);
    assert_status(
        &login(false, "sysadminctl[1:2] screenLock delay is 300 seconds\n"),
        Status::Pass,
    );
    assert_status(
        &login(false, "sysadminctl[1:2] screenLock delay is 3600 seconds\n"),
        Status::Warn,
    );
    assert_status(
        &login(false, "sysadminctl[1:2] screenLock is off\n"),
        Status::Fail,
    );
    let auto = login(true, immediate);
    assert_status(&auto, Status::Fail);
    assert!(
        !auto.detail.contains("someone"),
        "never print the user name"
    );
}

// ---- os.airdrop -------------------------------------------------------------------------

#[test]
fn airdrop_states() {
    let check = |mode: Option<&str>| {
        let ctx = match mode {
            Some(m) => defaults(mac(), "com.apple.sharingd", "DiscoverableMode", m),
            None => defaults_missing(mac(), "com.apple.sharingd", "DiscoverableMode"),
        };
        run("os.airdrop", &ctx)
    };
    assert_status(&check(None), Status::Pass);
    assert_status(&check(Some("Off")), Status::Pass);
    assert_status(&check(Some("Contacts Only")), Status::Pass);
    assert_status(&check(Some("Everyone")), Status::Fail);
    assert_status(&check(Some("Strangers")), Status::Error);
}

#[test]
fn missing_tool_is_skip_with_hint() {
    // No fdesetup registered on this fake machine.
    let o = run("os.disk-encryption", &mac());
    assert_status(&o, Status::Skip);
    assert!(o.detail.contains("ships with macOS"), "{}", o.detail);
}
