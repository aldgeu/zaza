// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use zaza::engine::check::{Outcome, Status};
use zaza::output::report::{self, CheckResult};

fn results() -> Vec<CheckResult> {
    [
        ("os.platform", Status::Info, "macOS 27.2.1 (arm64)"),
        ("os.firewall", Status::Fail, "firewall is off"),
        ("os.airdrop", Status::Pass, "AirDrop is off"),
        ("shell.sudo-timeout", Status::Skip, "needs sudo"),
        ("shell.sudo-session", Status::Warn, "cached"),
        ("claude-code.user-settings", Status::Error, "cannot parse"),
    ]
    .into_iter()
    .map(|(id, status, detail)| CheckResult {
        check: zaza::checks::find(id).unwrap(),
        outcome: Outcome::new(status, detail),
    })
    .collect()
}

#[test]
fn text_report_groups_marks_and_summarises() {
    let text = report::text(&results(), false, false);
    for needle in [
        "OS Security",
        "Shell Security",
        "Anthropic Claude Code Security",
        "  i Platform",
        "  ✗ Firewall",
        "  ✓ AirDrop",
        "  – sudo timeout",
        "  ! sudo session",
        "  ? Claude Code user settings",
        "fix: System Settings → Network → Firewall",
        "1 fail · 1 warn · 1 error · 1 pass · 1 info · 1 skip",
        "zaza --explain",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
    }
    assert!(!text.contains('\x1b'), "no colour codes when colour is off");
    assert!(!text.contains("why:"), "rationale only with -v");
}

#[test]
fn verbose_adds_rationale_and_colour_adds_escape_codes() {
    let text = report::text(&results(), true, true);
    assert!(text.contains("why: "));
    assert!(text.contains("\x1b["));
}

#[test]
fn category_headings_span_the_sunset_gradient() {
    use zaza::output::palette::sunset_step;
    let text = report::text(&results(), false, true);
    // Three categories: first, middle and last shade of the gradient, in report order.
    let shades: Vec<String> = (0..3)
        .map(|i| {
            let style = anstyle::Style::new()
                .fg_color(Some(sunset_step(i, 3).into()))
                .bold();
            format!("{style}")
        })
        .collect();
    let positions: Vec<usize> = [
        "OS Security",
        "Shell Security",
        "Anthropic Claude Code Security",
    ]
    .iter()
    .zip(&shades)
    .map(|(name, shade)| {
        text.find(&format!("{shade}{name}"))
            .unwrap_or_else(|| panic!("{name:?} not painted {shade:?} in:\n{text}"))
    })
    .collect();
    assert!(positions.is_sorted());
}

#[test]
fn json_report_has_results_and_summary() {
    let json = report::json(&results());
    assert_eq!(json["zaza"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["results"][1]["id"], "os.firewall");
    assert_eq!(json["results"][1]["status"], "fail");
    assert_eq!(json["results"][1]["category"], "os-security");
    assert_eq!(json["summary"]["fail"], 1);
}

#[test]
fn json_file_is_private_to_the_owner() {
    let path = std::env::temp_dir().join(format!("zaza-report-{}.json", std::process::id()));
    report::write_json(&path, &report::json(&results())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(text.contains("\"os.firewall\""));
}
