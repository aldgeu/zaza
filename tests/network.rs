// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::{Ctx, Os};

const NETSTAT: &str = "/usr/sbin/netstat -anv -p tcp";
const LSOF: &str = "/usr/sbin/lsof +c 0 -nP -iTCP -sTCP:LISTEN -F cn";

// ---- net.listening-ports ----------------------------------------------------------------

#[test]
fn exposed_ports_warn_with_process_names() {
    let ctx = mac()
        .with_command(NETSTAT, 0, &fixture("network/netstat_anv.stdout"), "")
        .with_command(LSOF, 0, &fixture("network/lsof_listen.stdout"), "");
    let o = run("net.listening-ports", &ctx);
    assert_status(&o, Status::Warn);
    // lsof's full name wins over netstat's truncated one; a specific IP counts as exposed.
    assert_eq!(
        o.detail,
        "reachable from the network: 5432 (com.docker.backend), 8000 (Python), 11434 (ollama)"
    );
    assert!(!o.detail.contains("3001"), "localhost-only ports are fine");
}

#[test]
fn localhost_only_passes_and_lsof_is_optional() {
    let ctx = mac().with_command(
        NETSTAT,
        0,
        &fixture("network/netstat_anv_localhost.stdout"),
        "",
    );
    let o = run("net.listening-ports", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(
        o.detail,
        "2 listening port(s), all on this Mac only (localhost)"
    );
}

#[test]
fn macos_daemons_alone_are_info() {
    let text = fixture("network/netstat_anv.stdout")
        .lines()
        .filter(|l| !l.contains("ollama") && !l.contains("Python") && !l.contains("docker"))
        .collect::<Vec<_>>()
        .join("\n");
    let ctx = mac().with_command(NETSTAT, 0, &text, "");
    let o = run("net.listening-ports", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "macOS services on the network: 64056 (rapportd)");
}

#[test]
fn listening_ports_skip_off_macos() {
    assert_status(
        &run("net.listening-ports", &Ctx::fake(Os::Linux)),
        Status::Skip,
    );
}

// ---- net.netrc --------------------------------------------------------------------------

const NETRC: &str = "/home/test/.netrc";

#[test]
fn netrc_with_password_fails_without_showing_it() {
    let ctx = mac().with_file_mode(
        NETRC,
        "machine api.example.com\n  login dev\n  password EXAMPLE_TOKEN\n",
        0o600,
    );
    let o = run("net.netrc", &ctx);
    assert_status(&o, Status::Fail);
    assert!(!o.detail.contains("EXAMPLE"), "{}", o.detail);
}

#[test]
fn netrc_readable_by_others_fails() {
    let ctx = mac().with_file_mode(NETRC, "machine example.com login dev\n", 0o644);
    let o = run("net.netrc", &ctx);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("644"), "{}", o.detail);
}

#[test]
fn netrc_without_password_is_info_and_absent_passes() {
    let ctx = mac().with_file_mode(NETRC, "machine example.com login dev\n", 0o600);
    assert_status(&run("net.netrc", &ctx), Status::Info);
    assert_status(&run("net.netrc", &mac()), Status::Pass);
}

#[test]
fn empty_netstat_falls_back_to_lsof_and_says_so() {
    // Seen on macOS 27 when zaza is a locally built (ad-hoc signed) binary.
    let ctx = mac().with_command(NETSTAT, 0, "", "").with_command(
        LSOF,
        0,
        &fixture("network/lsof_listen.stdout"),
        "",
    );
    let o = run("net.listening-ports", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "reachable from the network: 5432 (com.docker.backend), 8000 (Python) \
         (your own processes only: netstat gave no output)"
    );
}

#[test]
fn no_output_from_either_tool_is_an_error() {
    let ctx = mac().with_command(NETSTAT, 0, "", "");
    assert_status(&run("net.listening-ports", &ctx), Status::Error);
}

#[test]
fn process_names_with_spaces_are_kept_whole() {
    let text = "Proto Recv-Q Send-Q  Local Address  Foreign Address  (state)\n\
                tcp4  0  0  *.7000  *.*  LISTEN  0  0  131072  131072  Google Chrome He:39363  00100 00000006\n";
    let ctx = mac().with_command(NETSTAT, 0, text, "");
    assert_eq!(
        run("net.listening-ports", &ctx).detail,
        "reachable from the network: 7000 (Google Chrome He)"
    );
}
