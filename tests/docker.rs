// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use zaza::engine::check::Status;
use zaza::engine::ctx::Ctx;

const DOCKER: &str = "/usr/local/bin/docker";
const PS: &str = "/usr/local/bin/docker ps --format {{.Ports}}";
const DAEMON: &str = "/home/test/.docker/daemon.json";
const NETSTAT: &str = "/usr/sbin/netstat -anv -p tcp";

fn docker(daemon_json: Option<&str>, ps: Option<&str>) -> Ctx {
    let mut ctx = mac().with_program(DOCKER);
    if let Some(json) = daemon_json {
        ctx = ctx.with_file(DAEMON, json);
    }
    match ps {
        Some(out) => ctx.with_command(PS, 0, out, ""),
        None => ctx.with_command(PS, 1, "", "Cannot connect to the Docker daemon"),
    }
}

// ---- docker.published-ports -------------------------------------------------------------

#[test]
fn containers_on_all_interfaces_fail_with_ports_only() {
    let o = run(
        "docker.published-ports",
        &docker(None, Some(&fixture("docker/ps_ports.stdout"))),
    );
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "running containers publish on all interfaces: port 5432"
    );
}

#[test]
fn default_bind_address_missing_warns() {
    let o = run(
        "docker.published-ports",
        &docker(
            Some(r#"{"experimental": false}"#),
            Some("127.0.0.1:8080->80/tcp\n"),
        ),
    );
    assert_status(&o, Status::Warn);
}

#[test]
fn localhost_default_passes() {
    let o = run(
        "docker.published-ports",
        &docker(
            Some(r#"{"ip": "127.0.0.1"}"#),
            Some("127.0.0.1:8080->80/tcp\n"),
        ),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "published ports default to 127.0.0.1");
}

#[test]
fn docker_not_running_still_checks_the_config() {
    let o = run(
        "docker.published-ports",
        &docker(Some(r#"{"ip": "127.0.0.1"}"#), None),
    );
    assert_status(&o, Status::Info);
    assert!(o.detail.contains("not running"), "{}", o.detail);
}

#[test]
fn no_docker_skips() {
    assert_status(&run("docker.published-ports", &mac()), Status::Skip);
    assert_status(&run("docker.tcp-daemon", &mac()), Status::Skip);
}

// ---- docker.tcp-daemon ------------------------------------------------------------------

fn netstat_with(port_line: &str) -> String {
    format!(
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n{port_line}\n"
    )
}

#[test]
fn plain_api_port_open_fails() {
    let ctx = docker(None, Some("")).with_command(
        NETSTAT,
        0,
        &netstat_with("tcp4  0  0  127.0.0.1.2375  *.*  LISTEN  0  0  131072  131072  com.docker.back:4300  00100"),
        "",
    );
    let o = run("docker.tcp-daemon", &ctx);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("2375"), "{}", o.detail);
}

#[test]
fn tcp_host_without_tls_in_config_fails() {
    let ctx = docker(
        Some(r#"{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"]}"#),
        Some(""),
    )
    .with_command(NETSTAT, 0, &netstat_with(""), "");
    assert_status(&run("docker.tcp-daemon", &ctx), Status::Fail);
    let ctx = docker(
        Some(r#"{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}"#),
        Some(""),
    )
    .with_command(NETSTAT, 0, &netstat_with(""), "");
    assert_status(&run("docker.tcp-daemon", &ctx), Status::Pass);
}
