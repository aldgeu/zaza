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

// ---- running containers and images (shared fakes) ---------------------------------------

const PS_IDS: &str = "/usr/local/bin/docker ps -q --no-trunc";
const IMAGE_IDS: &str = "/usr/local/bin/docker image ls -q --no-trunc";

/// Docker running with the containers in `inspect_fixture` (ids listed in order).
fn running(inspect_fixture: &str, ids: &[&str]) -> Ctx {
    mac()
        .with_program(DOCKER)
        .with_command(PS_IDS, 0, &format!("{}\n", ids.join("\n")), "")
        .with_command(
            &format!("{DOCKER} inspect {}", ids.join(" ")),
            0,
            &fixture(inspect_fixture),
            "",
        )
}

fn risky() -> Ctx {
    running(
        "docker/inspect_risky.json",
        &["c-privileged", "c-hostnet", "c-plain"],
    )
}

fn stopped() -> Ctx {
    let err = "Cannot connect to the Docker daemon";
    mac()
        .with_program(DOCKER)
        .with_command(PS_IDS, 1, "", err)
        .with_command(IMAGE_IDS, 1, "", err)
}

// ---- docker.socket-access ---------------------------------------------------------------

const SOCKET: &str = "/home/test/.docker/run/docker.sock";

#[test]
fn owner_only_socket_passes() {
    let ctx = mac().with_program(DOCKER).with_file_mode(SOCKET, "", 0o755);
    assert_status(&run("docker.socket-access", &ctx), Status::Pass);
}

#[test]
fn group_writable_socket_fails() {
    let ctx = mac()
        .with_program(DOCKER)
        .with_file_mode(SOCKET, "", 0o775)
        .with_file_mode("/var/run/docker.sock", "", 0o755);
    let o = run("docker.socket-access", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "writable by other users: ~/.docker/run/docker.sock (775)"
    );
}

#[test]
fn no_socket_skips() {
    let ctx = mac().with_program(DOCKER);
    assert_status(&run("docker.socket-access", &ctx), Status::Skip);
}

// ---- docker.risky-containers ------------------------------------------------------------

#[test]
fn privileged_and_socket_mount_fail_and_list_the_warnings_too() {
    let o = run("docker.risky-containers", &risky());
    assert_status(&o, Status::Fail);
    assert!(
        o.detail
            .contains("privileged (1), Docker socket mounted (1)"),
        "{}",
        o.detail
    );
    for warning in [
        "host network (1)",
        "extra capabilities (1)",
        "home folder or disk shared (1)",
    ] {
        assert!(o.detail.contains(warning), "{warning} in {}", o.detail);
    }
    assert!(
        !o.detail.contains("example/"),
        "no image or container names"
    );
}

#[test]
fn safe_containers_pass() {
    let o = run(
        "docker.risky-containers",
        &running("docker/inspect_safe.json", &["c-app"]),
    );
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "1 running, none privileged or with risky mounts");
}

#[test]
fn containers_not_checked_when_docker_is_stopped() {
    for id in ["docker.risky-containers", "docker.root-containers"] {
        assert_status(&run(id, &stopped()), Status::Info);
    }
    assert_status(&run("docker.old-images", &stopped()), Status::Info);
}

#[test]
fn no_running_containers_pass() {
    let ctx = mac().with_program(DOCKER).with_command(PS_IDS, 0, "", "");
    assert_status(&run("docker.risky-containers", &ctx), Status::Pass);
    assert_status(&run("docker.root-containers", &ctx), Status::Pass);
}

#[test]
fn unparseable_inspect_is_an_error() {
    let ctx = mac()
        .with_program(DOCKER)
        .with_command(PS_IDS, 0, "c1\n", "")
        .with_command(&format!("{DOCKER} inspect c1"), 0, "not json", "");
    assert_status(&run("docker.risky-containers", &ctx), Status::Error);
}

// ---- docker.root-containers -------------------------------------------------------------

#[test]
fn root_containers_are_counted() {
    let o = run("docker.root-containers", &risky());
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "2 of 3 running containers run as root");
    let o = run(
        "docker.root-containers",
        &running("docker/inspect_safe.json", &["c-app"]),
    );
    assert_status(&o, Status::Pass);
}

// ---- docker.old-images ------------------------------------------------------------------

fn with_images(ctx: Ctx) -> Ctx {
    let ids = "sha256:image-old-in-use\nsha256:image-recent\nsha256:image-old-unused\n\
               sha256:image-reproducible\nsha256:image-recent\n";
    ctx.with_command(IMAGE_IDS, 0, ids, "").with_command(
        &format!(
            "{DOCKER} image inspect sha256:image-old-in-use sha256:image-recent \
             sha256:image-old-unused sha256:image-reproducible"
        ),
        0,
        &fixture("docker/image_inspect.json"),
        "",
    )
}

#[test]
fn old_images_are_counted_with_a_prune_hint() {
    let o = run("docker.old-images", &with_images(risky()));
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "2 images older than 90 days, 1 used by a running container; remove unused ones \
         with `docker image prune -a --filter until=2160h`"
    );
}

#[test]
fn no_images_pass() {
    let ctx = mac()
        .with_program(DOCKER)
        .with_command(IMAGE_IDS, 0, "", "")
        .with_command(PS_IDS, 0, "", "");
    let o = run("docker.old-images", &ctx);
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "0 images, none older than 90 days");
}

// ---- docker.desktop-version -------------------------------------------------------------

const APP: &str = "/Applications/Docker.app";

fn desktop(version: &str) -> Ctx {
    defaults(
        mac().with_dir(APP, 0o755),
        &format!("{APP}/Contents/Info"),
        "CFBundleShortVersionString",
        version,
    )
}

#[test]
fn desktop_version_tiers() {
    let latest = env!("ZAZA_DOCKER_DESKTOP_LATEST");
    let min = env!("ZAZA_DOCKER_DESKTOP_MIN");
    assert_status(
        &run("docker.desktop-version", &desktop(latest)),
        Status::Pass,
    );
    assert_status(
        &run("docker.desktop-version", &desktop("9.0")),
        Status::Pass,
    );
    if min != latest {
        let o = run("docker.desktop-version", &desktop(min));
        assert_status(&o, Status::Warn);
        assert_eq!(
            o.detail,
            format!("Docker Desktop {min}; {latest} is available")
        );
    }
    let o = run("docker.desktop-version", &desktop("4.92.0"));
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        format!("Docker Desktop 4.92.0 misses security fixes (need {min} or newer)")
    );
}

#[test]
fn odd_version_is_an_error_and_no_app_skips() {
    assert_status(
        &run("docker.desktop-version", &desktop("4.x-beta")),
        Status::Error,
    );
    assert_status(&run("docker.desktop-version", &mac()), Status::Skip);
}

// ---- docker.desktop-telemetry -----------------------------------------------------------

const GROUP: &str = "/home/test/Library/Group Containers/group.com.docker";

#[test]
fn usage_statistics_on_warns() {
    let ctx = mac().with_file(
        &format!("{GROUP}/settings-store.json"),
        &fixture("docker/settings-store.json"),
    );
    let o = run("docker.desktop-telemetry", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(o.detail, "usage statistics on");
}

#[test]
fn usage_statistics_off_passes_and_the_old_file_is_read_too() {
    let ctx = mac().with_file(
        &format!("{GROUP}/settings-store.json"),
        "{\"AnalyticsEnabled\": false}",
    );
    assert_status(&run("docker.desktop-telemetry", &ctx), Status::Pass);
    let ctx = mac().with_file(
        &format!("{GROUP}/settings.json"),
        "{\"analyticsEnabled\": false}",
    );
    assert_status(&run("docker.desktop-telemetry", &ctx), Status::Pass);
    let ctx = mac().with_file(&format!("{GROUP}/settings-store.json"), "{}");
    assert_status(&run("docker.desktop-telemetry", &ctx), Status::Warn);
    assert_status(&run("docker.desktop-telemetry", &mac()), Status::Skip);
}

// ---- docker.credentials -----------------------------------------------------------------

const CONFIG: &str = "/home/test/.docker/config.json";

#[test]
fn plain_text_logins_fail_without_showing_them() {
    let ctx = mac().with_file(CONFIG, &fixture("docker/config_plaintext.json"));
    let o = run("docker.credentials", &ctx);
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "2 registry logins stored in plain text in ~/.docker/config.json"
    );
    assert!(!o.detail.contains("EXAMPLE"));
}

#[test]
fn keychain_logins_pass_and_docker_config_is_respected() {
    let ctx = mac().with_file(CONFIG, &fixture("docker/config_keychain.json"));
    assert_status(&run("docker.credentials", &ctx), Status::Pass);
    let ctx = mac()
        .with_env("DOCKER_CONFIG", "/home/test/.config/docker")
        .with_file(
            "/home/test/.config/docker/config.json",
            &fixture("docker/config_plaintext.json"),
        );
    assert_status(&run("docker.credentials", &ctx), Status::Fail);
    assert_status(&run("docker.credentials", &mac()), Status::Skip);
}

#[test]
fn socket_without_permission_skips() {
    let ctx = mac().with_program(DOCKER).with_command(
        PS_IDS,
        1,
        "",
        "permission denied while trying to connect to the docker API at unix:///home/test/.docker/run/docker.sock",
    );
    let o = run("docker.root-containers", &ctx);
    assert_status(&o, Status::Skip);
    assert_eq!(o.detail, "no permission to use the Docker socket");
}
