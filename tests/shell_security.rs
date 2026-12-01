// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use std::collections::BTreeMap;
use zaza::engine::check::Status;
use zaza::engine::ctx::{CmdOutput, Ctx, Os, Sudo};

// ---- shell.login-shell ------------------------------------------------------------------

#[test]
fn login_shell_on_macos_comes_from_directory_services() {
    let ctx = mac().with_env("USER", "dev").with_command(
        "/usr/bin/dscl . -read /Users/dev UserShell",
        0,
        "UserShell: /bin/zsh\n",
        "",
    );
    let o = run("shell.login-shell", &ctx);
    assert_status(&o, Status::Info);
    assert_eq!(o.detail, "zsh (/bin/zsh)");
}

#[test]
fn login_shell_falls_back_to_shell_variable() {
    let ctx = Ctx::fake(Os::Linux).with_env("SHELL", "/usr/bin/fish");
    assert_eq!(
        run("shell.login-shell", &ctx).detail,
        "fish (/usr/bin/fish)"
    );
}

// ---- shell.sudo-session -----------------------------------------------------------------

const SUDO_TRUE: &str = "/usr/bin/sudo -n /usr/bin/true";

#[test]
fn sudo_session_states() {
    let ctx = mac().with_command(SUDO_TRUE, 1, "", "sudo: a password is required\n");
    assert_status(&run("shell.sudo-session", &ctx), Status::Pass);
    let ctx = mac().with_command(SUDO_TRUE, 0, "", "");
    assert_status(&run("shell.sudo-session", &ctx), Status::Warn);
    let ctx = mac().with_sudo(Sudo::Root);
    assert_status(&run("shell.sudo-session", &ctx), Status::Info);
}

// ---- shell.sudo-timeout -----------------------------------------------------------------

fn sudo_v(minutes: &str) -> String {
    format!(
        "Sudo version 1.9.0\nSudoers policy plugin version 1.9.0\n\
         Authentication timestamp timeout: {minutes} minutes\n"
    )
}

/// Sudo granted, with `sudo -V` recorded by the batch.
fn granted(sudo_v_output: &str) -> Ctx {
    let out = CmdOutput {
        code: 0,
        stdout: sudo_v_output.into(),
        stderr: String::new(),
    };
    mac().with_sudo(Sudo::Granted(BTreeMap::from([(
        "/usr/bin/sudo -V".to_string(),
        out,
    )])))
}

#[test]
fn sudo_timeout_via_granted_sudo() {
    let check = |minutes: &str| run("shell.sudo-timeout", &granted(&sudo_v(minutes)));
    assert_status(&check("0.0"), Status::Pass);
    assert_status(&check("5.0"), Status::Warn);
    assert_status(&check("-1.0"), Status::Fail);
}

#[test]
fn sudo_timeout_as_root_runs_directly() {
    let ctx = mac()
        .with_sudo(Sudo::Root)
        .with_command("/usr/bin/sudo -V", 0, &sudo_v("0.0"), "");
    assert_status(&run("shell.sudo-timeout", &ctx), Status::Pass);
}

#[test]
fn sudo_timeout_without_sudo_is_skipped() {
    let ctx = mac().with_sudo(Sudo::Unavailable("skipped with --no-sudo".into()));
    let o = run("shell.sudo-timeout", &ctx);
    assert_status(&o, Status::Skip);
    assert!(o.detail.contains("--no-sudo"));
}

#[test]
fn sudo_timeout_unparseable_is_error() {
    assert_status(
        &run("shell.sudo-timeout", &granted("Sudo version 2\n")),
        Status::Error,
    );
}

// ---- shell.ssh-permissions --------------------------------------------------------------

const SSH: &str = "/home/test/.ssh";

fn ssh(dir_mode: u32, files: &[(&str, u32)]) -> zaza::engine::check::Outcome {
    let mut ctx = mac().with_dir(SSH, dir_mode);
    for (name, mode) in files {
        // Contents are irrelevant: zaza never opens key files.
        ctx = ctx.with_file_mode(&format!("{SSH}/{name}"), "", *mode);
    }
    run("shell.ssh-permissions", &ctx)
}

#[test]
fn ssh_private_setup_passes() {
    let o = ssh(
        0o700,
        &[
            ("id_ed25519", 0o600),
            ("id_ed25519.pub", 0o644),
            ("known_hosts", 0o644),
            ("config", 0o644),
        ],
    );
    assert_status(&o, Status::Pass);
}

#[test]
fn ssh_problems_fail() {
    assert_status(&ssh(0o755, &[]), Status::Fail);
    let o = ssh(0o700, &[("id_rsa", 0o644)]);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("~/.ssh/id_rsa is 644"), "{}", o.detail);
    assert_status(&ssh(0o700, &[("config", 0o666)]), Status::Fail);
    assert_status(&ssh(0o700, &[("deploy.pem", 0o640)]), Status::Fail);
}

#[test]
fn ssh_missing_dir_passes_and_windows_skips() {
    assert_status(&run("shell.ssh-permissions", &mac()), Status::Pass);
    assert_status(
        &run("shell.ssh-permissions", &Ctx::fake(Os::Windows)),
        Status::Skip,
    );
}

#[test]
fn ssh_key_found_by_contents_must_be_600() {
    let ctx = mac().with_dir(SSH, 0o700).with_file_mode(
        &format!("{SSH}/github"),
        &openssh_key(false),
        0o644,
    );
    let o = run("shell.ssh-permissions", &ctx);
    assert_status(&o, Status::Fail);
    assert!(o.detail.contains("~/.ssh/github is 644"), "{}", o.detail);
}

// ---- shell.ssh-keys ---------------------------------------------------------------------

/// `-----BEGIN <kind> PRIVATE KEY-----`, assembled so this file does not look like a key.
fn begin(kind: &str) -> String {
    let kind = if kind.is_empty() {
        String::new()
    } else {
        format!("{kind} ")
    };
    format!("-----{} {kind}{}-----", "BEGIN", "PRIVATE KEY")
}

/// The first two lines of an OpenSSH key, as `ssh-keygen` writes them. The body is filler.
fn openssh_key(encrypted: bool) -> String {
    let start = if encrypted {
        "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAA"
    } else {
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAA"
    };
    format!("{}\n{start}EXAMPLEEXAMPLEEXAMPLE\n", begin("OPENSSH"))
}

fn pem_key(encrypted: bool) -> String {
    let headers = if encrypted {
        "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00000000000000000000000000000000\n"
    } else {
        ""
    };
    format!("{}\n{headers}EXAMPLEEXAMPLEEXAMPLE\n", begin("RSA"))
}

fn ssh_keys(files: &[(&str, String)]) -> zaza::engine::check::Outcome {
    let mut ctx = mac().with_dir(SSH, 0o700);
    for (name, contents) in files {
        ctx = ctx.with_file_mode(&format!("{SSH}/{name}"), contents, 0o600);
    }
    run("shell.ssh-keys", &ctx)
}

#[test]
fn ssh_keys_with_passphrase_pass() {
    let o = ssh_keys(&[
        ("id_ed25519", openssh_key(true)),
        ("id_rsa", pem_key(true)),
        ("legacy", format!("{}\nEXAMPLE\n", begin("ENCRYPTED"))),
        ("id_ed25519.pub", "ssh-ed25519 EXAMPLE".into()),
        ("config", "Host *\n".into()),
    ]);
    assert_status(&o, Status::Pass);
    assert_eq!(o.detail, "3 private keys, all with a passphrase");
}

#[test]
fn id_key_without_passphrase_fails() {
    let o = ssh_keys(&[("id_ed25519", openssh_key(false))]);
    assert_status(&o, Status::Fail);
    assert_eq!(o.detail, "~/.ssh/id_ed25519 has no passphrase");
    assert_status(&ssh_keys(&[("id_rsa", pem_key(false))]), Status::Fail);
    assert_status(
        &ssh_keys(&[("id_ecdsa", format!("{}\nEXAMPLE\n", begin("")))]),
        Status::Fail,
    );
}

#[test]
fn other_key_without_passphrase_warns() {
    let o = ssh_keys(&[("deploy", openssh_key(false))]);
    assert_status(&o, Status::Warn);
    assert!(o.detail.contains("~/.ssh/deploy"), "{}", o.detail);
}

#[test]
fn ssh_keys_never_reads_beyond_the_start() {
    // A real key is longer; anything after the first 200 bytes must not matter.
    let mut long = openssh_key(true);
    long.push_str(&"A".repeat(5000));
    long.push_str(&format!("\n{}\n", pem_key(false)));
    assert_status(&ssh_keys(&[("id_ed25519", long)]), Status::Pass);
}

#[test]
fn no_key_files_with_an_agent_passes() {
    let ctx = mac().with_dir(SSH, 0o700).with_file(
        &format!("{SSH}/config"),
        "Host *\n  IdentityAgent \"~/Library/Agent/agent.sock\"\n",
    );
    let o = run("shell.ssh-keys", &ctx);
    assert_status(&o, Status::Pass);
    assert!(o.detail.contains("agent"), "{}", o.detail);
    assert_eq!(
        run("shell.ssh-keys", &mac()).detail,
        "no private keys in ~/.ssh"
    );
}

// ---- shell.exported-secrets -------------------------------------------------------------

fn startup(file: &str, contents: &str) -> zaza::engine::check::Outcome {
    let ctx = mac().with_file(&format!("/home/test/{file}"), contents);
    run("shell.exported-secrets", &ctx)
}

#[test]
fn literal_api_keys_fail_and_name_file_line_and_variable() {
    let o = startup(
        ".zshrc",
        "# keys\nexport PATH=/opt/homebrew/bin:$PATH\nexport OPENAI_API_KEY=sk-EXAMPLE\n",
    );
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "secret written in plain text: ~/.zshrc line 3: OPENAI_API_KEY"
    );
    assert!(!o.detail.contains("EXAMPLE"), "value must never be shown");
}

#[test]
fn every_shell_and_syntax_is_recognised() {
    for (file, line) in [
        (".bashrc", "ANTHROPIC_API_KEY=\"sk-ant-EXAMPLE\""),
        (".profile", "export A=1 GEMINI_API_KEY='EXAMPLE'"),
        (".zshenv", "typeset -x MISTRAL_API_KEY=EXAMPLE"),
        (".config/fish/config.fish", "set -gx OPENAI_API_KEY EXAMPLE"),
        (".zprofile", "launchctl setenv OPENAI_API_KEY EXAMPLE"),
    ] {
        assert_status(&startup(file, line), Status::Fail);
    }
}

#[test]
fn keys_loaded_at_runtime_or_commented_out_pass() {
    for line in [
        "export OPENAI_API_KEY=\"$(security find-generic-password -s openai -w)\"",
        "export OPENAI_API_KEY=$(op read op://dev/openai/key)",
        "export OPENAI_API_KEY=${OPENAI_KEY_FROM_ELSEWHERE}",
        "export OPENAI_API_KEY=`cat ~/.secret`",
        "set -gx OPENAI_API_KEY (security find-generic-password -s openai -w)",
        "# export OPENAI_API_KEY=sk-EXAMPLE",
        "export OPENAI_API_KEY=",
        "export EDITOR=vim",
    ] {
        let o = startup(".zshrc", line);
        assert_status(&o, Status::Pass);
    }
    assert_eq!(
        run("shell.exported-secrets", &mac()).detail,
        "no shell startup files"
    );
}

#[test]
fn startup_files_now_catch_tokens_and_secrets_but_leave_aws_to_its_own_check() {
    let o = startup(
        ".zshrc",
        "export HOMEBREW_GITHUB_API_TOKEN=ghp_EXAMPLE\nexport DB_PASSWORD=EXAMPLE\nexport AWS_SECRET_ACCESS_KEY=EXAMPLE\n",
    );
    assert_status(&o, Status::Fail);
    assert_eq!(
        o.detail,
        "secret written in plain text: ~/.zshrc line 1: HOMEBREW_GITHUB_API_TOKEN, ~/.zshrc line 2: DB_PASSWORD"
    );
}

// ---- shell.env-secrets ------------------------------------------------------------------

#[test]
fn secret_looking_environment_variables_warn_by_name_only() {
    let ctx = mac()
        .with_env("OPENAI_API_KEY", "sk-EXAMPLE")
        .with_env("GITHUB_TOKEN", "ghp_EXAMPLE")
        .with_env("EDITOR", "vim")
        .with_env("KEYTIMEOUT", "1")
        .with_env("SSH_AUTH_SOCK", "/tmp/agent");
    let o = run("shell.env-secrets", &ctx);
    assert_status(&o, Status::Warn);
    assert_eq!(
        o.detail,
        "secret-looking variables in your shell environment: GITHUB_TOKEN, OPENAI_API_KEY"
    );
    assert_status(
        &run("shell.env-secrets", &mac().with_env("EDITOR", "vim")),
        Status::Pass,
    );
}

// ---- secrets matcher (shared with future repository checks) -----------------------------

#[test]
fn secret_name_matcher() {
    use zaza::checks::secret_names::is_secret_name;
    for name in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "HOMEBREW_GITHUB_API_TOKEN",
        "NPM_TOKEN",
        "DB_PASSWORD",
        "CLIENT_SECRET",
        "AWS_SECRET_ACCESS_KEY",
        "SLACK_BOT_TOKEN",
        "openai_api_key",
        "GHTOKEN",
        "MYAPIKEY",
    ] {
        assert!(is_secret_name(name), "{name} should be a secret");
    }
    for name in [
        "EDITOR",
        "KEYTIMEOUT",
        "MONKEY_PATH",
        "SSH_AUTH_SOCK",
        "AWS_ACCESS_KEY_ID",
        "TOKENIZERS_PARALLELISM",
        "PATH",
    ] {
        assert!(!is_secret_name(name), "{name} should not be a secret");
    }
}
