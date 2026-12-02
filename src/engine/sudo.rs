//! Running as root, and running the checks' sudo commands in one sudo call.
//!
//! One call, not `sudo -v` followed by `sudo -n` per command: with
//! `timestamp_timeout=0` (the setting zaza recommends) sudo keeps no session to reuse.

use crate::engine::check::{Check, CommandLine};
use crate::engine::ctx::{CmdOutput, Ctx, Sudo};
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};

const ID: &str = "/usr/bin/id";

/// Checks that run before the sudo prompt: `shell.sudo-session` looks for an active sudo
/// session, and after the prompt it would find zaza's own.
pub const BEFORE_PROMPT: &[&str] = &["shell.sudo-session"];

/// Skip reason when the password prompt was cancelled or failed.
pub const AUTH_FAILED: &str = "sudo authentication was cancelled or failed";

/// Whether zaza itself runs as root (effective uid 0).
pub fn is_root(ctx: &Ctx) -> bool {
    ctx.run(ID, &["-u"])
        .map(|out| out.code == 0 && out.stdout.trim() == "0")
        .unwrap_or(false)
}

/// Decides whether checks that need sudo can run, prompting at most once, and runs all
/// their sudo commands in that one call. Returns true when zaza ran sudo, after which the
/// caller must drop any credential sudo cached with `Ctx::sudo_forget`.
pub fn request(ctx: &mut Ctx, checks: &[&Check], no_sudo: bool, interactive: bool) -> bool {
    if *ctx.sudo() == Sudo::Root || checks.is_empty() {
        return false;
    }
    if no_sudo {
        ctx.set_sudo(Sudo::Unavailable("skipped with --no-sudo".into()));
        return false;
    }
    if !interactive {
        ctx.set_sudo(Sudo::Unavailable(
            "no terminal to ask for the sudo password".into(),
        ));
        return false;
    }
    let names: Vec<&str> = checks.iter().map(|c| c.name).collect();
    let mut commands: Vec<CommandLine> = Vec::new();
    for &command in checks.iter().flat_map(|c| c.sudo_commands) {
        if !commands.contains(&command) {
            commands.push(command);
        }
    }
    // zaza cannot catch Ctrl-C (no unsafe, no libc), so Ctrl-C quits; nothing has run yet.
    eprintln!(
        "Some checks need sudo ({}). Enter your password, or press Ctrl-C to quit \
         (run with --no-sudo to skip them). The password goes to sudo only.",
        names.join(", ")
    );
    match ctx.sudo_batch("zaza: sudo password for %u: ", &commands) {
        Ok(outputs) => {
            let recorded = commands
                .iter()
                .map(|c| c.join(" "))
                .zip(outputs)
                .collect::<BTreeMap<_, _>>();
            ctx.set_sudo(Sudo::Granted(recorded));
        }
        Err(reason) => ctx.set_sudo(Sudo::Unavailable(reason)),
    }
    true
}

/// A random marker that command output cannot predict, so it cannot fake a boundary.
pub fn new_marker() -> String {
    format!(
        "ZAZA-{:016x}",
        RandomState::new().hash_one(std::process::id())
    )
}

/// The `/bin/sh` script for the sudo call: each command between a begin and an end line,
/// stderr merged into stdout, stdin closed, the exit code on the end line. Every word is
/// single-quoted, so the script runs exactly the given command lines.
pub fn batch_script(marker: &str, commands: &[CommandLine]) -> String {
    let mut script = String::from("export LANG=C LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin\n");
    for (i, command) in commands.iter().enumerate() {
        let words: Vec<String> = command.iter().map(|w| quote(w)).collect();
        script.push_str(&format!(
            "printf '%s\\n' '{marker} {i} begin'\n\
             {} </dev/null 2>&1\n\
             printf '\\n%s %d\\n' '{marker} {i} end' \"$?\"\n",
            words.join(" ")
        ));
    }
    script
}

/// Splits the sudo call's stdout into one output per command; `None` when any command's
/// begin or end line is missing (sudo failed before running the script).
pub fn parse_batch(marker: &str, count: usize, stdout: &str) -> Option<Vec<CmdOutput>> {
    let mut rest = stdout;
    let mut outputs = Vec::with_capacity(count);
    for i in 0..count {
        let begin = format!("{marker} {i} begin\n");
        let end = format!("\n{marker} {i} end ");
        rest = &rest[rest.find(&begin)? + begin.len()..];
        let body_len = rest.find(&end)?;
        let body = &rest[..body_len];
        rest = &rest[body_len + end.len()..];
        let (code, after) = rest.split_once('\n')?;
        rest = after;
        outputs.push(CmdOutput {
            code: code.trim().parse().ok()?,
            stdout: body.to_string(),
            stderr: String::new(),
        });
    }
    Some(outputs)
}

fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}
