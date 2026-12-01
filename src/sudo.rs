//! Running as root, and asking once for sudo for the checks that need it.

use crate::ctx::{Ctx, Sudo};

const ID: &str = "/usr/bin/id";

/// Whether zaza itself runs as root (effective uid 0).
pub fn is_root(ctx: &Ctx) -> bool {
    ctx.run(ID, &["-u"])
        .map(|out| out.code == 0 && out.stdout.trim() == "0")
        .unwrap_or(false)
}

/// Decides whether checks that need sudo can run, prompting at most once.
/// zaza never sees the password: `sudo -v` asks on the terminal itself.
/// Returns true when zaza created a sudo session, which the caller must end with
/// `Ctx::sudo_forget` after the sudo checks.
pub fn request(ctx: &mut Ctx, check_names: &[&str], no_sudo: bool, interactive: bool) -> bool {
    if *ctx.sudo() == Sudo::Root || check_names.is_empty() {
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
    eprintln!(
        "zaza needs sudo for: {}. Your password goes to sudo only; zaza ends the \
         sudo session afterwards. Press Ctrl-C at the prompt to skip these checks.",
        check_names.join(", ")
    );
    if ctx.sudo_prompt("zaza: sudo password for %u: ") {
        ctx.set_sudo(Sudo::Granted);
        true
    } else {
        ctx.set_sudo(Sudo::Unavailable(
            "sudo authentication was cancelled or failed".into(),
        ));
        false
    }
}
