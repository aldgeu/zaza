//! Security Tooling: protective tools that should be installed and active.

use crate::checks::support::{startup_files, unix_only};
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;

pub static CHECKS: &[Check] = &[Check {
    id: "tooling.safe-chain",
    category: Category::SecurityTooling,
    name: "Aikido Safe Chain",
    rationale: "Safe Chain wraps npm, npx, yarn, pnpm, bun, pip, uv, poetry and similar tools in \
                your shell and blocks known malware and very new packages before they are \
                installed. That matters most when AI agents install packages for you. It only \
                works when a shell startup file loads it.",
    fix: "Install it with the versioned, checksum-verified install script from \
          https://github.com/AikidoSec/safe-chain#installation, then restart your terminal. If it \
          is installed but not loaded, run `safe-chain setup`.",
    gates: &[Status::Warn],
    sudo_commands: &[],
    run: safe_chain,
}];

/// The line `safe-chain setup` adds to each shell's startup file sources one of these
/// (`init-posix.sh` for zsh and bash, `init-fish.fish` for fish).
const INIT_SCRIPT_MARKER: &str = ".safe-chain/scripts/init-";

fn safe_chain(ctx: &Ctx) -> Result<Outcome, Problem> {
    unix_only(ctx)?;
    let installed = ctx.exists(&ctx.home().join(".safe-chain/bin/safe-chain"))
        || !ctx.find_program("safe-chain", &[]).is_empty();
    let loaded_in: Vec<String> = startup_files(ctx)?
        .into_iter()
        .filter(|(_, text)| {
            text.lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains(INIT_SCRIPT_MARKER))
        })
        .map(|(rel, _)| format!("~/{rel}"))
        .collect();
    Ok(match (installed, loaded_in.is_empty()) {
        (true, false) => Outcome::pass(format!("installed, loaded in {}", loaded_in.join(", "))),
        (true, true) => {
            Outcome::warn("installed, but no shell startup file loads it (run `safe-chain setup`)")
        }
        (false, _) => Outcome::warn("not installed"),
    })
}
