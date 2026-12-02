//! OpenAI Codex Security: how the Codex CLI is installed. Its settings are not checked yet.

use crate::checks::support::install_source;
use crate::engine::check::{Category, Check, Outcome, Problem, Status};
use crate::engine::ctx::Ctx;

pub static CHECKS: &[Check] = &[Check {
    id: "codex.install",
    category: Category::CodexSecurity,
    name: "Codex install",
    rationale: "Installed with Homebrew, the Codex CLI is updated with `brew upgrade` together \
                with your other tools, from a release whose checksum Homebrew verifies. Other \
                installs (npm, downloaded binaries) are a second update path to keep track of.",
    fix: "Install it with `brew install --cask codex`, then remove the other install \
          (npm: `npm uninstall -g @openai/codex`).",
    gates: &[Status::Warn],
    sudo_commands: &[],
    run: install,
}];

fn install(ctx: &Ctx) -> Result<Outcome, Problem> {
    install_source(ctx, "codex", &[".local/bin", ".npm-global/bin"])
}
