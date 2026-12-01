//! All built-in checks, in report order. One file (or folder) per report section.

pub mod aws;
pub mod brew;
pub mod claude_code;
pub mod codex;
pub mod docker;
pub mod git;
pub mod network;
pub mod npm;
pub mod os_security;
pub mod shell_security;
pub mod support;
pub mod tooling;

use crate::engine::check::Check;
use crate::engine::ctx::Os;

/// The sections after OS Security, in report order. They decide per check whether they
/// apply to the OS (Skip otherwise).
fn after_os() -> impl Iterator<Item = &'static Check> {
    [
        shell_security::CHECKS,
        network::CHECKS,
        git::global::CHECKS,
        git::local::CHECKS,
        brew::CHECKS,
        npm::CHECKS,
        docker::CHECKS,
        aws::CHECKS,
        claude_code::CHECKS,
        codex::CHECKS,
        tooling::CHECKS,
    ]
    .into_iter()
    .flatten()
}

/// Every check zaza knows, for `--list-checks` and `--explain`.
pub fn all() -> Vec<&'static Check> {
    let mut checks = os_security::all();
    checks.extend(after_os());
    checks
}

/// The checks to run on `os`.
pub fn for_os(os: &Os) -> Vec<&'static Check> {
    let mut checks = os_security::for_os(os);
    checks.extend(after_os());
    checks
}

pub fn find(id: &str) -> Option<&'static Check> {
    all().into_iter().find(|c| c.id == id)
}
