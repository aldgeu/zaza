//! All built-in checks, in report order. One file per category.

pub mod ai_tools;
pub mod os_security;
pub mod shell_security;

use crate::engine::check::Check;
use crate::engine::ctx::Os;

/// Every check zaza knows, for `--list-checks` and `--explain`.
pub fn all() -> Vec<&'static Check> {
    let mut checks = os_security::all();
    checks.extend(shell_security::CHECKS);
    checks.extend(ai_tools::CHECKS);
    checks
}

/// The checks to run on `os`.
pub fn for_os(os: &Os) -> Vec<&'static Check> {
    let mut checks = os_security::for_os(os);
    checks.extend(shell_security::CHECKS);
    checks.extend(ai_tools::CHECKS);
    checks
}

pub fn find(id: &str) -> Option<&'static Check> {
    all().into_iter().find(|c| c.id == id)
}
