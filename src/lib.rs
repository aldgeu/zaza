//! zaza: checks a developer's machine for insecure settings in the Age of AI.

pub mod banner;
pub mod check;
pub mod checks;
pub mod cli;
pub mod ctx;
pub mod permissions;
pub mod report;
pub mod sudo;
pub mod tools;

use check::{Check, Outcome, Problem, Status};
use cli::{Cli, FailOn};
use ctx::{Ctx, Sudo};
use report::CheckResult;
use std::io::IsTerminal;
use std::process::ExitCode;

/// Entry point after argument parsing. Exit codes: 0 ok, 1 results at or above
/// `--fail-on`, 2 usage or runtime error.
pub fn run(cli: Cli) -> ExitCode {
    if cli.list_checks {
        emit(&report::check_list(
            &checks::all(),
            report::use_color(cli.color),
        ));
        return ExitCode::SUCCESS;
    }
    if let Some(id) = &cli.explain {
        return match checks::find(id) {
            Some(c) => {
                emit(&format!(
                    "{} ({}, {})\n\nWhy: {}\nFix: {}\n",
                    c.name, c.id, c.category, c.rationale, c.fix
                ));
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("zaza: unknown check '{id}'; see `zaza --list-checks`");
                ExitCode::from(2)
            }
        };
    }
    if cli.install {
        emit(&tools::install_text(|p| p.exists()));
        return ExitCode::SUCCESS;
    }

    let ctx = Ctx::system(cli.dir.clone(), cli.verbose);
    if cli.list_permissions {
        return match permissions::list(&ctx) {
            Ok(text) => {
                emit(&text);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("zaza: {e}");
                ExitCode::from(2)
            }
        };
    }

    if !cli.dir.is_dir() {
        eprintln!("zaza: {} is not a directory", cli.dir.display());
        return ExitCode::from(2);
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let results = scan(ctx, cli.no_sudo, interactive);
    // Write the file first so it is complete even if stdout is closed early.
    if let Some(path) = &cli.json
        && let Err(e) = report::write_json(path, &report::json(&results))
    {
        eprintln!("zaza: cannot write {}: {e}", path.display());
        return ExitCode::from(2);
    }
    emit(&report::text(
        &results,
        cli.verbose,
        report::use_color(cli.color),
    ));
    if fails(&results, cli.fail_on) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Writes to stdout. A closed pipe (`zaza | head`) is not an error; `print!` would panic.
fn emit(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// Whether any result is at or above the `--fail-on` threshold. Errors count like warnings.
pub fn fails(results: &[CheckResult], fail_on: FailOn) -> bool {
    results.iter().any(|r| match fail_on {
        FailOn::Fail => r.outcome.status == Status::Fail,
        FailOn::Warn => matches!(
            r.outcome.status,
            Status::Fail | Status::Warn | Status::Error
        ),
    })
}

/// Runs every check for the context's OS: checks without sudo first (in parallel), then
/// asks once for sudo and runs the rest. Results come back in report order.
pub fn scan(mut ctx: Ctx, no_sudo: bool, interactive: bool) -> Vec<CheckResult> {
    if sudo::is_root(&ctx) {
        eprintln!(
            "WARN zaza is running as root. Run it as your normal user: root sees a different \
             home folder and settings, and zaza does not need it."
        );
        ctx.set_sudo(Sudo::Root);
    }
    let selected = checks::for_os(ctx.os());
    let (needs_sudo, plain): (Vec<_>, Vec<_>) = selected.iter().partition(|c| c.needs_sudo);

    let mut results = run_parallel(&ctx, &plain);
    let names: Vec<&str> = needs_sudo.iter().map(|c| c.name).collect();
    let started_session = sudo::request(&mut ctx, &names, no_sudo, interactive);
    results.extend(run_parallel(&ctx, &needs_sudo));
    if started_session {
        ctx.sudo_forget();
    }

    let order = |c: &Check| selected.iter().position(|s| s.id == c.id);
    results.sort_by_key(|r| order(r.check));
    results
}

fn run_parallel(ctx: &Ctx, checks: &[&'static Check]) -> Vec<CheckResult> {
    std::thread::scope(|s| {
        let handles: Vec<_> = checks
            .iter()
            .map(|&check| s.spawn(move || evaluate(check, ctx)))
            .collect();
        handles
            .into_iter()
            .zip(checks)
            .map(|(h, &check)| CheckResult {
                check,
                outcome: h.join().unwrap_or_else(|_| {
                    Outcome::new(Status::Error, "zaza crashed while running this check")
                }),
            })
            .collect()
    })
}

/// Runs one check and turns problems into Skip / Error outcomes. Errors are logged to stderr.
pub fn evaluate(check: &Check, ctx: &Ctx) -> Outcome {
    let outcome = match (check.run)(ctx) {
        Ok(outcome) => outcome,
        Err(Problem::Skip(message)) => Outcome::skip(message),
        Err(Problem::Error { message, detail }) => {
            if let Some(detail) = detail {
                ctx.debug(format!("{}: {detail}", check.id));
            }
            Outcome::new(Status::Error, message)
        }
    };
    // Keeps `--list-checks` honest: the tests run every check through here.
    debug_assert!(
        !matches!(outcome.status, Status::Fail | Status::Warn)
            || check.gates.contains(&outcome.status),
        "{} reported {:?}, which its `gates` do not list",
        check.id,
        outcome.status
    );
    if outcome.status == Status::Error {
        eprintln!(
            "WARN {}: {}{}",
            check.id,
            outcome.detail,
            if ctx.verbose() {
                ""
            } else {
                " (run with -v for details)"
            }
        );
    }
    outcome
}
