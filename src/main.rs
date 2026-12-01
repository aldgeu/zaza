use clap::error::ErrorKind;
use clap::{Parser, ValueEnum};
use std::io::Write;
use std::process::ExitCode;
use zaza::cli::{Cli, ColorChoice};
use zaza::output::{banner, report};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // clap stops at `--help` before it has parsed `--color`; read it from the raw args.
            if e.kind() == ErrorKind::DisplayHelp && report::use_color(raw_color_choice()) {
                print_banner();
            }
            e.exit()
        }
    };
    if is_scan(&cli) && report::use_color(cli.color) {
        print_banner();
    }
    zaza::run(cli)
}

/// The default action: no listing, explaining or install flag given.
fn is_scan(cli: &Cli) -> bool {
    !(cli.install || cli.list_permissions || cli.list_checks || cli.explain.is_some())
}

/// The last valid `--color VALUE` or `--color=VALUE` before `--`; `Auto` when there is none.
fn raw_color_choice() -> ColorChoice {
    let mut choice = ColorChoice::Auto;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let value = match arg.to_str() {
            Some("--") => break,
            Some("--color") => args.next(),
            Some(a) => a.strip_prefix("--color=").map(Into::into),
            None => None,
        };
        if let Some(c) = value
            .as_deref()
            .and_then(|v| v.to_str())
            .and_then(|v| ColorChoice::from_str(v, false).ok())
        {
            choice = c;
        }
    }
    choice
}

/// A closed pipe is not an error; `print!` would panic.
fn print_banner() {
    let mut out = std::io::stdout().lock();
    let _ = out
        .write_all(banner::render(true).as_bytes())
        .and_then(|()| out.flush());
}
