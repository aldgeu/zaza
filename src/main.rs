use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    zaza::run(zaza::cli::Cli::parse())
}
