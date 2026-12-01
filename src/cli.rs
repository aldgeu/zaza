use clap::{ArgGroup, Parser, ValueEnum, ValueHint};
use std::fmt;
use std::path::PathBuf;

/// Checks your dev machine for insecure settings in the Age of AI.
///
/// Runs OS, shell and user-level checks on this machine, and project checks in DIR.
#[derive(Debug, Parser)]
#[command(
    name = "zaza",
    version,
    group(ArgGroup::new("action").multiple(false)),
    after_help = "Exit codes: 0 nothing at or above --fail-on, 1 results at or above --fail-on, 2 error"
)]
pub struct Cli {
    /// Project directory for project checks
    #[arg(default_value = ".", value_hint = ValueHint::DirPath, conflicts_with = "action")]
    pub dir: PathBuf,

    /// Print how to install the external tools zaza uses (installs nothing)
    #[arg(long, visible_alias = "init", group = "action")]
    pub install: bool,

    /// List apps holding Privacy & Security permissions (needs Full Disk Access)
    #[arg(long, group = "action")]
    pub list_permissions: bool,

    /// List all checks and whether they fail or warn, without running them
    #[arg(long, group = "action")]
    pub list_checks: bool,

    /// Explain what a check looks at and how to fix it
    #[arg(long, value_name = "ID", group = "action")]
    pub explain: Option<String>,

    /// Also write the results as JSON to FILE
    #[arg(long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub json: Option<PathBuf>,

    /// Lowest status that makes zaza exit with 1
    #[arg(long, value_enum, default_value_t = FailOn::Fail)]
    pub fail_on: FailOn,

    /// When to use colour
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,

    /// Never prompt for sudo; checks that need it are skipped
    #[arg(long)]
    pub no_sudo: bool,

    /// Show rationale for every check, plus commands run and their timing
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Only failed checks
    Fail,
    /// Failed checks, warnings and errors
    Warn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    /// Colour when writing to a terminal and NO_COLOR is not set
    Auto,
    Always,
    Never,
}

/// `default_value_t` needs `Display`; derive it from the value names so they can't drift.
macro_rules! display_from_value_enum {
    ($($t:ty),*) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.to_possible_value().expect("no values are skipped").get_name().fmt(f)
            }
        }
    )*};
}
display_from_value_enum!(FailOn, ColorChoice);
