use crate::engine::ctx::Ctx;
use serde::Serialize;
use std::fmt;

/// Program and arguments of one command, e.g. `&["/usr/bin/sudo", "-V"]`.
pub type CommandLine = &'static [&'static str];

/// A built-in check. Checks are plain data listed in their category file.
pub struct Check {
    /// Stable identifier, e.g. `os.firewall`.
    pub id: &'static str,
    pub category: Category,
    /// Short name shown in the report.
    pub name: &'static str,
    /// Why this matters (shown by `--explain` and `-v`).
    pub rationale: &'static str,
    /// How to fix a failing result (shown under fail/warn and by `--explain`).
    pub fix: &'static str,
    /// Problem statuses this check can report (`Fail`, `Warn` or both); empty when it only
    /// informs. Shown by `--list-checks`; `evaluate` asserts in debug builds that it is complete.
    pub gates: &'static [Status],
    /// Commands (program, then arguments) the check runs as root with `Ctx::run_sudo`;
    /// empty when it needs no root. zaza runs all of them in one sudo call and hands each
    /// check the recorded output, so sudo's credential cache (often off) is not needed.
    pub sudo_commands: &'static [CommandLine],
    /// Runs the commands, parses their output and decides the outcome.
    pub run: fn(&Ctx) -> Result<Outcome, Problem>,
}

impl Check {
    pub fn needs_sudo(&self) -> bool {
        !self.sudo_commands.is_empty()
    }
}

/// Report sections. Checks are listed per category in `checks::all()`, which sets the order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    OsSecurity,
    ShellSecurity,
    NetworkSecurity,
    GitGlobalSecurity,
    GitLocalSecurity,
    BrewSecurity,
    NpmSecurity,
    DockerSecurity,
    AwsSecurity,
    ClaudeCodeSecurity,
    CodexSecurity,
    SecurityTooling,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Category::OsSecurity => "OS Security",
            Category::ShellSecurity => "Shell Security",
            Category::NetworkSecurity => "Network Security",
            Category::GitGlobalSecurity => "Git Global Security",
            Category::GitLocalSecurity => "Git Local Security",
            Category::BrewSecurity => "Brew Security",
            Category::NpmSecurity => "NPM Security",
            Category::DockerSecurity => "Docker Security",
            Category::AwsSecurity => "AWS Security",
            Category::ClaudeCodeSecurity => "Anthropic Claude Code Security",
            Category::CodexSecurity => "OpenAI Codex Security",
            Category::SecurityTooling => "Security Tooling",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Info,
    Skip,
    /// zaza could not determine the result (unexpected output, timeout).
    Error,
    Warn,
    Fail,
}

impl Status {
    pub const ALL: [Status; 6] = [
        Status::Fail,
        Status::Warn,
        Status::Error,
        Status::Pass,
        Status::Info,
        Status::Skip,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Info => "info",
            Status::Skip => "skip",
            Status::Error => "error",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub status: Status,
    /// One line: what was found. Never contains secret values.
    pub detail: String,
}

impl Outcome {
    pub fn new(status: Status, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
        }
    }
    pub fn pass(detail: impl Into<String>) -> Self {
        Self::new(Status::Pass, detail)
    }
    pub fn info(detail: impl Into<String>) -> Self {
        Self::new(Status::Info, detail)
    }
    pub fn warn(detail: impl Into<String>) -> Self {
        Self::new(Status::Warn, detail)
    }
    pub fn fail(detail: impl Into<String>) -> Self {
        Self::new(Status::Fail, detail)
    }
    pub fn skip(detail: impl Into<String>) -> Self {
        Self::new(Status::Skip, detail)
    }
}

/// Why a check could not produce an outcome. Returned with `?` from `Ctx` helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Not applicable or not possible here (tool missing, no permission, needs sudo).
    Skip(String),
    /// zaza could not tell: unexpected output or exit code, timeout.
    /// `detail` is shown only with `-v`.
    Error {
        message: String,
        detail: Option<String>,
    },
}

impl Problem {
    pub fn skip(message: impl Into<String>) -> Self {
        Problem::Skip(message.into())
    }
    pub fn error(message: impl Into<String>) -> Self {
        Problem::Error {
            message: message.into(),
            detail: None,
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::Skip(m) => f.write_str(m),
            Problem::Error { message, .. } => f.write_str(message),
        }
    }
}

/// Combines partial outcomes: the worst status wins, details are joined.
pub fn worst(parts: Vec<Outcome>) -> Outcome {
    let status = parts.iter().map(|p| p.status).max().unwrap_or(Status::Pass);
    let detail = parts
        .iter()
        .filter(|p| p.status == status)
        .map(|p| p.detail.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Outcome::new(status, detail)
}
