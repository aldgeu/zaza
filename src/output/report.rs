//! Turns check results into the coloured terminal report and the JSON file.

use super::palette::sunset_step;
use crate::cli::ColorChoice;
use crate::engine::check::{Category, Check, Outcome, Status};
use anstyle::{AnsiColor, Style};
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

pub struct CheckResult {
    pub check: &'static Check,
    pub outcome: Outcome,
}

/// Colour only on a terminal, unless forced; `NO_COLOR` (https://no-color.org) wins in auto.
pub fn use_color(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        }
    }
}

pub fn mark(status: Status) -> &'static str {
    match status {
        Status::Fail => "✗",
        Status::Warn => "!",
        Status::Error => "?",
        Status::Pass => "✓",
        Status::Info => "i",
        Status::Skip => "–",
    }
}

fn style(status: Status) -> Style {
    let color = |c: AnsiColor| Style::new().fg_color(Some(c.into()));
    match status {
        Status::Fail => color(AnsiColor::Red).bold(),
        Status::Warn => color(AnsiColor::Yellow).bold(),
        Status::Error => color(AnsiColor::Magenta).bold(),
        Status::Pass => color(AnsiColor::Green),
        Status::Info => color(AnsiColor::Blue).bold(),
        Status::Skip => color(AnsiColor::BrightBlack),
    }
}

fn paint(text: &str, style: Style, color: bool) -> String {
    if color {
        format!("{style}{text}{style:#}")
    } else {
        text.to_string()
    }
}

/// Category headings in order of first appearance, each painted with its own shade of the
/// sunset gradient, spread evenly over however many categories there are.
fn headings(categories: impl Iterator<Item = Category>, color: bool) -> Vec<(Category, String)> {
    let mut order: Vec<Category> = Vec::new();
    for c in categories {
        if !order.contains(&c) {
            order.push(c);
        }
    }
    let count = order.len();
    order
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let style = Style::new()
                .fg_color(Some(sunset_step(i, count).into()))
                .bold();
            (c, paint(&c.to_string(), style, color))
        })
        .collect()
}

fn heading(headings: &[(Category, String)], category: Category) -> &str {
    headings
        .iter()
        .find(|(c, _)| *c == category)
        .map_or("", |(_, h)| h.as_str())
}

pub fn counts(results: &[CheckResult]) -> BTreeMap<Status, usize> {
    let mut counts = BTreeMap::new();
    for r in results {
        *counts.entry(r.outcome.status).or_insert(0) += 1;
    }
    counts
}

/// The terminal report. Results must already be in report order.
pub fn text(results: &[CheckResult], verbose: bool, color: bool) -> String {
    let dim = Style::new().fg_color(Some(AnsiColor::BrightBlack.into()));
    let headings = headings(results.iter().map(|r| r.check.category), color);
    let mut out = format!("zaza {}\n", env!("CARGO_PKG_VERSION"));
    let mut category = None;
    for r in results {
        if category != Some(r.check.category) {
            category = Some(r.check.category);
            out.push_str(&format!("\n{}\n", heading(&headings, r.check.category)));
        }
        let status = r.outcome.status;
        out.push_str(&format!(
            "  {} {:<30} {}\n",
            paint(mark(status), style(status), color),
            r.check.name,
            r.outcome.detail
        ));
        if verbose {
            out.push_str(&format!(
                "      {}\n",
                paint(&format!("why: {}", r.check.rationale), dim, color)
            ));
        }
        if matches!(status, Status::Fail | Status::Warn) {
            out.push_str(&format!(
                "      {}\n",
                paint(&format!("fix: {}", r.check.fix), dim, color)
            ));
        }
    }
    let counts = counts(results);
    let summary: Vec<String> = Status::ALL
        .iter()
        .filter_map(|s| {
            counts
                .get(s)
                .map(|n| paint(&format!("{n} {}", s.label()), style(*s), color))
        })
        .collect();
    out.push_str(&format!("\n{}\n", summary.join(" · ")));
    if counts.contains_key(&Status::Fail) || counts.contains_key(&Status::Warn) {
        out.push_str(
            "Run `zaza --explain <ID>` for details; `zaza --list-checks` shows the IDs.\n",
        );
    }
    out
}

/// `--list-checks`: every check by category with its name, the statuses it can report
/// (its gate for `--fail-on`), its ID and what it looks at. Runs nothing.
pub fn check_list(checks: &[&Check], color: bool) -> String {
    let dim = Style::new().fg_color(Some(AnsiColor::BrightBlack.into()));
    let name_width = checks
        .iter()
        .map(|c| c.name.chars().count())
        .max()
        .unwrap_or(0);
    let headings = headings(checks.iter().map(|c| c.category), color);
    let mut out = String::new();
    let mut category = None;
    for c in checks {
        if category != Some(c.category) {
            category = Some(c.category);
            out.push_str(&format!("\n{}\n", heading(&headings, c.category)));
        }
        // Pad before painting: escape codes would throw the column widths off.
        let name = format!("{:<name_width$}", c.name);
        let gates = if c.gates.is_empty() {
            paint(&format!("{:<9}", "info"), style(Status::Info), color)
        } else {
            let labels: Vec<String> = c
                .gates
                .iter()
                .map(|s| paint(s.label(), style(*s), color))
                .collect();
            // "fail/warn" is 9 characters; pad shorter lists to line up the IDs.
            let width: usize = c.gates.iter().map(|s| s.label().len() + 1).sum::<usize>() - 1;
            format!(
                "{}{}",
                labels.join("/"),
                " ".repeat(9usize.saturating_sub(width))
            )
        };
        out.push_str(&format!(
            "  {}  {}  {}\n      {}\n",
            paint(&name, Style::new().bold(), color),
            gates,
            paint(c.id, dim, color),
            c.rationale
        ));
    }
    out.push_str(&format!(
        "\n{}\n",
        paint(
            "fail/warn: what a check reports when it finds a problem. \
             `--fail-on` sets which of them make zaza exit with 1.",
            dim,
            color
        )
    ));
    out
}

pub fn json(results: &[CheckResult]) -> serde_json::Value {
    let items: Vec<serde_json::Value> = results
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.check.id,
                "category": r.check.category,
                "name": r.check.name,
                "status": r.outcome.status,
                "detail": r.outcome.detail,
            })
        })
        .collect();
    let summary: BTreeMap<&str, usize> = counts(results)
        .into_iter()
        .map(|(s, n)| (s.label(), n))
        .collect();
    serde_json::json!({
        "zaza": env!("CARGO_PKG_VERSION"),
        "results": items,
        "summary": summary,
    })
}

/// Writes the JSON report, readable by the owner only (it describes the machine's weak spots).
pub fn write_json(path: &Path, value: &serde_json::Value) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    serde_json::to_writer_pretty(&mut file, value).map_err(io::Error::other)?;
    writeln!(file)
}
