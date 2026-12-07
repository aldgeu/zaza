//! The zaza logo, shown above the scan report and `--help` when colour is on.

use super::palette::sunset;
use anstyle::Style;

const LOGO: [&str; 5] = [
    "░█████████  ░██████   ░█████████  ░██████",
    "     ░███        ░██       ░███        ░██",
    "   ░███     ░███████     ░███     ░███████",
    " ░███      ░██   ░██   ░███      ░██   ░██",
    "░█████████  ░█████░██ ░█████████  ░█████░██",
];

/// The logo followed by a blank line; coloured with the sunset gradient (top of the logo
/// first) when `color` is true.
pub fn render(color: bool) -> String {
    let last_row = (LOGO.len() - 1) as f32;
    let last_col = (LOGO.iter().map(|l| l.chars().count()).max().unwrap_or(1) - 1) as f32;
    let mut out = String::new();
    for (r, line) in LOGO.iter().enumerate() {
        for (c, ch) in line.chars().enumerate() {
            if !color || ch == ' ' {
                out.push(ch);
                continue;
            }
            // Mostly horizontal bands, with a slight diagonal so the few rows blend.
            let t = r as f32 / last_row * 0.85 + c as f32 / last_col * 0.15;
            let style = Style::new().fg_color(Some(sunset(t).into())).bold();
            out.push_str(&format!("{style}{ch}{style:#}"));
        }
        out.push('\n');
    }
    out.push('\n');
    out
}
