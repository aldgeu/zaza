//! The zaza logo, shown above the scan report and `--help` when colour is on.

use anstyle::{RgbColor, Style};

const LOGO: [&str; 5] = [
    "░█████████  ░██████   ░█████████  ░██████",
    "     ░███        ░██       ░███        ░██",
    "   ░███     ░███████     ░███     ░███████",
    " ░███      ░██   ░██   ░███      ░██   ░██",
    "░█████████  ░█████░██ ░█████████  ░█████░██",
];

/// "Tropical sunset" gradient, top of the logo first.
const SUNSET: [[u8; 3]; 5] = [
    [255, 240, 140], // pale yellow
    [255, 170, 80],  // peach
    [255, 110, 110], // salmon
    [240, 90, 170],  // pink
    [150, 90, 220],  // lavender
];

/// The logo followed by a blank line; coloured with the sunset gradient when `color` is true.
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

fn sunset(t: f32) -> RgbColor {
    let t = t.clamp(0.0, 1.0) * (SUNSET.len() - 1) as f32;
    let i = (t as usize).min(SUNSET.len() - 2);
    let f = t - i as f32;
    let (Some(&[r0, g0, b0]), Some(&[r1, g1, b1])) = (SUNSET.get(i), SUNSET.get(i + 1)) else {
        return RgbColor(255, 255, 255);
    };
    let mix = |a: u8, b: u8| {
        let (a, b) = (f32::from(a), f32::from(b));
        (a + (b - a) * f).round() as u8
    };
    RgbColor(mix(r0, r1), mix(g0, g1), mix(b0, b1))
}
