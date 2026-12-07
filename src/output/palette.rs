//! The "tropical sunset" gradient shared by the banner and the report headings.

use anstyle::RgbColor;

/// Gradient stops, from `t = 0.0` to `t = 1.0`.
const SUNSET: [[u8; 3]; 5] = [
    [255, 240, 140], // pale yellow
    [255, 170, 80],  // peach
    [255, 110, 110], // salmon
    [240, 90, 170],  // pink
    [150, 90, 220],  // lavender
];

/// The colour at `t` along the gradient (clamped to `0.0..=1.0`).
pub fn sunset(t: f32) -> RgbColor {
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

/// Shade `index` of `count` evenly spaced shades, first stop to last; a single shade is the first.
pub fn sunset_step(index: usize, count: usize) -> RgbColor {
    if count <= 1 {
        return sunset(0.0);
    }
    sunset(index as f32 / (count - 1) as f32)
}
