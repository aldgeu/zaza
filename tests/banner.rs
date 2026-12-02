//! The logo banner: plain without colour, same text with it.

// Helpers outside #[test] fns fail by panicking too; clippy.toml only covers #[test] fns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use zaza::output::banner::render;

/// Drops `ESC [ ... m` sequences.
fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            chars.by_ref().find(|&c| c == 'm');
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn plain_banner_has_no_escape_codes() {
    let plain = render(false);
    assert!(!plain.contains('\x1b'));
    assert!(plain.starts_with("░█████████"));
}

#[test]
fn coloured_banner_uses_truecolor_and_keeps_the_text() {
    let coloured = render(true);
    assert!(coloured.contains("\x1b[1m\x1b[38;2;"));
    assert_eq!(strip_ansi(&coloured), render(false));
}
