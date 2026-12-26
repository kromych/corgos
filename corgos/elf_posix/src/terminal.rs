//! Incremental output for line-oriented frames with ANSI SGR colors.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// Decoded terminal key press from raw TTY or SSH PTY input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Up,
    Down,
    Left,
    Right,
    Char(u8),
    Enter,
    Space,
    Escape,
    CtrlC,
    CtrlD,
}

/// Keep an incomplete arrow sequence across PTY reads. A short timeout
/// distinguishes a bare Escape from a key split across SSH packets.
pub fn keys(pending: &mut Vec<u8>, expired: bool) -> impl Iterator<Item = KeyEvent> + '_ {
    use KeyEvent::*;
    core::iter::from_fn(move || {
        let (event, len) = match pending.as_slice() {
            [] => return None,
            [0x1b] if !expired => return None,
            [0x1b, b'[' | b'O', tail @ ..] => {
                let suffix = tail.iter().position(|b| !b.is_ascii_digit() && *b != b';');
                match suffix {
                    Some(i) => {
                        let key = match tail[i] {
                            b'A' => Up,
                            b'B' => Down,
                            b'C' => Right,
                            b'D' => Left,
                            _ => Escape,
                        };
                        (key, i + 3)
                    }
                    None if !expired && tail.len() < 16 => return None,
                    None => (Escape, pending.len()),
                }
            }
            [b, ..] => (
                match *b {
                    3 => CtrlC,
                    4 => CtrlD,
                    b'\r' | b'\n' => Enter,
                    b' ' => Space,
                    0x1b => Escape,
                    byte => Char(byte),
                },
                1,
            ),
        };
        pending.drain(..len);
        Some(event)
    })
}

const RESET: &str = "\x1b[0m";

/// Clip at a character boundary without splitting an SGR sequence. Only SGR
/// is allowed inside rows. Reserve two cells for non-ASCII metadata since
/// the SSH client's width table need not match the framebuffer's.
fn fit(mut text: &str, limit: usize) -> (&str, usize) {
    let original = text;
    let mut width = 0;
    while let Some(ch) = text.chars().next() {
        if let Some(params) = text.strip_prefix("\x1b[") {
            let Some((codes, rest)) = params.split_once('m') else {
                break;
            };
            if !codes.bytes().all(|b| b.is_ascii_digit() || b == b';') {
                break;
            }
            text = rest;
        } else {
            let cells = if ch.is_ascii() { 1 } else { 2 };
            if ch.is_control() || width + cells > limit {
                break;
            }
            width += cells;
            text = &text[ch.len_utf8()..];
        }
    }
    (&original[..original.len() - text.len()], width)
}

fn paint_row(out: &mut String, row: usize, old: &str, new: &str, limit: usize) {
    if old == new {
        return;
    }
    let (old, old_width) = fit(old, limit);
    let (new, width) = fit(new, limit);
    if old == new {
        return;
    }

    // A reset ends each independently styled board cell. Only seek within
    // ASCII rows, where the column is known on every terminal.
    if old_width == width && old.is_ascii() && new.is_ascii() {
        let mut previous = old.split_inclusive(RESET);
        let (mut x, mut old_x) = (0, 0);
        let mut contiguous = false;
        for part in new.split_inclusive(RESET) {
            let before = previous.next().unwrap_or("");
            let changed = x != old_x || part != before;
            if changed {
                if !contiguous {
                    let _ = write!(out, "\x1b[{row};{}H", x + 1);
                }
                out.push_str(part);
                if !part.ends_with(RESET) {
                    out.push_str(RESET);
                }
            }
            contiguous = changed;
            x += fit(part, limit).1;
            old_x += fit(before, limit).1;
        }
    } else {
        let _ = write!(out, "\x1b[{row};1H{new}{RESET}");
        if width < old_width || !old.is_ascii() || !new.is_ascii() {
            out.push_str("\x1b[K");
        }
    }
}

#[derive(Default)]
pub struct Screen {
    size: (usize, usize),
    previous: String,
    height: usize,
}

impl Screen {
    /// Return one batch of cursor-addressed edits. Never advance through the
    /// bottom margin with a newline, even when the frame fills the terminal.
    pub fn update(&mut self, frame: String, size: (usize, usize)) -> String {
        let mut out = String::new();
        if self.size != size {
            out.push_str("\x1b[0m\x1b[H\x1b[2J");
            self.previous.clear();
            self.size = size;
        }
        let (cols, rows) = size;
        let mut before = self.previous.lines();
        let mut after = frame.lines();
        self.height = 0;
        for row in 1..=rows {
            let old = before.next();
            let new = after.next();
            if new.is_some() {
                self.height = row;
            } else if old.is_none() {
                break;
            }
            paint_row(
                &mut out,
                row,
                old.unwrap_or(""),
                new.unwrap_or(""),
                cols.saturating_sub(1),
            );
        }
        self.previous = frame;
        out
    }

    pub fn size(&self) -> (usize, usize) {
        self.size
    }

    pub fn invalidate(&mut self) {
        self.size = (0, 0);
    }

    pub fn finish(&self) -> String {
        alloc::format!("\x1b[{};1H\x1b[0m\x1b[?25h\r\n", self.height.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::games::{
        loderunner::{LodeRunner, MoveDir},
        minesweeper::{Difficulty, Minesweeper},
        tetris::Tetris,
    };
    use corgos_abi::fbcon::FbVtSet;

    #[test]
    fn fragmented_arrows_do_not_quit_or_trigger_letter_commands() {
        use KeyEvent::*;
        for arrow in [b"\x1b[B".as_slice(), b"\x1bOB", b"\x1b[1;5B"] {
            for split in 1..arrow.len() {
                let mut input = vec![b'p'];
                input.extend_from_slice(&arrow[..split]);
                assert!(keys(&mut input, false).eq([Char(b'p')]));
                input.extend_from_slice(&arrow[split..]);
                input.push(b'q');
                assert!(keys(&mut input, false).eq([Down, Char(b'q')]));
                assert!(input.is_empty());
            }
        }
        let mut input = vec![0x1b];
        assert!(keys(&mut input, false).next().is_none());
        assert!(keys(&mut input, true).eq([Escape]));
    }

    #[test]
    fn updates_match_full_color_frames_on_the_framebuffer() {
        static VTS: std::sync::Mutex<FbVtSet> = std::sync::Mutex::new(FbVtSet::const_empty());
        let mut vt = VTS.lock().unwrap();
        vt.reset(80, 24);
        let mut screen = Screen::default();
        let mut check = |frame: String| {
            let delta = screen.update(frame.clone(), (80, 24));
            assert!(!delta.contains(['\n', '\r']));
            assert!(screen.update(frame.clone(), (80, 24)).is_empty());
            // Replay fragmented writes on VT0. VT1 receives the original rows,
            // with the final newline removed to avoid scrolling at row 24.
            for chunk in delta.as_bytes().chunks(7) {
                vt.write_vt(0, chunk, false);
            }
            vt.write_vt(1, b"\x1b[0m\x1b[H\x1b[2J", false);
            vt.write_vt(1, frame.trim_end_matches(['\n', '\r']).as_bytes(), false);
            for row in 0..24 {
                for col in 0..80 {
                    let actual = vt.cell_at(col, row);
                    vt.switch_vt(1);
                    assert_eq!(actual, vt.cell_at(col, row), "at ({col}, {row})");
                    vt.switch_vt(0);
                }
            }
            delta
        };

        let mut mines = Minesweeper::new(Difficulty::Hard, 42);
        check(mines.render_ansi());
        mines.move_cursor(1, 0);
        let moved = check(mines.render_ansi());
        assert!(!moved.is_empty() && moved.len() < 150);
        assert!(!moved.contains("\x1b[2J"));
        mines.toggle_flag();
        check(mines.render_ansi());

        let mut tetris = Tetris::new(7);
        check(tetris.render_ansi());
        tetris.move_horiz(1);
        check(tetris.render_ansi());
        tetris.hard_drop();
        check(tetris.render_ansi());
        tetris.paused = true;
        check(tetris.render_ansi());

        let mut runner = LodeRunner::new();
        check(runner.render_ansi());
        for _ in 0..10 {
            runner.step(MoveDir::Right);
            check(runner.render_ansi());
        }
        check("short\n\n\x1b[32mgreen\x1b[0m".into());
        check("x".into());
    }

    #[test]
    fn clips_without_splitting_colors_or_unicode_and_repaints_on_resize() {
        let mut screen = Screen::default();
        let text = "\x1b[31mA界B\x1b[0m\nbelow\n";
        let initial = screen.update(text.into(), (4, 1));
        assert!(initial.contains("\x1b[31mA界\x1b[0m"));
        assert!(!initial.contains('B') && !initial.contains("below"));
        assert!(screen.update(text.into(), (4, 1)).is_empty());
        screen.invalidate();
        assert_eq!(screen.update(text.into(), (4, 1)), initial);
        let resized = screen.update(text.into(), (12, 2));
        assert!(resized.contains("A界B") && resized.contains("\x1b[2;1Hbelow"));
        assert!(!resized.contains(['\n', '\r']));
        let short = screen.update("A\x1b[2J".into(), (12, 2));
        assert!(!short.contains("\x1b[2J"));
        assert_eq!(short.matches("\x1b[K").count(), 2);
        assert!(screen.finish().contains("\x1b[?25h"));
    }
}
