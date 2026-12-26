//! Classic terminal game engines (`minesweeper`, `tetris`, `loderunner`).
//!
//! All game logic and ANSI terminal rendering reside here with `#![forbid(unsafe_code)]`
//! so every rule, collision, timer, and terminal layout can be tested on the host before
//! running in CorgOS binaries.

#![forbid(unsafe_code)]

pub mod loderunner;
pub mod minesweeper;
pub mod tetris;

/// Simple xorshift64 pseudo-random generator for reproducible game layouts.
#[derive(Debug, Clone, Copy)]
pub struct Rng64 {
    state: u64,
}

impl Rng64 {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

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

/// Parse one key event from an input byte buffer, returning `(event, bytes_consumed)`.
pub fn parse_key(buf: &[u8]) -> Option<(KeyEvent, usize)> {
    let &first = buf.first()?;
    match first {
        3 => Some((KeyEvent::CtrlC, 1)),
        4 => Some((KeyEvent::CtrlD, 1)),
        b'\r' | b'\n' => Some((KeyEvent::Enter, 1)),
        b' ' => Some((KeyEvent::Space, 1)),
        0x1B => {
            if buf.len() >= 3 && (buf[1] == b'[' || buf[1] == b'O') {
                let ev = match buf[2] {
                    b'A' => Some(KeyEvent::Up),
                    b'B' => Some(KeyEvent::Down),
                    b'C' => Some(KeyEvent::Right),
                    b'D' => Some(KeyEvent::Left),
                    _ => None,
                };
                if let Some(k) = ev {
                    return Some((k, 3));
                }
                // Consume numeric CSI sequences like `\x1b[1;5A` so tail bytes are not misinterpreted.
                let mut end = 2;
                while end < buf.len() && (buf[end].is_ascii_digit() || buf[end] == b';') {
                    end += 1;
                }
                if end < buf.len() {
                    let k = match buf[end] {
                        b'A' => KeyEvent::Up,
                        b'B' => KeyEvent::Down,
                        b'C' => KeyEvent::Right,
                        b'D' => KeyEvent::Left,
                        _ => KeyEvent::Escape,
                    };
                    return Some((k, end + 1));
                }
            }
            Some((KeyEvent::Escape, 1))
        }
        b => Some((KeyEvent::Char(b), 1)),
    }
}
