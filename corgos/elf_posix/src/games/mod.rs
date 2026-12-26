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
