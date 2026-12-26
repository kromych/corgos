//! Minesweeper game engine and ANSI renderer.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::Rng64;

/// Preset board dimensions and mine counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difficulty {
    Easy,
    Medium,
    Hard,
}

impl Difficulty {
    pub fn params(self) -> (usize, usize, usize, &'static str) {
        match self {
            Difficulty::Easy => (9, 9, 10, "Easy 9x9"),
            Difficulty::Medium => (16, 16, 40, "Medium 16x16"),
            Difficulty::Hard => (30, 16, 99, "Hard 30x16"),
        }
    }
}

/// Overall Minesweeper match outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MineStatus {
    Playing,
    Won,
    Lost,
}

#[derive(Debug, Clone, Copy, Default)]
struct Cell {
    mine: bool,
    revealed: bool,
    flagged: bool,
    adjacent: u8,
}

/// Complete Minesweeper board state.
pub struct Minesweeper {
    pub width: usize,
    pub height: usize,
    pub mine_count: usize,
    pub difficulty: Difficulty,
    pub cursor_x: usize,
    pub cursor_y: usize,
    pub status: MineStatus,
    pub started: bool,
    pub elapsed_secs: u32,
    cells: Vec<Cell>,
    rng: Rng64,
    exploded_idx: Option<usize>,
}

impl Minesweeper {
    pub fn new(difficulty: Difficulty, seed: u64) -> Self {
        let (width, height, mine_count, _) = difficulty.params();
        Self {
            width,
            height,
            mine_count,
            difficulty,
            cursor_x: width / 2,
            cursor_y: height / 2,
            status: MineStatus::Playing,
            started: false,
            elapsed_secs: 0,
            cells: vec![Cell::default(); width * height],
            rng: Rng64::new(seed),
            exploded_idx: None,
        }
    }

    pub fn reset(&mut self, seed: u64) {
        *self = Self::new(self.difficulty, seed);
    }

    fn idx(&self, x: usize, y: usize) -> usize {
        y * self.width + x
    }

    pub fn move_cursor(&mut self, dx: isize, dy: isize) {
        let nx = (self.cursor_x as isize + dx).clamp(0, self.width as isize - 1) as usize;
        let ny = (self.cursor_y as isize + dy).clamp(0, self.height as isize - 1) as usize;
        self.cursor_x = nx;
        self.cursor_y = ny;
    }

    pub fn flags_placed(&self) -> usize {
        self.cells.iter().filter(|c| c.flagged).count()
    }

    pub fn mines_remaining(&self) -> isize {
        self.mine_count as isize - self.flags_placed() as isize
    }

    pub fn revealed_count(&self) -> usize {
        self.cells.iter().filter(|c| c.revealed).count()
    }

    /// Place mines lazily on the first reveal, keeping `(safe_x, safe_y)` and its
    /// 3x3 neighborhood mine-free whenever board capacity permits.
    fn place_mines(&mut self, safe_x: usize, safe_y: usize) {
        let total = self.width * self.height;
        let mut candidates = Vec::with_capacity(total);
        let mut fallback = Vec::new();
        for y in 0..self.height {
            for x in 0..self.width {
                let idx = self.idx(x, y);
                let near_safe = x.abs_diff(safe_x) <= 1 && y.abs_diff(safe_y) <= 1;
                if !near_safe {
                    candidates.push(idx);
                } else if x != safe_x || y != safe_y {
                    fallback.push(idx);
                }
            }
        }
        // Fisher-Yates shuffle on primary candidate pool, then fallback if needed.
        for i in (1..candidates.len()).rev() {
            let j = self.rng.next_usize(i + 1);
            candidates.swap(i, j);
        }
        for idx in candidates.into_iter().chain(fallback).take(self.mine_count) {
            self.cells[idx].mine = true;
        }
        for y in 0..self.height {
            for x in 0..self.width {
                let mut adj = 0u8;
                self.for_each_neighbor(x, y, |nx, ny| {
                    if self.cells[self.idx(nx, ny)].mine {
                        adj += 1;
                    }
                });
                let i = self.idx(x, y);
                self.cells[i].adjacent = adj;
            }
        }
        self.started = true;
    }

    fn for_each_neighbor<F: FnMut(usize, usize)>(&self, x: usize, y: usize, mut f: F) {
        let x0 = x.saturating_sub(1);
        let x1 = (x + 1).min(self.width - 1);
        let y0 = y.saturating_sub(1);
        let y1 = (y + 1).min(self.height - 1);
        for ny in y0..=y1 {
            for nx in x0..=x1 {
                if nx != x || ny != y {
                    f(nx, ny);
                }
            }
        }
    }

    pub fn toggle_flag(&mut self) {
        if self.status != MineStatus::Playing {
            return;
        }
        let idx = self.idx(self.cursor_x, self.cursor_y);
        if !self.cells[idx].revealed {
            self.cells[idx].flagged = !self.cells[idx].flagged;
        }
    }

    /// Reveal the cell at cursor, or chord-reveal unflagged neighbors if already revealed.
    pub fn reveal_at_cursor(&mut self) {
        self.reveal(self.cursor_x, self.cursor_y);
    }

    pub fn reveal(&mut self, x: usize, y: usize) {
        if self.status != MineStatus::Playing || x >= self.width || y >= self.height {
            return;
        }
        if !self.started {
            self.place_mines(x, y);
        }
        let idx = self.idx(x, y);
        if self.cells[idx].flagged {
            return;
        }
        if self.cells[idx].revealed {
            self.chord(x, y);
            return;
        }
        if self.cells[idx].mine {
            self.cells[idx].revealed = true;
            self.exploded_idx = Some(idx);
            self.status = MineStatus::Lost;
            for c in &mut self.cells {
                if c.mine {
                    c.revealed = true;
                }
            }
            return;
        }
        // Iterative flood-fill so large boards cannot overflow the stack.
        let mut stack = vec![(x, y)];
        while let Some((cx, cy)) = stack.pop() {
            let ci = self.idx(cx, cy);
            if self.cells[ci].revealed || self.cells[ci].flagged || self.cells[ci].mine {
                continue;
            }
            self.cells[ci].revealed = true;
            if self.cells[ci].adjacent == 0 {
                let mut next = Vec::new();
                self.for_each_neighbor(cx, cy, |nx, ny| {
                    let ni = self.idx(nx, ny);
                    if !self.cells[ni].revealed && !self.cells[ni].flagged {
                        next.push((nx, ny));
                    }
                });
                stack.extend(next);
            }
        }
        self.check_win();
    }

    /// Reveal all unflagged neighbors of a revealed numbered cell when adjacent flags equal its count.
    pub fn chord(&mut self, x: usize, y: usize) {
        if self.status != MineStatus::Playing {
            return;
        }
        let idx = self.idx(x, y);
        let target = self.cells[idx].adjacent;
        if !self.cells[idx].revealed || target == 0 {
            return;
        }
        let mut flags = 0u8;
        let mut hidden = Vec::new();
        self.for_each_neighbor(x, y, |nx, ny| {
            let ni = self.idx(nx, ny);
            if self.cells[ni].flagged {
                flags += 1;
            } else if !self.cells[ni].revealed {
                hidden.push((nx, ny));
            }
        });
        if flags == target {
            for (nx, ny) in hidden {
                self.reveal(nx, ny);
                if self.status != MineStatus::Playing {
                    break;
                }
            }
        }
    }

    fn check_win(&mut self) {
        let safe_total = self.width * self.height - self.mine_count;
        if self.revealed_count() >= safe_total {
            self.status = MineStatus::Won;
            for c in &mut self.cells {
                if c.mine {
                    c.flagged = true;
                }
            }
        }
    }

    /// Populate a mid-game board state suitable for non-interactive `--once` snapshots.
    pub fn prepare_demo_state(&mut self) {
        self.reveal(self.width / 2, self.height / 2);
        // Flag up to 4 real mines bordering revealed cells so the board looks actively played.
        let mut flagged = 0usize;
        for y in 0..self.height {
            for x in 0..self.width {
                let i = self.idx(x, y);
                if self.cells[i].mine && !self.cells[i].flagged {
                    let mut touches_revealed = false;
                    self.for_each_neighbor(x, y, |nx, ny| {
                        if self.cells[self.idx(nx, ny)].revealed {
                            touches_revealed = true;
                        }
                    });
                    if touches_revealed {
                        self.cells[i].flagged = true;
                        flagged += 1;
                        if flagged >= 4 {
                            break;
                        }
                    }
                }
            }
            if flagged >= 4 {
                break;
            }
        }
        self.elapsed_secs = 42;
    }

    /// Render the board and status HUD to an ANSI-escaped string.
    pub fn render_ansi(&self, clear_screen: bool) -> String {
        let mut out = String::with_capacity(self.width * self.height * 24 + 512);
        if clear_screen {
            out.push_str("\x1b[H\x1b[2J");
        }
        let (_, _, _, diff_name) = self.difficulty.params();
        let status_badge = match self.status {
            MineStatus::Playing => "\x1b[38;2;120;210;255mPLAYING\x1b[0m",
            MineStatus::Won => "\x1b[1;38;2;110;240;130mCLEARED\x1b[0m",
            MineStatus::Lost => "\x1b[1;38;2;255;95;95mDETONATED\x1b[0m",
        };
        out.push_str(&format!(
            "\x1b[1;38;2;240;210;120mCorgOS Minesweeper\x1b[0m  [{diff_name}]  Mines: \x1b[1;38;2;255;130;110m{:3}\x1b[0m  Time: {:03}s  {status_badge}\r\n",
            self.mines_remaining(),
            self.elapsed_secs
        ));

        let inner_w = self.width * 2 + 1;
        out.push_str("\x1b[38;2;90;115;145m+");
        for _ in 0..inner_w {
            out.push('-');
        }
        out.push_str("+\x1b[0m\r\n");

        for y in 0..self.height {
            out.push_str("\x1b[38;2;90;115;145m|\x1b[0m ");
            for x in 0..self.width {
                let idx = self.idx(x, y);
                let cell = self.cells[idx];
                let is_cur = x == self.cursor_x && y == self.cursor_y;
                let bg = if is_cur {
                    "\x1b[48;2;65;95;140m"
                } else if self.exploded_idx == Some(idx) {
                    "\x1b[48;2;170;35;35m"
                } else if cell.revealed {
                    "\x1b[48;2;28;34;44m"
                } else {
                    "\x1b[48;2;52;62;78m"
                };
                let (fg, glyph) = if cell.revealed {
                    if cell.mine {
                        ("\x1b[1;38;2;255;220;90m", '*')
                    } else {
                        match cell.adjacent {
                            0 => ("\x1b[38;2;75;88;105m", '.'),
                            1 => ("\x1b[1;38;2;95;175;255m", '1'),
                            2 => ("\x1b[1;38;2;105;225;125m", '2'),
                            3 => ("\x1b[1;38;2;255;110;110m", '3'),
                            4 => ("\x1b[1;38;2;165;140;255m", '4'),
                            5 => ("\x1b[1;38;2;245;165;85m", '5'),
                            6 => ("\x1b[1;38;2;85;225;225m", '6'),
                            7 => ("\x1b[1;38;2;235;235;235m", '7'),
                            _ => ("\x1b[1;38;2;175;175;175m", '8'),
                        }
                    }
                } else if cell.flagged {
                    ("\x1b[1;38;2;255;105;105m", 'F')
                } else {
                    ("\x1b[38;2;140;155;175m", '#')
                };
                out.push_str(bg);
                out.push_str(fg);
                out.push(glyph);
                out.push(' ');
                out.push_str("\x1b[0m");
            }
            out.push_str("\x1b[38;2;90;115;145m|\x1b[0m\r\n");
        }

        out.push_str("\x1b[38;2;90;115;145m+");
        for _ in 0..inner_w {
            out.push('-');
        }
        out.push_str("+\x1b[0m\r\n");
        out.push_str(
            "\x1b[38;2;160;175;195mMove: Arrows/WASD/HJKL  Reveal/Chord: Space/Enter  Flag: F  Restart: R  Quit: Q/Esc\x1b[0m\r\n",
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_reveal_never_hits_mine_and_flood_fills() {
        for seed in 1..20u64 {
            let mut g = Minesweeper::new(Difficulty::Easy, seed);
            g.reveal(4, 4);
            assert_eq!(g.status, MineStatus::Playing);
            assert!(g.started);
            assert!(g.revealed_count() >= 9);
            assert_eq!(g.cells.iter().filter(|c| c.mine).count(), 10);
        }
    }

    #[test]
    fn flag_toggle_and_full_clear_wins() {
        let mut g = Minesweeper::new(Difficulty::Easy, 77);
        g.reveal(0, 0);
        assert_eq!(g.status, MineStatus::Playing);
        let safe_coords: Vec<(usize, usize)> = (0..g.height)
            .flat_map(|y| (0..g.width).map(move |x| (x, y)))
            .filter(|&(x, y)| !g.cells[y * g.width + x].mine)
            .collect();
        for (x, y) in safe_coords {
            g.reveal(x, y);
        }
        assert_eq!(g.status, MineStatus::Won);
        assert_eq!(g.flags_placed(), 10);
    }

    #[test]
    fn demo_render_contains_header_and_controls() {
        let mut g = Minesweeper::new(Difficulty::Medium, 1234);
        g.prepare_demo_state();
        let frame = g.render_ansi(false);
        assert!(frame.contains("CorgOS Minesweeper"));
        assert!(frame.contains("Medium 16x16"));
        assert!(frame.contains("Flag: F"));
    }
}
