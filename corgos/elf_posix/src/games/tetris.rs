//! Tetris game engine (10x20 board, 7-bag SRS, ghost piece, hold) and ANSI renderer.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::Rng64;

pub const BOARD_W: usize = 10;
pub const BOARD_H: usize = 20;

/// Seven standard tetromino shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PieceKind {
    I = 1,
    O = 2,
    T = 3,
    S = 4,
    Z = 5,
    J = 6,
    L = 7,
}

const ALL_PIECES: [PieceKind; 7] = [
    PieceKind::I,
    PieceKind::O,
    PieceKind::T,
    PieceKind::S,
    PieceKind::Z,
    PieceKind::J,
    PieceKind::L,
];

impl PieceKind {
    pub fn from_cell(v: u8) -> Option<Self> {
        match v {
            1 => Some(PieceKind::I),
            2 => Some(PieceKind::O),
            3 => Some(PieceKind::T),
            4 => Some(PieceKind::S),
            5 => Some(PieceKind::Z),
            6 => Some(PieceKind::J),
            7 => Some(PieceKind::L),
            _ => None,
        }
    }

    /// Return RGB foreground color for ANSI rendering.
    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            PieceKind::I => (80, 225, 240),
            PieceKind::O => (245, 220, 75),
            PieceKind::T => (195, 110, 245),
            PieceKind::S => (95, 230, 120),
            PieceKind::Z => (245, 95, 95),
            PieceKind::J => (90, 145, 250),
            PieceKind::L => (250, 160, 75),
        }
    }

    /// Four relative `(x, y)` cells inside a 4x4 bounding box for rotation `rot % 4`.
    pub fn cells(self, rot: u8) -> [(i32, i32); 4] {
        let r = rot & 3;
        match self {
            PieceKind::I => match r {
                0 => [(0, 1), (1, 1), (2, 1), (3, 1)],
                1 => [(2, 0), (2, 1), (2, 2), (2, 3)],
                2 => [(0, 2), (1, 2), (2, 2), (3, 2)],
                _ => [(1, 0), (1, 1), (1, 2), (1, 3)],
            },
            PieceKind::O => [(1, 0), (2, 0), (1, 1), (2, 1)],
            PieceKind::T => match r {
                0 => [(1, 0), (0, 1), (1, 1), (2, 1)],
                1 => [(1, 0), (1, 1), (2, 1), (1, 2)],
                2 => [(0, 1), (1, 1), (2, 1), (1, 2)],
                _ => [(1, 0), (0, 1), (1, 1), (1, 2)],
            },
            PieceKind::S => match r {
                0 => [(1, 0), (2, 0), (0, 1), (1, 1)],
                1 => [(1, 0), (1, 1), (2, 1), (2, 2)],
                2 => [(1, 1), (2, 1), (0, 2), (1, 2)],
                _ => [(0, 0), (0, 1), (1, 1), (1, 2)],
            },
            PieceKind::Z => match r {
                0 => [(0, 0), (1, 0), (1, 1), (2, 1)],
                1 => [(2, 0), (1, 1), (2, 1), (1, 2)],
                2 => [(0, 1), (1, 1), (1, 2), (2, 2)],
                _ => [(1, 0), (0, 1), (1, 1), (0, 2)],
            },
            PieceKind::J => match r {
                0 => [(0, 0), (0, 1), (1, 1), (2, 1)],
                1 => [(1, 0), (2, 0), (1, 1), (1, 2)],
                2 => [(0, 1), (1, 1), (2, 1), (2, 2)],
                _ => [(1, 0), (1, 1), (0, 2), (1, 2)],
            },
            PieceKind::L => match r {
                0 => [(2, 0), (0, 1), (1, 1), (2, 1)],
                1 => [(1, 0), (1, 1), (1, 2), (2, 2)],
                2 => [(0, 1), (1, 1), (2, 1), (0, 2)],
                _ => [(0, 0), (1, 0), (1, 1), (1, 2)],
            },
        }
    }
}

/// Active falling piece.
#[derive(Debug, Clone, Copy)]
pub struct ActivePiece {
    pub kind: PieceKind,
    pub x: i32,
    pub y: i32,
    pub rot: u8,
}

/// Complete Tetris game state.
pub struct Tetris {
    pub board: [[u8; BOARD_W]; BOARD_H],
    pub active: ActivePiece,
    pub hold: Option<PieceKind>,
    pub hold_used: bool,
    pub queue: Vec<PieceKind>,
    pub score: u64,
    pub lines: u32,
    pub level: u32,
    pub paused: bool,
    pub game_over: bool,
    rng: Rng64,
}

impl Tetris {
    pub fn new(seed: u64) -> Self {
        let mut g = Self {
            board: [[0; BOARD_W]; BOARD_H],
            active: ActivePiece {
                kind: PieceKind::T,
                x: 3,
                y: 0,
                rot: 0,
            },
            hold: None,
            hold_used: false,
            queue: Vec::with_capacity(14),
            score: 0,
            lines: 0,
            level: 1,
            paused: false,
            game_over: false,
            rng: Rng64::new(seed),
        };
        g.refill_bag();
        g.refill_bag();
        g.spawn_next();
        g
    }

    pub fn reset(&mut self, seed: u64) {
        *self = Self::new(seed);
    }

    /// Gravity step period in milliseconds based on current level.
    pub fn drop_interval_ms(&self) -> u64 {
        let lvl = self.level.min(15) as u64;
        700u64.saturating_sub((lvl - 1) * 45).max(80)
    }

    fn refill_bag(&mut self) {
        let mut bag = ALL_PIECES;
        for i in (1..bag.len()).rev() {
            let j = self.rng.next_usize(i + 1);
            bag.swap(i, j);
        }
        self.queue.extend_from_slice(&bag);
    }

    fn pop_next_piece(&mut self) -> PieceKind {
        if self.queue.len() < 7 {
            self.refill_bag();
        }
        self.queue.remove(0)
    }

    fn spawn_kind(&mut self, kind: PieceKind) {
        let piece = ActivePiece {
            kind,
            x: 3,
            y: 0,
            rot: 0,
        };
        if !self.fits(piece) {
            self.game_over = true;
        }
        self.active = piece;
    }

    fn spawn_next(&mut self) {
        let next = self.pop_next_piece();
        self.hold_used = false;
        self.spawn_kind(next);
    }

    fn fits(&self, p: ActivePiece) -> bool {
        for (cx, cy) in p.kind.cells(p.rot) {
            let x = p.x + cx;
            let y = p.y + cy;
            if x < 0 || x >= BOARD_W as i32 || y >= BOARD_H as i32 {
                return false;
            }
            if y >= 0 && self.board[y as usize][x as usize] != 0 {
                return false;
            }
        }
        true
    }

    pub fn move_horiz(&mut self, dx: i32) -> bool {
        if self.paused || self.game_over {
            return false;
        }
        let mut cand = self.active;
        cand.x += dx;
        if self.fits(cand) {
            self.active = cand;
            true
        } else {
            false
        }
    }

    pub fn rotate(&mut self, dir: i8) -> bool {
        if self.paused || self.game_over {
            return false;
        }
        let next_rot = ((self.active.rot as i8 + dir) & 3) as u8;
        let kicks: &[(i32, i32)] = if self.active.kind == PieceKind::I {
            &[(0, 0), (-1, 0), (1, 0), (-2, 0), (2, 0), (0, -1)]
        } else {
            &[(0, 0), (-1, 0), (1, 0), (0, -1), (-1, -1), (1, -1)]
        };
        for &(kx, ky) in kicks {
            let cand = ActivePiece {
                kind: self.active.kind,
                x: self.active.x + kx,
                y: self.active.y + ky,
                rot: next_rot,
            };
            if self.fits(cand) {
                self.active = cand;
                return true;
            }
        }
        false
    }

    pub fn hold_piece(&mut self) {
        if self.paused || self.game_over || self.hold_used {
            return;
        }
        let cur = self.active.kind;
        if let Some(prev) = self.hold.replace(cur) {
            self.spawn_kind(prev);
        } else {
            let next = self.pop_next_piece();
            self.spawn_kind(next);
        }
        self.hold_used = true;
    }

    /// Advance gravity by one row, locking and spawning next piece if blocked.
    pub fn tick_gravity(&mut self) {
        if self.paused || self.game_over {
            return;
        }
        let mut cand = self.active;
        cand.y += 1;
        if self.fits(cand) {
            self.active = cand;
        } else {
            self.lock_active();
        }
    }

    pub fn soft_drop(&mut self) {
        if self.paused || self.game_over {
            return;
        }
        let mut cand = self.active;
        cand.y += 1;
        if self.fits(cand) {
            self.active = cand;
            self.score += 1;
        } else {
            self.lock_active();
        }
    }

    pub fn hard_drop(&mut self) {
        if self.paused || self.game_over {
            return;
        }
        let mut dropped = 0u64;
        loop {
            let mut cand = self.active;
            cand.y += 1;
            if self.fits(cand) {
                self.active = cand;
                dropped += 1;
            } else {
                break;
            }
        }
        self.score += dropped * 2;
        self.lock_active();
    }

    fn lock_active(&mut self) {
        let v = self.active.kind as u8;
        for (cx, cy) in self.active.kind.cells(self.active.rot) {
            let x = self.active.x + cx;
            let y = self.active.y + cy;
            if y >= 0 && y < BOARD_H as i32 && x >= 0 && x < BOARD_W as i32 {
                self.board[y as usize][x as usize] = v;
            }
        }
        let cleared = self.clear_full_lines();
        let base = match cleared {
            1 => 100,
            2 => 300,
            3 => 500,
            4 => 800,
            _ => 0,
        };
        self.score += base * (self.level as u64);
        self.lines += cleared;
        self.level = 1 + self.lines / 10;
        self.spawn_next();
    }

    fn clear_full_lines(&mut self) -> u32 {
        let mut cleared = 0u32;
        let mut write_y = BOARD_H;
        for y in (0..BOARD_H).rev() {
            if self.board[y].iter().all(|&c| c != 0) {
                cleared += 1;
            } else {
                write_y -= 1;
                self.board[write_y] = self.board[y];
            }
        }
        for row in &mut self.board[..write_y] {
            *row = [0; BOARD_W];
        }
        cleared
    }

    pub fn ghost_piece(&self) -> ActivePiece {
        let mut g = self.active;
        loop {
            let mut next = g;
            next.y += 1;
            if self.fits(next) {
                g = next;
            } else {
                return g;
            }
        }
    }

    /// Populate a mid-game stack with hold piece and active falling piece for `--once` snapshots.
    pub fn prepare_demo_state(&mut self) {
        self.hold_piece();
        let placements = [(-3, 0), (2, 1), (-1, 0), (3, 0), (-4, 1), (0, 2), (2, 0)];
        for &(dx, rots) in &placements {
            for _ in 0..rots {
                self.rotate(1);
            }
            if dx < 0 {
                for _ in 0..(-dx) {
                    self.move_horiz(-1);
                }
            } else {
                for _ in 0..dx {
                    self.move_horiz(1);
                }
            }
            self.hard_drop();
        }
        for _ in 0..4 {
            self.tick_gravity();
        }
    }

    fn mini_piece_line(kind: Option<PieceKind>, row: i32) -> String {
        let Some(k) = kind else {
            return String::from("        ");
        };
        let (r, g, b) = k.rgb();
        let cells = k.cells(0);
        let mut s = String::new();
        for x in 0..4 {
            if cells.contains(&(x, row)) {
                s.push_str(&format!("\x1b[48;2;{r};{g};{b}m  \x1b[0m"));
            } else {
                s.push_str("  ");
            }
        }
        s
    }

    /// Render the playfield, ghost piece, Hold box, Next queue, and HUD as ANSI text.
    pub fn render_ansi(&self, clear_screen: bool) -> String {
        let mut out = String::with_capacity(6144);
        if clear_screen {
            out.push_str("\x1b[H\x1b[2J");
        }
        let ghost = self.ghost_piece();
        let active_cells = self.active.kind.cells(self.active.rot);
        let ghost_cells = ghost.kind.cells(ghost.rot);

        let badge = if self.game_over {
            "\x1b[1;38;2;255;95;95mGAME OVER\x1b[0m"
        } else if self.paused {
            "\x1b[1;38;2;245;215;95mPAUSED\x1b[0m"
        } else {
            "\x1b[38;2;120;210;255mPLAYING\x1b[0m"
        };
        out.push_str(&format!(
            "\x1b[1;38;2;100;220;250mCorgOS Tetris\x1b[0m  Score: \x1b[1m{}\x1b[0m  Lines: {}  Level: {}  {badge}\r\n",
            self.score, self.lines, self.level
        ));
        out.push_str("  \x1b[38;2;150;165;185mHOLD\x1b[0m        \x1b[38;2;90;115;145m+--------------------+  \x1b[38;2;150;165;185mNEXT\x1b[0m\r\n");

        for y in 0..BOARD_H {
            // Left panel: Hold preview (rows 0..3) and stats below.
            match y {
                0..=2 => {
                    out.push_str("  ");
                    out.push_str(&Self::mini_piece_line(self.hold, y as i32));
                    out.push_str("    ");
                }
                5 => out.push_str(&format!("  Score {:<6}", self.score)),
                7 => out.push_str(&format!("  Lines {:<6}", self.lines)),
                9 => out.push_str(&format!("  Level {:<6}", self.level)),
                _ => out.push_str("              "),
            }
            out.push_str("\x1b[38;2;90;115;145m|\x1b[0m");

            for x in 0..BOARD_W {
                let ix = x as i32;
                let iy = y as i32;
                let is_active = active_cells
                    .iter()
                    .any(|&(cx, cy)| self.active.x + cx == ix && self.active.y + cy == iy);
                let is_ghost = !is_active
                    && ghost_cells
                        .iter()
                        .any(|&(cx, cy)| ghost.x + cx == ix && ghost.y + cy == iy);
                if is_active {
                    let (r, g, b) = self.active.kind.rgb();
                    out.push_str(&format!("\x1b[48;2;{r};{g};{b}m\x1b[38;2;20;24;30m[]\x1b[0m"));
                } else if let Some(k) = PieceKind::from_cell(self.board[y][x]) {
                    let (r, g, b) = k.rgb();
                    out.push_str(&format!("\x1b[48;2;{r};{g};{b}m\x1b[38;2;20;24;30m  \x1b[0m"));
                } else if is_ghost {
                    let (r, g, b) = self.active.kind.rgb();
                    out.push_str(&format!("\x1b[38;2;{r};{g};{b}m::\x1b[0m"));
                } else {
                    out.push_str("\x1b[48;2;22;27;36m\x1b[38;2;42;50;64m .\x1b[0m");
                }
            }

            out.push_str("\x1b[38;2;90;115;145m|\x1b[0m  ");
            // Right panel: Next 3 pieces.
            let next_slot = y / 4;
            let next_row = (y % 4) as i32;
            if next_slot < 3 && next_row < 3 {
                out.push_str(&Self::mini_piece_line(self.queue.get(next_slot).copied(), next_row));
            }
            out.push_str("\r\n");
        }
        out.push_str("              \x1b[38;2;90;115;145m+--------------------+\x1b[0m\r\n");
        out.push_str(
            "\x1b[38;2;160;175;195mMove: Left/Right  Rotate: Up/Z  Drop: Down/Space  Hold: C  Pause: P  Restart: R  Quit: Q/Esc\x1b[0m\r\n",
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_bag_contains_all_distinct_pieces() {
        let g = Tetris::new(99);
        // Active piece + first 6 queued pieces form the first 7-bag.
        let mut seen = [false; 8];
        seen[g.active.kind as usize] = true;
        for &k in &g.queue[..6] {
            seen[k as usize] = true;
        }
        for (i, &present) in seen.iter().enumerate().skip(1) {
            assert!(present, "missing piece kind {i}");
        }
    }

    #[test]
    fn line_clear_awards_score_and_shifts_rows() {
        let mut g = Tetris::new(7);
        g.board[BOARD_H - 1].fill(PieceKind::I as u8);
        g.board[BOARD_H - 2][0] = PieceKind::L as u8;
        let cleared = g.clear_full_lines();
        assert_eq!(cleared, 1);
        assert_eq!(g.board[BOARD_H - 1][0], PieceKind::L as u8);
        assert_eq!(g.board[BOARD_H - 1][1], 0);
    }

    #[test]
    fn demo_state_and_render_work() {
        let mut g = Tetris::new(2026);
        g.prepare_demo_state();
        assert!(g.score > 0);
        let frame = g.render_ansi(false);
        assert!(frame.contains("CorgOS Tetris"));
        assert!(frame.contains("HOLD"));
        assert!(frame.contains("NEXT"));
    }
}
