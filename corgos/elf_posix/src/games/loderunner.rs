//! Lode Runner game engine (multi-level platformer with digging, ladders, ropes, gold, guards).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const MAP_W: usize = 28;
pub const MAP_H: usize = 16;

const BRICK_REGEN_TICKS: u16 = 45;
const GUARD_TRAP_TICKS: u16 = 22;

/// Three handcrafted classic-style levels (28x16).
///
/// Legend: `.` air, `#` diggable brick, `@` solid concrete, `H` ladder,
/// `-` rope bar, `$` gold, `E` hidden exit ladder, `P` runner, `G` guard.
const LEVELS: [&[&str; MAP_H]; 3] = [
    &[
        "..................E.........",
        "..................E.........",
        "....$.............E.........",
        ".#######H#######..E.........",
        "........H------H..E...$.....",
        "........H......H..##########",
        "..G.....H..$...H............",
        "#####H#####H####....G.......",
        ".....H.....H....############",
        ".....H.....H----H...........",
        "..$..H..........H....$......",
        "########H###############H###",
        "........H...............H...",
        "....P...H.......$.......H...",
        "############################",
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
    ],
    &[
        "............E...............",
        "............E...............",
        "..$.........E.........$.....",
        "#####H######E######H#####...",
        ".....H------H------H........",
        ".....H......H......H...G....",
        "..G..H..$...H..$...H..######",
        "#######H#########H###.......",
        ".......H.........H..........",
        ".......H---------H....$.....",
        "..$....H.........H..########",
        "#####H####H#########........",
        ".....H....H..........G......",
        "..P..H....H....$....########",
        "############################",
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
    ],
    &[
        ".......................E....",
        ".......................E....",
        "...$........$..........E....",
        ".######H#########H#####E....",
        ".......H---------H..........",
        ".......H...G.....H.....$....",
        "..G....H.######H####.#######",
        "#####H##.......H............",
        ".....H---------H....G.......",
        ".....H....$....H..########..",
        "..$..H.#########............",
        "######H..........H....$.....",
        "......H----------H..########",
        "..P...H....$.....H..........",
        "############################",
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
    ],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tile {
    Empty,
    Brick,
    Solid,
    Ladder,
    Rope,
    Gold,
    ExitLadder,
    Dug(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveDir {
    None,
    Left,
    Right,
    Up,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerStatus {
    Playing,
    LevelCleared,
    WonAll,
    GameOver,
}

#[derive(Debug, Clone, Copy)]
pub struct Guard {
    pub x: usize,
    pub y: usize,
    pub trapped_ticks: u16,
    pub carrying_gold: bool,
}

/// Complete Lode Runner game state.
pub struct LodeRunner {
    pub grid: [[Tile; MAP_W]; MAP_H],
    pub player_x: usize,
    pub player_y: usize,
    pub guards: Vec<Guard>,
    pub level_idx: usize,
    pub score: u64,
    pub lives: u8,
    pub gold_remaining: usize,
    pub exit_open: bool,
    pub tick_count: u64,
    pub status: RunnerStatus,
    pub paused: bool,
    pub message: String,
    start_x: usize,
    start_y: usize,
}

impl LodeRunner {
    pub fn new() -> Self {
        let mut g = Self {
            grid: [[Tile::Empty; MAP_W]; MAP_H],
            player_x: 2,
            player_y: 13,
            guards: Vec::new(),
            level_idx: 0,
            score: 0,
            lives: 3,
            gold_remaining: 0,
            exit_open: false,
            tick_count: 0,
            status: RunnerStatus::Playing,
            paused: false,
            message: String::from("Collect all gold to reveal the exit ladder."),
            start_x: 2,
            start_y: 13,
        };
        g.load_level(0);
        g
    }

    pub fn level_count() -> usize {
        LEVELS.len()
    }

    pub fn load_level(&mut self, idx: usize) {
        self.level_idx = idx % LEVELS.len();
        self.guards.clear();
        self.gold_remaining = 0;
        self.exit_open = false;
        self.status = RunnerStatus::Playing;
        self.message = format!(
            "Level {}: collect all gold and climb to the top.",
            self.level_idx + 1
        );
        let rows = LEVELS[self.level_idx];
        for (y, row) in rows.iter().enumerate() {
            for (x, ch) in row.bytes().enumerate().take(MAP_W) {
                let tile = match ch {
                    b'#' => Tile::Brick,
                    b'@' => Tile::Solid,
                    b'H' => Tile::Ladder,
                    b'-' => Tile::Rope,
                    b'$' => {
                        self.gold_remaining += 1;
                        Tile::Gold
                    }
                    b'E' => Tile::ExitLadder,
                    b'P' => {
                        self.player_x = x;
                        self.player_y = y;
                        self.start_x = x;
                        self.start_y = y;
                        Tile::Empty
                    }
                    b'G' => {
                        self.guards.push(Guard {
                            x,
                            y,
                            trapped_ticks: 0,
                            carrying_gold: false,
                        });
                        Tile::Empty
                    }
                    _ => Tile::Empty,
                };
                self.grid[y][x] = tile;
            }
        }
    }

    pub fn reset_game(&mut self) {
        self.score = 0;
        self.lives = 3;
        self.tick_count = 0;
        self.paused = false;
        self.load_level(0);
    }

    fn is_solid_tile(t: Tile) -> bool {
        matches!(t, Tile::Brick | Tile::Solid)
    }

    fn is_ladder(&self, x: usize, y: usize) -> bool {
        match self.grid[y][x] {
            Tile::Ladder => true,
            Tile::ExitLadder => self.exit_open,
            _ => false,
        }
    }

    fn has_support(&self, x: usize, y: usize, for_player: bool) -> bool {
        if self.is_ladder(x, y) || self.grid[y][x] == Tile::Rope {
            return true;
        }
        if y + 1 >= MAP_H {
            return true;
        }
        let below = self.grid[y + 1][x];
        if Self::is_solid_tile(below) || self.is_ladder(x, y + 1) {
            return true;
        }
        if for_player && self.guards.iter().any(|g| g.x == x && g.y == y + 1) {
            return true;
        }
        false
    }

    /// Dig a brick tile one column left (`dx = -1`) or right (`dx = 1`) and one row below.
    pub fn dig(&mut self, dx: isize) -> bool {
        if self.paused || self.status != RunnerStatus::Playing {
            return false;
        }
        let tx = self.player_x as isize + dx;
        let ty = self.player_y as isize + 1;
        if tx < 0 || tx >= MAP_W as isize || ty < 0 || ty >= MAP_H as isize {
            return false;
        }
        let ux = tx as usize;
        let uy = ty as usize;
        // Require the space directly beside the runner to be unobstructed.
        if Self::is_solid_tile(self.grid[self.player_y][ux]) || self.is_ladder(ux, self.player_y) {
            return false;
        }
        if self.grid[uy][ux] == Tile::Brick {
            self.grid[uy][ux] = Tile::Dug(BRICK_REGEN_TICKS);
            self.message = String::from("Dug brick pit.");
            return true;
        }
        false
    }

    /// Advance the game simulation by one tick with an optional player movement command.
    pub fn step(&mut self, dir: MoveDir) {
        if self.paused || self.status != RunnerStatus::Playing {
            return;
        }
        self.tick_count += 1;

        // 1. Player gravity or movement.
        if !self.has_support(self.player_x, self.player_y, true) {
            self.player_y = (self.player_y + 1).min(MAP_H - 1);
        } else {
            self.apply_player_move(dir);
        }

        // 2. Collect gold if standing on a gold pile.
        if self.grid[self.player_y][self.player_x] == Tile::Gold {
            self.grid[self.player_y][self.player_x] = Tile::Empty;
            self.score += 250;
            self.gold_remaining = self.gold_remaining.saturating_sub(1);
            if self.gold_remaining == 0 && !self.exit_open {
                self.exit_open = true;
                self.message = String::from("All gold collected. Exit ladder opened.");
            }
        }

        // 3. Check level exit condition.
        if self.exit_open && self.player_y == 0 && self.is_ladder(self.player_x, 0) {
            self.score += 1000;
            if self.level_idx + 1 < LEVELS.len() {
                self.load_level(self.level_idx + 1);
                self.message = format!("Level {} started.", self.level_idx + 1);
            } else {
                self.status = RunnerStatus::WonAll;
                self.message = String::from("All levels cleared. Press R to play again.");
            }
            return;
        }

        // 4. Advance guards every second tick so the player can outrun them.
        if self.tick_count.is_multiple_of(2) {
            self.step_guards();
        }

        // 5. Regenerate dug bricks.
        self.step_dug_bricks();

        // 6. Check guard collision with player (guards trapped in pits are safe to walk across).
        let caught = self
            .guards
            .iter()
            .any(|g| g.trapped_ticks == 0 && g.x == self.player_x && g.y == self.player_y);
        if caught {
            self.lose_life("Caught by a guard.");
        }
    }

    fn apply_player_move(&mut self, dir: MoveDir) {
        let (nx, ny) = match dir {
            MoveDir::None => return,
            MoveDir::Left => (self.player_x.saturating_sub(1), self.player_y),
            MoveDir::Right => ((self.player_x + 1).min(MAP_W - 1), self.player_y),
            MoveDir::Up => {
                if self.is_ladder(self.player_x, self.player_y) && self.player_y > 0 {
                    (self.player_x, self.player_y - 1)
                } else {
                    return;
                }
            }
            MoveDir::Down => {
                if self.player_y + 1 < MAP_H {
                    (self.player_x, self.player_y + 1)
                } else {
                    return;
                }
            }
        };
        if !Self::is_solid_tile(self.grid[ny][nx]) {
            self.player_x = nx;
            self.player_y = ny;
        }
    }

    fn step_guards(&mut self) {
        let px = self.player_x;
        let py = self.player_y;
        let count = self.guards.len();
        for i in 0..count {
            let mut g = self.guards[i];
            if g.trapped_ticks > 0 {
                g.trapped_ticks -= 1;
                if g.trapped_ticks == 0 && g.y > 0 {
                    // Climb out of the pit toward the player.
                    let climb_y = g.y - 1;
                    let climb_x = if px < g.x && g.x > 0 && !Self::is_solid_tile(self.grid[climb_y][g.x - 1]) {
                        g.x - 1
                    } else if px > g.x && g.x + 1 < MAP_W && !Self::is_solid_tile(self.grid[climb_y][g.x + 1]) {
                        g.x + 1
                    } else {
                        g.x
                    };
                    g.x = climb_x;
                    g.y = climb_y;
                }
                self.guards[i] = g;
                continue;
            }

            if !self.has_support(g.x, g.y, false) {
                g.y = (g.y + 1).min(MAP_H - 1);
                if matches!(self.grid[g.y][g.x], Tile::Dug(_)) {
                    g.trapped_ticks = GUARD_TRAP_TICKS;
                    self.score += 75;
                    if g.carrying_gold && g.y > 0 && self.grid[g.y - 1][g.x] == Tile::Empty {
                        self.grid[g.y - 1][g.x] = Tile::Gold;
                        g.carrying_gold = false;
                    }
                }
                self.guards[i] = g;
                continue;
            }

            let mut cand = (g.x, g.y);
            if py < g.y && self.is_ladder(g.x, g.y) && g.y > 0 && !Self::is_solid_tile(self.grid[g.y - 1][g.x]) {
                cand = (g.x, g.y - 1);
            } else if py > g.y && g.y + 1 < MAP_H && !Self::is_solid_tile(self.grid[g.y + 1][g.x]) {
                cand = (g.x, g.y + 1);
            } else if px < g.x && g.x > 0 && !Self::is_solid_tile(self.grid[g.y][g.x - 1]) {
                cand = (g.x - 1, g.y);
            } else if px > g.x && g.x + 1 < MAP_W && !Self::is_solid_tile(self.grid[g.y][g.x + 1]) {
                cand = (g.x + 1, g.y);
            }

            let occupied_by_other = self
                .guards
                .iter()
                .enumerate()
                .any(|(j, o)| j != i && o.x == cand.0 && o.y == cand.1);
            if !occupied_by_other {
                g.x = cand.0;
                g.y = cand.1;
                if matches!(self.grid[g.y][g.x], Tile::Dug(_)) {
                    g.trapped_ticks = GUARD_TRAP_TICKS;
                    self.score += 75;
                    if g.carrying_gold && g.y > 0 && self.grid[g.y - 1][g.x] == Tile::Empty {
                        self.grid[g.y - 1][g.x] = Tile::Gold;
                        g.carrying_gold = false;
                    }
                } else if !g.carrying_gold && self.grid[g.y][g.x] == Tile::Gold {
                    self.grid[g.y][g.x] = Tile::Empty;
                    g.carrying_gold = true;
                }
            }
            self.guards[i] = g;
        }
    }

    fn step_dug_bricks(&mut self) {
        let mut player_crushed = false;
        let mut respawns = Vec::new();
        for y in 0..MAP_H {
            for x in 0..MAP_W {
                if let Tile::Dug(rem) = self.grid[y][x] {
                    if rem <= 1 {
                        self.grid[y][x] = Tile::Brick;
                        if self.player_x == x && self.player_y == y {
                            player_crushed = true;
                        }
                        for (idx, g) in self.guards.iter().enumerate() {
                            if g.x == x && g.y == y {
                                respawns.push(idx);
                            }
                        }
                    } else {
                        self.grid[y][x] = Tile::Dug(rem - 1);
                    }
                }
            }
        }
        for idx in respawns {
            if self.guards[idx].carrying_gold {
                // Drop carried gold at top of map so level stays solvable.
                self.grid[1][self.guards[idx].x] = Tile::Gold;
                self.guards[idx].carrying_gold = false;
            }
            self.guards[idx].y = 1;
            self.guards[idx].trapped_ticks = 0;
            self.score += 75;
        }
        if player_crushed {
            self.lose_life("Trapped in regenerating brick.");
        }
    }

    fn lose_life(&mut self, reason: &str) {
        if self.lives > 1 {
            self.lives -= 1;
            let lvl = self.level_idx;
            self.load_level(lvl);
            self.message = format!("{reason} Lives left: {}.", self.lives);
        } else {
            self.lives = 0;
            self.status = RunnerStatus::GameOver;
            self.message = format!("{reason} Game over. Press R to restart.");
        }
    }

    /// Populate an action-packed state (dug pit + moved runner) for `--once` snapshots.
    pub fn prepare_demo_state(&mut self) {
        for _ in 0..4 {
            self.step(MoveDir::Right);
        }
        self.dig(-1);
        for _ in 0..2 {
            self.step(MoveDir::Up);
        }
        self.message = String::from("Collect gold ($), dig pits (Z/X) to trap guards (G).");
    }

    /// Render the full 28x16 level, actors, and HUD as ANSI truecolor text.
    pub fn render_ansi(&self, clear_screen: bool) -> String {
        let mut out = String::with_capacity(8192);
        if clear_screen {
            out.push_str("\x1b[H\x1b[2J");
        }
        let status = match self.status {
            RunnerStatus::Playing if self.paused => "\x1b[1;38;2;245;215;95mPAUSED\x1b[0m",
            RunnerStatus::Playing => "\x1b[38;2;120;210;255mRUNNING\x1b[0m",
            RunnerStatus::LevelCleared => "\x1b[1;38;2;110;240;130mNEXT LEVEL\x1b[0m",
            RunnerStatus::WonAll => "\x1b[1;38;2;110;240;130mVICTORY\x1b[0m",
            RunnerStatus::GameOver => "\x1b[1;38;2;255;95;95mGAME OVER\x1b[0m",
        };
        out.push_str(&format!(
            "\x1b[1;38;2;250;190;75mCorgOS Lode Runner\x1b[0m  Level {}/{}  Gold: {}  Score: {}  Lives: {}  {status}\r\n",
            self.level_idx + 1,
            LEVELS.len(),
            self.gold_remaining,
            self.score,
            self.lives
        ));

        let border = vec![b'-'; MAP_W * 2];
        let border_s = core::str::from_utf8(&border).unwrap_or("");
        out.push_str(&format!("\x1b[38;2;90;115;145m+{border_s}+\x1b[0m\r\n"));

        for y in 0..MAP_H {
            out.push_str("\x1b[38;2;90;115;145m|\x1b[0m");
            for x in 0..MAP_W {
                if x == self.player_x && y == self.player_y {
                    out.push_str("\x1b[48;2;20;32;48m\x1b[1;38;2;110;240;255m@>\x1b[0m");
                    continue;
                }
                if let Some(g) = self.guards.iter().find(|g| g.x == x && g.y == y) {
                    if g.trapped_ticks > 0 {
                        out.push_str("\x1b[48;2;60;30;30m\x1b[1;38;2;255;160;95mgg\x1b[0m");
                    } else if g.carrying_gold {
                        out.push_str("\x1b[48;2;40;20;20m\x1b[1;38;2;255;215;60mG$\x1b[0m");
                    } else {
                        out.push_str("\x1b[48;2;40;20;20m\x1b[1;38;2;255;95;95mGG\x1b[0m");
                    }
                    continue;
                }
                match self.grid[y][x] {
                    Tile::Empty => out.push_str("\x1b[48;2;16;20;28m  \x1b[0m"),
                    Tile::Brick => {
                        out.push_str("\x1b[48;2;155;72;48m\x1b[38;2;210;125;90m##\x1b[0m")
                    }
                    Tile::Solid => {
                        out.push_str("\x1b[48;2;85;95;110m\x1b[38;2;140;155;170m==\x1b[0m")
                    }
                    Tile::Ladder => {
                        out.push_str("\x1b[48;2;16;20;28m\x1b[1;38;2;215;185;110m#H\x1b[0m")
                    }
                    Tile::ExitLadder if self.exit_open => {
                        out.push_str("\x1b[48;2;20;55;35m\x1b[1;38;2;120;255;150m#H\x1b[0m")
                    }
                    Tile::ExitLadder => out.push_str("\x1b[48;2;16;20;28m  \x1b[0m"),
                    Tile::Rope => {
                        out.push_str("\x1b[48;2;16;20;28m\x1b[38;2;195;210;225m--\x1b[0m")
                    }
                    Tile::Gold => {
                        out.push_str("\x1b[48;2;16;20;28m\x1b[1;38;2;255;220;60m$$\x1b[0m")
                    }
                    Tile::Dug(rem) => {
                        let glyph = if rem < 10 { "::" } else { ".." };
                        out.push_str(&format!("\x1b[48;2;28;24;20m\x1b[38;2;150;110;85m{glyph}\x1b[0m"));
                    }
                }
            }
            out.push_str("\x1b[38;2;90;115;145m|\x1b[0m\r\n");
        }
        out.push_str(&format!("\x1b[38;2;90;115;145m+{border_s}+\x1b[0m\r\n"));
        out.push_str(&format!("\x1b[38;2;200;215;230m{}\x1b[0m\r\n", self.message));
        out.push_str(
            "\x1b[38;2;160;175;195mMove: Arrows/WASD  Dig Left: Z  Dig Right: X  Next Level: N  Pause: P  Restart: R  Quit: Q/Esc\x1b[0m\r\n",
        );
        out
    }
}

impl Default for LodeRunner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_loads_gold_guards_and_runner() {
        let g = LodeRunner::new();
        assert_eq!(g.level_idx, 0);
        assert_eq!(g.gold_remaining, 6);
        assert_eq!(g.guards.len(), 2);
        assert!(!g.exit_open);
    }

    #[test]
    fn digging_opens_brick_and_regenerates() {
        let mut g = LodeRunner::new();
        assert!(g.dig(-1));
        assert!(matches!(g.grid[g.player_y + 1][g.player_x - 1], Tile::Dug(_)));
        let dug_x = g.player_x - 1;
        let dug_y = g.player_y + 1;
        for _ in 0..=BRICK_REGEN_TICKS {
            g.step(MoveDir::None);
            if g.status != RunnerStatus::Playing {
                break;
            }
        }
        assert_eq!(g.grid[dug_y][dug_x], Tile::Brick);
    }

    #[test]
    fn collecting_last_gold_opens_exit_ladder() {
        let mut g = LodeRunner::new();
        // Clear all gold except one beside the player.
        for row in &mut g.grid {
            for tile in row.iter_mut() {
                if *tile == Tile::Gold {
                    *tile = Tile::Empty;
                }
            }
        }
        g.grid[g.player_y][g.player_x + 1] = Tile::Gold;
        g.gold_remaining = 1;
        g.step(MoveDir::Right);
        assert_eq!(g.gold_remaining, 0);
        assert!(g.exit_open);
        assert!(g.score >= 250);
    }

    #[test]
    fn demo_render_displays_hud_and_tiles() {
        let mut g = LodeRunner::new();
        g.prepare_demo_state();
        let frame = g.render_ansi(false);
        assert!(frame.contains("CorgOS Lode Runner"));
        assert!(frame.contains("Dig Left: Z"));
    }
}
