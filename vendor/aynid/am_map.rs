// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Cheat, Event, Line, Player, Sector, Vertex};
use core::ffi::{c_char, c_void};
use core::ptr::null_mut;

const UNIT: i32 = 65536;
const WIDTH: i32 = 320;
const HEIGHT: i32 = 168;
const BLOCK: i32 = 128 * UNIT;

#[derive(Clone, Copy)]
#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}
#[derive(Clone, Copy)]
#[repr(C)]
struct Stroke {
    a: Point,
    b: Point,
}
#[repr(C)]
struct Slope {
    direct: i32,
    inverse: i32,
}
#[derive(Clone, Copy)]
struct Window {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}
impl Window {
    const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };
    fn middle(self) -> Point {
        Point {
            x: self.x + self.w / 2,
            y: self.y + self.h / 2,
        }
    }
    fn centered(self, p: Point) -> Self {
        Self {
            x: p.x - self.w / 2,
            y: p.y - self.h / 2,
            ..self
        }
    }
}
const ZERO: Point = Point { x: 0, y: 0 };

unsafe extern "C" {
    static mut players: [Player; 4];
    static playeringame: [i32; 4];
    static consoleplayer: i32;
    static netgame: i32;
    static deathmatch: i32;
    static singledemo: i32;
    static gamemap: i32;
    static gameepisode: i32;
    static mut viewactive: i32;
    static mut vertexes: *mut Vertex;
    static numvertexes: i32;
    static mut lines: *mut Line;
    static numlines: i32;
    static mut sectors: *mut Sector;
    static numsectors: i32;
    static bmaporgx: i32;
    static bmaporgy: i32;
    static finesine: [i32; 10240];
    static mut I_VideoBuffer: *mut u8;
    static key_map_east: i32;
    static key_map_west: i32;
    static key_map_north: i32;
    static key_map_south: i32;
    static key_map_zoomin: i32;
    static key_map_zoomout: i32;
    static key_map_toggle: i32;
    static key_map_maxzoom: i32;
    static key_map_follow: i32;
    static key_map_grid: i32;
    static key_map_mark: i32;
    static key_map_clearmark: i32;
    fn FixedMul(a: i32, b: i32) -> i32;
    fn FixedDiv(a: i32, b: i32) -> i32;
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> *mut c_void;
    fn W_ReleaseLumpName(name: *const c_char);
    fn ST_Responder(e: *mut Event) -> i32;
    fn cht_CheckCheat(c: *mut Cheat, key: u8) -> i32;
    fn V_DrawPatch(x: i32, y: i32, p: *mut c_void);
    fn V_MarkRect(x: i32, y: i32, w: i32, h: i32);
}
#[unsafe(export_name = "automapactive")]
static mut ACTIVE: i32 = 0;
#[unsafe(export_name = "cheat_amap")]
static mut CODE: Cheat = Cheat::new(b"iddt", 0);
static mut FB: *mut u8 = null_mut();
static mut LOCAL: *mut Player = null_mut();
static mut VIEW: Window = Window::EMPTY;
static mut SAVED: Window = Window::EMPTY;
static mut LOW: Point = ZERO;
static mut HIGH: Point = ZERO;
static mut PAN: Point = ZERO;
static mut PREVIOUS: Point = ZERO;
static mut ZOOM: i32 = UNIT;
static mut SCALE: i32 = 13107;
static mut INVERSE: i32 = 0;
static mut MINIMUM: i32 = 0;
static mut MAXIMUM: i32 = 0;
static mut LEVEL: (i32, i32) = (-1, -1);
static mut STOPPED: bool = true;
static mut FOLLOW: bool = true;
static mut GRID: bool = false;
static mut FULL: bool = false;
static mut REVEAL: i32 = 0;
static mut MARKERS: [Point; 10] = [ZERO; 10];
static mut DIGITS: [*mut c_void; 10] = [null_mut(); 10];
static mut NEXT: usize = 0;
static mut MESSAGE: [u8; 14] = *b"Marked Spot 0\0";
static mut TICKS: i32 = 0;
static mut LIGHT: i32 = 0;
static mut NEXT_TICK: i32 = 0;
static mut PHASE: usize = 0;
const LEVELS: [i32; 8] = [0, 4, 7, 10, 12, 14, 15, 15];

fn pixels(n: i32) -> i32 {
    unsafe { FixedMul(n, SCALE) >> 16 }
}
fn world(n: i32) -> i32 {
    unsafe { FixedMul(n << 16, INVERSE) }
}
fn project(p: Point) -> Point {
    unsafe {
        Point {
            x: pixels(p.x - VIEW.x),
            y: HEIGHT - pixels(p.y - VIEW.y),
        }
    }
}
fn ratio(a: i32, b: i32) -> i32 {
    if b != 0 {
        unsafe { FixedDiv(a, b) }
    } else if a < 0 {
        -i32::MAX
    } else {
        i32::MAX
    }
}
#[unsafe(no_mangle)]
extern "C" fn AM_getIslope(s: &Stroke, out: &mut Slope) {
    let dx = s.b.x - s.a.x;
    let dy = s.a.y - s.b.y;
    *out = Slope {
        direct: ratio(dy, dx),
        inverse: ratio(dx, dy),
    };
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_activateNewScale() {
    unsafe {
        let p = VIEW.middle();
        VIEW.w = world(WIDTH);
        VIEW.h = world(HEIGHT);
        VIEW = VIEW.centered(p);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_saveScaleAndLoc() {
    unsafe { SAVED = VIEW }
}
unsafe fn position() -> Point {
    unsafe {
        let m = (*LOCAL).body;
        Point {
            x: (*m).x,
            y: (*m).y,
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_restoreScaleAndLoc() {
    unsafe {
        VIEW = if FOLLOW {
            SAVED.centered(position())
        } else {
            SAVED
        };
        SCALE = FixedDiv(WIDTH * UNIT, VIEW.w);
        INVERSE = FixedDiv(UNIT, SCALE);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_addMark() {
    unsafe {
        MARKERS[NEXT] = VIEW.middle();
        NEXT = (NEXT + 1) % 10;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_clearMarks() {
    unsafe {
        MARKERS = [Point { x: -1, y: 0 }; 10];
        NEXT = 0;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_findMinMaxBoundaries() {
    unsafe {
        LOW = Point {
            x: i32::MAX,
            y: i32::MAX,
        };
        HIGH = Point {
            x: -i32::MAX,
            y: -i32::MAX,
        };
        for i in 0..numvertexes as usize {
            let p = &*vertexes.add(i);
            if p.x < LOW.x {
                LOW.x = p.x
            } else if p.x > HIGH.x {
                HIGH.x = p.x
            }
            if p.y < LOW.y {
                LOW.y = p.y
            } else if p.y > HIGH.y {
                HIGH.y = p.y
            }
        }
        MINIMUM =
            FixedDiv(WIDTH * UNIT, HIGH.x - LOW.x).min(FixedDiv(HEIGHT * UNIT, HIGH.y - LOW.y));
        MAXIMUM = FixedDiv(HEIGHT * UNIT, 32 * UNIT);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_changeWindowLoc() {
    unsafe {
        if PAN.x != 0 || PAN.y != 0 {
            FOLLOW = false;
            PREVIOUS.x = i32::MAX;
        }
        let p = VIEW.middle();
        VIEW = VIEW.centered(Point {
            x: (p.x + PAN.x).max(LOW.x).min(HIGH.x),
            y: (p.y + PAN.y).max(LOW.y).min(HIGH.y),
        });
    }
}
unsafe fn notify(kind: i32, code: i32, key: i32) {
    unsafe {
        ST_Responder(&mut Event {
            kind,
            code,
            key,
            x: 0,
            y: 0,
        });
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_initVariables() {
    unsafe {
        ACTIVE = 1;
        FB = I_VideoBuffer;
        PREVIOUS.x = i32::MAX;
        TICKS = 0;
        LIGHT = 0;
        PAN = ZERO;
        ZOOM = UNIT;
        VIEW.w = world(WIDTH);
        VIEW.h = world(HEIGHT);
        let mut i = consoleplayer as usize;
        if playeringame[i] == 0 {
            i = playeringame.iter().position(|&n| n != 0).unwrap_or(0)
        }
        LOCAL = &raw mut players[i];
        VIEW = VIEW.centered(position());
        AM_changeWindowLoc();
        AM_saveScaleAndLoc();
        notify(1, 0x616d6500, 0)
    }
}
unsafe fn pictures(cache: bool) {
    unsafe {
        let mut name = *b"AMMNUM0\0";
        for (i, digit) in DIGITS[..].iter_mut().enumerate() {
            name[6] = b'0' + i as u8;
            if cache {
                *digit = W_CacheLumpName(name.as_ptr().cast(), 1)
            } else {
                W_ReleaseLumpName(name.as_ptr().cast())
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_loadPics() {
    unsafe { pictures(true) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_unloadPics() {
    unsafe { pictures(false) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_LevelInit() {
    unsafe {
        AM_clearMarks();
        AM_findMinMaxBoundaries();
        SCALE = FixedDiv(MINIMUM, 45875);
        if SCALE > MAXIMUM {
            SCALE = MINIMUM
        }
        INVERSE = FixedDiv(UNIT, SCALE)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_Stop() {
    unsafe {
        AM_unloadPics();
        ACTIVE = 0;
        // Preserve the original exit event's field order.
        notify(0, 1, 0x616d7800);
        STOPPED = true;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_Start() {
    unsafe {
        if !STOPPED {
            AM_Stop()
        }
        STOPPED = false;
        let level = (gameepisode, gamemap);
        if LEVEL != level {
            AM_LevelInit();
            LEVEL = level;
        }
        AM_initVariables();
        AM_loadPics()
    }
}
unsafe fn rescale(s: i32) {
    unsafe {
        SCALE = s;
        INVERSE = FixedDiv(UNIT, s);
        AM_activateNewScale()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_minOutWindowScale() {
    unsafe { rescale(MINIMUM) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_maxOutWindowScale() {
    unsafe { rescale(MAXIMUM) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_changeWindowScale() {
    unsafe {
        let s = FixedMul(SCALE, ZOOM);
        if s < MINIMUM {
            AM_minOutWindowScale()
        } else if s > MAXIMUM {
            AM_maxOutWindowScale()
        } else {
            rescale(s)
        }
    }
}

unsafe fn press(k: i32) -> bool {
    unsafe {
        if k == key_map_east || k == key_map_west {
            if FOLLOW {
                return false;
            }
            PAN.x = if k == key_map_east {
                world(4)
            } else {
                -world(4)
            };
        } else if k == key_map_north || k == key_map_south {
            if FOLLOW {
                return false;
            }
            PAN.y = if k == key_map_north {
                world(4)
            } else {
                -world(4)
            };
        } else if k == key_map_zoomout {
            ZOOM = 64250
        } else if k == key_map_zoomin {
            ZOOM = 66846
        } else if k == key_map_toggle {
            FULL = false;
            viewactive = 1;
            AM_Stop()
        } else if k == key_map_maxzoom {
            FULL = !FULL;
            if FULL {
                AM_saveScaleAndLoc();
                AM_minOutWindowScale()
            } else {
                AM_restoreScaleAndLoc()
            }
        } else if k == key_map_follow {
            FOLLOW = !FOLLOW;
            PREVIOUS.x = i32::MAX;
            (*LOCAL).message = if FOLLOW {
                c"Follow Mode ON"
            } else {
                c"Follow Mode OFF"
            }
            .as_ptr();
        } else if k == key_map_grid {
            GRID = !GRID;
            (*LOCAL).message = if GRID { c"Grid ON" } else { c"Grid OFF" }.as_ptr();
        } else if k == key_map_mark {
            MESSAGE[12] = b'0' + NEXT as u8;
            (*LOCAL).message = (&raw const MESSAGE).cast();
            AM_addMark()
        } else if k == key_map_clearmark {
            AM_clearMarks();
            (*LOCAL).message = c"All Marks Cleared".as_ptr();
        } else {
            return false;
        }
        true
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_Responder(e: &Event) -> i32 {
    unsafe {
        let k = e.code;
        if ACTIVE == 0 {
            if e.kind != 0 || k != key_map_toggle {
                return 0;
            }
            AM_Start();
            viewactive = 0;
            return 1;
        }
        if e.kind == 0 {
            let used = press(k);
            if deathmatch == 0 && cht_CheckCheat(&raw mut CODE, e.key as u8) != 0 {
                REVEAL = (REVEAL + 1) % 3;
                return 0;
            }
            return i32::from(used);
        }
        if e.kind == 1 {
            if k == key_map_east || k == key_map_west {
                if !FOLLOW {
                    PAN.x = 0
                }
            } else if k == key_map_north || k == key_map_south {
                if !FOLLOW {
                    PAN.y = 0
                }
            } else if k == key_map_zoomout || k == key_map_zoomin {
                ZOOM = UNIT
            }
        }
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn AM_doFollowPlayer() {
    unsafe {
        let p = position();
        if PREVIOUS.x == p.x && PREVIOUS.y == p.y {
            return;
        }
        VIEW = VIEW.centered(Point {
            x: world(pixels(p.x)),
            y: world(pixels(p.y)),
        });
        PREVIOUS = p;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_updateLightLev() {
    unsafe {
        if TICKS <= NEXT_TICK {
            return;
        }
        LIGHT = LEVELS[PHASE];
        PHASE = (PHASE + 1) % 8;
        NEXT_TICK = TICKS + 6 - TICKS % 6;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_Ticker() {
    unsafe {
        if ACTIVE == 0 {
            return;
        }
        TICKS += 1;
        if FOLLOW {
            AM_doFollowPlayer()
        }
        if ZOOM != UNIT {
            AM_changeWindowScale()
        }
        if PAN.x != 0 || PAN.y != 0 {
            AM_changeWindowLoc()
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_clearFB(color: i32) {
    unsafe { FB.write_bytes(color as u8, (WIDTH * HEIGHT) as usize) }
}

impl Point {
    fn outside(self) -> u8 {
        let horizontal = if self.x < 0 {
            1
        } else if self.x >= WIDTH {
            2
        } else {
            0
        };
        let vertical = if self.y < 0 {
            8
        } else if self.y >= HEIGHT {
            4
        } else {
            0
        };
        horizontal | vertical
    }
}
impl Stroke {
    fn clip(&mut self) -> bool {
        loop {
            let (a, b) = (self.a, self.b);
            let (first, second) = (a.outside(), b.outside());
            if first & second != 0 {
                return false;
            }
            if first | second == 0 {
                return true;
            }
            let edge = if first != 0 { first } else { second };
            let (dx, dy) = (b.x - a.x, b.y - a.y);
            let p = if edge & 12 != 0 {
                // Clip to HEIGHT before moving up to the last visible row.
                let row = if edge & 8 != 0 { 0 } else { HEIGHT };
                Point {
                    x: a.x + dx * (row - a.y) / dy,
                    y: row.min(HEIGHT - 1),
                }
            } else {
                let x = if edge & 2 != 0 { WIDTH - 1 } else { 0 };
                Point {
                    x,
                    y: a.y + dy * (x - a.x) / dx,
                }
            };
            if first != 0 { self.a = p } else { self.b = p }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_clipMline(s: &Stroke, out: *mut Stroke) -> i32 {
    unsafe {
        let (a, b) = (s.a, s.b);
        let w = VIEW;
        if a.x.max(b.x) < w.x
            || a.y.max(b.y) < w.y
            || a.x.min(b.x) > w.x + w.w
            || a.y.min(b.y) > w.y + w.h
        {
            return 0;
        }
        let mut f = Stroke {
            a: project(a),
            b: project(b),
        };
        let visible = f.clip();
        out.write(f);
        i32::from(visible)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawFline(f: &Stroke, color: i32) {
    unsafe {
        let (a, b) = (f.a, f.b);
        if a.outside() | b.outside() != 0 {
            return;
        }
        let Point { mut x, mut y } = a;
        let (dx, dy) = ((b.x - x).abs(), (b.y - y).abs());
        let (sx, sy) = ((b.x - x).signum(), (b.y - y).signum());
        let mut err = dx - dy;
        loop {
            *FB.add((y * WIDTH + x) as usize) = color as u8;
            if x == b.x && y == b.y {
                return;
            }
            let twice = 2 * err;
            if twice >= -dy {
                err -= dy;
                x += sx;
            }
            if twice <= dx {
                err += dx;
                y += sy;
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawMline(s: &Stroke, color: i32) {
    unsafe {
        let mut f = Stroke { a: ZERO, b: ZERO };
        if AM_clipMline(s, &mut f) != 0 {
            AM_drawFline(&f, color)
        }
    }
}
fn stroke(x: i32, y: i32, u: i32, v: i32) -> Stroke {
    Stroke {
        a: Point { x, y },
        b: Point { x: u, y: v },
    }
}
fn first_line(n: i32, origin: i32) -> i32 {
    let rem = (n - origin) % BLOCK;
    if rem == 0 { n } else { n + BLOCK - rem }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawGrid(color: i32) {
    unsafe {
        let w = VIEW;
        let right = w.x + w.w;
        let top = w.y + w.h;
        for x in (first_line(w.x, bmaporgx)..right).step_by(BLOCK as usize) {
            AM_drawMline(&stroke(x, w.y, x, top), color);
        }
        for y in (first_line(w.y, bmaporgy)..top).step_by(BLOCK as usize) {
            AM_drawMline(&stroke(w.x, y, right, y), color);
        }
    }
}

unsafe fn paint(w: &Line) -> Option<i32> {
    unsafe {
        if REVEAL == 0 {
            if w.flags & 128 != 0 {
                return None;
            }
            if w.flags & 256 == 0 {
                return ((*LOCAL).powers[4] != 0).then_some(99);
            }
        }
        let Some(back) = w.back.as_ref() else {
            return Some(176 + LIGHT);
        };
        if w.special == 39 {
            return Some(184);
        }
        if w.flags & 32 != 0 {
            return Some(176 + LIGHT);
        }
        if back.floor != (*w.front).floor {
            return Some(64 + LIGHT);
        }
        if back.ceiling != (*w.front).ceiling {
            return Some(231 + LIGHT);
        }
        (REVEAL != 0).then_some(96 + LIGHT)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawWalls() {
    unsafe {
        for i in 0..numlines as usize {
            let w = &*lines.add(i);
            if let Some(color) = paint(w) {
                let (a, b) = (&*w.a, &*w.b);
                AM_drawMline(&stroke(a.x, a.y, b.x, b.y), color);
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_rotate(x: &mut i32, y: &mut i32, angle: u32) {
    unsafe {
        let i = (angle >> 19) as usize;
        let (c, s) = (finesine[i + 2048], finesine[i]);
        (*x, *y) = (
            FixedMul(*x, c) - FixedMul(*y, s),
            FixedMul(*x, s) + FixedMul(*y, c),
        );
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawLineCharacter(
    shape: *const Stroke,
    n: i32,
    factor: i32,
    angle: u32,
    color: i32,
    x: i32,
    y: i32,
) {
    unsafe {
        let transform = |mut p: Point| {
            if factor != 0 {
                p.x = FixedMul(factor, p.x);
                p.y = FixedMul(factor, p.y)
            }
            if angle != 0 {
                AM_rotate(&mut p.x, &mut p.y, angle)
            }
            Point {
                x: x + p.x,
                y: y + p.y,
            }
        };
        for i in 0..n as usize {
            let s = *shape.add(i);
            AM_drawMline(
                &Stroke {
                    a: transform(s.a),
                    b: transform(s.b),
                },
                color,
            );
        }
    }
}

unsafe fn arrow(m: &Actor, color: i32, detailed: bool) {
    unsafe {
        const R: i32 = 128 * UNIT / 7;
        let tail = -R + R / 8;
        let h = if detailed { R / 6 } else { R / 4 };
        let edge =
            |x, y, u, v| AM_drawLineCharacter(&stroke(x, y, u, v), 1, 0, m.angle, color, m.x, m.y);
        edge(tail, 0, R, 0);
        for sign in [-1, 1] {
            edge(R, 0, R - R / 2, sign * h);
            edge(tail, 0, -R - R / 8, sign * h);
            edge(-R + 3 * R / 8, 0, tail, sign * h);
        }
        if !detailed {
            return;
        }
        edge(-R / 2, 0, -R / 2, -h);
        edge(-R / 2, -h, -R / 2 + h, -h);
        edge(-R / 2 + h, -h, -R / 2 + h, R / 4);
        edge(-h, 0, -h, -h);
        edge(-h, -h, 0, -h);
        edge(0, -h, 0, R / 4);
        edge(h, R / 4, h, -R / 7);
        edge(h, -R / 7, h + R / 32, -R / 7 - R / 32);
        edge(h + R / 32, -R / 7 - R / 32, h + R / 10, -R / 7);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawPlayers() {
    unsafe {
        if netgame == 0 {
            return arrow(&*(*LOCAL).body, 209, REVEAL != 0);
        }
        for (i, color) in [112, 96, 64, 176].into_iter().enumerate() {
            let p = &raw mut players[i];
            if playeringame[i] == 0 || (deathmatch != 0 && singledemo == 0 && p != LOCAL) {
                continue;
            }
            arrow(
                &*(*p).body,
                if (*p).powers[2] != 0 { 246 } else { color },
                false,
            );
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawThings(color: i32, _: i32) {
    unsafe {
        let triangle = [
            stroke(-32768, -45875, UNIT, 0),
            stroke(UNIT, 0, -32768, 45875),
            stroke(-32768, 45875, -32768, -45875),
        ];
        for i in 0..numsectors as usize {
            let mut t = (*sectors.add(i)).things;
            while let Some(m) = t.as_ref() {
                AM_drawLineCharacter(
                    triangle.as_ptr(),
                    3,
                    16 * UNIT,
                    m.angle,
                    color + LIGHT,
                    m.x,
                    m.y,
                );
                t = m.snext;
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawMarks() {
    unsafe {
        for i in 0..10 {
            let p = MARKERS[i];
            if p.x == -1 {
                continue;
            }
            let Point { x, y } = project(p);
            if (0..=WIDTH - 5).contains(&x) && (0..=HEIGHT - 6).contains(&y) {
                V_DrawPatch(x, y, DIGITS[i]);
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_drawCrosshair(color: i32) {
    unsafe {
        *FB.add((WIDTH * (HEIGHT + 1) / 2) as usize) = color as u8;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn AM_Drawer() {
    unsafe {
        if ACTIVE == 0 {
            return;
        }
        AM_clearFB(0);
        if GRID {
            AM_drawGrid(104)
        }
        AM_drawWalls();
        AM_drawPlayers();
        if REVEAL == 2 {
            AM_drawThings(112, 16)
        }
        AM_drawCrosshair(96);
        AM_drawMarks();
        V_MarkRect(0, 0, WIDTH, HEIGHT);
    }
}
