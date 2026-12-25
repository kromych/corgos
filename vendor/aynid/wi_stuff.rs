// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Patch, Player};
use crate::statdump::Level;
use core::ffi::{CStr, c_char, c_void};
use core::ptr::null;

type Image = *const Patch;

unsafe extern "C" {
    static mut players: [Player; 4];
    static playeringame: [i32; 4];
    static gamemode: i32;
    static netgame: i32;
    static deathmatch: i32;
    fn W_CheckNumForName(name: *const c_char) -> i32;
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> Image;
    fn W_ReleaseLumpName(name: *const c_char);
    fn DoomFormatInt(p: *mut c_char, n: usize, fmt: *const c_char, i: i32);
    fn V_DrawPatch(x: i32, y: i32, image: Image);
    fn M_Random() -> i32;
    fn S_ChangeMusic(track: i32, repeat: i32);
    fn S_StartSound(source: *const c_void, id: i32);
    fn G_WorldDone();
}

const NODES: [[(i32, i32); 9]; 3] = [
    [
        (185, 164),
        (148, 143),
        (69, 122),
        (209, 102),
        (116, 89),
        (166, 55),
        (71, 56),
        (135, 29),
        (71, 24),
    ],
    [
        (254, 25),
        (97, 50),
        (188, 64),
        (128, 78),
        (214, 92),
        (133, 130),
        (208, 136),
        (148, 140),
        (235, 158),
    ],
    [
        (156, 168),
        (48, 154),
        (174, 95),
        (265, 75),
        (130, 48),
        (279, 23),
        (198, 48),
        (140, 25),
        (281, 136),
    ],
];
const SPOTS: [&[(i32, i32)]; 3] = [
    &[
        (224, 104),
        (184, 160),
        (112, 136),
        (72, 112),
        (88, 96),
        (64, 48),
        (192, 40),
        (136, 16),
        (80, 16),
        (64, 24),
    ],
    &[
        (128, 136),
        (128, 136),
        (128, 136),
        (128, 136),
        (128, 136),
        (128, 136),
        (128, 136),
        (192, 144),
        (128, 136),
    ],
    &[
        (104, 168),
        (40, 136),
        (160, 96),
        (104, 80),
        (120, 32),
        (40, 0),
    ],
];

#[derive(Clone, Copy, Default)]
struct Animation {
    x: i32,
    y: i32,
    period: i32,
    frames: i32,
    frame: i32,
    next: i32,
    images: [Image; 3],
}

#[derive(Default)]
struct Art {
    titles: [Image; 32],
    arrows: [Image; 2],
    digits: [Image; 10],
    badges: [Image; 4],
    labels: [Image; 4],
    background: Image,
    splat: Image,
    star: Image,
    dead: Image,
    minus: Image,
    percent: Image,
    colon: Image,
    finished: Image,
    entering: Image,
    secret: Image,
    time: Image,
    par: Image,
    overtime: Image,
    killers: Image,
    victims: Image,
    total: Image,
}

#[derive(PartialEq)]
enum Phase {
    Counting,
    Map,
    Leaving,
}

struct Intermission {
    wb: Level,
    commercial: bool,
    coop: bool,
    dm: bool,
    phase: Phase,
    clock: i32,
    stage: i32,
    delay: i32,
    pointer: bool,
    show_frags: bool,
    values: [[i32; 4]; 4],
    matrix: [[i32; 4]; 4],
    totals: [i32; 4],
    elapsed: i32,
    par: i32,
    animations: [Animation; 10],
    count: usize,
    art: Art,
}

static mut SCREEN: Option<Intermission> = None;

unsafe fn graphic(name: &CStr, keep: bool) -> Image {
    unsafe {
        if keep {
            return W_CacheLumpName(name.as_ptr(), 1);
        }
        W_ReleaseLumpName(name.as_ptr());
        null()
    }
}

unsafe fn indexed(pattern: &CStr, i: i32, keep: bool) -> Image {
    let mut name = [0; 9];
    unsafe {
        DoomFormatInt(name.as_mut_ptr(), name.len(), pattern.as_ptr(), i);
        graphic(CStr::from_ptr(name.as_ptr()), keep)
    }
}

impl Intermission {
    unsafe fn graphics(&mut self, keep: bool) {
        let art = &mut self.art;
        let ep = self.wb.episode;
        unsafe {
            if self.commercial {
                for (i, p) in art.titles.iter_mut().enumerate() {
                    *p = indexed(c"CWILV%02d", i as i32, keep);
                }
            } else {
                for (i, title) in art.titles[..9].iter_mut().enumerate() {
                    let mut name = [0; 9];
                    DoomFormatInt(
                        name.as_mut_ptr(),
                        name.len(),
                        c"WILV%02d".as_ptr(),
                        ep * 10 + i as i32,
                    );
                    *title = if W_CheckNumForName(name.as_ptr()) >= 0 {
                        graphic(CStr::from_ptr(name.as_ptr()), keep)
                    } else {
                        null()
                    };
                }
                art.arrows = [graphic(c"WIURH0", keep), graphic(c"WIURH1", keep)];
                art.splat = graphic(c"WISPLAT", keep);
                if let Some(spots) = SPOTS.get(ep as usize) {
                    self.count = spots.len();
                    for (i, &(x, y)) in spots.iter().enumerate() {
                        if ep == 1 && i == 8 {
                            self.animations[i].images[0] = self.animations[4].images[0];
                        }
                        let a = &mut self.animations[i];
                        a.x = x;
                        a.y = y;
                        a.period = if ep == 2 && i == 5 { 8 } else { 11 };
                        a.frames = if ep == 1 && i != 7 { 1 } else { 3 };
                        if ep == 1 && i == 8 {
                            continue;
                        }
                        for j in 0..a.frames {
                            a.images[j as usize] =
                                indexed(c"WIA%05d", ep * 10000 + i as i32 * 100 + j, keep);
                        }
                    }
                }
            }
            art.minus = graphic(c"WIMINUS", keep);
            for (i, p) in art.digits.iter_mut().enumerate() {
                *p = indexed(c"WINUM%d", i as i32, keep);
            }
            art.percent = graphic(c"WIPCNT", keep);
            art.finished = graphic(c"WIF", keep);
            art.entering = graphic(c"WIENTER", keep);
            art.labels[0] = graphic(c"WIOSTK", keep);
            art.labels[2] = graphic(c"WIOSTS", keep);
            art.secret = graphic(c"WISCRT2", keep);
            let alt = W_CheckNumForName(c"WIOBJ".as_ptr()) >= 0 && self.coop;
            art.labels[1] = graphic(if alt { c"WIOBJ" } else { c"WIOSTI" }, keep);
            art.labels[3] = graphic(c"WIFRGS", keep);
            art.colon = graphic(c"WICOLON", keep);
            art.time = graphic(c"WITIME", keep);
            art.overtime = graphic(c"WISUCKS", keep);
            art.par = graphic(c"WIPAR", keep);
            art.killers = graphic(c"WIKILRS", keep);
            art.victims = graphic(c"WIVCTMS", keep);
            art.total = graphic(c"WIMSTT", keep);
            for (i, badge) in art.badges.iter_mut().enumerate() {
                *badge = indexed(c"STPB%d", i as i32, keep);
                indexed(c"WIBP%d", i as i32 + 1, keep);
            }
            art.background = if self.commercial || ep >= 3 {
                graphic(c"INTERPIC", keep)
            } else {
                indexed(c"WIMAP%d", ep, keep)
            };
            if keep {
                art.star = W_CacheLumpName(c"STFST01".as_ptr(), 1);
                art.dead = W_CacheLumpName(c"STFDEAD0".as_ptr(), 1);
            }
        }
    }

    unsafe fn restart(&mut self) {
        for a in &mut self.animations[..self.count] {
            a.frame = -1;
            a.next = self.clock + 1;
            if self.wb.episode != 1 {
                a.next += unsafe { M_Random() } % a.period;
            }
        }
    }

    fn animate(&mut self) {
        for (i, a) in self.animations[..self.count].iter_mut().enumerate() {
            if a.next != self.clock {
                continue;
            }
            if self.wb.episode == 1 {
                if self.phase == Phase::Counting && i == 7 {
                    continue;
                }
                if self.wb.next != (i as i32 + 1).min(8) {
                    continue;
                }
                a.frame = (a.frame + 1).min(a.frames - 1);
            } else {
                a.frame = (a.frame + 1) % a.frames;
            }
            a.next += a.period;
        }
    }

    fn frags(&self, i: usize) -> i32 {
        let row = &self.wb.players[i].frags;
        let mut n = -row[i];
        for (j, &v) in row.iter().enumerate() {
            if j != i && active(j) {
                n += v;
            }
        }
        n
    }

    fn count_matrix(&mut self, skip: bool) -> bool {
        let mut ready = true;
        for i in 0..4 {
            if !active(i) {
                continue;
            }
            for j in 0..4 {
                if !active(j) {
                    continue;
                }
                let goal = self.wb.players[i].frags[j];
                let v = &mut self.matrix[i][j];
                if skip {
                    *v = goal;
                } else if *v != goal {
                    *v = (*v + goal.signum()).clamp(-99, 99);
                    ready = false;
                }
            }
            let sum = self.frags(i);
            self.totals[i] = if skip { sum } else { sum.clamp(-99, 99) };
        }
        ready
    }

    fn count_column(&mut self, j: usize, skip: bool) -> bool {
        let mut ready = true;
        for i in 0..4 {
            if self.coop && !active(i) || !self.coop && i != self.wb.local as usize {
                continue;
            }
            let p = &self.wb.players[i];
            if j == 3 && !self.coop {
                ready &= advance(&mut self.elapsed, p.time / 35, 3, skip);
                ready &= advance(&mut self.par, self.wb.par / 35, 3, skip);
                continue;
            }
            let goal = match j {
                0 => p.kills * 100 / self.wb.kills,
                1 => p.items * 100 / self.wb.items,
                2 => p.secrets * 100 / self.wb.secrets,
                _ => self.frags(i),
            };
            ready &= advance(
                &mut self.values[i][j],
                goal,
                if j == 3 { 1 } else { 2 },
                skip,
            );
        }
        ready
    }

    fn leave(&mut self) {
        self.phase = Phase::Leaving;
        self.delay = 10;
    }

    unsafe fn statistics(&mut self, skip: bool) {
        let last = if self.dm { 4 } else { 10 };
        unsafe {
            if self.stage == last {
                if !skip {
                    return;
                }
                S_StartSound(null(), if self.dm { 31 } else { 3 });
                if self.commercial {
                    return self.leave();
                }
                self.phase = Phase::Map;
                self.delay = 140;
                self.restart();
            } else if skip {
                if self.dm {
                    self.count_matrix(true);
                } else {
                    for j in 0..4 {
                        self.count_column(j, true);
                    }
                }
                self.stage = last;
                S_StartSound(null(), 82);
            } else if self.stage & 1 != 0 {
                self.delay -= 1;
                if self.delay == 0 {
                    self.stage += 1;
                    self.delay = 35;
                }
            } else {
                if self.clock & 3 == 0 {
                    S_StartSound(null(), 1)
                }
                let ready = if self.dm {
                    self.count_matrix(false)
                } else {
                    self.count_column((self.stage / 2 - 1) as usize, false)
                };
                if !ready {
                    return;
                }
                S_StartSound(null(), if self.coop && self.stage == 8 { 57 } else { 82 });
                if self.coop && !self.show_frags && self.stage == 6 {
                    self.stage += 2;
                }
                self.stage += 1;
            }
        }
    }

    unsafe fn tick(&mut self) {
        self.clock += 1;
        unsafe {
            if self.clock == 1 {
                S_ChangeMusic(if self.commercial { 67 } else { 28 }, 1);
            }
            let skip = pressed();
            self.animate();
            match self.phase {
                Phase::Counting => self.statistics(skip),
                Phase::Map => {
                    self.delay -= 1;
                    if self.delay == 0 || skip {
                        self.leave()
                    } else {
                        self.pointer = self.delay & 31 < 20;
                    }
                }
                Phase::Leaving => {
                    self.delay -= 1;
                    if self.delay == 0 {
                        G_WorldDone()
                    }
                }
            }
        }
    }
}

fn advance(value: &mut i32, goal: i32, step: i32, skip: bool) -> bool {
    *value = if skip {
        goal
    } else {
        (*value + step).min(goal)
    };
    *value == goal
}

fn active(i: usize) -> bool {
    unsafe { playeringame[i] != 0 }
}

unsafe fn pressed() -> bool {
    let mut skip = false;
    unsafe {
        for (i, p) in players[..].iter_mut().enumerate() {
            if !active(i) {
                continue;
            }
            let attack = i32::from(p.cmd.buttons & 1);
            let used = i32::from((p.cmd.buttons >> 1) & 1);
            skip |= (attack != 0 && p.attack == 0) || (used != 0 && p.used == 0);
            p.attack = attack;
            p.used = used;
        }
    }
    skip
}

#[unsafe(no_mangle)]
unsafe extern "C" fn WI_Start(results: *mut Level) {
    unsafe {
        let wb = &mut *results;
        if wb.kills == 0 {
            wb.kills = 1
        }
        if wb.items == 0 {
            wb.items = 1
        }
        if wb.secrets == 0 {
            wb.secrets = 1
        }
        if gamemode != 3 && wb.episode > 2 {
            wb.episode -= 3
        }
        let previous = (&raw const SCREEN).as_ref().and_then(Option::as_ref);
        let coop = netgame != 0 && deathmatch == 0;
        let mut screen = Intermission {
            wb: *wb,
            commercial: gamemode == 2,
            coop,
            dm: deathmatch != 0,
            phase: Phase::Counting,
            clock: 0,
            stage: 1,
            delay: 35,
            pointer: previous.is_some_and(|s| s.pointer),
            show_frags: previous.is_some_and(|s| s.show_frags),
            values: [[if coop { 0 } else { -1 }; 4]; 4],
            matrix: [[0; 4]; 4],
            totals: [0; 4],
            elapsed: -1,
            par: -1,
            animations: [Animation::default(); 10],
            count: 0,
            art: Art::default(),
        };
        screen.graphics(true);
        if coop {
            let mut sum = i32::from(screen.show_frags);
            for i in 0..4 {
                if active(i) {
                    sum += screen.frags(i)
                }
            }
            screen.show_frags = sum != 0;
        }
        screen.restart();
        SCREEN = Some(screen);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn WI_End() {
    unsafe {
        if let Some(s) = (&raw mut SCREEN).as_mut().and_then(Option::as_mut) {
            s.graphics(false)
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn WI_Ticker() {
    unsafe {
        if let Some(s) = (&raw mut SCREEN).as_mut().and_then(Option::as_mut) {
            s.tick()
        }
    }
}

impl Art {
    unsafe fn number(&self, mut x: i32, y: i32, value: i32, mut width: i32) -> i32 {
        let mut n = value.abs();
        if n == 1994 {
            return 0;
        }
        unsafe {
            loop {
                x -= (*self.digits[0]).width as i32;
                V_DrawPatch(x, y, self.digits[(n % 10) as usize]);
                n /= 10;
                width -= 1;
                if width == 0 || width < 0 && n == 0 {
                    break;
                }
            }
            if value < 0 {
                x -= 8;
                V_DrawPatch(x, y, self.minus);
            }
        }
        x
    }

    unsafe fn percentage(&self, x: i32, y: i32, n: i32) {
        if n < 0 {
            return;
        }
        unsafe {
            V_DrawPatch(x, y, self.percent);
            self.number(x, y, n, -1);
        }
    }

    unsafe fn duration(&self, right: i32, t: i32) {
        if t < 0 {
            return;
        }
        unsafe {
            if t > 3599 {
                return V_DrawPatch(right - (*self.overtime).width as i32, 168, self.overtime);
            }
            let x = self.number(right, 168, t % 60, 2) - (*self.colon).width as i32;
            V_DrawPatch(x, 168, self.colon);
            if t >= 60 {
                self.number(x, 168, t / 60, 2);
            }
        }
    }

    unsafe fn marker(&self, ep: usize, n: i32, arrow: bool) {
        let Some(&(x, y)) = NODES[ep].get(n as usize) else {
            return;
        };
        let images = if arrow {
            &self.arrows[..]
        } else {
            core::slice::from_ref(&self.splat)
        };
        for &p in images {
            unsafe {
                let left = x - (*p).left as i32;
                let top = y - (*p).top as i32;
                if left >= 0
                    && top >= 0
                    && left + ((*p).width as i32) < 320
                    && top + ((*p).height as i32) < 200
                {
                    return V_DrawPatch(x, y, p);
                }
            }
        }
    }
}

unsafe fn center(y: i32, p: Image) {
    unsafe { V_DrawPatch((320 - (*p).width as i32) / 2, y, p) }
}

impl Intermission {
    unsafe fn solo(&self) {
        let a = &self.art;
        unsafe {
            let h = 3 * (*a.digits[0]).height as i32 / 2;
            for i in 0..3 {
                let y = 50 + h * i as i32;
                V_DrawPatch(50, y, if i == 2 { a.secret } else { a.labels[i] });
                a.percentage(270, y, self.values[self.wb.local as usize][i]);
            }
            V_DrawPatch(16, 168, a.time);
            a.duration(144, self.elapsed);
            if self.wb.episode < 3 {
                V_DrawPatch(176, 168, a.par);
                a.duration(304, self.par);
            }
        }
    }

    unsafe fn cooperative(&self) {
        let a = &self.art;
        unsafe {
            let x = 32 + (*a.star).width as i32 / 2 + 32 * i32::from(!self.show_frags);
            let columns = 3 + usize::from(self.show_frags);
            for (j, &label) in a.labels[..columns].iter().enumerate() {
                V_DrawPatch(x + 64 * (j as i32 + 1) - (*label).width as i32, 50, label);
            }
            let mut y = 50 + (*a.labels[0]).height as i32;
            for i in 0..4 {
                if !active(i) {
                    continue;
                }
                let left = x - (*a.badges[i]).width as i32;
                V_DrawPatch(left, y, a.badges[i]);
                if i == self.wb.local as usize {
                    V_DrawPatch(left, y, a.star)
                }
                for (j, &value) in self.values[i][..3].iter().enumerate() {
                    a.percentage(
                        x + 64 * (j as i32 + 1) - (*a.percent).width as i32,
                        y + 10,
                        value,
                    );
                }
                if self.show_frags {
                    a.number(x + 256, y + 10, self.values[i][3], -1);
                }
                y += 33;
            }
        }
    }

    unsafe fn scores(&self) {
        let a = &self.art;
        unsafe {
            V_DrawPatch(269 - (*a.total).width as i32 / 2, 45, a.total);
            V_DrawPatch(10, 100, a.killers);
            V_DrawPatch(5, 50, a.victims);
            for i in 0..4 {
                if !active(i) {
                    continue;
                }
                let left = 42 - (*a.badges[i]).width as i32 / 2;
                let x = left + 40 * (i as i32 + 1);
                let y = 68 + 33 * i as i32;
                V_DrawPatch(x, 35, a.badges[i]);
                V_DrawPatch(left, y, a.badges[i]);
                if i == self.wb.local as usize {
                    V_DrawPatch(x, 35, a.dead);
                    V_DrawPatch(left, y, a.star);
                }
            }
            let w = (*a.digits[0]).width as i32;
            for i in 0..4 {
                if !active(i) {
                    continue;
                }
                let y = 78 + 33 * i as i32;
                for (j, &score) in self.matrix[i].iter().enumerate() {
                    if active(j) {
                        a.number(82 + 40 * j as i32 + w, y, score, 2);
                    }
                }
                a.number(269 + w, y, self.totals[i], 2);
            }
        }
    }

    unsafe fn draw(&mut self) {
        let art = &self.art;
        let wb = &self.wb;
        unsafe {
            V_DrawPatch(0, 0, art.background);
            for a in &self.animations[..self.count] {
                if a.frame >= 0 {
                    V_DrawPatch(a.x, a.y, a.images[a.frame as usize]);
                }
            }
            let maps = if self.commercial { 32 } else { 9 };
            if self.phase == Phase::Counting {
                if (0..maps).contains(&wb.last) && !art.titles[wb.last as usize].is_null() {
                    let title = art.titles[wb.last as usize];
                    center(2, title);
                    center(2 + 5 * (*title).height as i32 / 4, art.finished);
                }
                if self.dm {
                    return self.scores();
                }
                if self.coop {
                    return self.cooperative();
                }
                return self.solo();
            }
            if self.phase == Phase::Leaving {
                self.pointer = true
            }
            if !self.commercial && (0..3).contains(&wb.episode) {
                let ep = wb.episode as usize;
                let last = if wb.last == 8 { wb.next - 1 } else { wb.last };
                for i in 0..=last.min(8) {
                    art.marker(ep, i, false)
                }
                if wb.secret != 0 {
                    art.marker(ep, 8, false)
                }
                if self.pointer {
                    art.marker(ep, wb.next, true)
                }
            }
            if self.commercial && wb.next == 30 {
                return;
            }
            if (0..maps).contains(&wb.next) && !art.titles[wb.next as usize].is_null() {
                let title = art.titles[wb.next as usize];
                center(2, art.entering);
                center(2 + 5 * (*title).height as i32 / 4, title);
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn WI_Drawer() {
    unsafe {
        if let Some(s) = (&raw mut SCREEN).as_mut().and_then(Option::as_mut) {
            s.draw()
        }
    }
}
