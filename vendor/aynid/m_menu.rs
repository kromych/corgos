// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Event, Patch, Player};
use core::ffi::{CStr, c_char, c_void};
use core::ptr::null;

#[unsafe(no_mangle)]
static mut mouseSensitivity: i32 = 5;
#[unsafe(no_mangle)]
static mut showMessages: i32 = 1;
#[unsafe(no_mangle)]
static mut detailLevel: i32 = 0;
#[unsafe(no_mangle)]
static mut screenblocks: i32 = 10;
#[unsafe(no_mangle)]
static mut quickSaveSlot: i32 = -1;
#[unsafe(no_mangle)]
static mut inhelpscreens: i32 = 0;
#[unsafe(no_mangle)]
static mut menuactive: i32 = 0;
#[unsafe(no_mangle)]
static mut whichSkull: i16 = 0;
#[unsafe(no_mangle)]
static mut skullAnimCounter: i16 = 0;

unsafe extern "C" {
    static mut players: [Player; 4];
    static gamemode: i32;
    static gameversion: i32;
    static netgame: i32;
    static gamemission: i32;
    static consoleplayer: i32;
    static automapactive: i32;
    static chat_on: i32;
    static mut message_dontfuckwithme: i32;
    static hu_font: [*const Patch; 63];
    static vanilla_keyboard_mapping: i32;
    static mut usegamma: i32;
    static mut sfxVolume: i32;
    static mut musicVolume: i32;
    static demoplayback: i32;
    static testcontrols: i32;
    static gametic: i32;
    static devparm: i32;
    static usergame: i32;
    fn DoomCheckFile(f: *mut c_void) -> i32;
    fn DoomDesktop() -> i32;
    static doom1_endmsg: [*const c_char; 8];
    static doom2_endmsg: [*const c_char; 8];
    static DoomMenuText: [*const c_char; 22];
    static joybmenu: i32;
    static key_menu_activate: i32;
    static key_menu_up: i32;
    static key_menu_down: i32;
    static key_menu_left: i32;
    static key_menu_right: i32;
    static key_menu_back: i32;
    static key_menu_forward: i32;
    static key_menu_confirm: i32;
    static key_menu_abort: i32;
    static key_menu_help: i32;
    static key_menu_save: i32;
    static key_menu_load: i32;
    static key_menu_volume: i32;
    static key_menu_detail: i32;
    static key_menu_qsave: i32;
    static key_menu_endgame: i32;
    static key_menu_messages: i32;
    static key_menu_qload: i32;
    static key_menu_quit: i32;
    static key_menu_gamma: i32;
    static key_menu_incscreen: i32;
    static key_menu_decscreen: i32;
    static key_menu_screenshot: i32;
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> *const Patch;
    fn V_DrawPatch(x: i32, y: i32, p: *const Patch);
    fn I_SetPalette(p: *const Patch);
    fn DoomFormatText(dst: *mut c_char, n: usize, fmt: *const c_char, s: *const c_char);
    fn M_StringCopy(dst: *mut c_char, src: *const c_char, n: usize) -> i32;
    fn P_SaveGameFile(i: i32) -> *const c_char;
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void;
    fn fread(dst: *mut c_void, width: usize, count: usize, f: *mut c_void) -> usize;
    fn fclose(f: *mut c_void) -> i32;
    fn G_LoadGame(path: *const c_char);
    fn G_SaveGame(i: i32, desc: *const c_char);
    fn G_ScreenShot();
    fn G_DeferedInitNew(skill: i32, episode: i32, map: i32);
    fn D_StartTitle();
    fn R_SetViewSize(blocks: i32, detail: i32);
    fn S_SetSfxVolume(volume: i32);
    fn S_SetMusicVolume(volume: i32);
    fn S_StartSound(origin: *const c_void, id: i32);
    fn I_WaitVBL(tics: i32);
    fn I_GetTime() -> i32;
    fn I_Quit();
    fn I_Error(fmt: *const c_char, ...) -> !;
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Main,
    Episode,
    Skill,
    Options,
    Sound,
    Load,
    Save,
    Help,
    More,
}
use Page::*;

struct Menu {
    page: Page,
    item: usize,
    episode: i32,
    last: [usize; 9],
    help: (i32, i32),
    names: [[u8; 24]; 6],
    present: [bool; 6],
    editing: Option<usize>,
    choosing_quickload: bool,
    old: [u8; 24],
    question: Option<usize>,
    prompt: [u8; 160],
    joy_wait: i32,
    mouse_wait: i32,
    dx: i32,
    dy: i32,
}

static mut MENU: Menu = Menu {
    page: Main,
    item: 0,
    episode: 0,
    last: [0, 0, 2, 0, 0, 0, 0, 0, 0],
    help: (280, 185),
    names: [[0; 24]; 6],
    present: [false; 6],
    editing: None,
    choosing_quickload: false,
    old: [0; 24],
    question: None,
    prompt: [0; 160],
    joy_wait: 0,
    mouse_wait: 0,
    dx: 0,
    dy: 0,
};

fn name(s: &[u8; 24]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(23)]
}

impl Page {
    fn keys(self) -> &'static [u8] {
        unsafe {
            match self {
                Main if gamemode == 2 => b"nolsq",
                Main => b"nolsrq",
                Episode if gameversion < 6 => b"kti",
                Episode => b"ktit",
                Skill => b"ihhun",
                Options => b"emgs\0m\0s",
                Sound => b"s\0m\0",
                Load | Save => b"123456",
                Help | More => b"\0",
            }
        }
    }
    fn parent(self) -> Option<Page> {
        match self {
            Main => None,
            Skill if unsafe { gamemode } != 2 => Some(Episode),
            Sound => Some(Options),
            More => Some(Help),
            _ => Some(Main),
        }
    }
}

impl Menu {
    fn select(&mut self, p: Page) {
        self.choosing_quickload = false;
        self.page = p;
        self.item = self.last[p as usize];
    }

    fn panel(&mut self) {
        unsafe {
            if menuactive == 0 {
                menuactive = 1;
                self.select(Main);
            }
        }
    }

    fn status(&self) -> i32 {
        match (self.page, self.item) {
            (Load, i) if !self.present[i] => 0,
            (Options, 4 | 6) | (Sound, 1 | 3) => -1,
            (Options, 3 | 5) | (Sound, 0 | 2) => 2,
            _ => 1,
        }
    }

    unsafe fn ask(&mut self, n: usize) {
        self.question = Some(n);
        unsafe {
            menuactive = 1;
            let fmt = DoomMenuText[n];
            if n == 3 || n == 6 {
                DoomFormatText(
                    self.prompt.as_mut_ptr().cast(),
                    80,
                    fmt,
                    self.names[quickSaveSlot as usize].as_ptr().cast(),
                );
            } else if n == 14 {
                let i = gametic as usize % 8;
                let line = if matches!(gamemission, 0 | 4) {
                    doom1_endmsg[i]
                } else {
                    doom2_endmsg[i]
                };
                DoomFormatText(self.prompt.as_mut_ptr().cast(), 160, fmt, line);
            }
        }
    }

    unsafe fn slots(&mut self) {
        for (i, slot) in self.names.iter_mut().enumerate() {
            unsafe {
                let f = fopen(P_SaveGameFile(i as i32), c"rb".as_ptr());
                self.present[i] = !f.is_null()
                    && DoomCheckFile(f) != 0
                    && fread(slot.as_mut_ptr().cast(), 1, slot.len(), f) == slot.len();
                if !f.is_null() {
                    fclose(f);
                }
                slot[23] = 0;
                if !self.present[i] {
                    M_StringCopy(slot.as_mut_ptr().cast(), DoomMenuText[0], slot.len());
                }
            }
        }
    }

    unsafe fn save_slot(&self, i: usize) {
        unsafe {
            G_SaveGame(i as i32, self.names[i].as_ptr().cast());
            menuactive = 0;
            if quickSaveSlot == -2 {
                quickSaveSlot = i as i32
            }
        }
    }

    unsafe fn load_slot(&self, i: i32) {
        unsafe {
            G_LoadGame(P_SaveGameFile(i));
            menuactive = 0;
        }
    }

    unsafe fn quick_save(&mut self) {
        unsafe {
            if usergame == 0 || !crate::g_game::can_save() {
                return S_StartSound(null(), 34);
            }
            if quickSaveSlot >= 0 {
                return self.ask(3);
            }
            self.panel();
            self.slots();
            self.select(Save);
            quickSaveSlot = -2;
        }
    }

    unsafe fn answer(&mut self, n: usize, key: i32) -> bool {
        unsafe {
            if matches!(n, 3 | 6 | 8 | 13 | 14)
                && !matches!(key, 32 | 27)
                && key != key_menu_confirm
                && key != key_menu_abort
            {
                return false;
            }
            self.question = None;
            if key == key_menu_confirm {
                match n {
                    3 => {
                        self.save_slot(quickSaveSlot as usize);
                        S_StartSound(null(), 24)
                    }
                    6 => {
                        self.load_slot(quickSaveSlot);
                        S_StartSound(null(), 24)
                    }
                    8 => G_DeferedInitNew(4, self.episode + 1, 1),
                    13 => {
                        self.last[self.page as usize] = self.item;
                        menuactive = 0;
                        D_StartTitle()
                    }
                    14 => {
                        if netgame == 0 {
                            let sounds = if gamemode == 2 {
                                [80, 93, 95, 31, 56, 72, 78, 52]
                            } else {
                                [57, 26, 27, 31, 35, 36, 38, 52]
                            };
                            S_StartSound(null(), sounds[(gametic as usize >> 2) & 7]);
                            I_WaitVBL(105);
                        }
                        I_Quit()
                    }
                    _ => {}
                }
            }
            menuactive = 0;
            S_StartSound(null(), 24);
        }
        true
    }

    unsafe fn edit(&mut self, i: usize, key: i32, ch: i32) {
        let len = name(&self.names[i]).len();
        match key {
            127 => {
                if len > 0 {
                    self.names[i][len - 1] = 0
                }
            }
            27 => {
                self.editing = None;
                self.names[i] = self.old;
            }
            13 => {
                self.editing = None;
                if len > 0 {
                    unsafe { self.save_slot(i) }
                }
            }
            _ => {
                let code = if unsafe { vanilla_keyboard_mapping } != 0 {
                    key
                } else {
                    ch
                };
                let Ok(ch) = u8::try_from(code) else { return };
                let c = ch.to_ascii_uppercase();
                if (32..=95).contains(&c) && len < 23 && width(name(&self.names[i])) < 176 {
                    self.names[i][len] = c;
                    self.names[i][len + 1] = 0;
                }
            }
        }
    }

    unsafe fn open(&mut self, p: Page) {
        unsafe {
            if p == Load && netgame != 0 {
                return self.ask(1);
            }
            if p == Save && (usergame == 0 || !crate::g_game::can_save()) {
                return self.ask(2);
            }
            self.select(p);
            self.slots();
        }
    }

    unsafe fn end_game(&mut self) {
        unsafe {
            if usergame == 0 {
                return S_StartSound(null(), 34);
            }
            self.ask(if netgame != 0 { 12 } else { 13 });
        }
    }

    unsafe fn adjust(&self, delta: i32) {
        unsafe {
            match (self.page, self.item) {
                (Sound, 0) => {
                    sfxVolume = slide(sfxVolume, delta, 0, 15);
                    S_SetSfxVolume(sfxVolume * 8);
                }
                (Sound, 2) => {
                    musicVolume = slide(musicVolume, delta, 0, 15);
                    S_SetMusicVolume(musicVolume * 8);
                }
                (Options, 3) => size_view(delta),
                _ => mouseSensitivity = slide(mouseSensitivity, delta, 0, 9),
            }
        }
    }

    unsafe fn choose(&mut self) {
        let i = self.item;
        unsafe {
            match self.page {
                Main => match i {
                    0 if netgame != 0 && demoplayback == 0 => self.ask(7),
                    0 if gamemode == 2 || gameversion == 9 => self.select(Skill),
                    0 => self.select(Episode),
                    1 => self.select(Options),
                    2 => self.open(Load),
                    3 => self.open(Save),
                    4 if gamemode != 2 => self.select(Help),
                    _ => self.ask(14),
                },
                Episode => {
                    if gamemode == 0 && i != 0 {
                        self.ask(9);
                        return self.select(Help);
                    }
                    self.episode = if gamemode == 1 && i > 2 { 0 } else { i as i32 };
                    self.select(Skill);
                }
                Skill if i == 4 => self.ask(8),
                Skill => {
                    G_DeferedInitNew(i as i32, self.episode + 1, 1);
                    menuactive = 0;
                }
                Options => match i {
                    0 => self.end_game(),
                    1 => messages(),
                    2 => detail(),
                    7 => self.select(Sound),
                    _ => {}
                },
                Load => self.load_slot(i as i32),
                Save => {
                    self.editing = Some(i);
                    self.old = self.names[i];
                    if name(&self.old) == CStr::from_ptr(DoomMenuText[0]).to_bytes() {
                        self.names[i][0] = 0
                    }
                }
                Help if gameversion <= 4 && gamemode != 2 => self.select(More),
                Help | More => self.select(Main),
                Sound => {}
            }
        }
    }

    unsafe fn shortcut(&mut self, key: i32) -> bool {
        unsafe {
            if key == key_menu_decscreen || key == key_menu_incscreen {
                if automapactive != 0 || chat_on != 0 {
                    return false;
                }
                size_view(if key == key_menu_decscreen { -1 } else { 1 });
                S_StartSound(null(), 22);
                return true;
            }
            if key == key_menu_help {
                self.panel();
                self.select(if gamemode == 3 { More } else { Help });
                self.item = 0;
            } else if key == key_menu_save || key == key_menu_load {
                self.panel();
                S_StartSound(null(), 23);
                self.open(if key == key_menu_save { Save } else { Load });
                return true;
            } else if key == key_menu_volume {
                self.panel();
                self.select(Sound);
                self.item = 0;
            } else if key == key_menu_detail {
                detail();
            } else if key == key_menu_messages {
                messages();
            } else if key == key_menu_gamma {
                usegamma = (usegamma + 1) % 5;
                players[consoleplayer as usize].message = DoomMenuText[17 + usegamma as usize];
                I_SetPalette(W_CacheLumpName(c"PLAYPAL".as_ptr(), 8));
                return true;
            } else if key == key_menu_activate {
                self.panel();
            } else {
                if key != key_menu_qsave
                    && key != key_menu_qload
                    && key != key_menu_endgame
                    && key != key_menu_quit
                {
                    return false;
                }
                S_StartSound(null(), 23);
                if key == key_menu_qsave {
                    self.quick_save()
                } else if key == key_menu_qload {
                    if netgame != 0 {
                        self.ask(4)
                    } else if quickSaveSlot >= 0 {
                        self.ask(6)
                    } else if DoomDesktop() == 0 {
                        self.ask(5)
                    } else {
                        self.panel();
                        self.open(Load);
                        self.choosing_quickload = true;
                    }
                } else if key == key_menu_endgame {
                    self.end_game()
                } else {
                    self.ask(14)
                }
                return true;
            }
            S_StartSound(null(), 23);
        }
        true
    }

    unsafe fn translate(&mut self, e: &Event) -> i32 {
        if e.kind == 0 {
            return e.code;
        }
        let mut key = -1;
        unsafe {
            let now = I_GetTime();
            if e.kind == 3 && self.joy_wait < now {
                if e.x != 0 {
                    key = if e.x < 0 { key_menu_up } else { key_menu_down };
                    self.joy_wait = now + 5;
                }
                if e.key != 0 {
                    key = if e.key < 0 {
                        key_menu_left
                    } else {
                        key_menu_right
                    };
                    self.joy_wait = now + 2;
                }
                if e.code & 3 != 0 {
                    key = if e.code & 2 != 0 {
                        key_menu_back
                    } else {
                        key_menu_forward
                    };
                    self.joy_wait = now + 5;
                }
                if (0..32).contains(&joybmenu) && e.code & (1 << joybmenu) != 0 {
                    key = key_menu_activate;
                    self.joy_wait = now + 5;
                }
            } else if e.kind == 2 && self.mouse_wait < now {
                self.dx += e.key;
                self.dy += e.x;
                if self.dy.unsigned_abs() > 30 {
                    key = if self.dy < 0 {
                        key_menu_down
                    } else {
                        key_menu_up
                    };
                    self.dy = 0;
                    self.mouse_wait = now + 5;
                }
                if self.dx.unsigned_abs() > 30 {
                    key = if self.dx < 0 {
                        key_menu_left
                    } else {
                        key_menu_right
                    };
                    self.dx = 0;
                    self.mouse_wait = now + 5;
                }
                if e.code & 3 != 0 {
                    key = if e.code & 2 != 0 {
                        key_menu_back
                    } else {
                        key_menu_forward
                    };
                    self.mouse_wait = now + 15;
                }
            }
        }
        key
    }

    unsafe fn respond(&mut self, e: &Event) -> bool {
        unsafe {
            if testcontrols != 0 {
                if e.kind == 4
                    || e.kind == 0 && (e.code == key_menu_activate || e.code == key_menu_quit)
                {
                    I_Quit();
                    return true;
                }
                return false;
            }
            if e.kind == 4 {
                if menuactive != 0 && self.question == Some(14) {
                    return self.answer(14, key_menu_confirm);
                }
                S_StartSound(null(), 23);
                self.ask(14);
                return true;
            }
            let key = self.translate(e);
            let ch = if e.kind == 0 { e.key } else { 0 };
            if key == -1 {
                return false;
            }
            if let Some(i) = self.editing {
                self.edit(i, key, ch);
                return true;
            }
            if let Some(n) = self.question {
                return self.answer(n, key);
            }
            if devparm != 0 && key == key_menu_help || key != 0 && key == key_menu_screenshot {
                G_ScreenShot();
                return true;
            }
            if menuactive == 0 {
                return self.shortcut(key);
            }
            let keys = self.page.keys();
            if key == key_menu_down || key == key_menu_up {
                let step = if key == key_menu_down {
                    1
                } else {
                    keys.len() - 1
                };
                loop {
                    self.item = (self.item + step) % keys.len();
                    S_StartSound(null(), 19);
                    if self.status() != -1 {
                        break;
                    }
                }
            } else if key == key_menu_left || key == key_menu_right {
                if self.status() == 2 {
                    S_StartSound(null(), 22);
                    self.adjust(if key == key_menu_left { -1 } else { 1 });
                }
            } else if key == key_menu_forward {
                let kind = self.status();
                if kind > 0 {
                    self.last[self.page as usize] = self.item;
                    if kind == 2 {
                        self.adjust(1)
                    } else {
                        self.choose()
                    }
                    S_StartSound(null(), if kind == 2 { 22 } else { 1 });
                }
            } else if key == key_menu_activate {
                self.last[self.page as usize] = self.item;
                menuactive = 0;
                S_StartSound(null(), 24);
            } else if key == key_menu_back {
                self.last[self.page as usize] = self.item;
                if let Some(p) = self.page.parent() {
                    self.select(p);
                    S_StartSound(null(), 23);
                }
            } else {
                if ch == 0 && !matches!(key, 255 | 186 | 197 | 198) {
                    return false;
                }
                for offset in 1..=keys.len() {
                    let i = (self.item + offset) % keys.len();
                    if keys[i] as i32 == ch {
                        self.item = i;
                        S_StartSound(null(), 19);
                        return true;
                    }
                }
                return false;
            }
        }
        true
    }
}

fn slide(value: i32, delta: i32, min: i32, max: i32) -> i32 {
    if delta < 0 && value > min || delta > 0 && value < max {
        value + delta
    } else {
        value
    }
}

unsafe fn size_view(delta: i32) {
    unsafe {
        screenblocks = slide(screenblocks, delta, 3, 11);
        R_SetViewSize(screenblocks, detailLevel);
    }
}

unsafe fn messages() {
    unsafe {
        showMessages = 1 - showMessages;
        players[consoleplayer as usize].message = DoomMenuText[10 + showMessages as usize];
        message_dontfuckwithme = 1;
    }
}

unsafe fn detail() {
    unsafe {
        detailLevel = 1 - detailLevel;
        R_SetViewSize(screenblocks, detailLevel);
        players[consoleplayer as usize].message = DoomMenuText[15 + detailLevel as usize];
    }
}

fn glyph(c: u8) -> Option<*const Patch> {
    let c = c.to_ascii_uppercase();
    if (33..=95).contains(&c) {
        Some(unsafe { hu_font[(c - 33) as usize] })
    } else {
        None
    }
}

fn width(s: &[u8]) -> i32 {
    s.iter()
        .map(|&c| glyph(c).map_or(4, |p| unsafe { (*p).width as i32 }))
        .sum()
}

unsafe fn write(left: i32, mut y: i32, s: &[u8]) {
    let mut x = left;
    for &c in s {
        if c == b'\n' {
            x = left;
            y += 12;
        } else if let Some(p) = glyph(c) {
            unsafe {
                let w = (*p).width as i32;
                if x + w > 320 {
                    break;
                }
                V_DrawPatch(x, y, p);
                x += w;
            }
        } else {
            x += 4
        }
    }
}

unsafe fn dialog(mut text: &[u8]) {
    let lines = 1 + text.iter().filter(|&&b| b == b'\n').count() as i32;
    let h = unsafe { (*hu_font[0]).height as i32 };
    let mut y = 100 - lines * h / 2;
    while !text.is_empty() {
        let end = text.iter().position(|&c| c == b'\n');
        let n = end.unwrap_or(text.len()).min(79);
        let line = &text[..n];
        unsafe { write(160 - width(line) / 2, y, line) }
        y += h;
        text = &text[end.map_or(n, |i| i + 1)..];
    }
}

unsafe fn pic(x: i32, y: i32, s: &CStr) {
    unsafe { V_DrawPatch(x, y, W_CacheLumpName(s.as_ptr(), 8)) }
}

unsafe fn slider(x: i32, y: i32, n: i32, value: i32) {
    unsafe {
        pic(x, y, c"M_THERML");
        for i in 1..=n {
            pic(x + i * 8, y, c"M_THERMM")
        }
        pic(x + (n + 1) * 8, y, c"M_THERMR");
        pic(x + (value + 1) * 8, y, c"M_THERMO");
    }
}

impl Menu {
    unsafe fn draw_slots(&self) {
        unsafe {
            pic(
                72,
                28,
                if self.page == Load {
                    c"M_LOADG"
                } else {
                    c"M_SAVEG"
                },
            );
            for (i, s) in self.names.iter().enumerate() {
                let y = 54 + 16 * i as i32;
                pic(72, y + 7, c"M_LSLEFT");
                for j in 0..24 {
                    pic(80 + 8 * j, y + 7, c"M_LSCNTR")
                }
                pic(272, y + 7, c"M_LSRGHT");
                write(80, y, name(s));
            }
            if let Some(i) = self.editing {
                write(80 + width(name(&self.names[i])), 54 + 16 * i as i32, b"_");
            }
        }
    }

    unsafe fn draw_help(&mut self) -> (i32, i32) {
        unsafe {
            inhelpscreens = 1;
            if self.page == More {
                pic(0, 0, c"HELP1");
                return (330, 175);
            }
            let (s, x, y) = match gameversion {
                1..=5 if gamemode == 2 => (c"HELP", 330, 165),
                1..=5 => (c"HELP2", 280, 185),
                6 | 9 => (c"HELP1", 330, 175),
                7 | 8 => (c"HELP", 330, 175),
                _ => I_Error(c"Unhandled game version".as_ptr()),
            };
            pic(0, 0, s);
            self.help = (x, y);
            self.help
        }
    }

    unsafe fn draw(&mut self) {
        unsafe {
            inhelpscreens = 0;
            if let Some(n) = self.question {
                let s = if matches!(n, 3 | 6 | 14) {
                    self.prompt.as_ptr().cast()
                } else {
                    DoomMenuText[n]
                };
                return dialog(CStr::from_ptr(s).to_bytes());
            }
            if menuactive == 0 {
                return;
            }
            let (x, y) = match self.page {
                Main => {
                    let y = if gamemode == 2 { 72 } else { 64 };
                    pic(94, 2, c"M_DOOM");
                    pic(97, y, c"M_NGAME");
                    pic(97, y + 16, c"M_OPTION");
                    pic(97, y + 32, c"M_LOADG");
                    pic(97, y + 48, c"M_SAVEG");
                    if gamemode != 2 {
                        pic(97, y + 64, c"M_RDTHIS")
                    }
                    pic(97, y + 16 * (Main.keys().len() as i32 - 1), c"M_QUITG");
                    (97, y)
                }
                Episode => {
                    pic(54, 38, c"M_EPISOD");
                    pic(48, 63, c"M_EPI1");
                    pic(48, 79, c"M_EPI2");
                    pic(48, 95, c"M_EPI3");
                    if Episode.keys().len() == 4 {
                        pic(48, 111, c"M_EPI4")
                    }
                    (48, 63)
                }
                Skill => {
                    pic(96, 14, c"M_NEWG");
                    pic(54, 38, c"M_SKILL");
                    for (i, s) in [c"M_JKILL", c"M_ROUGH", c"M_HURT", c"M_ULTRA", c"M_NMARE"]
                        .iter()
                        .enumerate()
                    {
                        pic(48, 63 + 16 * i as i32, s);
                    }
                    (48, 63)
                }
                Options => {
                    pic(108, 15, c"M_OPTTTL");
                    pic(
                        235,
                        69,
                        if detailLevel == 0 {
                            c"M_GDHIGH"
                        } else {
                            c"M_GDLOW"
                        },
                    );
                    pic(
                        180,
                        53,
                        if showMessages == 0 {
                            c"M_MSGOFF"
                        } else {
                            c"M_MSGON"
                        },
                    );
                    slider(60, 133, 10, mouseSensitivity);
                    slider(60, 101, 9, screenblocks - 3);
                    pic(60, 37, c"M_ENDGAM");
                    pic(60, 53, c"M_MESSG");
                    pic(60, 69, c"M_DETAIL");
                    pic(60, 85, c"M_SCRNSZ");
                    pic(60, 117, c"M_MSENS");
                    pic(60, 149, c"M_SVOL");
                    (60, 37)
                }
                Sound => {
                    pic(60, 38, c"M_SVOL");
                    slider(80, 80, 16, sfxVolume);
                    slider(80, 112, 16, musicVolume);
                    pic(80, 64, c"M_SFXVOL");
                    pic(80, 96, c"M_MUSVOL");
                    (80, 64)
                }
                Load | Save => {
                    self.draw_slots();
                    (80, 54)
                }
                Help | More => self.draw_help(),
            };
            pic(
                x - 32,
                y - 5 + 16 * self.item as i32,
                if whichSkull == 0 {
                    c"M_SKULL1"
                } else {
                    c"M_SKULL2"
                },
            );
        }
    }
}

pub(crate) unsafe fn load_result(success: bool) {
    unsafe {
        if MENU.choosing_quickload && success {
            quickSaveSlot = MENU.last[Load as usize] as i32;
        }
        MENU.choosing_quickload = false;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_Init() {
    unsafe {
        let menu = &raw mut MENU;
        (*menu).select(Main);
        (*menu).question = None;
        menuactive = 0;
        whichSkull = 0;
        skullAnimCounter = 10;
        quickSaveSlot = -1;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_Ticker() {
    unsafe {
        skullAnimCounter -= 1;
        if skullAnimCounter <= 0 {
            whichSkull ^= 1;
            skullAnimCounter = 8
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StartControlPanel() {
    let menu = &raw mut MENU;
    unsafe { (*menu).panel() }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_ClearMenus() {
    unsafe { menuactive = 0 }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_Responder(e: *const Event) -> i32 {
    let menu = &raw mut MENU;
    unsafe { i32::from((*menu).respond(&*e)) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_Drawer() {
    let menu = &raw mut MENU;
    unsafe { (*menu).draw() }
}
