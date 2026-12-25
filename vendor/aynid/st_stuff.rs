// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Cheat, Event, Icon, Images, Indicator, Number, Patch, Percent, Player};
use core::ffi::{CStr, c_char, c_void};
use core::ptr::{null, null_mut};

#[repr(C)]
struct Weapon {
    ammo: i32,
    states: [i32; 5],
}

unsafe extern "C" {
    static mut players: [Player; 4];
    static weaponinfo: [Weapon; 9];
    static gameskill: i32;
    static gamemode: i32;
    static gameversion: i32;
    static gamemission: i32;
    static netgame: i32;
    static deathmatch: i32;
    static consoleplayer: i32;
    static automapactive: i32;
    static DoomStatusText: [*const c_char; 12];
    fn STlib_init();
    fn STlib_initNum(
        n: *mut Number,
        x: i32,
        y: i32,
        digits: Images,
        value: *const i32,
        on: *const i32,
        width: i32,
    );
    fn STlib_initPercent(
        p: *mut Percent,
        x: i32,
        y: i32,
        digits: Images,
        value: *const i32,
        on: *const i32,
        sign: *const Patch,
    );
    fn STlib_initMultIcon(
        i: *mut Icon,
        x: i32,
        y: i32,
        images: Images,
        value: *const i32,
        on: *const i32,
    );
    fn STlib_initBinIcon(
        b: *mut Indicator,
        x: i32,
        y: i32,
        image: *const Patch,
        value: *const i32,
        on: *const i32,
    );
    fn STlib_updateNum(n: *mut Number, refresh: i32);
    fn STlib_updatePercent(p: *mut Percent, refresh: i32);
    fn STlib_updateMultIcon(i: *mut Icon, refresh: i32);
    fn STlib_updateBinIcon(b: *mut Indicator, refresh: i32);
    fn W_GetNumForName(name: *const c_char) -> i32;
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> *const Patch;
    fn W_CacheLumpNum(n: i32, tag: i32) -> *const u8;
    fn W_ReleaseLumpName(name: *const c_char);
    fn I_SetPalette(p: *const u8);
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut u8;
    fn V_UseBuffer(p: *mut u8);
    fn V_RestoreBuffer();
    fn V_DrawPatch(x: i32, y: i32, p: *const Patch);
    fn V_CopyRect(x: i32, y: i32, buffer: *const u8, w: i32, h: i32, dx: i32, dy: i32);
    fn M_snprintf(p: *mut c_char, n: usize, fmt: *const c_char, ...) -> i32;
    fn R_PointToAngle2(x: i32, y: i32, u: i32, v: i32) -> u32;
    fn M_Random() -> i32;
    fn cht_CheckCheat(c: *mut Cheat, key: u8) -> i32;
    fn cht_GetParam(c: *mut Cheat, buf: *mut u8);
    fn S_ChangeMusic(track: i32, repeat: i32);
    fn P_GivePower(p: *mut Player, i: i32) -> i32;
    fn G_DeferedInitNew(skill: i32, episode: i32, map: i32);
}

#[unsafe(export_name = "st_backing_screen")]
static mut BACKING: *mut u8 = null_mut();
#[unsafe(export_name = "cheat_mus")]
static mut MUSIC: Cheat = Cheat::new(b"idmus", 2);
#[unsafe(export_name = "cheat_god")]
static mut GOD: Cheat = Cheat::new(b"iddqd", 0);
#[unsafe(export_name = "cheat_ammo")]
static mut ARSENAL: Cheat = Cheat::new(b"idkfa", 0);
#[unsafe(export_name = "cheat_ammonokey")]
static mut NO_KEYS: Cheat = Cheat::new(b"idfa", 0);
#[unsafe(export_name = "cheat_noclip")]
static mut CLIP: Cheat = Cheat::new(b"idspispopd", 0);
#[unsafe(export_name = "cheat_commercial_noclip")]
static mut CLIP2: Cheat = Cheat::new(b"idclip", 0);
#[unsafe(export_name = "cheat_powerup")]
static mut POWERS: [Cheat; 7] = [
    Cheat::new(b"idbeholdv", 0),
    Cheat::new(b"idbeholds", 0),
    Cheat::new(b"idbeholdi", 0),
    Cheat::new(b"idbeholdr", 0),
    Cheat::new(b"idbeholda", 0),
    Cheat::new(b"idbeholdl", 0),
    Cheat::new(b"idbehold", 0),
];
#[unsafe(export_name = "cheat_choppers")]
static mut SAW: Cheat = Cheat::new(b"idchoppers", 0);
#[unsafe(export_name = "cheat_clev")]
static mut WARP: Cheat = Cheat::new(b"idclev", 2);
#[unsafe(export_name = "cheat_mypos")]
static mut POS: Cheat = Cheat::new(b"idmypos", 0);

struct Art {
    bar: *const Patch,
    tall: [*const Patch; 10],
    small: [*const Patch; 10],
    sign: *const Patch,
    keys: [*const Patch; 6],
    faces: [*const Patch; 42],
    backdrop: *const Patch,
    panel: *const Patch,
    arms: [[*const Patch; 2]; 6],
}
struct Widgets {
    ready: Number,
    frags: Number,
    health: Percent,
    armor: Percent,
    background: Indicator,
    weapons: [Icon; 6],
    face: Icon,
    boxes: [Icon; 3],
    ammo: [Number; 4],
    limits: [Number; 4],
}
// Only integers, raw pointers and uninitialized widget data. The engine
// loads the patches and binds player fields before drawing the first frame.
static mut ART: Art = unsafe { core::mem::zeroed() };
static mut W: Widgets = unsafe { core::mem::zeroed() };
static mut LOCAL: *mut Player = null_mut();
static mut FIRST: bool = false;
static mut STOPPED: bool = true;
static mut PLAYPAL: i32 = 0;
static mut PALETTE: i32 = 0;
static mut VISIBLE: i32 = 0;
static mut SOLO: i32 = 0;
static mut WEAPONS_ON: i32 = 0;
static mut FRAGS_ON: i32 = 0;
static mut SCORE: i32 = 0;
static mut OLD_HEALTH: i32 = -1;
static mut OWNED: [i32; 9] = [0; 9];
static mut DURATION: i32 = 0;
static mut EXPRESSION: i32 = 0;
static mut SLOTS: [i32; 3] = [-1; 3];
static mut ROLL: i32 = 0;
static mut PRIORITY: i32 = 0;
static mut ATTACK: i32 = -1;
static EMPTY: i32 = 1994;
static mut POSITION: [c_char; 52] = [0; 52];

#[unsafe(no_mangle)]
unsafe extern "C" fn ST_refreshBackground() {
    unsafe {
        if VISIBLE == 0 {
            return;
        }
        V_UseBuffer(BACKING);
        V_DrawPatch(0, 0, ART.bar);
        if netgame != 0 {
            V_DrawPatch(143, 0, ART.backdrop)
        }
        V_RestoreBuffer();
        V_CopyRect(0, 0, BACKING, 320, 32, 0, 168);
    }
}

unsafe fn give(p: &mut Player, all: bool) {
    unsafe {
        p.armor = 200;
        p.protection = 2;
        p.owned.fill(1);
        p.ammo = p.limits;
        if all {
            p.keys.fill(1)
        }
        p.message = DoomStatusText[if all { 3 } else { 2 }];
    }
}

unsafe fn digits(code: *mut Cheat) -> (i32, i32) {
    unsafe {
        let mut buf = [0; 3];
        cht_GetParam(code, buf.as_mut_ptr());
        (i32::from(buf[0]) - 48, i32::from(buf[1]) - 48)
    }
}

unsafe fn track() {
    unsafe {
        let (a, b) = digits(&raw mut MUSIC);
        let (n, base, limit) = if gamemode == 2 || gameversion < 6 {
            (10 * a + b, 32, 35)
        } else {
            ((a - 1) * 9 + b - 1, 1, 31)
        };
        if n > limit {
            (*LOCAL).message = DoomStatusText[5]
        } else {
            (*LOCAL).message = DoomStatusText[4];
            S_ChangeMusic(n + base, 1)
        }
    }
}

unsafe fn change_level() {
    unsafe {
        let (mut ep, mut map) = digits(&raw mut WARP);
        if gamemode == 2 {
            map += 10 * ep;
            ep = 1
        }
        if gameversion == 9 {
            ep = 1
        }
        let (episodes, maps) = match gamemode {
            0 => (1, 9),
            1 => (3, 9),
            2 => (1, 40),
            3 => (4, 9),
            _ => (i32::MAX, i32::MAX),
        };
        if !(1..=episodes).contains(&ep) || !(1..=maps).contains(&map) {
            return;
        }
        (*LOCAL).message = DoomStatusText[11];
        G_DeferedInitNew(gameskill, ep, map);
    }
}

#[cfg(feature = "desktop")]
pub(crate) unsafe fn god_mode() -> bool {
    unsafe { players[consoleplayer as usize].cheats & 2 != 0 }
}

unsafe fn cheats(ch: u8) {
    unsafe {
        let p = LOCAL;
        let clip = if matches!(gamemission, 0 | 4) {
            &raw mut CLIP
        } else {
            &raw mut CLIP2
        };
        let matched = |code| cht_CheckCheat(code, ch) != 0;
        if matched(&raw mut GOD) {
            (*p).cheats ^= 2;
            if (*p).cheats & 2 != 0 {
                if let Some(m) = (*p).body.as_mut() {
                    m.health = 100
                }
                (*p).health = 100;
                (*p).message = DoomStatusText[0];
            } else {
                (*p).message = DoomStatusText[1]
            }
        } else if matched(&raw mut NO_KEYS) {
            give(&mut *p, false)
        } else if matched(&raw mut ARSENAL) {
            give(&mut *p, true)
        } else if matched(&raw mut MUSIC) {
            track()
        } else if matched(clip) {
            (*p).cheats ^= 1;
            (*p).message = DoomStatusText[if (*p).cheats & 1 != 0 { 6 } else { 7 }];
        }
        for (i, cheat) in POWERS[..6].iter_mut().enumerate() {
            if !matched(cheat) {
                continue;
            }
            if (*p).powers[i] == 0 {
                P_GivePower(p, i as i32);
            } else {
                (*p).powers[i] = i32::from(i != 1)
            }
            (*p).message = DoomStatusText[8];
        }
        if matched(&raw mut POWERS[6]) {
            (*p).message = DoomStatusText[9]
        } else if matched(&raw mut SAW) {
            (*p).owned[7] = 1;
            (*p).powers[0] = 1;
            (*p).message = DoomStatusText[10];
        } else if matched(&raw mut POS) {
            let m = players[consoleplayer as usize].body;
            let buf = (&raw mut POSITION).cast::<c_char>();
            M_snprintf(
                buf,
                52,
                c"ang=0x%x;x,y=(0x%x,0x%x)".as_ptr(),
                (*m).angle,
                (*m).x as u32,
                (*m).y as u32,
            );
            (*p).message = buf;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_Responder(e: &Event) -> i32 {
    unsafe {
        if e.kind == 1 && e.code == 0x616d6500 {
            FIRST = true
        }
        if e.kind == 0 && netgame == 0 {
            let ch = e.key as u8;
            if gameskill != 4 {
                cheats(ch)
            }
            if cht_CheckCheat(&raw mut WARP, ch) != 0 {
                change_level()
            }
        }
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ST_calcPainOffset() -> i32 {
    let hp = unsafe { (*LOCAL).health }.min(100);
    8 * ((100 - hp) * 5 / 101)
}
unsafe fn show(rank: i32, index: i32, time: i32) {
    unsafe {
        PRIORITY = rank;
        EXPRESSION = index;
        DURATION = time;
    }
}
unsafe fn direction(m: &Actor, t: &Actor) -> i32 {
    let angle = unsafe { R_PointToAngle2(m.x, m.y, t.x, t.y) };
    let diff = angle.abs_diff(m.angle);
    let right = if angle > m.angle {
        diff > 0x80000000
    } else {
        diff <= 0x80000000
    };
    if diff < 0x20000000 {
        7
    } else if right {
        3
    } else {
        4
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_updateFaceWidget() {
    unsafe {
        let p = &*LOCAL;
        if p.health == 0 {
            show(9, 41, 1)
        }
        if PRIORITY < 9 && p.bonus != 0 && OWNED != p.owned {
            OWNED = p.owned;
            show(8, ST_calcPainOffset() + 6, 70);
        }
        if PRIORITY < 8 && p.damage != 0 {
            // The original reaction tests a health increase.
            let ouch = p.health - OLD_HEALTH > 20;
            if !p.attacker.is_null() && p.attacker != p.body {
                let frame = if ouch {
                    5
                } else {
                    direction(&*p.body, &*p.attacker)
                };
                show(7, ST_calcPainOffset() + frame, 35)
            } else if PRIORITY < 7 {
                let (rank, frame) = if ouch { (7, 5) } else { (6, 7) };
                show(rank, ST_calcPainOffset() + frame, 35);
            }
        }
        if PRIORITY < 6 {
            ATTACK = match (p.attack, ATTACK) {
                (0, _) => -1,
                (_, -1) => 70,
                (_, 1) => {
                    show(5, ST_calcPainOffset() + 7, 1);
                    1
                }
                (_, n) => n - 1,
            };
        }
        if PRIORITY < 5 && (p.cheats & 2 != 0 || p.powers[0] != 0) {
            show(4, 40, 1)
        }
        if DURATION == 0 {
            show(0, ST_calcPainOffset() + ROLL % 3, 17)
        }
        DURATION -= 1;
    }
}

unsafe fn ammunition() -> *const i32 {
    unsafe {
        let kind = weaponinfo[(*LOCAL).ready as usize].ammo;
        if kind == 5 {
            &EMPTY
        } else {
            &raw const (*LOCAL).ammo[kind as usize]
        }
    }
}
unsafe fn visibility() {
    unsafe {
        WEAPONS_ON = if deathmatch == 0 { VISIBLE } else { 0 };
        FRAGS_ON = if deathmatch != 0 { VISIBLE } else { 0 };
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_updateWidgets() {
    unsafe {
        let p = &*LOCAL;
        W.ready.value = ammunition();
        W.ready.data = core::mem::MaybeUninit::new(p.ready);
        for i in 0..3 {
            SLOTS[i] = if p.keys[i + 3] != 0 {
                i as i32 + 3
            } else if p.keys[i] != 0 {
                i as i32
            } else {
                -1
            };
        }
        ST_updateFaceWidget();
        SOLO = i32::from(deathmatch == 0);
        visibility();
        SCORE = p
            .frags
            .iter()
            .enumerate()
            .map(|(i, &n)| if i == consoleplayer as usize { -n } else { n })
            .sum();
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_Ticker() {
    unsafe {
        ROLL = M_Random();
        ST_updateWidgets();
        OLD_HEALTH = (*LOCAL).health;
    }
}
fn tint(p: &Player, version: i32) -> i32 {
    let mut n = p.damage;
    if p.powers[1] != 0 {
        n = n.max(12 - (p.powers[1] >> 6))
    }
    if n != 0 {
        return if version == 9 {
            13
        } else {
            1 + ((n + 7) >> 3).min(7)
        };
    }
    if p.bonus != 0 {
        return 9 + ((p.bonus + 7) >> 3).min(3);
    }
    if p.powers[3] > 128 || p.powers[3] & 8 != 0 {
        13
    } else {
        0
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_doPaletteStuff() {
    unsafe {
        let n = tint(&*LOCAL, gameversion);
        if n != PALETTE {
            PALETTE = n;
            I_SetPalette(W_CacheLumpNum(PLAYPAL, 8).add(768 * n as usize))
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ST_drawWidgets(refresh: i32) {
    unsafe {
        visibility();
        STlib_updateNum(&raw mut W.ready, refresh);
        for i in 0..4 {
            STlib_updateNum(&raw mut W.ammo[i], refresh);
            STlib_updateNum(&raw mut W.limits[i], refresh);
        }
        STlib_updatePercent(&raw mut W.health, refresh);
        STlib_updatePercent(&raw mut W.armor, refresh);
        STlib_updateBinIcon(&raw mut W.background, refresh);
        for weapon in &mut W.weapons[..] {
            STlib_updateMultIcon(weapon, refresh)
        }
        STlib_updateMultIcon(&raw mut W.face, refresh);
        for icon in &mut W.boxes[..] {
            STlib_updateMultIcon(icon, refresh)
        }
        STlib_updateNum(&raw mut W.frags, refresh);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_doRefresh() {
    unsafe {
        FIRST = false;
        ST_refreshBackground();
        ST_drawWidgets(1)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_diffDraw() {
    unsafe { ST_drawWidgets(0) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_Drawer(full: i32, refresh: i32) {
    unsafe {
        VISIBLE = i32::from(full == 0 || automapactive != 0);
        ST_doPaletteStuff();
        if FIRST || refresh != 0 {
            ST_doRefresh()
        } else {
            ST_diffDraw()
        }
    }
}

unsafe fn graphics(keep: bool) {
    unsafe {
        let graphic = |name: *const c_char| {
            if keep {
                W_CacheLumpName(name, 1)
            } else {
                W_ReleaseLumpName(name);
                null()
            }
        };
        let numbered = |pattern: &CStr, i: usize| {
            let mut name = [0; 9];
            M_snprintf(name.as_mut_ptr(), 9, pattern.as_ptr(), i as i32);
            graphic(name.as_ptr())
        };
        for i in 0..10 {
            ART.tall[i] = numbered(c"STTNUM%d", i);
            ART.small[i] = numbered(c"STYSNUM%d", i);
        }
        ART.sign = graphic(c"STTPRCNT".as_ptr());
        for (i, key) in ART.keys[..].iter_mut().enumerate() {
            *key = numbered(c"STKEYS%d", i)
        }
        ART.panel = graphic(c"STARMS".as_ptr());
        for i in 0..6 {
            ART.arms[i] = [numbered(c"STGNUM%d", i + 2), ART.small[i + 2]]
        }
        ART.backdrop = numbered(c"STFB%d", consoleplayer as usize);
        ART.bar = graphic(c"STBAR".as_ptr());
        for i in 0..5 {
            let base = i * 8;
            for j in 0..3 {
                ART.faces[base + j] = numbered(c"STFST%02d", 10 * i + j)
            }
            for (j, pattern) in [
                c"STFTR%d0",
                c"STFTL%d0",
                c"STFOUCH%d",
                c"STFEVL%d",
                c"STFKILL%d",
            ]
            .into_iter()
            .enumerate()
            {
                ART.faces[base + 3 + j] = numbered(pattern, i);
            }
        }
        ART.faces[40] = graphic(c"STFGOD0".as_ptr());
        ART.faces[41] = graphic(c"STFDEAD0".as_ptr());
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_loadGraphics() {
    unsafe { graphics(true) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_unloadGraphics() {
    unsafe { graphics(false) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_loadData() {
    unsafe {
        PLAYPAL = W_GetNumForName(c"PLAYPAL".as_ptr());
        ST_loadGraphics()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_unloadData() {
    unsafe { ST_unloadGraphics() }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ST_initData() {
    unsafe {
        FIRST = true;
        LOCAL = &raw mut players[consoleplayer as usize];
        VISIBLE = 1;
        EXPRESSION = 0;
        PALETTE = -1;
        OLD_HEALTH = -1;
        OWNED = (*LOCAL).owned;
        SLOTS = [-1; 3];
        STlib_init();
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_createWidgets() {
    unsafe {
        let p = LOCAL;
        let tall = (&raw const ART.tall).cast::<*const Patch>();
        let small = (&raw const ART.small).cast::<*const Patch>();
        let visible = &raw const VISIBLE;
        STlib_initNum(&raw mut W.ready, 44, 171, tall, ammunition(), visible, 3);
        W.ready.data = core::mem::MaybeUninit::new((*p).ready);
        STlib_initPercent(
            &raw mut W.health,
            90,
            171,
            tall,
            &raw const (*p).health,
            visible,
            ART.sign,
        );
        STlib_initBinIcon(
            &raw mut W.background,
            104,
            168,
            ART.panel,
            &raw const SOLO,
            visible,
        );
        for i in 0..6 {
            let (x, y) = (111 + i as i32 % 3 * 12, 172 + i as i32 / 3 * 10);
            STlib_initMultIcon(
                &raw mut W.weapons[i],
                x,
                y,
                (&raw const ART.arms[i]).cast(),
                &raw const (*p).owned[i + 1],
                &raw const WEAPONS_ON,
            );
        }
        STlib_initNum(
            &raw mut W.frags,
            138,
            171,
            tall,
            &raw const SCORE,
            &raw const FRAGS_ON,
            2,
        );
        STlib_initMultIcon(
            &raw mut W.face,
            143,
            168,
            (&raw const ART.faces).cast(),
            &raw const EXPRESSION,
            visible,
        );
        STlib_initPercent(
            &raw mut W.armor,
            221,
            171,
            tall,
            &raw const (*p).armor,
            visible,
            ART.sign,
        );
        for i in 0..3 {
            STlib_initMultIcon(
                &raw mut W.boxes[i],
                239,
                171 + i as i32 * 10,
                (&raw const ART.keys).cast(),
                &raw const SLOTS[i],
                visible,
            );
        }
        for (i, y) in [173, 179, 191, 185].into_iter().enumerate() {
            STlib_initNum(
                &raw mut W.ammo[i],
                288,
                y,
                small,
                &raw const (*p).ammo[i],
                visible,
                3,
            );
            STlib_initNum(
                &raw mut W.limits[i],
                314,
                y,
                small,
                &raw const (*p).limits[i],
                visible,
                3,
            );
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_Start() {
    unsafe {
        if !STOPPED {
            ST_Stop()
        }
        ST_initData();
        ST_createWidgets();
        STOPPED = false;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_Stop() {
    unsafe {
        if STOPPED {
            return;
        }
        I_SetPalette(W_CacheLumpNum(PLAYPAL, 8));
        STOPPED = true;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ST_Init() {
    unsafe {
        ST_loadData();
        BACKING = Z_Malloc(320 * 32, 1, null_mut())
    }
}
