// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Command, Event, Info, Player, Sector, Spawn, State};
use crate::statdump::Level;
use core::ffi::{CStr, c_char, c_long, c_void};
use core::mem::zeroed;
use core::ptr::{null, null_mut};

const UNIT: i32 = 65536;
type Text = *const c_char;
type Buffer = *mut c_char;
type File = *mut c_void;

macro_rules! globals {
    ($($name:ident: $ty:ty = $init:expr),+ $(,)?) => {$(
        #[unsafe(no_mangle)]
        static mut $name:$ty=$init;
    )+};
}
globals! {
    gameaction:i32=0, gamestate:i32=0, gameskill:i32=0, respawnmonsters:i32=0,
    gameepisode:i32=0, gamemap:i32=0, timelimit:i32=0, paused:i32=0,
    sendpause:i32=0, sendsave:i32=0, usergame:i32=0, timingdemo:i32=0,
    nodrawers:i32=0, viewactive:i32=0, deathmatch:i32=0, netgame:i32=0,
    playeringame:[i32;4]=[0;4], players:[Player;4]=unsafe{zeroed()},
    consoleplayer:i32=0, displayplayer:i32=0, levelstarttic:i32=0,
    totalkills:i32=0, totalitems:i32=0, totalsecret:i32=0,
    demorecording:i32=0, longtics:i32=0, lowres_turn:i32=0,
    demoplayback:i32=0, netdemo:i32=0,
    demobuffer:*mut u8=null_mut(), demo_p:*mut u8=null_mut(), demoend:*mut u8=null_mut(),
    singledemo:i32=0, precache:i32=1, testcontrols:i32=0, testcontrols_mousespeed:i32=0,
    wminfo:Level=unsafe{zeroed()},
    forwardmove:[i32;2]=[25,50], sidemove:[i32;2]=[24,40], angleturn:[i32;3]=[640,1280,320],
    mousex:i32=0, mousey:i32=0, bodyqueslot:i32=0,
    vanilla_savegame_limit:i32=1, vanilla_demo_limit:i32=1,
}

macro_rules! bindings {
    ($($key:ident),+ $(,)?) => { unsafe extern "C" { $(static $key:i32;)+ } };
}
bindings! {
    key_right,key_left,key_up,key_down,key_strafeleft,key_straferight,
    key_fire,key_use,key_strafe,key_speed,key_pause,dclick_use,
    mousebfire,mousebstrafe,mousebforward,mousebstrafeleft,mousebstraferight,
    mousebbackward,mousebuse,mousebprevweapon,mousebnextweapon,
    joybfire,joybstrafe,joybuse,joybspeed,joybstrafeleft,joybstraferight,
    joybprevweapon,joybnextweapon,key_weapon1,key_weapon2,key_weapon3,key_weapon4,
    key_weapon5,key_weapon6,key_weapon7,key_weapon8,key_prevweapon,key_nextweapon,
    key_demo_quit,key_spy,
}
unsafe extern "C" {
    fn DesktopPreference(i: i32, fallback: i32) -> i32;
    static mut states: [State; 967];
    static mut mobjinfo: [Info; 137];
    static mut playerstarts: [Spawn; 4];
    static mut deathmatchstarts: [Spawn; 10];
    static deathmatch_p: *mut Spawn;
    static gamemode: i32;
    static gamemission: i32;
    static gameversion: i32;
    static mut wipegamestate: i32;
    static mut automapactive: i32;
    static mut respawnparm: i32;
    static mut fastparm: i32;
    static mut nomonsters: i32;
    static mut singletics: i32;
    static mut leveltime: i32;
    static gametic: i32;
    static ticdup: i32;
    static netcmds: *const Command;
    static mouseSensitivity: i32;
    static mut skyflatnum: i32;
    static mut skytexture: i32;
    static setsizeneeded: i32;
    static maxammo: [i32; 4];
    static rndindex: i32;
    static finesine: [i32; 10240];
    static finetangent: [i32; 4096];
    static mut save_stream: File;
    static mut savegame_error: i32;
    static myargv: *const Text;
    static player_names: [Text; 4];

    fn P_SetupLevel(ep: i32, map: i32, mask: i32, skill: i32);
    fn P_SpawnPlayer(start: *mut Spawn);
    fn P_SpawnMobj(x: i32, y: i32, z: i32, kind: i32) -> *mut Actor;
    fn P_RemoveMobj(m: *mut Actor);
    fn P_CheckPosition(m: *mut Actor, x: i32, y: i32) -> i32;
    fn R_PointInSubsector(x: i32, y: i32) -> *const *const Sector;
    fn P_Random() -> i32;
    fn S_StartSound(m: *mut Actor, id: i32);
    fn M_ClearRandom();
    fn R_FlatNumForName(name: Text) -> i32;
    fn R_TextureNumForName(name: Text) -> i32;
    fn R_ExecuteSetViewSize();
    fn R_FillBackScreen();
    fn S_PauseSound();
    fn S_ResumeSound();
    fn M_StartControlPanel();
    fn HU_dequeueChatChar() -> u8;
    fn HU_Responder(e: *mut Event) -> i32;
    fn ST_Responder(e: *mut Event) -> i32;
    fn AM_Responder(e: *mut Event) -> i32;
    fn F_Responder(e: *mut Event) -> i32;
    fn P_Ticker();
    fn ST_Ticker();
    fn AM_Ticker();
    fn HU_Ticker();
    fn WI_Ticker();
    fn F_Ticker();
    fn D_PageTicker();
    fn D_AdvanceDemo();
    fn AM_Stop();
    fn F_StartFinale();
    fn WI_Start(w: *mut Level);
    fn WI_End();
    fn StatCopy(w: *const Level);
    fn V_ScreenShot(pattern: Text);
    fn Z_CheckHeap();
    fn Z_Malloc(n: i32, tag: i32, owner: File) -> *mut u8;
    fn Z_Free(p: *mut u8);
    fn W_CacheLumpName(name: Text, tag: i32) -> *mut u8;
    fn W_CheckNumForName(name: Text) -> i32;
    fn W_LumpLength(n: i32) -> i32;
    fn W_ReleaseLumpName(name: Text);
    fn M_CheckParm(name: Text) -> i32;
    fn M_CheckParmWithArgs(name: Text, n: i32) -> i32;
    fn M_WriteFile(name: Text, p: *const u8, n: i32) -> i32;
    fn DoomTempPath(path: Text) -> Text;
    fn DoomSealFile(f: File) -> i32;
    fn DoomCheckFile(f: File) -> i32;
    fn D_StartTitle();
    fn D_DoAdvanceDemo();
    fn puts(s: Text) -> i32;
    fn free(p: *mut c_void);
    fn fopen(path: Text, mode: Text) -> File;
    fn fclose(f: File) -> i32;
    fn ftell(f: File) -> c_long;
    fn remove(path: Text) -> i32;
    fn DoomReplaceFile(old: Text, path: Text) -> i32;
    fn atoi(s: Text) -> i32;
    fn P_SaveGameFile(i: i32) -> Text;
    fn P_ReadSaveGameHeader() -> i32;
    fn P_ReadSaveGameEOF() -> i32;
    fn P_WriteSaveGameHeader(desc: Text);
    fn P_WriteSaveGameEOF();
    fn P_ArchivePlayers();
    fn P_ArchiveWorld();
    fn P_ArchiveThinkers();
    fn P_ArchiveSpecials();
    fn P_UnArchivePlayers();
    fn P_UnArchiveWorld();
    fn P_UnArchiveThinkers();
    fn P_UnArchiveSpecials();
    fn I_GetTime() -> i32;
    fn I_Quit();
    fn I_Error(fmt: Text, ...) -> !;
    fn M_StringCopy(dst: Buffer, src: Text, n: usize) -> i32;
    fn DoomFormatText(dst: Buffer, n: usize, fmt: Text, s: Text);
    fn DoomFormatPair(dst: Buffer, n: usize, fmt: Text, a: i32, b: i32);
    fn DoomDemoWarning(v: i32, expected: i32, desc: Text);
    fn DoomReportTime(tics: i32, elapsed: i32, fps: f32);
}

static mut OLD_STATE: i32 = 0;
static mut TURBO: [bool; 4] = [false; 4];
static mut NOTICE: [c_char; 80] = [0; 80];
static mut CONSISTENCY: [[u8; 128]; 4] = [[0; 128]; 4];
static mut BODIES: [*mut Actor; 32] = [null_mut(); 32];
static mut SECRET_EXIT: bool = false;
static mut PENDING: (i32, i32, i32) = (0, 0, 0);
static mut SAVE_NAME: [c_char; 4096] = [0; 4096];
static mut DESCRIPTION: [c_char; 32] = [0; 32];
static mut SLOT: i32 = 0;
static mut DEMO_NAME: Buffer = null_mut();
static mut PLAY_NAME: Text = null();
static mut START_TIME: i32 = 0;

#[derive(Default)]
struct Click {
    held: bool,
    age: i32,
    count: i32,
}
impl Click {
    fn double(&mut self, pressed: bool, elapsed: i32) -> bool {
        if self.held != pressed && self.age > 1 {
            self.held = pressed;
            self.count += i32::from(pressed);
            if self.count == 2 {
                self.count = 0;
                return true;
            }
            self.age = 0;
        } else {
            self.age = self.age.wrapping_add(elapsed);
            if self.age > 20 {
                self.held = false;
                self.count = 0;
            }
        }
        false
    }
}

struct Input {
    keys: [bool; 256],
    mouse: i32,
    joy: i32,
    joy_x: i32,
    joy_y: i32,
    joy_side: i32,
    turn_held: i32,
    carry: i16,
    next_weapon: i32,
    moving: Click,
    strafing: Click,
}
static mut INPUT: Input = unsafe { zeroed() };

fn button(mask: i32, key: i32) -> bool {
    (0..32).contains(&key) && mask & (1 << key) != 0
}

unsafe fn available(p: &Player, w: usize) -> bool {
    unsafe {
        match w {
            8 if matches!(gamemission, 0 | 4) => false,
            5 | 6 if gamemission == 0 && gamemode == 0 => false,
            0 if p.owned[7] != 0 && p.powers[1] == 0 => false,
            _ => p.owned[w] != 0,
        }
    }
}
impl Input {
    fn down(&self, key: i32) -> bool {
        self.keys.get(key as usize).copied().unwrap_or(false)
    }
    fn buttons(&mut self, edge: i32, count: i32, back: i32, ahead: i32) {
        for i in 0..count {
            if !button(edge, i) {
                continue;
            }
            if i == back {
                self.next_weapon = -1;
            } else if i == ahead {
                self.next_weapon = 1;
            }
        }
    }
    unsafe fn weapon(&self) -> Option<u8> {
        unsafe {
            if gamestate == 0 && self.next_weapon != 0 {
                const ORDER: [usize; 9] = [0, 7, 1, 2, 8, 3, 4, 5, 6];
                let p = &players[consoleplayer as usize];
                let current = if p.pending == 10 { p.ready } else { p.pending };
                let mut i = ORDER
                    .iter()
                    .position(|&w| w == current as usize)
                    .unwrap_or(0);
                for _ in 0..9 {
                    i = (i + (9 + self.next_weapon) as usize) % 9;
                    if available(p, ORDER[i]) {
                        break;
                    }
                }
                return Some(match ORDER[i] {
                    7 => 0,
                    8 => 2,
                    w => w as u8,
                });
            }
            [
                key_weapon1,
                key_weapon2,
                key_weapon3,
                key_weapon4,
                key_weapon5,
                key_weapon6,
                key_weapon7,
                key_weapon8,
            ]
            .iter()
            .position(|&key| self.down(key))
            .map(|w| w as u8)
        }
    }
    unsafe fn build(&mut self, cmd: &mut Command) {
        unsafe {
            let held = button(self.mouse, mousebstrafe) || button(self.joy, joybstrafe);
            let strafe = self.down(key_strafe) || held;
            let fast = key_speed >= 256
                || joybspeed >= 20
                || self.down(key_speed)
                || button(self.joy, joybspeed);
            let speed = usize::from(fast != (DesktopPreference(17, 0) != 0));
            let left = self.down(key_left);
            let right = self.down(key_right);
            self.turn_held = if self.joy_x != 0 || left || right {
                self.turn_held.wrapping_add(ticdup)
            } else {
                0
            };
            let dx = self.joy_x.signum() + i32::from(right) - i32::from(left);
            let mut side = if strafe { dx * sidemove[speed] } else { 0 };
            let mut turn = if strafe {
                0
            } else {
                -dx * angleturn[if self.turn_held < 6 { 2 } else { speed }]
            };
            let mut forward = (i32::from(self.down(key_up))
                - i32::from(self.down(key_down))
                - self.joy_y.signum())
                * forwardmove[speed];
            if self.down(key_strafeleft)
                || button(self.joy, joybstrafeleft)
                || button(self.mouse, mousebstrafeleft)
                || self.joy_side < 0
            {
                side -= sidemove[speed];
            }
            if self.down(key_straferight)
                || button(self.joy, joybstraferight)
                || button(self.mouse, mousebstraferight)
                || self.joy_side > 0
            {
                side += sidemove[speed];
            }
            if self.down(key_fire) || button(self.mouse, mousebfire) || button(self.joy, joybfire) {
                cmd.buttons |= 1;
            }
            if self.down(key_use) || button(self.mouse, mousebuse) || button(self.joy, joybuse) {
                cmd.buttons |= 2;
                self.moving.count = 0;
            }
            if let Some(w) = self.weapon() {
                cmd.buttons |= 4 | (w << 3);
            }
            self.next_weapon = 0;
            let moving = button(self.mouse, mousebforward);
            if moving {
                forward += forwardmove[speed];
            }
            if button(self.mouse, mousebbackward) {
                forward -= forwardmove[speed];
            }
            if dclick_use != 0 {
                let use_move = self.moving.double(moving, ticdup);
                let use_strafe = self.strafing.double(held, ticdup);
                if use_move || use_strafe {
                    cmd.buttons |= 2;
                }
            }
            forward = forward.wrapping_add(mousey);
            if strafe {
                side = side.wrapping_add(mousex.wrapping_mul(2));
            } else {
                turn = turn.wrapping_sub(mousex.wrapping_mul(8));
            }
            if mousex == 0 {
                testcontrols_mousespeed = 0;
            }
            mousex = 0;
            mousey = 0;
            let limit = forwardmove[1];
            cmd.forward = forward.clamp(-limit, limit) as i8;
            cmd.side = side.clamp(-limit, limit) as i8;
            if sendpause != 0 {
                sendpause = 0;
                cmd.buttons = 129;
            }
            if sendsave != 0 {
                sendsave = 0;
                cmd.buttons = 130 | ((SLOT as u8) << 2);
            }
            cmd.turn = turn as i16;
            if lowres_turn != 0 {
                let desired = cmd.turn.wrapping_add(self.carry);
                cmd.turn = desired.wrapping_add(128) & -256;
                self.carry = desired.wrapping_sub(cmd.turn);
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_CmdChecksum(cmd: *const Command) -> i32 {
    unsafe {
        let words = cmd.cast::<i32>();
        (*words)
            .wrapping_add(*words.add(1))
            .wrapping_add(*words.add(2))
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_BuildTiccmd(cmd: *mut Command, tic: i32) {
    unsafe {
        cmd.write_bytes(0, 1);
        (*cmd).check = CONSISTENCY[consoleplayer as usize][tic as usize % 128];
        (*cmd).chat = HU_dequeueChatChar();
        let input = &raw mut INPUT;
        (*input).build(&mut *cmd);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_Responder(e: *mut Event) -> i32 {
    unsafe {
        let Event {
            kind,
            code,
            key,
            x,
            y,
        } = *e;
        if gamestate == 0 && kind == 0 && code == key_spy && (singledemo != 0 || deathmatch == 0) {
            loop {
                displayplayer = (displayplayer + 1) % 4;
                if playeringame[displayplayer as usize] != 0 || displayplayer == consoleplayer {
                    break;
                }
            }
            return 1;
        }
        if gameaction == 0 && singledemo == 0 && (demoplayback != 0 || gamestate == 3) {
            if kind == 0 || (matches!(kind, 2 | 3) && code != 0) {
                M_StartControlPanel();
                return 1;
            }
            return 0;
        }
        if gamestate == 0 && (HU_Responder(e) != 0 || ST_Responder(e) != 0 || AM_Responder(e) != 0)
        {
            return 1;
        }
        if gamestate == 2 && F_Responder(e) != 0 {
            return 1;
        }
        let input = &raw mut INPUT;
        let input = &mut *input;
        match kind {
            0 => {
                if code == key_prevweapon {
                    input.next_weapon = -1;
                } else if code == key_nextweapon {
                    input.next_weapon = 1;
                }
                if code == key_pause {
                    sendpause = 1;
                } else if let Some(k) = input.keys.get_mut(code as usize) {
                    *k = true;
                }
            }
            1 => {
                if let Some(k) = input.keys.get_mut(code as usize) {
                    *k = false;
                }
                return 0;
            }
            2 => {
                if testcontrols != 0 {
                    testcontrols_mousespeed = key.wrapping_abs();
                }
                input.buttons(code & !input.mouse, 8, mousebprevweapon, mousebnextweapon);
                input.mouse = code & 255;
                let scale = mouseSensitivity.wrapping_add(5);
                mousex = key.wrapping_mul(scale) / 10;
                mousey = x.wrapping_mul(scale) / 10;
            }
            3 => {
                input.buttons(code & !input.joy, 20, joybprevweapon, joybnextweapon);
                input.joy = code & 0xfffff;
                input.joy_x = key;
                input.joy_y = x;
                input.joy_side = y;
            }
            _ => return 0,
        }
        1
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_PlayerReborn(index: i32) {
    unsafe {
        let p = &mut players[index as usize];
        let stats = (p.frags, p.kills, p.items, p.secrets);
        core::ptr::write_bytes(p, 0, 1);
        (p.frags, p.kills, p.items, p.secrets) = stats;
        p.used = 1;
        p.attack = 1;
        p.health = 100;
        p.ready = 1;
        p.pending = 1;
        p.owned[0] = 1;
        p.owned[1] = 1;
        p.ammo[0] = 50;
        p.limits = maxammo;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_InitPlayer(index: i32) {
    unsafe { G_PlayerReborn(index) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_CheckSpot(index: i32, start: *const Spawn) -> i32 {
    unsafe {
        let i = index as usize;
        let x = i32::from((*start).x) * UNIT;
        let y = i32::from((*start).y) * UNIT;
        let body = players[i].body;
        if body.is_null() {
            for player in &players[..i] {
                if let Some(other) = player.body.as_ref()
                    && (other.x, other.y) == (x, y)
                {
                    return 0;
                }
            }
            return 1;
        }
        if P_CheckPosition(body, x, y) == 0 {
            return 0;
        }
        let slot = bodyqueslot as usize % 32;
        if bodyqueslot >= 32 {
            P_RemoveMobj(BODIES[slot]);
        }
        BODIES[slot] = body;
        bodyqueslot += 1;
        let area = *R_PointInSubsector(x, y);
        let angle = i32::from((*start).angle) / 45 * 1024;
        let a = angle as usize;
        // The original signed index could reach into the adjacent tangent table.
        let (dx, dy) = match a {
            0 | 1024 | 2048 | 3072 => (finesine[a + 2048], finesine[a]),
            4096 | 5120 => (finetangent[a - 2048], finetangent[a - 4096]),
            6144 | 7168 => (finesine[a - 6144], finetangent[a - 4096]),
            _ => I_Error(c"G_CheckSpot: unexpected angle %d\n".as_ptr(), angle),
        };
        let fog = P_SpawnMobj(
            x.wrapping_add(dx.wrapping_mul(20)),
            y.wrapping_add(dy.wrapping_mul(20)),
            (*area).floor,
            39,
        );
        if players[consoleplayer as usize].view_z != 1 {
            S_StartSound(fog, 35);
        }
        1
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DeathMatchSpawnPlayer(index: i32) {
    unsafe {
        let n = deathmatch_p.offset_from(&raw const deathmatchstarts[0]) as i32;
        if n < 4 {
            I_Error(c"Only %i deathmatch spots, 4 required".as_ptr(), n);
        }
        for _ in 0..20 {
            let start = &raw mut deathmatchstarts[(P_Random() % n) as usize];
            if G_CheckSpot(index, start) != 0 {
                (*start).kind = (index + 1) as i16;
                return P_SpawnPlayer(start);
            }
        }
        P_SpawnPlayer(&raw mut playerstarts[index as usize]);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoReborn(index: i32) {
    unsafe {
        if netgame == 0 {
            gameaction = 1;
            return;
        }
        let i = index as usize;
        (*players[i].body).player = null_mut();
        if deathmatch != 0 {
            return G_DeathMatchSpawnPlayer(index);
        }
        let own = &raw mut playerstarts[i];
        if G_CheckSpot(index, own) != 0 {
            return P_SpawnPlayer(own);
        }
        for (j, start) in playerstarts[..].iter_mut().enumerate() {
            if G_CheckSpot(index, start) != 0 {
                start.kind = (index + 1) as i16;
                P_SpawnPlayer(start);
                start.kind = (j + 1) as i16;
                return;
            }
        }
        P_SpawnPlayer(&raw mut playerstarts[i]);
    }
}

unsafe fn sky() {
    unsafe {
        let n = if gamemode == 2 {
            match gamemap {
                ..=11 => 1,
                12..=20 => 2,
                _ => 3,
            }
        } else {
            gameepisode
        };
        let name = match n {
            2 => c"SKY2",
            3 => c"SKY3",
            4 => c"SKY4",
            _ => c"SKY1",
        };
        skytexture = R_TextureNumForName(name.as_ptr());
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoLoadLevel() {
    unsafe {
        skyflatnum = R_FlatNumForName(c"F_SKY1".as_ptr());
        if gamemode == 2 && matches!(gameversion, 8 | 9) {
            sky();
        }
        levelstarttic = gametic;
        if wipegamestate == 0 {
            wipegamestate = -1;
        }
        gamestate = 0;
        TURBO = [false; 4];
        for i in 0..4 {
            if playeringame[i] != 0 && players[i].life == 1 {
                players[i].life = 2;
            }
            players[i].frags = [0; 4];
        }
        P_SetupLevel(gameepisode, gamemap, 0, gameskill);
        displayplayer = consoleplayer;
        gameaction = 0;
        Z_CheckHeap();
        INPUT.keys = [false; 256];
        INPUT.joy_x = 0;
        INPUT.joy_y = 0;
        INPUT.joy_side = 0;
        mousex = 0;
        mousey = 0;
        sendpause = 0;
        sendsave = 0;
        paused = 0;
        INPUT.mouse = 0;
        INPUT.joy = 0;
        if testcontrols != 0 {
            players[consoleplayer as usize].message = c"Press escape to quit.".as_ptr();
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_InitNew(skill: i32, mut episode: i32, mut map: i32) {
    unsafe {
        if paused != 0 {
            paused = 0;
            S_ResumeSound();
        }
        let skill = skill.min(4);
        if gameversion >= 6 {
            if episode == 0 {
                episode = 4;
            }
        } else {
            episode = episode.clamp(1, 3);
        }
        if gamemode == 0 && episode > 1 {
            episode = 1;
        }
        map = map.max(1);
        if gamemode != 2 {
            map = map.min(9);
        }
        M_ClearRandom();
        respawnmonsters = i32::from(skill == 4 || respawnparm != 0);
        let fast = fastparm != 0 || (skill == 4 && gameskill != 4);
        if fast || (skill != 4 && gameskill == 4) {
            for state in &mut states[477..=489] {
                let t = &mut state.tics;
                *t = if fast { *t >> 1 } else { *t << 1 };
            }
            mobjinfo[16].speed = if fast { 20 * UNIT } else { 15 * UNIT };
            mobjinfo[32].speed = if fast { 20 * UNIT } else { 10 * UNIT };
            mobjinfo[31].speed = mobjinfo[32].speed;
        }
        for player in &mut players[..] {
            player.life = 2;
        }
        usergame = 1;
        paused = 0;
        demoplayback = 0;
        automapactive = 0;
        viewactive = 1;
        gameepisode = episode;
        gamemap = map;
        gameskill = skill;
        sky();
        G_DoLoadLevel();
    }
}
unsafe fn reset_session() {
    unsafe {
        demoplayback = 0;
        netdemo = 0;
        netgame = 0;
        deathmatch = 0;
        playeringame = [playeringame[0], 0, 0, 0];
        respawnparm = 0;
        fastparm = 0;
        nomonsters = 0;
        consoleplayer = 0;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DeferedInitNew(skill: i32, ep: i32, map: i32) {
    unsafe {
        PENDING = (skill, ep, map);
        gameaction = 2;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoNewGame() {
    unsafe {
        reset_session();
        let (skill, ep, map) = PENDING;
        G_InitNew(skill, ep, map);
        gameaction = 0;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_ScreenShot() {
    unsafe {
        gameaction = 9;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_ExitLevel() {
    unsafe {
        SECRET_EXIT = false;
        gameaction = 6;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_SecretExitLevel() {
    unsafe {
        SECRET_EXIT = gamemode != 2 || W_CheckNumForName(c"map31".as_ptr()) >= 0;
        gameaction = 6;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_PlayerFinishLevel(index: i32) {
    unsafe {
        let p = &mut players[index as usize];
        p.powers = [0; 6];
        p.keys = [0; 6];
        (*p.body).flags &= !0x40000;
        p.extra = 0;
        p.light = 0;
        p.damage = 0;
        p.bonus = 0;
    }
}

unsafe fn par_time() -> i32 {
    const EPISODES: [[i32; 9]; 3] = [
        [30, 75, 120, 90, 165, 180, 180, 30, 165],
        [90, 90, 90, 120, 90, 360, 240, 30, 170],
        [90, 45, 90, 150, 90, 90, 165, 30, 135],
    ];
    const SEQUEL: [i32; 32] = [
        30, 90, 120, 120, 90, 150, 120, 120, 270, 90, 210, 150, 150, 150, 210, 150, 420, 150, 210,
        150, 240, 150, 180, 150, 150, 300, 330, 420, 300, 180, 120, 30,
    ];
    unsafe {
        let map = gamemap as usize;
        if gamemode == 2 {
            return SEQUEL.get(map.wrapping_sub(1)).copied().unwrap_or(0) * 35;
        }
        if gameepisode >= 4 {
            return SEQUEL[map] * 35;
        }
        EPISODES[gameepisode as usize - 1][map - 1] * 35
    }
}
unsafe fn destination() -> i32 {
    unsafe {
        match (gamemode, SECRET_EXIT, gamemap) {
            (2, true, 15) => 30,
            (2, true, 31) => 31,
            (2, true, _) => wminfo.next,
            (2, false, 31 | 32) => 15,
            (2, false, map) => map,
            (_, true, _) => 8,
            (_, false, 9) => match gameepisode {
                1 | 6 => 3,
                2 => 5,
                3 | 5 => 6,
                4 => 2,
                _ => 7,
            },
            (_, false, map) => map,
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoCompleted() {
    unsafe {
        gameaction = 0;
        for (i, active) in playeringame.into_iter().enumerate() {
            if active != 0 {
                G_PlayerFinishLevel(i as i32);
            }
        }
        if automapactive != 0 {
            AM_Stop();
        }
        if gamemode != 2 {
            if gamemap == 8 || (gameversion == 9 && gamemap == 5) {
                if gameepisode > 4 {
                    D_StartTitle();
                    D_DoAdvanceDemo();
                } else {
                    gameaction = 7;
                }
                return;
            }
            if gamemap == 9 {
                for player in &mut players[..] {
                    player.secret = 1;
                }
            }
        }
        wminfo.secret = players[consoleplayer as usize].secret;
        wminfo.episode = gameepisode - 1;
        wminfo.last = gamemap - 1;
        wminfo.next = destination();
        wminfo.kills = totalkills;
        wminfo.items = totalitems;
        wminfo.secrets = totalsecret;
        wminfo.frags = 0;
        wminfo.par = par_time();
        wminfo.local = consoleplayer;
        for i in 0..4 {
            let p = &players[i];
            let score = &mut wminfo.players[i];
            score.active = playeringame[i];
            score.kills = p.kills;
            score.items = p.items;
            score.secrets = p.secrets;
            score.time = leveltime;
            score.frags = p.frags;
        }
        gamestate = 1;
        viewactive = 0;
        automapactive = 0;
        StatCopy(&raw const wminfo);
        WI_Start(&raw mut wminfo);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_WorldDone() {
    unsafe {
        gameaction = 8;
        if SECRET_EXIT {
            players[consoleplayer as usize].secret = 1;
        }
        if gamemode == 2 {
            match gamemap {
                6 | 11 | 20 | 30 => F_StartFinale(),
                15 | 31 if SECRET_EXIT => F_StartFinale(),
                _ => {}
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoWorldDone() {
    unsafe {
        gamestate = 0;
        gamemap = wminfo.next + 1;
        G_DoLoadLevel();
        gameaction = 0;
        viewactive = 1;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_LoadGame(path: Text) {
    unsafe {
        M_StringCopy(&raw mut SAVE_NAME[0], path, 4096);
        gameaction = 3;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoLoadGame() {
    unsafe {
        gameaction = 0;
        save_stream = fopen(&raw const SAVE_NAME[0], c"rb".as_ptr());
        savegame_error = 0;
        if save_stream.is_null() || DoomCheckFile(save_stream) == 0 || P_ReadSaveGameHeader() == 0 {
            if !save_stream.is_null() {
                fclose(save_stream);
                save_stream = null_mut();
            }
            crate::m_menu::load_result(false);
            puts(c"Save unavailable or incompatible.".as_ptr());
            if usergame != 0 {
                players[consoleplayer as usize].message = c"Save unavailable.".as_ptr();
            } else {
                D_StartTitle();
                D_DoAdvanceDemo();
            }
            return;
        }
        let saved_time = leveltime;
        G_InitNew(gameskill, gameepisode, gamemap);
        leveltime = saved_time;
        P_UnArchivePlayers();
        P_UnArchiveWorld();
        P_UnArchiveThinkers();
        P_UnArchiveSpecials();
        if P_ReadSaveGameEOF() == 0 {
            I_Error(c"Bad savegame".as_ptr());
        }
        fclose(save_stream);
        save_stream = null_mut();
        if setsizeneeded != 0 {
            R_ExecuteSetViewSize();
        }
        R_FillBackScreen();
        crate::m_menu::load_result(true);
    }
}

pub(crate) unsafe fn can_save() -> bool {
    unsafe {
        let p = &players[consoleplayer as usize];
        gamestate == 0 && (netgame != 0 || (p.life == 0 && p.health > 0))
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_SaveGame(index: i32, name: Text) {
    unsafe {
        SLOT = index;
        M_StringCopy(&raw mut DESCRIPTION[0], name, 32);
        sendsave = 1;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoSaveGame() {
    unsafe {
        gameaction = 0;
        if !can_save() {
            return;
        }
        let path = P_SaveGameFile(SLOT);
        let temp = DoomTempPath(path);
        players[consoleplayer as usize].message = c"Save failed.".as_ptr();
        save_stream = fopen(temp, c"w+b".as_ptr());
        if save_stream.is_null() {
            free(temp.cast_mut().cast());
            puts(c"Cannot create save file.".as_ptr());
            return;
        }
        savegame_error = 0;
        P_WriteSaveGameHeader(&raw const DESCRIPTION[0]);
        P_ArchivePlayers();
        P_ArchiveWorld();
        P_ArchiveThinkers();
        P_ArchiveSpecials();
        P_WriteSaveGameEOF();
        let fits = vanilla_savegame_limit == 0 || ftell(save_stream) <= 0x2c000;
        let complete = savegame_error == 0 && fits && DoomSealFile(save_stream) != 0;
        let status = fclose(save_stream);
        save_stream = null_mut();
        let committed = complete && status == 0 && DoomReplaceFile(temp, path) == 0;
        if !committed {
            remove(temp);
            puts(c"Save failed. Previous slot unchanged.".as_ptr());
        }
        free(temp.cast_mut().cast());
        if !committed {
            return;
        }
        DESCRIPTION[0] = 0;
        players[consoleplayer as usize].message = c"game saved.".as_ptr();
        R_FillBackScreen();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_VanillaVersionCode() -> i32 {
    unsafe {
        match gameversion {
            0 => I_Error(c"Doom 1.2 does not have a version code!".as_ptr()),
            1..=3 => 105 + gameversion,
            _ => 109,
        }
    }
}
unsafe fn warn_version(n: i32) {
    unsafe {
        let mut buf = [0; 16];
        let desc = match n {
            0..=4 => c"v1.0/v1.1/v1.2".as_ptr(),
            104 => c"v1.4".as_ptr(),
            105 => c"v1.5".as_ptr(),
            106 => c"v1.6/v1.666".as_ptr(),
            107 => c"v1.7/v1.7a".as_ptr(),
            108 => c"v1.8".as_ptr(),
            109 => c"v1.9".as_ptr(),
            _ => {
                DoomFormatPair(
                    buf.as_mut_ptr(),
                    buf.len(),
                    c"%i.%i (unknown)".as_ptr(),
                    n / 100,
                    n % 100,
                );
                buf.as_ptr()
            }
        };
        DoomDemoWarning(n, G_VanillaVersionCode(), desc);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_RecordDemo(name: Text) {
    unsafe {
        usergame = 0;
        let n = CStr::from_ptr(name).to_bytes().len() + 5;
        DEMO_NAME = Z_Malloc(n as i32, 1, null_mut()).cast();
        DoomFormatText(DEMO_NAME, n, c"%s.lmp".as_ptr(), name);
        let i = M_CheckParmWithArgs(c"-maxdemo".as_ptr(), 1);
        let bytes = if i != 0 {
            atoi(*myargv.add(i as usize + 1)).wrapping_mul(1024)
        } else {
            0x20000
        };
        if bytes < 32 {
            I_Error(c"Invalid demo buffer size".as_ptr());
        }
        demobuffer = Z_Malloc(bytes, 1, null_mut());
        demoend = demobuffer.add(bytes as usize);
        demorecording = 1;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_BeginRecording() {
    unsafe {
        longtics = i32::from(M_CheckParm(c"-longtics".as_ptr()) != 0);
        lowres_turn = 1 - longtics;
        let version = if longtics != 0 {
            111
        } else {
            G_VanillaVersionCode()
        };
        let fields = [
            version,
            gameskill,
            gameepisode,
            gamemap,
            deathmatch,
            respawnparm,
            fastparm,
            nomonsters,
            consoleplayer,
        ];
        for (i, value) in fields.into_iter().chain(playeringame).enumerate() {
            *demobuffer.add(i) = value as u8;
        }
        demo_p = demobuffer.add(13);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DeferedPlayDemo(name: Text) {
    unsafe {
        PLAY_NAME = name;
        gameaction = 5;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_TimeDemo(name: Text) {
    unsafe {
        nodrawers = M_CheckParm(c"-nodraw".as_ptr());
        timingdemo = 1;
        singletics = 1;
        G_DeferedPlayDemo(name);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_DoPlayDemo() {
    unsafe {
        gameaction = 0;
        demobuffer = W_CacheLumpName(PLAY_NAME, 1);
        let n = W_LumpLength(W_CheckNumForName(PLAY_NAME));
        if n < 13 {
            I_Error(c"Truncated demo header".as_ptr());
        }
        demoend = demobuffer.add(n as usize);
        let header = demobuffer.cast::<[u8; 13]>().read().map(i32::from);
        match header[0] {
            v if v == G_VanillaVersionCode() => longtics = 0,
            111 => longtics = 1,
            v => warn_version(v),
        }
        deathmatch = header[4];
        respawnparm = header[5];
        fastparm = header[6];
        nomonsters = header[7];
        consoleplayer = header[8];
        if consoleplayer >= 4 {
            I_Error(c"Invalid demo player".as_ptr());
        }
        playeringame[..].copy_from_slice(&header[9..]);
        demo_p = demobuffer.add(13);
        if playeringame[1] != 0
            || M_CheckParm(c"-solo-net".as_ptr()) > 0
            || M_CheckParm(c"-netdemo".as_ptr()) > 0
        {
            netgame = 1;
            netdemo = 1;
        }
        precache = 0;
        G_InitNew(header[1], header[2], header[3]);
        precache = 1;
        START_TIME = I_GetTime();
        usergame = 0;
        demoplayback = 1;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_CheckDemoStatus() -> i32 {
    unsafe {
        if timingdemo != 0 {
            let elapsed = I_GetTime().wrapping_sub(START_TIME);
            timingdemo = 0;
            demoplayback = 0;
            DoomReportTime(gametic, elapsed, gametic as f32 * 35.0 / elapsed as f32);
        }
        if demoplayback != 0 {
            W_ReleaseLumpName(PLAY_NAME);
            reset_session();
            if singledemo != 0 {
                I_Quit();
            } else {
                D_AdvanceDemo();
            }
            return 1;
        }
        if demorecording != 0 {
            *demo_p = 128;
            demo_p = demo_p.add(1);
            M_WriteFile(DEMO_NAME, demobuffer, demo_p.offset_from(demobuffer) as i32);
            Z_Free(demobuffer);
            demorecording = 0;
            I_Error(c"Demo %s recorded".as_ptr(), DEMO_NAME);
        }
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_ReadDemoTiccmd(cmd: *mut Command) {
    unsafe {
        if demo_p >= demoend || *demo_p == 128 {
            G_CheckDemoStatus();
            return;
        }
        let n = 4 + longtics as usize;
        if demoend.offset_from(demo_p) < n as isize {
            I_Error(c"Truncated demo command".as_ptr());
        }
        let data = core::slice::from_raw_parts(demo_p, n);
        (*cmd).forward = data[0] as i8;
        (*cmd).side = data[1] as i8;
        let low = if longtics != 0 { data[2] } else { 0 };
        (*cmd).turn = i16::from_le_bytes([low, data[n - 2]]);
        (*cmd).buttons = data[n - 1];
        demo_p = demo_p.add(n);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn G_WriteDemoTiccmd(cmd: *mut Command) {
    unsafe {
        let input = &raw const INPUT;
        if (*input).down(key_demo_quit) {
            G_CheckDemoStatus();
        }
        let n = 4 + longtics as usize;
        let data = core::slice::from_raw_parts_mut(demo_p, n);
        data[0] = (*cmd).forward as u8;
        data[1] = (*cmd).side as u8;
        let [lo, hi] = (*cmd).turn.to_le_bytes();
        if longtics != 0 {
            data[2] = lo;
        }
        data[n - 2] = hi;
        data[n - 1] = (*cmd).buttons;
        if demoend.offset_from(demo_p) < 16 {
            if vanilla_demo_limit != 0 {
                G_CheckDemoStatus();
                return;
            }
            let cap = demoend.offset_from(demobuffer) as usize;
            let p = Z_Malloc((cap * 2) as i32, 1, null_mut());
            p.copy_from_nonoverlapping(demobuffer, cap);
            demo_p = p.add(demo_p.offset_from(demobuffer) as usize);
            Z_Free(demobuffer);
            demobuffer = p;
            demoend = p.add(2 * cap);
        }
        // Use the same turn precision during recording and playback.
        G_ReadDemoTiccmd(cmd);
    }
}

unsafe fn run_actions() {
    unsafe {
        loop {
            match gameaction {
                0 => break,
                1 => G_DoLoadLevel(),
                2 => G_DoNewGame(),
                3 => G_DoLoadGame(),
                4 => G_DoSaveGame(),
                5 => G_DoPlayDemo(),
                6 => G_DoCompleted(),
                7 => F_StartFinale(),
                8 => G_DoWorldDone(),
                9 => {
                    V_ScreenShot(c"DOOM%02i.%s".as_ptr());
                    players[consoleplayer as usize].message = c"screen shot".as_ptr();
                    gameaction = 0;
                }
                _ => I_Error(c"Invalid game action".as_ptr()),
            }
        }
    }
}
unsafe fn run_command(i: usize, index: usize) {
    unsafe {
        let cmd = &raw mut players[i].cmd;
        *cmd = *netcmds.add(i);
        if demoplayback != 0 {
            G_ReadDemoTiccmd(cmd);
        }
        if demorecording != 0 {
            G_WriteDemoTiccmd(cmd);
        }
        if (*cmd).forward > 50 {
            TURBO[i] = true;
        }
        if gametic & 31 == 0 && (gametic >> 5) % 4 == i as i32 && TURBO[i] {
            DoomFormatText(
                &raw mut NOTICE[0],
                80,
                c"%s is turbo!".as_ptr(),
                player_names[i],
            );
            players[consoleplayer as usize].message = &raw const NOTICE[0];
            TURBO[i] = false;
        }
        if netgame != 0 && netdemo == 0 && gametic % ticdup == 0 {
            let expected = CONSISTENCY[i][index];
            if gametic > 128 && (*cmd).check != expected {
                I_Error(
                    c"consistency failure (%i should be %i)".as_ptr(),
                    i32::from((*cmd).check),
                    i32::from(expected),
                );
            }
            CONSISTENCY[i][index] = players[i].body.as_ref().map_or(rndindex, |m| m.x) as u8;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn G_Ticker() {
    unsafe {
        for i in 0..4 {
            if playeringame[i] != 0 && players[i].life == 2 {
                G_DoReborn(i as i32);
            }
        }
        run_actions();
        let index = (gametic / ticdup) as usize % 128;
        for (i, active) in playeringame.into_iter().enumerate() {
            if active != 0 {
                run_command(i, index);
            }
        }
        for i in 0..4 {
            let flags = players[i].cmd.buttons;
            if playeringame[i] == 0 || flags & 128 == 0 {
                continue;
            }
            match flags & 3 {
                1 => {
                    paused ^= 1;
                    if paused != 0 {
                        S_PauseSound();
                    } else {
                        S_ResumeSound();
                    }
                }
                2 => {
                    if DESCRIPTION[0] == 0 {
                        M_StringCopy(&raw mut DESCRIPTION[0], c"NET GAME".as_ptr(), 32);
                    }
                    SLOT = i32::from((flags & 28) >> 2);
                    gameaction = 4;
                }
                _ => {}
            }
        }
        if OLD_STATE == 1 && gamestate != 1 {
            WI_End();
        }
        OLD_STATE = gamestate;
        match gamestate {
            0 => {
                P_Ticker();
                ST_Ticker();
                AM_Ticker();
                HU_Ticker();
            }
            1 => WI_Ticker(),
            2 => F_Ticker(),
            3 => D_PageTicker(),
            _ => {}
        }
    }
}
