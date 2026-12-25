// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::{
    ffi::{c_char, c_void},
    mem::MaybeUninit,
    ptr,
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Command {
    forward: i8,
    side: i8,
    turn: i16,
    chat: u8,
    buttons: u8,
    check: u8,
    extra: u8,
    inventory: i32,
    look: u8,
    artifact: u8,
}
#[derive(Clone, Copy)]
struct Batch {
    commands: [Command; 8],
    active: [i32; 8],
}
impl Batch {
    fn squash(&mut self) {
        for cmd in &mut self.commands {
            cmd.chat = 0;
            if cmd.buttons & 128 != 0 {
                cmd.buttons = 0;
            }
        }
    }
}
type Task = unsafe extern "C" fn();
#[repr(C)]
pub struct Hooks {
    events: Task,
    build: unsafe extern "C" fn(*mut Command, i32),
    run: unsafe extern "C" fn(*mut Command, *mut i32),
    menu: Task,
}
#[repr(C)]
pub struct Connection {
    mode: i32,
    mission: i32,
    low_res: i32,
    observer: i32,
    capacity: i32,
    freedoom: i32,
    wad: [u8; 20],
    patch: [u8; 20],
    player_class: MaybeUninit<i32>,
}
#[repr(C)]
pub struct Settings {
    dup: i32,
    extra: i32,
    deathmatch: i32,
    episode: i32,
    no_monsters: i32,
    fast: i32,
    respawn: i32,
    map: i32,
    skill: i32,
    version: i32,
    low_res: i32,
    sync: i32,
    limit: i32,
    save: i32,
    random: i32,
    count: i32,
    local: i32,
    classes: [MaybeUninit<i32>; 8],
}
unsafe extern "C" {
    static drone: i32;
    static net_client_connected: i32;
    fn I_GetTimeMS() -> i32;
    fn I_GetTime() -> i32;
    fn I_Sleep(ms: i32);
    fn I_StartTic();
    fn I_Error(message: *const c_char, ...) -> !;
    fn I_AtExit(callback: Task, on_error: i32);
    fn puts(message: *const c_char) -> i32;
}

#[unsafe(export_name = "gametic")]
pub static mut TIC: i32 = 0;
#[unsafe(export_name = "ticdup")]
pub static mut DUP: i32 = 0;
#[unsafe(export_name = "singletics")]
pub static mut SINGLE: i32 = 0;
#[unsafe(export_name = "offsetms")]
pub static mut OFFSET: i32 = 0;
#[unsafe(export_name = "lasttime")]
pub static mut LAST: i32 = 0;

static mut HOOKS: *const Hooks = ptr::null();
static mut CLASS: MaybeUninit<i32> = MaybeUninit::new(0);
static mut NEW_SYNC: bool = true;
// All fields in the command ring are integers. A zeroed slot is empty.
static mut RING: [Batch; 128] = unsafe { core::mem::zeroed() };
static mut MADE: i32 = 0;
static mut RECEIVED: i32 = 0;
static mut SKIP: i32 = 0;
static mut PREVIOUS: i32 = 0;
static mut PLAYING: [i32; 8] = [0; 8];
static mut FRAME: usize = 0;
static mut AHEAD: [bool; 4] = [false; 4];
static mut OLD_COUNT: i32 = 0;

#[unsafe(export_name = "D_RegisterLoopCallbacks")]
pub extern "C" fn register(hooks: *const Hooks) {
    unsafe {
        HOOKS = hooks;
    }
}
#[unsafe(export_name = "D_QuitNetGame")]
pub extern "C" fn quit() {}

#[unsafe(export_name = "D_InitNetGame")]
pub extern "C" fn connect(info: &Connection) -> i32 {
    unsafe {
        I_AtExit(quit, 1);
        CLASS = info.player_class;
    }
    0
}
#[unsafe(export_name = "D_StartNetGame")]
pub unsafe extern "C" fn start(s: *mut Settings, _: *mut c_void) {
    unsafe {
        (*s).local = 0;
        (*s).count = 1;
        (*s).classes[0] = CLASS;
        (*s).sync = 0;
        (*s).extra = 1;
        (*s).dup = 1;
        DUP = (*s).dup;
        NEW_SYNC = false;
    }
}

fn now() -> i32 {
    unsafe {
        let offset = if NEW_SYNC { OFFSET / 65536 } else { 0 };
        I_GetTimeMS().wrapping_add(offset).wrapping_mul(35) / 1000 / DUP
    }
}

#[unsafe(export_name = "D_StartGameLoop")]
pub extern "C" fn begin() {
    unsafe {
        LAST = now();
    }
}

fn build() -> bool {
    unsafe {
        let current = TIC / DUP;
        I_StartTic();
        ((*HOOKS).events)();
        ((*HOOKS).menu)();
        let limit = match (NEW_SYNC, net_client_connected) {
            (false, _) => 5,
            (true, 0) => 3,
            _ => 9,
        };
        if drone != 0 || MADE - current >= limit {
            return false;
        }
        let mut cmd = Command::default();
        ((*HOOKS).build)(&mut cmd, MADE);
        let slot = &mut RING[MADE as usize % 128];
        slot.commands[0] = cmd;
        slot.active[0] = 1;
        MADE += 1;
        true
    }
}

#[unsafe(export_name = "NetUpdate")]
pub extern "C" fn update() {
    unsafe {
        if SINGLE != 0 {
            return;
        }
        let time = now();
        let count = time - LAST - SKIP;
        LAST = time;
        SKIP = (-count).max(0);
        for _ in 0..count {
            if !build() {
                break;
            }
        }
    }
}

#[unsafe(export_name = "D_ReceiveTic")]
pub unsafe extern "C" fn receive(cmds: *const Command, mask: *const i32) {
    unsafe {
        if cmds.is_null() && mask.is_null() {
            if drone != 0 {
                I_Error(c"Disconnected from server in drone mode.".as_ptr());
            }
            puts(c"Disconnected from server.".as_ptr());
            return;
        }
        let slot = &mut RING[RECEIVED as usize % 128];
        let first = usize::from(drone == 0);
        for i in first..8 {
            slot.commands[i] = *cmds.add(i);
            slot.active[i] = *mask.add(i);
        }
        RECEIVED += 1;
    }
}

fn synchronize() {
    unsafe {
        FRAME = FRAME.wrapping_add(1);
        if PLAYING[0] != 0 || PLAYING == [0; 8] {
            return;
        }
        if MADE <= RECEIVED {
            LAST -= 1;
        }
        AHEAD[FRAME % 4] = OLD_COUNT > RECEIVED;
        OLD_COUNT = MADE;
        if AHEAD == [true; 4] {
            SKIP = 1;
        }
    }
}

fn active() -> bool {
    unsafe { drone == 0 || (net_client_connected != 0 && PLAYING != [0; 8]) }
}

#[unsafe(export_name = "TryRunTics")]
pub extern "C" fn run() {
    unsafe {
        let entered = I_GetTime() / DUP;
        let elapsed = entered - PREVIOUS;
        PREVIOUS = entered;
        if SINGLE != 0 {
            build();
        } else {
            update();
        }
        let mut low = MADE;
        let mut count = low - TIC / DUP;
        if !NEW_SYNC {
            if elapsed < count - 1 {
                count = elapsed + 1;
            } else if elapsed < count {
                count = elapsed;
            }
            if net_client_connected != 0 {
                synchronize();
            }
        }
        count = count.max(1);
        while !active() || low < TIC / DUP + count {
            update();
            low = MADE;
            if low < TIC / DUP {
                I_Error(c"TryRunTics: lowtic < gametic".as_ptr());
            }
            if I_GetTime() / DUP > entered {
                return;
            }
            I_Sleep(1);
        }
        for _ in 0..count {
            if !active() {
                return;
            }
            // The game may retain the command pointer between callbacks.
            let slot = &raw mut RING[(TIC / DUP) as usize % 128];
            if net_client_connected == 0 {
                (&mut (*slot).active)[1..].fill(0);
            }
            for _ in 0..DUP {
                if TIC / DUP > low {
                    I_Error(c"gametic>lowtic".as_ptr());
                }
                PLAYING = (*slot).active;
                ((*HOOKS).run)(
                    (&raw mut (*slot).commands).cast(),
                    (&raw mut (*slot).active).cast(),
                );
                TIC += 1;
                (*slot).squash();
            }
            update();
        }
    }
}

// The DOOM callback layer consumes the first four player slots.
#[repr(C)]
struct Player {
    stats: [u8; 232],
    message: *const c_char,
    rest: [u8; 88],
}
unsafe extern "C" {
    static mut players: [Player; 4];
    static mut playeringame: [i32; 4];
    static gamemode: i32;
    static gamemission: i32;
    static gameversion: i32;
    static mut viewangleoffset: u32;
    static mut consoleplayer: i32;
    static mut deathmatch: i32;
    static mut startepisode: i32;
    static mut startmap: i32;
    static mut startskill: i32;
    static mut startloadgame: i32;
    static mut lowres_turn: i32;
    static mut nomonsters: i32;
    static mut fastparm: i32;
    static mut respawnparm: i32;
    static mut timelimit: i32;
    static mut netgame: i32;
    static mut autostart: i32;
    static demorecording: i32;
    static demoplayback: i32;
    static advancedemo: i32;
    fn M_CheckParm(key: *const c_char) -> i32;
    fn W_Checksum(digest: *mut u8);
    fn W_CheckNumForName(name: *const c_char) -> i32;
    fn D_ProcessEvents();
    fn G_BuildTiccmd(cmd: *mut Command, tic: i32);
    fn G_CheckDemoStatus() -> i32;
    fn D_DoAdvanceDemo();
    fn G_Ticker();
    fn M_Ticker();
    fn DoomPlayerLog(skill: i32, mode: i32, map: i32, episode: i32, player: i32, count: i32);
    fn DoomTimeLimitLog(minutes: i32);
}
#[unsafe(export_name = "netcmds")]
pub static mut COMMANDS: *mut Command = ptr::null_mut();
static mut NOTICE: [u8; 23] = *b"Player 1 left the game\0";

unsafe extern "C" fn play(cmds: *mut Command, mask: *mut i32) {
    unsafe {
        for (i, active) in playeringame.into_iter().enumerate() {
            if demoplayback != 0 || active == 0 || *mask.add(i) != 0 {
                continue;
            }
            NOTICE[7] = b'1' + i as u8;
            playeringame[i] = 0;
            players[consoleplayer as usize].message = (&raw const NOTICE).cast();
            if demorecording != 0 {
                G_CheckDemoStatus();
            }
        }
        COMMANDS = cmds;
        if advancedemo != 0 {
            D_DoAdvanceDemo();
        }
        G_Ticker();
    }
}

static ACTIONS: Hooks = Hooks {
    events: D_ProcessEvents,
    build: G_BuildTiccmd,
    run: play,
    menu: M_Ticker,
};

fn reduced() -> i32 {
    unsafe {
        i32::from(M_CheckParm(c"-record".as_ptr()) > 0 && M_CheckParm(c"-longtics".as_ptr()) == 0)
    }
}

#[unsafe(export_name = "D_ConnectNetGame")]
pub extern "C" fn setup() {
    unsafe {
        let mut info = Connection {
            mode: gamemode,
            mission: gamemission,
            low_res: reduced(),
            observer: 0,
            capacity: 4,
            freedoom: 0,
            wad: [0; 20],
            patch: [0; 20],
            player_class: MaybeUninit::new(0),
        };
        if M_CheckParm(c"-left".as_ptr()) > 0 {
            viewangleoffset = 0x40000000;
            info.observer = 1;
        }
        if M_CheckParm(c"-right".as_ptr()) > 0 {
            viewangleoffset = 0xc0000000;
            info.observer = 1;
        }
        W_Checksum(info.wad.as_mut_ptr());
        info.freedoom = i32::from(W_CheckNumForName(c"FREEDOOM".as_ptr()) >= 0);
        netgame = connect(&info);
        if M_CheckParm(c"-solo-net".as_ptr()) > 0 {
            netgame = 1;
        }
    }
}

#[unsafe(export_name = "D_CheckNetGame")]
pub extern "C" fn launch() {
    unsafe {
        if netgame != 0 {
            autostart = 1;
        }
        register(&ACTIONS);
        let mut s = Settings {
            dup: 1,
            extra: 1,
            deathmatch,
            episode: startepisode,
            no_monsters: nomonsters,
            fast: fastparm,
            respawn: respawnparm,
            map: startmap,
            skill: startskill,
            version: gameversion,
            low_res: reduced(),
            sync: 0,
            limit: timelimit,
            save: startloadgame,
            random: 0,
            count: 1,
            local: 0,
            classes: [MaybeUninit::new(0); 8],
        };
        start(&mut s, ptr::null_mut());
        deathmatch = s.deathmatch;
        startepisode = s.episode;
        startmap = s.map;
        startskill = s.skill;
        startloadgame = s.save;
        lowres_turn = s.low_res;
        nomonsters = s.no_monsters;
        fastparm = s.fast;
        respawnparm = s.respawn;
        timelimit = s.limit;
        consoleplayer = s.local;
        if lowres_turn != 0 {
            puts(c"NOTE: Turning resolution is reduced; this is probably because there is a client recording a Vanilla demo.".as_ptr());
        }
        playeringame = core::array::from_fn(|i| i32::from((i as i32) < s.count));
        DoomPlayerLog(
            startskill,
            deathmatch,
            startmap,
            startepisode,
            consoleplayer + 1,
            s.count,
        );
        if timelimit > 0 && deathmatch != 0 {
            if timelimit == 20 && M_CheckParm(c"-avg".as_ptr()) != 0 {
                puts(c"Austin Virtual Gaming: Levels will end after 20 minutes".as_ptr());
            } else {
                DoomTimeLimitLog(timelimit);
            }
        }
    }
}
