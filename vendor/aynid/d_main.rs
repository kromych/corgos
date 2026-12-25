// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Event, Player};
use core::ffi::{c_char, c_void};
use core::ptr::null;

type Text = *const c_char;
type Task = unsafe extern "C" fn();
#[repr(C)]
struct Lump {
    name: [c_char; 8],
    fields: [usize; 4],
}

macro_rules! globals {
    ($($name:ident: $ty:ty = $init:expr),+ $(,)?) => {$(
        #[unsafe(no_mangle)]
        static mut $name:$ty=$init;
    )+};
}
globals! {
    savegamedir:Text=null(), iwadfile:Text=null(),
    devparm:i32=0, nomonsters:i32=0, respawnparm:i32=0, fastparm:i32=0,
    startskill:i32=0, startepisode:i32=0, startmap:i32=0, autostart:i32=0,
    startloadgame:i32=0, advancedemo:i32=0, storedemo:i32=0,
    bfgedition:i32=0, main_loop_started:i32=0, wadfile:[c_char;1024]=[0;1024],
    mapdir:[c_char;1024]=[0;1024], show_endoom:i32=1, wipegamestate:i32=3,
    demosequence:i32=0, pagetic:i32=0, pagename:Text=null(), title:[c_char;128]=[0;128],
}
unsafe extern "C" {
    static mut players: [Player; 4];
    static mut gamestate: i32;
    static mut gameaction: i32;
    static gametic: i32;
    static mut gamemode: i32;
    static mut gameversion: i32;
    static mut gamemission: i32;
    static mut gamedescription: Text;
    static consoleplayer: i32;
    static displayplayer: i32;
    static mut paused: i32;
    static inhelpscreens: i32;
    static menuactive: i32;
    static automapactive: i32;
    static viewactive: i32;
    static nodrawers: i32;
    static setsizeneeded: i32;
    static viewheight: i32;
    static scaledviewwidth: i32;
    static viewwindowx: i32;
    static viewwindowy: i32;
    static mut testcontrols: i32;
    static testcontrols_mousespeed: i32;
    static screenvisible: i32;
    static screensaver_mode: i32;
    static drone: i32;
    static netgame: i32;
    static demorecording: i32;
    static demoplayback: i32;
    static mut usergame: i32;
    static mut deathmatch: i32;
    static mut timelimit: i32;
    static mut singledemo: i32;
    static mut modifiedgame: i32;
    static mut forwardmove: [i32; 2];
    static mut sidemove: [i32; 2];
    static mut key_multi_msgplayer: [i32; 8];
    static mut mouseSensitivity: i32;
    static mut sfxVolume: i32;
    static mut musicVolume: i32;
    static mut showMessages: i32;
    static mut screenblocks: i32;
    static mut detailLevel: i32;
    static mut snd_channels: i32;
    static mut vanilla_savegame_limit: i32;
    static mut vanilla_demo_limit: i32;
    static mut chat_macros: [Text; 10];
    static myargc: i32;
    static myargv: *const Text;
    static configdir: Text;
    static numlumps: u32;
    static lumpinfo: *const Lump;
    static DoomVersionKeys: [Text; 10];
    static DoomVersionLabels: [Text; 10];
    static DoomStartupText: [Text; 28];

    fn D_PopEvent() -> *mut Event;
    fn M_Responder(e: *mut Event) -> i32;
    fn G_Responder(e: *mut Event) -> i32;
    fn R_ExecuteSetViewSize();
    fn wipe_StartScreen(x: i32, y: i32, w: i32, h: i32) -> i32;
    fn wipe_EndScreen(x: i32, y: i32, w: i32, h: i32) -> i32;
    fn wipe_ScreenWipe(id: i32, x: i32, y: i32, w: i32, h: i32, ticks: i32) -> i32;
    fn HU_Erase();
    fn AM_Drawer();
    fn ST_Drawer(full: i32, redraw: i32);
    fn WI_Drawer();
    fn F_Drawer();
    fn I_UpdateNoBlit();
    fn R_RenderPlayerView(p: *mut Player);
    fn HU_Drawer();
    fn I_SetPalette(p: *mut u8);
    fn R_FillBackScreen();
    fn R_DrawViewBorder();
    fn V_DrawMouseSpeedBox(n: i32);
    fn V_DrawPatchDirect(x: i32, y: i32, p: *mut u8);
    fn V_DrawPatch(x: i32, y: i32, p: *mut u8);
    fn M_Drawer();
    fn NetUpdate();
    fn I_FinishUpdate();
    fn I_Sleep(ms: i32);
    fn I_GetTime() -> i32;
    fn W_CacheLumpName(name: Text, tag: i32) -> *mut u8;
    fn W_CheckNumForName(name: Text) -> i32;
    fn M_ApplyPlatformDefaults();
    fn I_BindVideoVariables();
    fn I_BindJoystickVariables();
    fn I_BindSoundVariables();
    fn M_BindBaseControls();
    fn M_BindWeaponControls();
    fn M_BindMapControls();
    fn M_BindMenuControls();
    fn M_BindChatControls(n: i32);
    fn M_BindVariable(name: Text, p: *mut c_void);
    fn DoomFormatInt(p: *mut c_char, n: usize, fmt: Text, i: i32);
    fn I_StartFrame();
    fn TryRunTics();
    fn S_UpdateSounds(m: *mut crate::game::Actor);
    fn G_BeginRecording();
    fn I_SetWindowTitle(name: Text);
    fn I_GraphicsCheckCommandLine();
    fn I_SetGrabMouseCallback(f: unsafe extern "C" fn() -> i32);
    fn I_InitGraphics();
    fn I_EnableLoadingDisk();
    fn V_RestoreBuffer();
    fn D_StartGameLoop();
    fn puts(s: Text) -> i32;
    fn S_StartMusic(id: i32);
    fn G_DeferedPlayDemo(name: Text);
    fn strcasecmp(a: Text, b: Text) -> i32;
    fn strncasecmp(a: Text, b: Text, n: usize) -> i32;
    fn strcmp(a: Text, b: Text) -> i32;
    fn M_CheckParm(s: Text) -> i32;
    fn M_CheckParmWithArgs(s: Text, n: i32) -> i32;
    fn I_Error(fmt: Text, ...) -> !;
    fn DoomPrintText(fmt: Text, s: Text);
    fn DoomPrintPair(fmt: Text, a: Text, b: Text);
    fn DoomPrintInt(fmt: Text, n: i32);
    fn I_Endoom(p: *mut u8);
    fn exit(code: i32) -> !;
    fn I_AtExit(run: Task, errors: i32);
    fn I_PrintBanner(msg: Text);
    fn Z_Init();
    fn I_DisplayFPSDots(on: i32);
    fn DoomPathSeparator() -> i32;
    fn M_SetConfigDir(path: Text);
    fn V_Init();
    fn M_SetConfigFilenames(a: Text, b: Text);
    fn M_LoadDefaults();
    fn M_SaveDefaults();
    fn D_FindIWAD(mask: i32, mission: *mut i32) -> Text;
    fn W_AddFile(name: Text) -> *mut c_void;
    fn W_CheckCorrectIWAD(mission: i32);
    fn W_ParseCommandLine() -> i32;
    fn M_StringEndsWith(name: Text, suffix: Text) -> i32;
    fn M_StringCopy(dst: *mut c_char, src: Text, n: usize) -> i32;
    fn DoomFormatText(buf: *mut c_char, n: usize, fmt: Text, arg: Text);
    fn G_CheckDemoStatus() -> i32;
    fn W_GenerateHashTable();
    fn M_GetSaveGameDir(name: Text) -> Text;
    fn D_SaveGameIWADName(id: i32) -> Text;
    fn I_PrintDivider();
    fn I_PrintStartupBanner(msg: Text);
    fn I_CheckIsScreensaver();
    fn I_InitTimer();
    fn I_InitJoystick();
    fn I_InitSound(prefix: i32);
    fn I_InitMusic();
    fn D_ConnectNetGame();
    fn M_Init();
    fn R_Init();
    fn P_Init();
    fn S_Init(sfx: i32, music: i32);
    fn D_CheckNetGame();
    fn HU_Init();
    fn ST_Init();
    fn StatDump();
    fn G_RecordDemo(name: Text);
    fn G_TimeDemo(name: Text);
    fn P_SaveGameFile(i: i32) -> Text;
    fn G_LoadGame(path: Text);
    fn G_InitNew(skill: i32, ep: i32, map: i32);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_ProcessEvents() {
    unsafe {
        if storedemo != 0 {
            return;
        }
        loop {
            let e = D_PopEvent();
            if e.is_null() {
                break;
            }
            if M_Responder(e) == 0 {
                G_Responder(e);
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_PageDrawer() {
    unsafe { V_DrawPatch(0, 0, W_CacheLumpName(pagename, 8)) }
}
unsafe fn transition() {
    unsafe {
        wipe_EndScreen(0, 0, 320, 200);
        let mut last = I_GetTime().wrapping_sub(1);
        loop {
            let delta = loop {
                let now = I_GetTime();
                let elapsed = now.wrapping_sub(last);
                I_Sleep(1);
                if elapsed > 0 {
                    last = now;
                    break elapsed;
                }
            };
            let done = wipe_ScreenWipe(1, 0, 0, 320, 200, delta);
            I_UpdateNoBlit();
            M_Drawer();
            I_FinishUpdate();
            if done != 0 {
                break;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Display {
    view: bool,
    menu: bool,
    help: bool,
    fullscreen: bool,
    previous: i32,
    borders: u8,
}
static mut DISPLAY: Display = Display {
    view: false,
    menu: false,
    help: false,
    fullscreen: false,
    previous: -1,
    borders: 0,
};

#[unsafe(no_mangle)]
unsafe extern "C" fn D_Display() {
    unsafe {
        if nodrawers != 0 {
            return;
        }
        crate::art::READY = 0;
        let mut d = DISPLAY;
        if setsizeneeded != 0 {
            R_ExecuteSetViewSize();
            d.previous = -1;
            d.borders = 3;
        }
        let wipe = gamestate != wipegamestate;
        if wipe {
            wipe_StartScreen(0, 0, 320, 200);
        }
        match gamestate {
            0 if gametic != 0 => {
                HU_Erase();
                if automapactive != 0 {
                    AM_Drawer();
                }
                let redraw =
                    wipe || (viewheight != 200 && d.fullscreen) || (d.help && inhelpscreens == 0);
                ST_Drawer(i32::from(viewheight == 200), i32::from(redraw));
                d.fullscreen = viewheight == 200;
            }
            1 => WI_Drawer(),
            2 => F_Drawer(),
            3 => D_PageDrawer(),
            _ => {}
        }
        I_UpdateNoBlit();
        if gamestate == 0 && automapactive == 0 && gametic != 0 {
            R_RenderPlayerView(&raw mut players[displayplayer as usize]);
        }
        if gamestate == 0 && gametic != 0 {
            HU_Drawer();
        }
        if gamestate != d.previous && gamestate != 0 {
            I_SetPalette(W_CacheLumpName(c"PLAYPAL".as_ptr(), 8));
        }
        if gamestate == 0 && d.previous != 0 {
            d.view = false;
            R_FillBackScreen();
        }
        if gamestate == 0 && automapactive == 0 && scaledviewwidth != 320 {
            if menuactive != 0 || d.menu || !d.view {
                d.borders = 3;
            }
            if d.borders > 0 {
                R_DrawViewBorder();
                d.borders -= 1;
            }
        }
        if testcontrols != 0 {
            V_DrawMouseSpeedBox(testcontrols_mousespeed);
        }
        d.menu = menuactive != 0;
        d.view = viewactive != 0;
        d.help = inhelpscreens != 0;
        d.previous = gamestate;
        wipegamestate = gamestate;
        DISPLAY = d;
        if paused != 0 {
            let y = if automapactive != 0 {
                4
            } else {
                viewwindowy + 4
            };
            V_DrawPatchDirect(
                viewwindowx + (scaledviewwidth - 68) / 2,
                y,
                W_CacheLumpName(c"M_PAUSE".as_ptr(), 8),
            );
        }
        M_Drawer();
        NetUpdate();
        if wipe {
            crate::art::READY = 0;
            transition();
        } else {
            I_FinishUpdate();
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_BindVariables() {
    unsafe {
        M_ApplyPlatformDefaults();
        I_BindVideoVariables();
        I_BindJoystickVariables();
        I_BindSoundVariables();
        M_BindBaseControls();
        M_BindWeaponControls();
        M_BindMapControls();
        M_BindMenuControls();
        M_BindChatControls(4);
        for (i, &key) in b"gibr".iter().enumerate() {
            key_multi_msgplayer[i] = i32::from(key);
        }
        for (name, addr) in [
            (c"mouse_sensitivity", &raw mut mouseSensitivity),
            (c"sfx_volume", &raw mut sfxVolume),
            (c"music_volume", &raw mut musicVolume),
            (c"show_messages", &raw mut showMessages),
            (c"screenblocks", &raw mut screenblocks),
            (c"detaillevel", &raw mut detailLevel),
            (c"snd_channels", &raw mut snd_channels),
            (c"vanilla_savegame_limit", &raw mut vanilla_savegame_limit),
            (c"vanilla_demo_limit", &raw mut vanilla_demo_limit),
            (c"show_endoom", &raw mut show_endoom),
        ] {
            M_BindVariable(name.as_ptr(), addr.cast());
        }
        let mut key = [0; 12];
        for (i, text) in chat_macros[..].iter_mut().enumerate() {
            DoomFormatInt(
                key.as_mut_ptr(),
                key.len(),
                c"chatmacro%i".as_ptr(),
                i as i32,
            );
            M_BindVariable(key.as_ptr(), core::ptr::from_mut(text).cast());
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_GrabMouseCallback() -> i32 {
    unsafe {
        i32::from(
            drone == 0
                && menuactive == 0
                && paused == 0
                && gamestate == 0
                && demoplayback == 0
                && advancedemo == 0,
        )
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn doomgeneric_Tick() {
    unsafe {
        I_StartFrame();
        TryRunTics();
        S_UpdateSounds(players[consoleplayer as usize].body);
        if screenvisible != 0 {
            D_Display();
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_DoomLoop() {
    unsafe {
        if bfgedition != 0 && (demorecording != 0 || gameaction == 5 || netgame != 0) {
            puts(DoomStartupText[0]);
        }
        if demorecording != 0 {
            G_BeginRecording();
        }
        main_loop_started = 1;
        TryRunTics();
        I_SetWindowTitle(gamedescription);
        I_GraphicsCheckCommandLine();
        I_SetGrabMouseCallback(D_GrabMouseCallback);
        I_InitGraphics();
        I_EnableLoadingDisk();
        V_RestoreBuffer();
        R_ExecuteSetViewSize();
        D_StartGameLoop();
        if testcontrols != 0 {
            wipegamestate = gamestate;
        }
        doomgeneric_Tick();
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_AdvanceDemo() {
    unsafe {
        advancedemo = 1;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_PageTicker() {
    unsafe {
        pagetic = pagetic.wrapping_sub(1);
        if pagetic < 0 {
            D_AdvanceDemo();
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_StartTitle() {
    unsafe {
        gameaction = 0;
        demosequence = -1;
        D_AdvanceDemo();
    }
}
unsafe fn show_title() {
    unsafe {
        pagetic = if gamemode == 2 { 385 } else { 170 };
        gamestate = 3;
        pagename = c"TITLEPIC".as_ptr();
        S_StartMusic(if gamemode == 2 { 66 } else { 29 });
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_DoAdvanceDemo() {
    unsafe {
        players[consoleplayer as usize].life = 0;
        advancedemo = 0;
        usergame = 0;
        paused = 0;
        gameaction = 0;
        let count = if matches!(gameversion, 6 | 7) { 7 } else { 6 };
        demosequence = (demosequence + 1) % count;
        match demosequence {
            0 => show_title(),
            1 => G_DeferedPlayDemo(c"demo1".as_ptr()),
            2 => {
                pagetic = 200;
                gamestate = 3;
                pagename = c"CREDIT".as_ptr();
            }
            3 => G_DeferedPlayDemo(c"demo2".as_ptr()),
            4 if gamemode == 2 => show_title(),
            4 => {
                gamestate = 3;
                pagetic = 200;
                pagename = if gamemode == 3 { c"CREDIT" } else { c"HELP2" }.as_ptr();
            }
            5 => G_DeferedPlayDemo(c"demo3".as_ptr()),
            6 => G_DeferedPlayDemo(c"demo4".as_ptr()),
            _ => {}
        }
        if bfgedition != 0
            && !pagename.is_null()
            && strcasecmp(pagename, c"TITLEPIC".as_ptr()) == 0
            && W_CheckNumForName(c"titlepic".as_ptr()) < 0
        {
            pagename = c"INTERPIC".as_ptr();
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_IdentifyVersion() {
    unsafe {
        if gamemission == 9 {
            for i in 0..numlumps as usize {
                let name = (*lumpinfo.add(i)).name.as_ptr();
                if strncasecmp(name, c"MAP01".as_ptr(), 8) == 0 {
                    gamemission = 1;
                    break;
                }
                if strncasecmp(name, c"E1M1".as_ptr(), 8) == 0 {
                    gamemission = 0;
                    break;
                }
            }
            if gamemission == 9 {
                I_Error(DoomStartupText[22]);
            }
        }
        if matches!(gamemission, 0 | 4) {
            gamemode = if W_CheckNumForName(c"E4M1".as_ptr()) > 0 {
                3
            } else if W_CheckNumForName(c"E3M1".as_ptr()) > 0 {
                1
            } else {
                0
            };
            return;
        }
        gamemode = 2;
        let p = M_CheckParmWithArgs(c"-pack".as_ptr(), 1);
        if p == 0 {
            return;
        }
        let pack = *myargv.add(p as usize + 1);
        for (i, name) in [c"doom2", c"tnt", c"plutonia"].iter().enumerate() {
            if strcasecmp(pack, name.as_ptr()) == 0 {
                gamemission = i as i32 + 1;
                return;
            }
        }
        puts(DoomStartupText[23]);
        I_Error(DoomStartupText[25], pack);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn D_SetGameDescription() {
    unsafe {
        let freedoom = W_CheckNumForName(c"FREEDOOM".as_ptr()) >= 0;
        gamedescription = match gamemission {
            0 | 4 if freedoom => c"Freedoom: Phase 1",
            0 | 4 => match gamemode {
                3 => c"The Ultimate DOOM",
                1 => c"DOOM Registered",
                0 => c"DOOM Shareware",
                _ => c"Unknown",
            },
            _ if freedoom && W_CheckNumForName(c"FREEDM".as_ptr()) >= 0 => c"FreeDM",
            _ if freedoom => c"Freedoom: Phase 2",
            1 | 5 => c"DOOM 2: Hell on Earth",
            2 => c"DOOM 2: TNT - Evilution",
            3 => c"DOOM 2: Plutonia Experiment",
            _ => c"Unknown",
        }
        .as_ptr();
    }
}

unsafe fn argument(name: &core::ffi::CStr) -> Option<Text> {
    unsafe {
        let p = M_CheckParmWithArgs(name.as_ptr(), 1);
        (p != 0).then(|| *myargv.add(p as usize + 1))
    }
}
unsafe fn version() {
    unsafe {
        gameversion = if let Some(arg) = argument(c"-gameversion") {
            let Some(i) = (1..10).find(|&i| strcmp(arg, DoomVersionKeys[i]) == 0) else {
                puts(DoomStartupText[24]);
                for j in 1..10 {
                    DoomPrintPair(
                        c"\t%s (%s)\n".as_ptr(),
                        DoomVersionKeys[j],
                        DoomVersionLabels[j],
                    );
                }
                I_Error(DoomStartupText[26], arg);
            };
            i as i32
        } else {
            match gamemission {
                4 => 9,
                5 => 5,
                _ if gamemode == 3 => 6,
                m if gamemode == 2 && m != 1 => 7,
                _ => 4,
            }
        };
        if gameversion < 6 && gamemode == 3 {
            gamemode = 1;
        }
        if gameversion < 7 && gamemode == 2 && matches!(gamemission, 2 | 3) {
            gamemission = 1;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn PrintGameVersion() {
    unsafe {
        if matches!(gameversion, 1..=9) {
            DoomPrintText(DoomStartupText[27], DoomVersionLabels[gameversion as usize]);
        }
    }
}
// The pinned build disables DeHackEd replacements.
#[unsafe(no_mangle)]
extern "C" fn PrintDehackedBanners() {}
unsafe extern "C" fn farewell() {
    unsafe {
        if show_endoom == 0
            || main_loop_started == 0
            || screensaver_mode != 0
            || M_CheckParm(c"-testcontrols".as_ptr()) > 0
        {
            return;
        }
        I_Endoom(W_CacheLumpName(c"ENDOOM".as_ptr(), 1));
        exit(0);
    }
}
unsafe extern "C" fn finish_demo() {
    unsafe {
        G_CheckDemoStatus();
    }
}
unsafe fn add(name: Text) -> bool {
    unsafe {
        DoomPrintText(c" adding %s\n".as_ptr(), name);
        !W_AddFile(name).is_null()
    }
}
unsafe fn turbo_scale() {
    unsafe {
        let p = M_CheckParm(c"-turbo".as_ptr());
        if p == 0 {
            return;
        }
        let scale = if has_value(p + 1) {
            number(p, 1, 0..=1_000_000)
        } else {
            200
        }
        .clamp(10, 400);
        DoomPrintInt(c"turbo scale: %i%%\n".as_ptr(), scale);
        for i in 0..2 {
            forwardmove[i] = forwardmove[i] * scale / 100;
            sidemove[i] = sidemove[i] * scale / 100;
        }
    }
}

static mut DEMO: [c_char; 9] = [0; 9];

unsafe fn load_demo() {
    unsafe {
        let Some(name) = argument(c"-playdemo").or_else(|| argument(c"-timedemo")) else {
            return;
        };
        let mut path = [0; 256];
        if M_StringEndsWith(name, c".lmp".as_ptr()) != 0 {
            M_StringCopy(path.as_mut_ptr(), name, path.len());
        } else {
            DoomFormatText(path.as_mut_ptr(), path.len(), c"%s.lmp".as_ptr(), name);
        }
        if add(path.as_ptr()) && numlumps > 0 {
            let last = &*lumpinfo.add(numlumps as usize - 1);
            (&raw mut DEMO[0]).copy_from_nonoverlapping(last.name.as_ptr(), 8);
            DEMO[8] = 0;
        } else {
            M_StringCopy(&raw mut DEMO[0], name, 9);
        }
        DoomPrintText(c"Playing demo %s.\n".as_ptr(), path.as_ptr());
    }
}
unsafe fn check_modified() {
    unsafe {
        if gamemode == 0 {
            I_Error(DoomStartupText[20]);
        }
        if gamemode != 1 {
            return;
        }
        for name in [
            c"e2m1",
            c"e2m2",
            c"e2m3",
            c"e2m4",
            c"e2m5",
            c"e2m6",
            c"e2m7",
            c"e2m8",
            c"e2m9",
            c"e3m1",
            c"e3m3",
            c"e3m3",
            c"e3m4",
            c"e3m5",
            c"e3m6",
            c"e3m7",
            c"e3m8",
            c"e3m9",
            c"dphoof",
            c"bfgga0",
            c"heada1",
            c"cybra1",
            c"spida1d1",
        ] {
            if W_CheckNumForName(name.as_ptr()) < 0 {
                I_Error(DoomStartupText[21]);
            }
        }
    }
}
unsafe fn load_files(cdrom: bool) {
    unsafe {
        iwadfile = D_FindIWAD(63, &raw mut gamemission);
        if iwadfile.is_null() {
            I_Error(DoomStartupText[3]);
        }
        modifiedgame = 0;
        puts(DoomStartupText[9]);
        add(iwadfile);
        W_CheckCorrectIWAD(0);
        D_IdentifyVersion();
        version();
        if W_CheckNumForName(c"dmenupic".as_ptr()) >= 0 {
            puts(DoomStartupText[10]);
            bfgedition = 1;
        }
        modifiedgame = W_ParseCommandLine();
        load_demo();
        I_AtExit(finish_demo, 1);
        W_GenerateHashTable();
        D_SetGameDescription();
        savegamedir = if cdrom {
            configdir
        } else {
            M_GetSaveGameDir(D_SaveGameIWADName(gamemission))
        };
        if modifiedgame != 0 {
            check_modified();
        }
        if W_CheckNumForName(c"SS_START".as_ptr()) >= 0 {
            I_PrintDivider();
            puts(DoomStartupText[1]);
        }
        I_PrintStartupBanner(gamedescription);
        if W_CheckNumForName(c"FREEDOOM".as_ptr()) >= 0 && W_CheckNumForName(c"FREEDM".as_ptr()) < 0
        {
            puts(DoomStartupText[2]);
            I_PrintDivider();
        }
    }
}

unsafe fn has_value(i: i32) -> bool {
    unsafe {
        if i >= myargc {
            return false;
        }
        let s = core::ffi::CStr::from_ptr(*myargv.add(i as usize)).to_bytes();
        !s.starts_with(b"-") || s.get(1).is_some_and(u8::is_ascii_digit)
    }
}

unsafe fn number(p: i32, offset: i32, range: core::ops::RangeInclusive<i32>) -> i32 {
    unsafe {
        let name = *myargv.add(p as usize);
        if p + offset >= myargc {
            I_Error(c"Missing number for %s".as_ptr(), name);
        }
        core::ffi::CStr::from_ptr(*myargv.add((p + offset) as usize))
            .to_str()
            .ok()
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .filter(|n| range.contains(n))
            .unwrap_or_else(|| I_Error(c"Invalid number for %s".as_ptr(), name))
    }
}

unsafe fn options() {
    unsafe {
        startskill = 2;
        startepisode = 1;
        startmap = 1;
        autostart = 0;
        let p = M_CheckParm(c"-skill".as_ptr());
        if p != 0 {
            startskill = number(p, 1, 1..=5) - 1;
            autostart = 1;
        }
        let episodes = match gamemode {
            0 | 2 => 1,
            _ if gameversion < 6 => 3,
            _ => 9,
        };
        let p = M_CheckParm(c"-episode".as_ptr());
        if p != 0 {
            startepisode = number(p, 1, 1..=episodes);
            autostart = 1;
        }
        let p = M_CheckParm(c"-timer".as_ptr());
        timelimit = if p != 0 {
            number(p, 1, 0..=1_000_000)
        } else {
            0
        };
        if M_CheckParm(c"-avg".as_ptr()) != 0 {
            timelimit = 20;
        }
        let p = M_CheckParm(c"-warp".as_ptr());
        if p != 0 {
            if gamemode == 2 {
                startmap = number(p, 1, 1..=32);
            } else {
                startepisode = number(p, 1, 1..=episodes);
                if has_value(p + 2) {
                    startmap = number(p, 2, 1..=9);
                }
            }
            autostart = 1;
        }
        if M_CheckParm(c"-testcontrols".as_ptr()) > 0 {
            startepisode = 1;
            startmap = 1;
            autostart = 1;
            testcontrols = 1;
        }
        let p = M_CheckParm(c"-loadgame".as_ptr());
        startloadgame = if p != 0 { number(p, 1, 0..=5) } else { -1 };
    }
}
unsafe fn launch() {
    unsafe {
        if gamemode == 2 && W_CheckNumForName(c"map01".as_ptr()) < 0 {
            storedemo = 1;
        }
        if argument(c"-statdump").is_some() {
            I_AtExit(StatDump, 1);
            puts(DoomStartupText[19]);
        }
        if let Some(name) = argument(c"-record") {
            G_RecordDemo(name);
            autostart = 1;
        }
        if argument(c"-playdemo").is_some() {
            singledemo = 1;
            G_DeferedPlayDemo(&raw const DEMO[0]);
        } else if argument(c"-timedemo").is_some() {
            G_TimeDemo(&raw const DEMO[0]);
        } else {
            if startloadgame >= 0 {
                G_LoadGame(P_SaveGameFile(startloadgame));
            }
            if gameaction != 3 {
                if autostart != 0 || netgame != 0 {
                    G_InitNew(startskill, startepisode, startmap);
                } else {
                    D_StartTitle();
                }
            }
        }
        D_DoomLoop();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_DoomMain() {
    unsafe {
        I_AtExit(farewell, 0);
        I_PrintBanner(c"Doom Generic 0.1".as_ptr());
        puts(DoomStartupText[4]);
        Z_Init();
        nomonsters = M_CheckParm(c"-nomonsters".as_ptr());
        respawnparm = M_CheckParm(c"-respawn".as_ptr());
        fastparm = M_CheckParm(c"-fast".as_ptr());
        devparm = M_CheckParm(c"-devparm".as_ptr());
        I_DisplayFPSDots(devparm);
        if M_CheckParm(c"-deathmatch".as_ptr()) != 0 {
            deathmatch = 1;
        }
        if M_CheckParm(c"-altdeath".as_ptr()) != 0 {
            deathmatch = 2;
        }
        if devparm != 0 {
            puts(DoomStartupText[5]);
        }
        let cdrom = DoomPathSeparator() == 92 && M_CheckParm(c"-cdrom".as_ptr()) != 0;
        if cdrom {
            puts(DoomStartupText[6]);
            M_SetConfigDir(c"c:\\doomdata\\".as_ptr());
        } else {
            M_SetConfigDir(null());
        }
        turbo_scale();
        puts(DoomStartupText[7]);
        V_Init();
        puts(DoomStartupText[8]);
        M_SetConfigFilenames(c"default.cfg".as_ptr(), c"doomgenericdoom.cfg".as_ptr());
        D_BindVariables();
        M_LoadDefaults();
        I_AtExit(M_SaveDefaults, 0);
        load_files(cdrom);
        puts(DoomStartupText[11]);
        I_CheckIsScreensaver();
        I_InitTimer();
        I_InitJoystick();
        I_InitSound(1);
        I_InitMusic();
        D_ConnectNetGame();
        options();
        puts(DoomStartupText[12]);
        M_Init();
        DoomPrintText(c"%s".as_ptr(), DoomStartupText[13]);
        R_Init();
        puts(DoomStartupText[14]);
        P_Init();
        puts(DoomStartupText[15]);
        S_Init(sfxVolume * 8, musicVolume * 8);
        puts(DoomStartupText[16]);
        D_CheckNetGame();
        PrintGameVersion();
        puts(DoomStartupText[17]);
        HU_Init();
        puts(DoomStartupText[18]);
        ST_Init();
        launch();
    }
}
