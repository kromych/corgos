// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Info, Line, Player, Sector, Side, State, Thinker};
use core::ffi::{c_char, c_long, c_void};
use core::ptr::{self, null, null_mut};

type Text = *const c_char;
type File = *mut c_void;
#[unsafe(export_name = "save_stream")]
static mut STREAM: File = null_mut();
#[unsafe(export_name = "savegame_error")]
static mut ERROR: i32 = 0;
static mut TEMPORARY: *mut c_char = null_mut();
static mut FILENAME: *mut c_char = null_mut();
static mut CAPACITY: usize = 0;
unsafe extern "C" {
    static mut savegamedir: Text;
    static mut gameskill: i32;
    static mut gameepisode: i32;
    static mut gamemap: i32;
    static mut leveltime: i32;
    static mut playeringame: [i32; 4];
    static mut players: [Player; 4];
    static mut states: [State; 967];
    static mut mobjinfo: [Info; 137];
    static numsectors: i32;
    static mut sectors: *mut Sector;
    static numlines: i32;
    static mut lines: *mut Line;
    static mut sides: *mut Side;
    static mut thinkercap: Thinker;
    static mut activeceilings: [*mut Thinker; 30];

    fn malloc(n: usize) -> *mut c_char;
    fn strlen(s: Text) -> usize;
    fn strncmp(a: Text, b: Text, n: usize) -> i32;
    fn ftell(f: File) -> c_long;
    fn fread(p: *mut c_void, width: usize, n: usize, f: File) -> usize;
    fn fwrite(p: *const c_void, width: usize, n: usize, f: File) -> usize;
    fn DoomWarnInt(msg: Text, n: i32);
    fn DoomFormatInt(p: *mut c_char, n: usize, fmt: Text, value: i32);
    fn DoomJoin(parts: *const Text, n: usize) -> *mut c_char;
    fn G_VanillaVersionCode() -> i32;
    fn I_Error(msg: Text, ...) -> !;
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut u8;
    fn Z_Free(p: *mut Thinker);
    fn P_SetThingPosition(m: *mut Actor);
    fn P_RemoveMobj(m: *mut Actor);
    fn P_InitThinkers();
    fn P_AddThinker(t: *mut Thinker);
    fn P_AddActiveCeiling(t: *mut Thinker);
    fn P_AddActivePlat(t: *mut Thinker);
    fn P_MobjThinker(m: *mut Actor);
    fn T_MoveCeiling(t: *mut Thinker);
    fn T_VerticalDoor(t: *mut Thinker);
    fn T_MoveFloor(t: *mut Thinker);
    fn T_PlatRaise(t: *mut Thinker);
    fn T_LightFlash(t: *mut Thinker);
    fn T_StrobeFlash(t: *mut Thinker);
    fn T_Glow(t: *mut Thinker);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_TempSaveGameFile() -> *mut c_char {
    unsafe {
        if TEMPORARY.is_null() {
            let parts = [savegamedir, c"temp.dsg".as_ptr()];
            TEMPORARY = DoomJoin(parts.as_ptr(), parts.len());
        }
        TEMPORARY
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SaveGameFile(slot: i32) -> *mut c_char {
    unsafe {
        let prefix = strlen(savegamedir);
        if CAPACITY < prefix + 32 {
            CAPACITY = prefix + 32;
            FILENAME = malloc(CAPACITY);
        }
        ptr::copy_nonoverlapping(savegamedir, FILENAME, prefix);
        DoomFormatInt(FILENAME.add(prefix), 32, c"doomsav%d.dsg".as_ptr(), slot);
        FILENAME
    }
}

#[derive(Copy, Clone, PartialEq)]
enum Mode {
    Read,
    Write,
}
use Mode::{Read, Write};

impl Mode {
    // Only transfer a span when it contains consecutive little-endian
    // integer fields with no padding. Pointers and indices are separate.
    unsafe fn transfer<T>(self, p: *mut T, n: usize) {
        unsafe {
            if ERROR != 0 {
                return;
            }
            let count = match self {
                Read => fread(p.cast(), 1, n, STREAM),
                Write => fwrite(p.cast(), 1, n, STREAM),
            };
            if count != n {
                ERROR = 1;
                let msg = match self {
                    Read => c"saveg_read8: Unexpected end of file while reading save game\n",
                    Write => c"saveg_write8: Error while writing save game\n",
                };
                DoomWarnInt(msg.as_ptr(), 0);
            }
        }
    }
    unsafe fn byte(self, value: i32) -> i32 {
        let mut b = value as u8;
        unsafe { self.transfer(&mut b, 1) }
        i32::from(b)
    }
    unsafe fn word(self, mut value: i32) -> i32 {
        unsafe { self.transfer(&mut value, 4) }
        value
    }
    unsafe fn pad(self) {
        let mut zero = 0i32;
        unsafe { self.transfer(&mut zero, (-ftell(STREAM) & 3) as usize) }
    }
    unsafe fn address<T>(self, p: *const T) {
        // A saved address is a compatibility field and is never dereferenced.
        unsafe {
            self.word(p.addr() as i32);
        }
    }
    unsafe fn header(self, description: Text) -> i32 {
        let mut title = [0 as c_char; 24];
        let mut expected = [0 as c_char; 16];
        unsafe {
            if self == Write {
                ptr::copy_nonoverlapping(
                    description,
                    title.as_mut_ptr(),
                    strlen(description).min(24),
                );
            }
            self.transfer(title.as_mut_ptr(), 24);
            DoomFormatInt(
                expected.as_mut_ptr(),
                16,
                c"version %i".as_ptr(),
                G_VanillaVersionCode(),
            );
            let mut tag = expected;
            self.transfer(tag.as_mut_ptr(), 16);
            if ERROR != 0 || strncmp(expected.as_ptr(), tag.as_ptr(), 16) != 0 {
                return 0;
            }
            let mut metadata = [
                gameskill,
                gameepisode,
                gamemap,
                playeringame[0],
                playeringame[1],
                playeringame[2],
                playeringame[3],
            ];
            for v in &mut metadata {
                *v = self.byte(*v)
            }
            let high = self.byte(leveltime >> 16);
            let mid = self.byte(leveltime >> 8);
            let low = self.byte(leveltime);
            if self == Read {
                gameskill = metadata[0];
                gameepisode = metadata[1];
                gamemap = metadata[2];
                playeringame = [metadata[3], metadata[4], metadata[5], metadata[6]];
                leveltime = (high << 16) | (mid << 8) | low;
            }
            i32::from(ERROR == 0)
        }
    }
    unsafe fn image(self, s: &mut *const State, weapon: bool) {
        unsafe {
            let base = (&raw const states).cast::<State>();
            let n = if self == Write && !s.is_null() {
                s.offset_from(base) as i32
            } else {
                0
            };
            let n = self.word(n);
            if self == Read {
                if !(0..967).contains(&n) {
                    I_Error(c"Invalid savegame state %i".as_ptr(), n)
                }
                *s = if weapon && n == 0 {
                    null()
                } else {
                    base.add(n as usize)
                };
            }
        }
    }
    unsafe fn heroes(self) {
        unsafe {
            for i in 0..4 {
                if playeringame[i] == 0 {
                    continue;
                }
                self.pad();
                let p = &mut players[i];
                self.address(p.body);
                p.life = self.word(p.life);
                self.transfer(&raw mut p.cmd.forward, 4);
                let mut check = u16::from(p.cmd.check);
                self.transfer(&mut check, 2);
                p.cmd.check = check as u8;
                self.transfer(&raw mut p.cmd.chat, 2);
                self.transfer(&raw mut p.view_z, 200);
                self.address(p.message);
                self.transfer(&raw mut p.damage, 8);
                self.address(p.attacker);
                self.transfer(&raw mut p.extra, 12);
                for layer in &mut p.layers {
                    self.image(&mut layer.state, true);
                    self.transfer(&raw mut layer.tics, 12);
                }
                p.secret = self.word(p.secret);
                if self == Read {
                    p.body = null_mut();
                    p.message = null();
                    p.attacker = null_mut();
                }
            }
        }
    }
    unsafe fn height(self, p: &mut i32) {
        let mut h = (*p >> 16) as i16;
        unsafe { self.transfer(&mut h, 2) }
        if self == Read {
            *p = i32::from(h) << 16
        }
    }
    unsafe fn world(self) {
        unsafe {
            for i in 0..numsectors as usize {
                let s = &mut *sectors.add(i);
                self.height(&mut s.floor);
                self.height(&mut s.ceiling);
                self.transfer(&raw mut s.flat, 10);
                if self == Read {
                    s.action = null_mut();
                    s.target = null_mut();
                }
            }
            for i in 0..numlines as usize {
                let w = &mut *lines.add(i);
                self.transfer(&raw mut w.flags, 6);
                for face in w.faces {
                    if face < 0 {
                        continue;
                    }
                    let s = &mut *sides.add(face as usize);
                    self.height(&mut s.dx);
                    self.height(&mut s.dy);
                    self.transfer(&raw mut s.top, 6);
                }
            }
        }
    }

    unsafe fn thinker(self, t: &Thinker) -> bool {
        unsafe {
            self.address(t.prev);
            self.address(t.next);
            self.word(t.action.addr() as i32) != 0
        }
    }
    unsafe fn entity(self, m: &mut Actor) {
        unsafe {
            self.thinker(&m.thinker);
            self.transfer(&raw mut m.x, 12);
            self.address(m.snext);
            self.address(m.sprev);
            self.transfer(&raw mut m.angle, 12);
            self.address(m.bnext);
            self.address(m.bprev);
            self.address(m.subsector);
            self.transfer(&raw mut m.floor, 36);
            self.address(m.info);
            m.tics = self.word(m.tics);
            self.image(&mut m.state, false);
            self.transfer(&raw mut m.flags, 16);
            self.address(m.target);
            self.transfer(&raw mut m.reaction, 8);
            let base = (&raw mut players).cast::<Player>();
            let id = if self == Write && !m.player.is_null() {
                1 + m.player.offset_from(base) as i32
            } else {
                0
            };
            let id = self.word(id);
            if self == Read && id > 0 {
                if id > 4 {
                    I_Error(c"Invalid savegame player %i".as_ptr(), id)
                }
                m.player = base.add((id - 1) as usize);
                (*m.player).body = m;
            }
            self.transfer(&raw mut m.last_look, 14);
            self.address(m.tracer);
        }
    }
    unsafe fn room(self, p: &mut *mut Sector) {
        unsafe {
            let n = if self == Read {
                0
            } else {
                p.offset_from(sectors) as i32
            };
            let n = self.word(n);
            if self == Read {
                if !(0..numsectors).contains(&n) {
                    I_Error(c"Invalid savegame sector %i".as_ptr(), n)
                }
                *p = sectors.add(n as usize);
            }
        }
    }
    unsafe fn special(self, t: *mut Thinker, tag: usize) {
        unsafe {
            let running = self.thinker(&*t);
            // Doors and ceilings have a type before the sector reference.
            // Floors add a crush flag and store a short texture number.
            let data = t.add(1).cast::<u8>();
            match tag {
                0 | 1 => self.transfer(data, 4),
                2 => self.transfer(data, 8),
                _ => {}
            }
            let slot = data.add(if tag <= 2 { 8 } else { 0 }).cast::<*mut Sector>();
            self.room(&mut *slot);
            let fields = slot.add(1).cast::<u8>();
            match tag {
                0 => self.transfer(fields, 28),
                1 | 4 | 5 => self.transfer(fields, 20),
                2 => {
                    self.transfer(fields, 10);
                    self.transfer(fields.add(12), 8);
                }
                3 => self.transfer(fields, 40),
                _ => self.transfer(fields, 12),
            }
            if self == Read && ERROR == 0 {
                if tag <= 3 {
                    (**slot).action = t.cast()
                }
                if running || !matches!(tag, 0 | 3) {
                    (*t).action = EFFECTS[tag] as *const c_void
                }
                P_AddThinker(t);
                match tag {
                    0 => P_AddActiveCeiling(t),
                    3 => P_AddActivePlat(t),
                    _ => {}
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_WriteSaveGameHeader(desc: Text) {
    unsafe {
        Write.header(desc);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_ReadSaveGameHeader() -> i32 {
    unsafe { Read.header(null()) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_WriteSaveGameEOF() {
    unsafe {
        Write.byte(29);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_ReadSaveGameEOF() -> i32 {
    unsafe { i32::from(Read.byte(0) == 29) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_ArchivePlayers() {
    unsafe { Write.heroes() }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_UnArchivePlayers() {
    unsafe { Read.heroes() }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_ArchiveWorld() {
    unsafe { Write.world() }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_UnArchiveWorld() {
    unsafe { Read.world() }
}

unsafe fn fresh(n: usize) -> *mut u8 {
    unsafe {
        let p = Z_Malloc(n as i32, 5, null_mut());
        p.write_bytes(0, n);
        p
    }
}
unsafe fn for_thinkers(mut visit: impl FnMut(*mut Thinker)) {
    unsafe {
        let mut t = thinkercap.next;
        while t != &raw mut thinkercap {
            let next = (*t).next;
            visit(t);
            t = next;
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_ArchiveThinkers() {
    unsafe {
        for_thinkers(|t| {
            if (*t).action == P_MobjThinker as *const c_void {
                Write.byte(1);
                Write.pad();
                Write.entity(&mut *t.cast::<Actor>());
            }
        });
        Write.byte(0);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_UnArchiveThinkers() {
    unsafe {
        for_thinkers(|t| {
            if (*t).action == P_MobjThinker as *const c_void {
                P_RemoveMobj(t.cast());
            } else {
                Z_Free(t)
            }
        });
        P_InitThinkers();
        while ERROR == 0 {
            match Read.byte(0) {
                0 => return,
                1 => Read.pad(),
                tag => I_Error(c"Unknown tclass %i in savegame".as_ptr(), tag),
            }
            let m = fresh(size_of::<Actor>()).cast::<Actor>();
            Read.entity(&mut *m);
            if ERROR != 0 {
                return;
            }
            let kind = (*m).kind;
            if !(0..137).contains(&kind) {
                I_Error(c"Invalid savegame actor %i".as_ptr(), kind)
            }
            P_SetThingPosition(m);
            (*m).info = &raw const mobjinfo[kind as usize];
            let s = *(*m).subsector.cast::<*mut Sector>();
            (*m).floor = (*s).floor;
            (*m).ceiling = (*s).ceiling;
            (*m).thinker.action = P_MobjThinker as *const c_void;
            P_AddThinker(m.cast());
        }
    }
}

const EFFECTS: [unsafe extern "C" fn(*mut Thinker); 7] = [
    T_MoveCeiling,
    T_VerticalDoor,
    T_MoveFloor,
    T_PlatRaise,
    T_LightFlash,
    T_StrobeFlash,
    T_Glow,
];
const SIZES: [usize; 7] = [72, 64, 64, 72, 56, 56, 48];

#[unsafe(no_mangle)]
unsafe extern "C" fn P_ArchiveSpecials() {
    unsafe {
        for_thinkers(|t| {
            let tag = if (*t).action.is_null() {
                (0..30).any(|i| activeceilings[i] == t).then_some(0)
            } else {
                EFFECTS
                    .iter()
                    .position(|&action| action as *const c_void == (*t).action)
            };
            if let Some(tag) = tag {
                Write.byte(tag as i32);
                Write.pad();
                Write.special(t, tag);
            }
        });
        Write.byte(7);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_UnArchiveSpecials() {
    unsafe {
        while ERROR == 0 {
            let tag = Read.byte(7);
            if tag == 7 {
                return;
            }
            if tag > 7 {
                I_Error(
                    c"P_UnarchiveSpecials:Unknown tclass %i in savegame".as_ptr(),
                    tag,
                )
            }
            Read.pad();
            let tag = tag as usize;
            Read.special(fresh(SIZES[tag]).cast(), tag);
        }
    }
}
