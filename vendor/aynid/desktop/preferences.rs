// SPDX-License-Identifier: GPL-2.0-or-later
//! Settings shared by desktop ports. Bindings use raylib keyboard codes.
use super::{Text, free};
use core::ffi::{CStr, c_char, c_void};
use core::ptr;

unsafe extern "C" {
    fn DoomPreferencesPath() -> Text;
    fn DoomTempPath(path: Text) -> *mut c_char;
    fn DoomReplaceFile(tmp: Text, path: Text) -> i32;
    fn fopen(path: Text, mode: Text) -> *mut c_void;
    fn fread(p: *mut c_void, width: usize, n: usize, file: *mut c_void) -> usize;
    fn fwrite(p: *const c_void, width: usize, n: usize, file: *mut c_void) -> usize;
    fn fclose(file: *mut c_void) -> i32;
    fn remove(path: Text) -> i32;
    fn DoomFormatInt(p: *mut c_char, n: usize, fmt: Text, i: i32);
    fn R_GetRenderPreference() -> i32;
    fn R_GetArtPreference() -> i32;
    fn R_GetFilterPreference() -> i32;
    static mut musicVolume: i32;
    static mut sfxVolume: i32;
    static mut mouseSensitivity: i32;
    static mut screenblocks: i32;
    static mut detailLevel: i32;
    static mut showMessages: i32;
    static mut usegamma: i32;
}

const NAMES: [&str; 18] = [
    "render_scale",
    "art_scale",
    "mmpx",
    "music_volume",
    "sfx_volume",
    "mouse_sensitivity",
    "screenblocks",
    "detaillevel",
    "show_messages",
    "usegamma",
    "key_forward",
    "key_backward",
    "key_left",
    "key_right",
    "key_use",
    "key_fire",
    "key_run",
    "always_run",
];
static mut PREFS: [i32; NAMES.len()] = [
    4, 8, 0, 8, 8, 5, 10, 0, 1, 0, 87, 83, 65, 68, 69, 341, 340, 0,
];
static mut PATH: Text = ptr::null();

#[unsafe(export_name = "DesktopPreference")]
extern "C" fn preference(i: i32, fallback: i32) -> i32 {
    unsafe { PREFS[..].get(i as usize).copied().unwrap_or(fallback) }
}

pub(super) fn toggle_run() {
    unsafe { PREFS[17] ^= 1 }
}

pub(super) fn binding(k: usize) -> Option<u8> {
    const ACTIONS: [u8; 7] = [173, 175, 160, 161, 162, 163, 182];
    unsafe {
        PREFS[10..17]
            .iter()
            .position(|&key| key == k as i32)
            .map(|i| ACTIONS[i])
    }
}

fn parse(line: &[u8]) -> Option<(usize, i32)> {
    let line = core::str::from_utf8(line).ok()?;
    let (key, value) = line.strip_suffix('\r').unwrap_or(line).split_once('=')?;
    let i = NAMES.iter().position(|&name| name == key)?;
    if value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i32 = value.parse().ok()?;
    let valid = match i {
        0 | 1 => matches!(n, 1 | 2 | 4) || (i == 1 && n == 8),
        2 | 7 | 8 | 17 => n <= 1,
        3 | 4 => n <= 15,
        5 => n <= 9,
        6 => (3..=11).contains(&n),
        9 => n <= 4,
        _ => matches!(n,32..=96 | 340..=346),
    };
    valid.then_some((i, n))
}

pub(super) unsafe fn restore() {
    unsafe {
        PATH = DoomPreferencesPath();
        if PATH.is_null() {
            return;
        }
        let file = fopen(PATH, c"rb".as_ptr());
        if file.is_null() {
            return;
        }
        let mut buf = [0u8; 4096];
        let n = fread(buf.as_mut_ptr().cast(), 1, buf.len(), file);
        fclose(file);
        if n == buf.len() {
            PATH = ptr::null();
            return;
        }
        for (i, value) in buf[..n].split(|&b| b == b'\n').filter_map(parse) {
            PREFS[i] = value;
        }
        musicVolume = PREFS[3];
        sfxVolume = PREFS[4];
        mouseSensitivity = PREFS[5];
        screenblocks = PREFS[6];
        detailLevel = PREFS[7];
        showMessages = PREFS[8];
        usegamma = PREFS[9];
    }
}

#[unsafe(export_name = "DesktopRemember")]
pub(super) extern "C" fn remember() {
    unsafe {
        if PATH.is_null() {
            return;
        }
        if R_GetRenderPreference() != 0 {
            PREFS[0] = R_GetRenderPreference();
            PREFS[1] = R_GetArtPreference();
            PREFS[2] = R_GetFilterPreference();
        }
        PREFS[3] = musicVolume;
        PREFS[4] = sfxVolume;
        PREFS[5] = mouseSensitivity;
        PREFS[6] = screenblocks;
        PREFS[7] = detailLevel;
        PREFS[8] = showMessages;
        PREFS[9] = usegamma;
        let tmp = DoomTempPath(PATH);
        if tmp.is_null() {
            return;
        }
        let file = fopen(tmp, c"wb".as_ptr());
        if !file.is_null() {
            let ok = NAMES.iter().zip(PREFS).all(|(name, n)| {
                let mut number = [0; 16];
                DoomFormatInt(number.as_mut_ptr(), number.len(), c"=%i\n".as_ptr(), n);
                let bytes = CStr::from_ptr(number.as_ptr()).to_bytes();
                fwrite(name.as_ptr().cast(), 1, name.len(), file) == name.len()
                    && fwrite(bytes.as_ptr().cast(), 1, bytes.len(), file) == bytes.len()
            });
            if fclose(file) != 0 || !ok || DoomReplaceFile(tmp, PATH) != 0 {
                remove(tmp);
            }
        }
        free(tmp.cast());
    }
}
