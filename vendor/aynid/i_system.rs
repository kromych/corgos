// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_void};
use core::ptr;

type Text = *const c_char;
type Callback = unsafe extern "C" fn();

struct Hook {
    run: Callback,
    on_error: bool,
    next: *const Hook,
}

static mut HOOKS: *const Hook = ptr::null();
static mut QUITTING: bool = false;

unsafe extern "C" {
    static myargc: i32;
    static myargv: *const Text;
    fn malloc(bytes: usize) -> *mut c_void;
    fn atoi(s: Text) -> i32;
    fn puts(s: Text) -> i32;
    fn putchar(c: i32) -> i32;
    fn strcasecmp(a: Text, b: Text) -> i32;
    fn M_CheckParmWithArgs(key: Text, count: i32) -> i32;
    fn M_StrToInt(s: Text, out: *mut i32) -> i32;
    fn I_Error(msg: Text, ...) -> !;
    fn DoomZoneLog(base: *mut c_void, n: i32);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_AtExit(run: Callback, on_error: i32) {
    unsafe {
        let entry = malloc(size_of::<Hook>()).cast::<Hook>();
        if entry.is_null() {
            I_Error(c"Cannot register exit callback".as_ptr())
        }
        entry.write(Hook {
            run,
            on_error: on_error != 0,
            next: HOOKS,
        });
        HOOKS = entry;
    }
}

unsafe fn finish(failed: bool) {
    unsafe {
        let mut current = HOOKS;
        while let Some(hook) = current.as_ref() {
            if !failed || hook.on_error {
                (hook.run)();
            }
            current = hook.next;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn I_Quit() {
    unsafe { finish(false) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn DoomQuitError() {
    unsafe { finish(true) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn DoomBeginError() -> i32 {
    unsafe {
        let previous = QUITTING;
        QUITTING = true;
        i32::from(previous)
    }
}
#[unsafe(no_mangle)]
extern "C" fn I_Tactile(_: i32, _: i32, _: i32) {}
#[unsafe(no_mangle)]
extern "C" fn I_ConsoleStdout() -> i32 {
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_ZoneBase(bytes: *mut i32) -> *mut c_void {
    unsafe {
        let pos = M_CheckParmWithArgs(c"-mb".as_ptr(), 1);
        let mb = if pos > 0 {
            atoi(*myargv.add(pos as usize + 1))
        } else {
            6
        };
        let n = mb.wrapping_mul(1024 * 1024);
        *bytes = n;
        let base = malloc(n as usize);
        if base.is_null() {
            I_Error(c"Unable to allocate %i MiB of RAM for zone".as_ptr(), mb)
        }
        DoomZoneLog(base, n);
        base
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_PrintBanner(msg: Text) {
    unsafe {
        let len = CStr::from_ptr(msg).count_bytes();
        for _ in len / 2..35 {
            putchar(32);
        }
        puts(msg);
    }
}
#[unsafe(no_mangle)]
extern "C" fn I_PrintDivider() {
    unsafe {
        for _ in 0..75 {
            putchar(i32::from(b'='));
        }
        putchar(10);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn I_PrintStartupBanner(msg: Text) {
    unsafe {
        I_PrintDivider();
        I_PrintBanner(msg);
        I_PrintDivider();
        for line in [
            c" Doom Generic is free software, covered by the GNU General Public",
            c" License.  There is NO warranty; not even for MERCHANTABILITY or FITNESS",
            c" FOR A PARTICULAR PURPOSE. You are welcome to change and distribute",
            c" copies under certain conditions. See the source for more information.",
        ] {
            puts(line.as_ptr());
        }
        I_PrintDivider();
    }
}

type Dump = [u8; 10];
const DOS: Dump = [0x57, 0x92, 0x19, 0, 0xf4, 6, 0x70, 0, 0x16, 0];
const WIN: Dump = [0x9e, 0x0f, 0xc9, 0, 0x65, 4, 0x70, 0, 0x16, 0];
const DOSBOX: Dump = [0, 0, 0, 0xf1, 0, 0, 0, 0, 7, 0];
static mut MEMORY: Option<Dump> = None;

unsafe fn select_memory() -> Dump {
    unsafe {
        let pos = M_CheckParmWithArgs(c"-setmem".as_ptr(), 1);
        if pos == 0 {
            return DOS;
        }
        let start = pos as usize + 1;
        let arg = *myargv.add(start);
        for (name, data) in [(c"dos622", DOS), (c"dos71", WIN), (c"dosbox", DOSBOX)] {
            if strcasecmp(arg, name.as_ptr()) == 0 {
                return data;
            }
        }
        let mut custom = [0; 10];
        // Keep the two increments per argument in the original.
        for (slot, i) in custom.iter_mut().step_by(2).zip(start..myargc as usize) {
            let s = *myargv.add(i);
            if *s.cast::<u8>() == b'-' {
                break;
            }
            let mut value = 0;
            M_StrToInt(s, &mut value);
            *slot = value as u8;
        }
        custom
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_GetMemoryValue(start: u32, dst: *mut u8, size: i32) -> i32 {
    unsafe {
        let memory = match MEMORY {
            Some(bytes) => bytes,
            None => {
                let bytes = select_memory();
                MEMORY = Some(bytes);
                bytes
            }
        };
        if !matches!(size, 1 | 2 | 4) || start > (10 - size) as u32 {
            return 0;
        }
        memory
            .as_ptr()
            .add(start as usize)
            .copy_to_nonoverlapping(dst, size as usize);
        1
    }
}
