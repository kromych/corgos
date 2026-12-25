// SPDX-License-Identifier: GPL-2.0-or-later
//! No-std C runtime and host platform adapter for AllYouNeedIsDoom on CorgOS.
//! Replaces the C platform glue (`files.c`, `interop.c`, `abi.c`, libc) in Rust
//! using `alloc` and fixed-signature POSIX hooks provided by `/bin/aynid`.

use alloc::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use alloc::format;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use core::ptr;

type Text = *const c_char;

const ALLOC_HDR: usize = 16;

unsafe extern "C" {
    fn aynid_write(fd: i32, data: *const u8, len: usize) -> isize;
    fn aynid_rename(old: Text, new: Text) -> i32;
    fn aynid_getpid() -> u32;
    fn aynid_errno_is_dir() -> i32;
    fn fopen(path: Text, mode: Text) -> *mut c_void;
    fn fread(dst: *mut c_void, width: usize, count: usize, f: *mut c_void) -> usize;
    fn fwrite(src: *const c_void, width: usize, count: usize, f: *mut c_void) -> usize;
    fn fseek(f: *mut c_void, off: c_long, origin: c_int) -> c_int;
    fn ftell(f: *mut c_void) -> c_long;
    fn fclose(f: *mut c_void) -> c_int;
    fn aynid_ferror(f: *mut c_void) -> c_int;
    fn aynid_fflush(f: *mut c_void) -> c_int;
    fn DoomMkdir(path: Text, mode: i32);
    fn exit(code: i32) -> !;

    // Engine callbacks from `m_misc.rs` and `i_system.rs`.
    fn DoomFormatLength(buf: *mut c_char, size: usize, result: i32) -> i32;
    fn DoomBeginError() -> i32;
    fn DoomQuitError();
    fn M_FileExists(path: Text) -> i32;
}

// ============================================================================
// Heap allocator (`malloc` / `calloc` / `realloc` / `free`) with 16-byte header
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(bytes: usize) -> *mut c_void {
    let total = match bytes.checked_add(ALLOC_HDR) {
        Some(t) => t,
        None => return ptr::null_mut(),
    };
    let Ok(layout) = Layout::from_size_align(total, ALLOC_HDR) else {
        return ptr::null_mut();
    };
    unsafe {
        let raw = alloc(layout);
        if raw.is_null() {
            return ptr::null_mut();
        }
        raw.cast::<usize>().write(bytes);
        raw.add(ALLOC_HDR).cast()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn calloc(count: usize, width: usize) -> *mut c_void {
    let Some(bytes) = count.checked_mul(width) else {
        return ptr::null_mut();
    };
    let Some(total) = bytes.checked_add(ALLOC_HDR) else {
        return ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(total, ALLOC_HDR) else {
        return ptr::null_mut();
    };
    unsafe {
        let raw = alloc_zeroed(layout);
        if raw.is_null() {
            return ptr::null_mut();
        }
        raw.cast::<usize>().write(bytes);
        raw.add(ALLOC_HDR).cast()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    unsafe {
        let raw = p.cast::<u8>().sub(ALLOC_HDR);
        let old_bytes = raw.cast::<usize>().read();
        if let Ok(layout) = Layout::from_size_align(old_bytes + ALLOC_HDR, ALLOC_HDR) {
            dealloc(raw, layout);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(p: *mut c_void, new_bytes: usize) -> *mut c_void {
    if p.is_null() {
        return unsafe { malloc(new_bytes) };
    }
    if new_bytes == 0 {
        unsafe { free(p) };
        return ptr::null_mut();
    }
    unsafe {
        let raw = p.cast::<u8>().sub(ALLOC_HDR);
        let old_bytes = raw.cast::<usize>().read();
        let next = malloc(new_bytes);
        if next.is_null() {
            return ptr::null_mut();
        }
        ptr::copy_nonoverlapping(p.cast::<u8>(), next.cast::<u8>(), old_bytes.min(new_bytes));
        free(p);
        next
    }
}

// ============================================================================
// String / character / number routines
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: Text) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut n = 0usize;
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
    }
    n
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcmp(a: Text, b: Text) -> i32 {
    let mut i = 0usize;
    unsafe {
        loop {
            let ca = *a.add(i) as u8;
            let cb = *b.add(i) as u8;
            if ca != cb || ca == 0 {
                return i32::from(ca) - i32::from(cb);
            }
            i += 1;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncmp(a: Text, b: Text, n: usize) -> i32 {
    unsafe {
        for i in 0..n {
            let ca = *a.add(i) as u8;
            let cb = *b.add(i) as u8;
            if ca != cb || ca == 0 {
                return i32::from(ca) - i32::from(cb);
            }
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcasecmp(a: Text, b: Text) -> i32 {
    let mut i = 0usize;
    unsafe {
        loop {
            let ca = (*a.add(i) as u8).to_ascii_lowercase();
            let cb = (*b.add(i) as u8).to_ascii_lowercase();
            if ca != cb || ca == 0 {
                return i32::from(ca) - i32::from(cb);
            }
            i += 1;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncasecmp(a: Text, b: Text, n: usize) -> i32 {
    unsafe {
        for i in 0..n {
            let ca = (*a.add(i) as u8).to_ascii_lowercase();
            let cb = (*b.add(i) as u8).to_ascii_lowercase();
            if ca != cb || ca == 0 {
                return i32::from(ca) - i32::from(cb);
            }
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut ended = false;
    unsafe {
        for i in 0..n {
            if !ended {
                let c = *src.add(i);
                *dst.add(i) = c;
                if c == 0 {
                    ended = true;
                }
            } else {
                *dst.add(i) = 0;
            }
        }
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strrchr(s: Text, c: c_int) -> *mut c_char {
    if s.is_null() {
        return ptr::null_mut();
    }
    let target = (c as u8) as c_char;
    let mut found: *mut c_char = ptr::null_mut();
    let mut i = 0usize;
    unsafe {
        loop {
            let p = s.add(i);
            let ch = *p;
            if ch == target {
                found = p.cast_mut();
            }
            if ch == 0 {
                return found;
            }
            i += 1;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strdup(s: Text) -> *mut c_char {
    if s.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let len = strlen(s);
        let dst = malloc(len + 1).cast::<u8>();
        if dst.is_null() {
            return ptr::null_mut();
        }
        ptr::copy_nonoverlapping(s.cast::<u8>(), dst, len + 1);
        dst.cast()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomHostStrdup(s: Text) -> *mut c_char {
    unsafe { strdup(s) }
}

#[unsafe(no_mangle)]
pub extern "C" fn toupper(c: i32) -> i32 {
    if (b'a' as i32..=b'z' as i32).contains(&c) {
        c - 32
    } else {
        c
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn atoi(s: Text) -> i32 {
    if s.is_null() {
        return 0;
    }
    let bytes = unsafe { CStr::from_ptr(s).to_bytes() };
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let mut acc: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        acc = acc.wrapping_mul(10).wrapping_add(i64::from(bytes[i] - b'0'));
        i += 1;
    }
    if neg { (-acc) as i32 } else { acc as i32 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn atof(s: Text) -> f64 {
    if s.is_null() {
        return 0.0;
    }
    let bytes = unsafe { CStr::from_ptr(s).to_bytes() };
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut sign = 1.0f64;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        if bytes[i] == b'-' {
            sign = -1.0;
        }
        i += 1;
    }
    let mut val = 0.0f64;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        val = val * 10.0 + f64::from(bytes[i] - b'0');
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let mut frac = 0.1f64;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            val += f64::from(bytes[i] - b'0') * frac;
            frac *= 0.1;
            i += 1;
        }
    }
    sign * val
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomScanInt(text: Text, fmt: Text, out: *mut i32) -> i32 {
    if text.is_null() || fmt.is_null() || out.is_null() {
        return 0;
    }
    let s = unsafe { CStr::from_ptr(text).to_bytes() };
    let f = unsafe { CStr::from_ptr(fmt).to_bytes() };
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    // Check for hex or octal or decimal scan format (`%x`, `0x%x`, `%o`, `%i`, `%d`).
    let is_hex = f.windows(2).any(|w| w == b"%x" || w == b"%X");
    let is_oct = f.windows(2).any(|w| w == b"%o");
    if f.starts_with(b"0x") || f.starts_with(b"0X") {
        if s.len() >= i + 2 && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
            i += 2;
        } else {
            return 0;
        }
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let radix: u32 = if is_hex {
        if s.len() >= i + 2 && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
            i += 2;
        }
        16
    } else if is_oct {
        8
    } else if f.windows(2).any(|w| w == b"%i") {
        if s.len() >= i + 2 && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
            i += 2;
            16
        } else if s.len() > i && s[i] == b'0' {
            8
        } else {
            10
        }
    } else {
        10
    };

    let start = i;
    let mut acc: u64 = 0;
    while i < s.len() {
        let d = match s[i] {
            b'0'..=b'9' => u32::from(s[i] - b'0'),
            b'a'..=b'f' => u32::from(s[i] - b'a') + 10,
            b'A'..=b'F' => u32::from(s[i] - b'A') + 10,
            _ => break,
        };
        if d >= radix {
            break;
        }
        acc = acc.wrapping_mul(u64::from(radix)).wrapping_add(u64::from(d));
        i += 1;
    }
    if i == start {
        return 0;
    }
    let val = if neg { (-(acc as i64)) as i32 } else { acc as i32 };
    unsafe {
        *out = val;
    }
    1
}

// ============================================================================
// Printf / formatting & stderr/stdout adapters
// ============================================================================

unsafe fn format_printf(fmt: Text, args: &[usize]) -> Vec<u8> {
    if fmt.is_null() {
        return Vec::new();
    }
    let bytes = unsafe { CStr::from_ptr(fmt).to_bytes() };
    let mut out = Vec::with_capacity(bytes.len() + 32);
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    let next_arg = |idx: &mut usize| -> usize {
        let v = args.get(*idx).copied().unwrap_or(0);
        *idx += 1;
        v
    };

    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let mut zero_pad = false;
        let mut left_align = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0' => {
                    zero_pad = true;
                    i += 1;
                }
                b'-' => {
                    left_align = true;
                    i += 1;
                }
                b'+' | b' ' | b'#' => i += 1,
                _ => break,
            }
        }
        let mut width = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            width = width * 10 + usize::from(bytes[i] - b'0');
            i += 1;
        }
        let mut precision: Option<usize> = None;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let mut p = 0usize;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                p = p * 10 + usize::from(bytes[i] - b'0');
                i += 1;
            }
            precision = Some(p);
        }
        // Skip optional length modifiers (`l`, `ll`, `z`, `h`).
        while i < bytes.len() && matches!(bytes[i], b'l' | b'z' | b'h') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;

        let piece: Vec<u8> = match spec {
            b's' => {
                let p = next_arg(&mut arg_idx) as Text;
                if p.is_null() {
                    b"(null)".to_vec()
                } else {
                    let s = unsafe { CStr::from_ptr(p).to_bytes() };
                    let take = precision.map_or(s.len(), |lim| s.len().min(lim));
                    s[..take].to_vec()
                }
            }
            b'd' | b'i' => {
                let v = next_arg(&mut arg_idx) as i32;
                format!("{v}").into_bytes()
            }
            b'u' => {
                let v = next_arg(&mut arg_idx) as u32;
                format!("{v}").into_bytes()
            }
            b'x' => {
                let v = next_arg(&mut arg_idx) as u32;
                format!("{v:x}").into_bytes()
            }
            b'X' => {
                let v = next_arg(&mut arg_idx) as u32;
                format!("{v:X}").into_bytes()
            }
            b'p' => {
                let v = next_arg(&mut arg_idx);
                format!("0x{v:x}").into_bytes()
            }
            b'c' => {
                let v = next_arg(&mut arg_idx) as u8;
                alloc::vec![v]
            }
            other => alloc::vec![b'%', other],
        };

        if width > piece.len() {
            let pad = width - piece.len();
            let pad_byte = if zero_pad && !left_align { b'0' } else { b' ' };
            if left_align {
                out.extend_from_slice(&piece);
                for _ in 0..pad {
                    out.push(b' ');
                }
            } else if pad_byte == b'0' && piece.first() == Some(&b'-') {
                out.push(b'-');
                for _ in 0..pad {
                    out.push(b'0');
                }
                out.extend_from_slice(&piece[1..]);
            } else {
                for _ in 0..pad {
                    out.push(pad_byte);
                }
                out.extend_from_slice(&piece);
            }
        } else {
            out.extend_from_slice(&piece);
        }
    }
    out
}

unsafe fn write_formatted_buf(buf: *mut c_char, size: usize, bytes: &[u8]) -> i32 {
    if !buf.is_null() && size > 0 {
        let copy = bytes.len().min(size - 1);
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), copy);
            *buf.add(copy) = 0;
        }
    }
    unsafe { DoomFormatLength(buf, size, bytes.len() as i32) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn M_snprintf(
    buf: *mut c_char,
    n: usize,
    fmt: Text,
    a0: usize,
    a1: usize,
    a2: usize,
) -> c_int {
    let rendered = unsafe { format_printf(fmt, &[a0, a1, a2]) };
    unsafe { write_formatted_buf(buf, n, &rendered) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn printf(
    fmt: Text,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
) -> c_int {
    let rendered = unsafe { format_printf(fmt, &[a0, a1, a2, a3]) };
    unsafe {
        aynid_write(1, rendered.as_ptr(), rendered.len());
    }
    rendered.len() as c_int
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fprintf(
    file: *mut c_void,
    fmt: Text,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
) -> c_int {
    let rendered = unsafe { format_printf(fmt, &[a0, a1, a2, a3]) };
    unsafe {
        if file.is_null() {
            aynid_write(2, rendered.as_ptr(), rendered.len());
        } else {
            fwrite(rendered.as_ptr().cast(), 1, rendered.len(), file);
        }
    }
    rendered.len() as c_int
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn puts(s: Text) -> i32 {
    if s.is_null() {
        return 0;
    }
    unsafe {
        let len = strlen(s);
        aynid_write(1, s.cast::<u8>(), len);
        aynid_write(1, b"\n".as_ptr(), 1);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn putchar(c: i32) -> i32 {
    let b = c as u8;
    unsafe {
        aynid_write(1, &b, 1);
    }
    c
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn I_Error(fmt: Text, a0: usize, a1: usize, a2: usize) -> ! {
    unsafe {
        if DoomBeginError() != 0 {
            let warn = b"Warning: recursive call to I_Error detected.\n";
            aynid_write(2, warn.as_ptr(), warn.len());
        }
        let rendered = format_printf(fmt, &[a0, a1, a2]);
        let prefix = b"I_Error: ";
        aynid_write(2, prefix.as_ptr(), prefix.len());
        aynid_write(2, rendered.as_ptr(), rendered.len());
        aynid_write(2, b"\n".as_ptr(), 1);
        DoomQuitError();
        exit(1);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomErrorText(fmt: Text, text: Text) -> ! {
    unsafe { I_Error(fmt, text as usize, 0, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomErrorPair(fmt: Text, first: Text, second: Text) -> ! {
    unsafe { I_Error(fmt, first as usize, second as usize, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomErrorAt(fmt: Text, file: Text, line: i32) -> ! {
    unsafe { I_Error(fmt, file as usize, line as usize, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomErrorInt(fmt: Text, value: i32) -> ! {
    unsafe { I_Error(fmt, value as usize, 0, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomErrorXYZ(fmt: Text, a: i32, b: i32, c: i32) -> ! {
    unsafe { I_Error(fmt, a as usize, b as usize, c as usize) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomWarnInt(fmt: Text, value: i32) {
    let rendered = unsafe { format_printf(fmt, &[value as usize]) };
    unsafe {
        aynid_write(2, rendered.as_ptr(), rendered.len());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomFormatInt(buf: *mut c_char, n: usize, fmt: Text, value: i32) {
    let rendered = unsafe { format_printf(fmt, &[value as usize]) };
    unsafe {
        write_formatted_buf(buf, n, &rendered);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomFormatText(buf: *mut c_char, n: usize, fmt: Text, s: Text) {
    let rendered = unsafe { format_printf(fmt, &[s as usize]) };
    unsafe {
        write_formatted_buf(buf, n, &rendered);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomFormatPair(buf: *mut c_char, n: usize, fmt: Text, a: i32, b: i32) {
    let rendered = unsafe { format_printf(fmt, &[a as usize, b as usize]) };
    unsafe {
        write_formatted_buf(buf, n, &rendered);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomFormatHex3(
    buf: *mut c_char,
    n: usize,
    fmt: Text,
    a: u32,
    b: u32,
    c: u32,
) {
    let rendered = unsafe { format_printf(fmt, &[a as usize, b as usize, c as usize]) };
    unsafe {
        write_formatted_buf(buf, n, &rendered);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomShotName(out: *mut c_char, fmt: Text, index: i32, ext: Text) {
    let rendered = unsafe { format_printf(fmt, &[index as usize, ext as usize]) };
    unsafe {
        write_formatted_buf(out, 16, &rendered);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomPrintText(fmt: Text, s: Text) {
    unsafe {
        printf(fmt, s as usize, 0, 0, 0);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomPrintInt(fmt: Text, n: i32) {
    unsafe {
        printf(fmt, n as usize, 0, 0, 0);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomPrintPair(fmt: Text, a: Text, b: Text) {
    unsafe {
        printf(fmt, a as usize, b as usize, 0, 0);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomZoneLog(base: *mut c_void, bytes: i32) {
    let msg = format!("zone memory: {:p}, {:x} allocated for zone\n", base, bytes as u32);
    unsafe {
        aynid_write(1, msg.as_ptr(), msg.len());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DoomVideoLog(bits: i32, scale: i32, manual: i32) {
    let kind = if manual != 0 { "Scaling" } else { "Auto-scaling" };
    let msg = format!(
        "I_InitGraphics: framebuffer: 640x400 bpp={} DOOM 320x200 {} factor: {}\n",
        bits, kind, scale
    );
    unsafe {
        aynid_write(1, msg.as_ptr(), msg.len());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DoomPlayerLog(
    skill: i32,
    mode: i32,
    map: i32,
    episode: i32,
    player: i32,
    count: i32,
) {
    let msg = format!(
        "startskill {skill}  deathmatch: {mode}  startmap: {map}  startepisode: {episode}\nplayer {player} of {count} ({count} nodes)\n"
    );
    unsafe {
        aynid_write(1, msg.as_ptr(), msg.len());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DoomTimeLimitLog(minutes: i32) {
    let suffix = if minutes > 1 { "s" } else { "" };
    let msg = format!("Levels will end after {minutes} minute{suffix}.\n");
    unsafe {
        aynid_write(1, msg.as_ptr(), msg.len());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomTruncated(path: Text, lump: Text) {
    unsafe {
        printf(
            c"Warning: Truncated '%s' lump name to '%.8s'.\n".as_ptr(),
            path as usize,
            lump as usize,
            0,
            0,
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomDemoWarning(v: i32, expected: i32, desc: Text) {
    unsafe {
        printf(
            c"Demo is from a different game version (read %i, expected %i, %s)\n".as_ptr(),
            v as usize,
            expected as usize,
            desc as usize,
            0,
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomReportTime(tics: i32, elapsed: i32, fps: f32) {
    let whole = fps as i32;
    let tenths = ((fps - whole as f32) * 10.0) as i32;
    let msg = format!("timed {tics} gametics in {elapsed} realtics ({whole}.{tenths} fps)\n");
    unsafe {
        aynid_write(1, msg.as_ptr(), msg.len());
        DoomQuitError();
        exit(0);
    }
}

// ============================================================================
// Filesystem paths & savegame integrity (FNV-1a matching upstream `files.c`)
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn DoomDesktop() -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn DoomPathSeparator() -> c_int {
    i32::from(b'/')
}

#[unsafe(no_mangle)]
pub extern "C" fn DoomTempDirectory() -> Text {
    c"/tmp".as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn DoomDirectoryError() -> i32 {
    unsafe { aynid_errno_is_dir() }
}

unsafe fn alloc_cstr(bytes: &[u8]) -> *mut c_char {
    unsafe {
        let p = malloc(bytes.len() + 1).cast::<u8>();
        if p.is_null() {
            I_Error(c"Out of memory allocating a path".as_ptr(), 0, 0, 0);
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        *p.add(bytes.len()) = 0;
        p.cast()
    }
}

static mut PROFILE_DIR: *mut c_char = ptr::null_mut();
static mut PREFS_PATH: *mut c_char = ptr::null_mut();
static mut SAVE_CTX: u64 = 0xcbf2_9ce4_8422_2325;

unsafe fn ensure_profile_dir() -> &'static str {
    unsafe {
        if PROFILE_DIR.is_null() {
            let root = c"/root".as_ptr();
            DoomMkdir(root, 0o700);
            let dir = "/root/.aynid";
            PROFILE_DIR = alloc_cstr(dir.as_bytes());
            DoomMkdir(PROFILE_DIR, 0o700);
        }
        CStr::from_ptr(PROFILE_DIR).to_str().unwrap_or("/root/.aynid")
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomPreferencesPath() -> Text {
    unsafe {
        if PREFS_PATH.is_null() {
            let dir = ensure_profile_dir();
            let path = format!("{dir}/preferences.cfg");
            PREFS_PATH = alloc_cstr(path.as_bytes());
        }
        PREFS_PATH
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomTempPath(path: Text) -> *mut c_char {
    let base = unsafe { CStr::from_ptr(path).to_str().unwrap_or("/tmp/aynid") };
    let pid = unsafe { aynid_getpid() };
    let s = format!("{base}.{pid}.tmp");
    unsafe { alloc_cstr(s.as_bytes()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomReplaceFile(tmp: Text, path: Text) -> i32 {
    unsafe { aynid_rename(tmp, path) }
}

fn fnv1a_update(mut h: u64, data: &[u8]) -> u64 {
    for &b in data {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

unsafe fn fingerprint_file(f: *mut c_void, mut remaining: i64, h: &mut u64) -> bool {
    let mut buf = alloc::vec![0u8; 65_536];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let got = unsafe { fread(buf.as_mut_ptr().cast(), 1, want, f) };
        if got != want {
            return false;
        }
        *h = fnv1a_update(*h, &buf[..got]);
        remaining -= got as i64;
    }
    unsafe { aynid_ferror(f) == 0 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomIncludeFile(path: Text) {
    unsafe {
        let f = fopen(path, c"rb".as_ptr());
        if f.is_null() || fseek(f, 0, 2) != 0 {
            I_Error(c"Cannot measure %s".as_ptr(), path as usize, 0, 0);
        }
        let length = ftell(f);
        let size = (length as u64).to_le_bytes();
        let mut ctx = SAVE_CTX;
        ctx = fnv1a_update(ctx, &size);
        if length < 0 || fseek(f, 0, 0) != 0 || !fingerprint_file(f, length, &mut ctx) {
            fclose(f);
            I_Error(c"Cannot read %s".as_ptr(), path as usize, 0, 0);
        }
        SAVE_CTX = ctx;
        fclose(f);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomSaveDirectory(name: Text) -> *mut c_char {
    unsafe {
        let dir = ensure_profile_dir();
        let saves = format!("{dir}/saves");
        let saves_c = alloc_cstr(saves.as_bytes());
        DoomMkdir(saves_c, 0o700);
        free(saves_c.cast());

        let ctx = SAVE_CTX;
        let hash_dir = format!("{saves}/{ctx:016x}");
        let hash_c = alloc_cstr(hash_dir.as_bytes());
        DoomMkdir(hash_c, 0o700);
        free(hash_c.cast());

        let final_path = format!("{hash_dir}/");
        let out = alloc_cstr(final_path.as_bytes());
        printf(
            c"Using %s for %s saves\n".as_ptr(),
            out as usize,
            name as usize,
            0,
            0,
        );
        out
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomSealFile(f: *mut c_void) -> i32 {
    unsafe {
        if aynid_fflush(f) != 0 || aynid_ferror(f) != 0 {
            return 0;
        }
        let n = ftell(f);
        let mut tag = SAVE_CTX;
        if n <= 0 || fseek(f, 0, 0) != 0 || !fingerprint_file(f, n, &mut tag) {
            return 0;
        }
        let raw = tag.to_le_bytes();
        let ok = fseek(f, 0, 2) == 0
            && fwrite(raw.as_ptr().cast(), 1, raw.len(), f) == raw.len()
            && aynid_fflush(f) == 0
            && aynid_ferror(f) == 0;
        i32::from(ok)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomCheckFile(f: *mut c_void) -> i32 {
    unsafe {
        if fseek(f, 0, 2) != 0 {
            return 0;
        }
        let size = ftell(f);
        let mut tag = SAVE_CTX;
        if size <= 8 || fseek(f, 0, 0) != 0 {
            return 0;
        }
        let mut stored = [0u8; 8];
        let ok = fingerprint_file(f, size - 8, &mut tag)
            && fread(stored.as_mut_ptr().cast(), 1, 8, f) == 8
            && u64::from_le_bytes(stored) == tag
            && fseek(f, 0, 0) == 0;
        i32::from(ok)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DoomSearchPath(name: Text, _dir_var: Text, _path_var: Text) -> Text {
    if name.is_null() {
        return ptr::null();
    }
    let fname = unsafe { CStr::from_ptr(name).to_str().unwrap_or("") };
    for dir in ["/usr/share/doom", "/doom", "/root/.aynid", "/", "."] {
        let full = format!("{dir}/{fname}");
        let cpath = unsafe { alloc_cstr(full.as_bytes()) };
        if unsafe { M_FileExists(cpath) } != 0 {
            return cpath;
        }
        unsafe { free(cpath.cast()) };
    }
    ptr::null()
}
