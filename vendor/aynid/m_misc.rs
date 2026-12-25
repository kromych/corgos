// Copyright (C) 1993-1996 Id Software, Inc., 1993-2008 Raven Software,
// 2005-2014 Simon Howard. SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_long, c_void};
use core::{ptr, slice};

type Text = *const c_char;
type Buffer = *mut c_char;
type File = *mut c_void;

unsafe extern "C" {
    fn DoomMkdir(path: Text, mode: i32);
    fn DoomDirectoryError() -> i32;
    fn DoomTempDirectory() -> Text;
    fn DoomPathSeparator() -> i32;
    fn DoomTruncated(path: Text, lump: Text);
    fn DoomScanInt(s: Text, fmt: Text, out: *mut i32) -> i32;
    fn fopen(path: Text, mode: Text) -> File;
    fn fclose(f: File) -> i32;
    fn fseek(f: File, pos: c_long, origin: i32) -> i32;
    fn ftell(f: File) -> c_long;
    fn fwrite(data: *const u8, width: usize, count: usize, f: File) -> usize;
    fn fread(data: *mut u8, width: usize, count: usize, f: File) -> usize;
    fn Z_Malloc(n: i32, tag: i32, user: *mut c_void) -> *mut u8;
    fn I_Error(msg: Text, ...) -> !;
    fn malloc(n: usize) -> Buffer;
    fn strdup(s: Text) -> Buffer;
    fn toupper(c: i32) -> i32;
    fn strncasecmp(a: Text, b: Text, n: usize) -> i32;
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_MakeDirectory(path: Text) {
    unsafe { DoomMkdir(path, 0o755) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_FileExists(path: Text) -> i32 {
    unsafe {
        let f = fopen(path, c"r".as_ptr());
        if f.is_null() {
            return DoomDirectoryError();
        }
        fclose(f);
        1
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_FileLength(f: File) -> c_long {
    unsafe {
        let pos = ftell(f);
        fseek(f, 0, 2);
        let n = ftell(f);
        fseek(f, pos, 0);
        n
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_WriteFile(path: Text, data: *const u8, n: i32) -> i32 {
    unsafe {
        let f = fopen(path, c"wb".as_ptr());
        if f.is_null() {
            return 0;
        }
        let count = fwrite(data, 1, n as usize, f);
        fclose(f);
        i32::from(count == n as usize)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_ReadFile(path: Text, data: *mut *mut u8) -> i32 {
    unsafe {
        let f = fopen(path, c"rb".as_ptr());
        if f.is_null() {
            I_Error(c"Couldn't read file %s".as_ptr(), path)
        }
        let n = M_FileLength(f) as i32;
        let buf = Z_Malloc(n, 1, ptr::null_mut());
        let count = fread(buf, 1, n as usize, f);
        fclose(f);
        if count != n as usize {
            I_Error(c"Couldn't read file %s".as_ptr(), path)
        }
        *data = buf;
        n
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_TempFile(name: Text) -> Buffer {
    unsafe {
        let sep = [DoomPathSeparator() as c_char, 0];
        let parts = [DoomTempDirectory(), sep.as_ptr(), name];
        DoomJoin(parts.as_ptr(), parts.len())
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StrToInt(s: Text, result: *mut i32) -> i32 {
    for fmt in [c" 0x%x", c" 0X%x", c" 0%o", c" %d"] {
        if unsafe { DoomScanInt(s, fmt.as_ptr(), result) } == 1 {
            return 1;
        }
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_ExtractFileBase(path: Text, dst: *mut u8) {
    unsafe {
        let s = CStr::from_ptr(path).to_bytes();
        let sep = DoomPathSeparator() as u8;
        let start = s[..s.len().saturating_sub(1)]
            .iter()
            .rposition(|&c| c == sep)
            .map_or(0, |i| i + 1);
        dst.write_bytes(0, 8);
        for (i, &c) in s[start..].iter().enumerate() {
            if c == b'.' {
                break;
            }
            if i == 8 {
                DoomTruncated(path.add(start), dst.cast());
                break;
            }
            *dst.add(i) = toupper(i32::from(c)) as u8;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_ForceUppercase(mut p: *mut u8) {
    unsafe {
        while *p != 0 {
            *p = toupper(i32::from(*p)) as u8;
            p = p.add(1);
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StrCaseStr(s: Buffer, part: Text) -> Buffer {
    unsafe {
        let n = CStr::from_ptr(s).count_bytes();
        let m = CStr::from_ptr(part).count_bytes();
        if n < m {
            return ptr::null_mut();
        }
        for i in 0..=n - m {
            if strncasecmp(s.add(i), part, m) == 0 {
                return s.add(i);
            }
        }
        ptr::null_mut()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StringDuplicate(s: Text) -> Buffer {
    unsafe {
        let p = strdup(s);
        if p.is_null() {
            I_Error(c"Failed to duplicate string".as_ptr())
        }
        p
    }
}
unsafe fn buffer(n: usize) -> *mut u8 {
    unsafe {
        let p = malloc(n);
        if p.is_null() {
            I_Error(c"Cannot allocate string".as_ptr())
        }
        p.cast()
    }
}

// Count non-overlapping matches, then write directly into the caller-owned buffer.
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StringReplace(s: Text, part: Text, value: Text) -> Buffer {
    unsafe {
        let src = CStr::from_ptr(s).to_bytes();
        let needle = CStr::from_ptr(part).to_bytes();
        let replacement = CStr::from_ptr(value).to_bytes();
        if needle.is_empty() {
            return M_StringDuplicate(s);
        }
        let mut rest = src;
        let mut needed = src.len() + 1;
        while !rest.is_empty() {
            if let Some(tail) = rest.strip_prefix(needle) {
                rest = tail;
                needed = needed - needle.len() + replacement.len();
            } else {
                rest = &rest[1..];
            }
        }
        let result = buffer(needed);
        let mut out = result;
        rest = src;
        while !rest.is_empty() {
            if let Some(tail) = rest.strip_prefix(needle) {
                replacement
                    .as_ptr()
                    .copy_to_nonoverlapping(out, replacement.len());
                out = out.add(replacement.len());
                rest = tail;
            } else {
                *out = rest[0];
                out = out.add(1);
                rest = &rest[1..];
            }
        }
        *out = 0;
        result.cast()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StringCopy(dst: Buffer, src: Text, size: usize) -> i32 {
    if size == 0 {
        return 0;
    }
    unsafe {
        let mut i = 0;
        while i + 1 < size && *src.add(i) != 0 {
            *dst.add(i) = *src.add(i);
            i += 1;
        }
        dst.add(i).write_bytes(0, size - i);
        i32::from(*src.add(i) == 0)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StringConcat(dst: Buffer, src: Text, size: usize) -> i32 {
    unsafe {
        let pos = CStr::from_ptr(dst).count_bytes();
        if pos >= size {
            return 0;
        }
        M_StringCopy(dst.add(pos), src, size - pos)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StringStartsWith(s: Text, prefix: Text) -> i32 {
    unsafe {
        let bytes = CStr::from_ptr(s).to_bytes();
        let prefix = CStr::from_ptr(prefix).to_bytes();
        i32::from(bytes.len() > prefix.len() && bytes.starts_with(prefix))
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_StringEndsWith(s: Text, suffix: Text) -> i32 {
    unsafe {
        let bytes = CStr::from_ptr(s).to_bytes();
        i32::from(bytes.ends_with(CStr::from_ptr(suffix).to_bytes()))
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn DoomJoin(parts: *const Text, count: usize) -> Buffer {
    unsafe {
        let parts = slice::from_raw_parts(parts, count);
        let size = parts
            .iter()
            .map(|&p| CStr::from_ptr(p).count_bytes())
            .sum::<usize>()
            + 1;
        let result = buffer(size);
        let mut out = result;
        for &p in parts {
            let bytes = CStr::from_ptr(p).to_bytes();
            bytes.as_ptr().copy_to_nonoverlapping(out, bytes.len());
            out = out.add(bytes.len());
        }
        *out = 0;
        result.cast()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn DoomFormatLength(buf: Buffer, size: usize, result: i32) -> i32 {
    if size == 0 {
        return 0;
    }
    if result >= 0 && (result as usize) < size {
        return result;
    }
    unsafe { *buf.add(size - 1) = 0 }
    (size - 1) as i32
}
