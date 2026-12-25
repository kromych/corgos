// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::ffi::{c_char, c_void};
use core::ptr::{copy_nonoverlapping, null_mut};
use core::slice;

type Palette = [[u8; 3]; 256];
type Table = [[u8; 256]; 256];
type Init = unsafe extern "C" fn(&Palette);
type Draw = unsafe extern "C" fn(i32, i32, i32, i32) -> i32;

#[repr(C)]
struct Mode {
    width: i32,
    height: i32,
    init: Option<Init>,
    draw: Draw,
    poor: i32,
}

unsafe extern "C" {
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut Table;
    fn Z_Free(p: *mut Table);
    fn M_CheckParm(name: *const c_char) -> i32;
    fn puts(text: *const c_char) -> i32;
}

static mut SOURCE: *const u8 = core::ptr::null();
static mut TARGET: *mut u8 = null_mut();
static mut PITCH: usize = 0;
static mut FIFTH: *mut Table = null_mut();
static mut TWO_FIFTHS: *mut Table = null_mut();
static mut HALF: *mut Table = null_mut();

#[unsafe(no_mangle)]
pub unsafe extern "C" fn I_InitScale(src: *const u8, dst: *mut u8, stride: i32) {
    unsafe {
        SOURCE = src;
        TARGET = dst;
        PITCH = stride as usize;
    }
}

fn closest(p: &Palette, rgb: [i32; 3]) -> u8 {
    let mut best = 0;
    let mut distance = i32::MAX;
    for (i, &[r, g, b]) in p.iter().enumerate() {
        let dr = rgb[0] - i32::from(r);
        let dg = rgb[1] - i32::from(g);
        let db = rgb[2] - i32::from(b);
        let d = dr * dr + dg * dg + db * db;
        if d < distance {
            best = i as u8;
            distance = d;
            if d == 0 {
                break;
            }
        }
    }
    best
}

unsafe fn table(p: &Palette, weight: i32) -> *mut Table {
    unsafe {
        let lookup = Z_Malloc(65536, 1, null_mut());
        for (a, first) in p.iter().enumerate() {
            for (b, second) in p.iter().enumerate() {
                let rgb = core::array::from_fn(|i| {
                    (i32::from(first[i]) * weight + i32::from(second[i]) * (100 - weight)) / 100
                });
                (*lookup)[a][b] = closest(p, rgb);
            }
        }
        lookup
    }
}

unsafe extern "C" fn stretch_tables(p: &Palette) {
    unsafe {
        if FIFTH.is_null() {
            puts(c"I_InitStretchTables: Generating lookup tables....".as_ptr());
            FIFTH = table(p, 20);
            TWO_FIFTHS = table(p, 40);
        }
    }
}
unsafe extern "C" fn half_table(p: &Palette) {
    unsafe {
        if HALF.is_null() {
            puts(c"I_InitSquashTable: Generating lookup table..".as_ptr());
            HALF = table(p, 50);
        }
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn I_ResetScaleTables(p: &Palette) {
    unsafe {
        if !FIFTH.is_null() {
            Z_Free(FIFTH);
            Z_Free(TWO_FIFTHS);
            puts(c"I_ResetScaleTables: Regenerating lookup tables..".as_ptr());
            FIFTH = table(p, 20);
            TWO_FIFTHS = table(p, 40);
        }
        if !HALF.is_null() {
            Z_Free(HALF);
            puts(c"I_ResetScaleTables: Regenerating lookup table..".as_ptr());
            HALF = table(p, 50);
        }
    }
}

// Only pixels spanning a source boundary need palette interpolation.
// Represent coverage in fifths, except for the half-pixel at 800x600.
unsafe fn sample(at: usize, step: usize, coverage: usize, span: usize) -> u8 {
    unsafe {
        let first = *SOURCE.add(at);
        if coverage >= span {
            return first;
        }
        let a = usize::from(first);
        let b = usize::from(*SOURCE.add(at + step));
        match (span, coverage) {
            (2, _) => (*HALF)[a][b],
            (_, 1) => (*FIFTH)[a][b],
            (_, 2) => (*TWO_FIFTHS)[a][b],
            (_, 3) => (*TWO_FIFTHS)[b][a],
            _ => (*FIFTH)[b][a],
        }
    }
}

unsafe fn repeat(first: *mut u8, width: usize, n: usize) {
    unsafe {
        for i in 1..n {
            copy_nonoverlapping(first, first.add(i * PITCH), width);
        }
    }
}

unsafe extern "C" fn scale<const N: usize>(x: i32, y: i32, r: i32, b: i32) -> i32 {
    unsafe {
        let width = (r - x) as usize * N;
        for j in y as usize..b as usize {
            let dst = TARGET.add((j * PITCH + x as usize) * N);
            let line = slice::from_raw_parts_mut(dst, width);
            for (i, pixels) in line.as_chunks_mut::<N>().0.iter_mut().enumerate() {
                pixels.fill(*SOURCE.add(j * 320 + x as usize + i));
            }
            repeat(dst, width, N);
        }
    }
    1
}

unsafe extern "C" fn stretch<const N: usize>(x: i32, y: i32, r: i32, b: i32) -> i32 {
    if (x, y, r, b) != (0, 0, 320, 200) {
        return 0;
    }
    unsafe {
        let scan = N == 5 && M_CheckParm(c"-scanline".as_ptr()) > 0;
        let period = N * 6;
        for j in 0..N * 240 {
            let line = slice::from_raw_parts_mut(TARGET.add(j * PITCH), N * 320);
            if scan && j % 3 == 2 {
                line.fill(0);
                continue;
            }
            let row = 5 * j / period;
            let coverage = period - 5 * j % period;
            for (i, pixels) in line.as_chunks_mut::<N>().0.iter_mut().enumerate() {
                pixels.fill(sample(row * 320 + i, 320, coverage, 5));
            }
        }
    }
    1
}

unsafe extern "C" fn squash<const N: usize>(x: i32, y: i32, r: i32, b: i32) -> i32 {
    if (x, y, r, b) != (0, 0, 320, 200) {
        return 0;
    }
    let (width, period, span) = if N == 3 {
        (800, 5, 2)
    } else {
        (N * 256, N * 4, 5)
    };
    unsafe {
        for j in 0..200 {
            let dst = TARGET.add(j * PITCH * N);
            for (i, pixel) in slice::from_raw_parts_mut(dst, width).iter_mut().enumerate() {
                let pos = i * span;
                *pixel = sample(j * 320 + pos / period, 1, period - pos % period, span);
            }
            repeat(dst, width, N);
        }
    }
    1
}

macro_rules! modes {
    ($n:literal,$normal:ident,$tall:ident,$narrow:ident) => {
        #[unsafe(no_mangle)]
        static $normal: Mode = Mode {
            width: 320 * $n,
            height: 200 * $n,
            init: None,
            draw: scale::<$n>,
            poor: 0,
        };
        #[unsafe(no_mangle)]
        static $tall: Mode = Mode {
            width: 320 * $n,
            height: 240 * $n,
            init: Some(stretch_tables),
            draw: stretch::<$n>,
            poor: ($n == 1) as i32,
        };
        #[unsafe(no_mangle)]
        static $narrow: Mode = Mode {
            width: if $n == 3 { 800 } else { 256 * $n },
            height: 200 * $n,
            init: Some(if $n == 3 { half_table } else { stretch_tables }),
            draw: squash::<$n>,
            poor: ($n == 1) as i32,
        };
    };
}
modes!(1, mode_scale_1x, mode_stretch_1x, mode_squash_1x);
modes!(2, mode_scale_2x, mode_stretch_2x, mode_squash_2x);
modes!(3, mode_scale_3x, mode_stretch_3x, mode_squash_3x);
modes!(4, mode_scale_4x, mode_stretch_4x, mode_squash_4x);
modes!(5, mode_scale_5x, mode_stretch_5x, mode_squash_5x);
