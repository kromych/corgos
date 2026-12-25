// Copyright (C) 1998-2001 Free Software Foundation, Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
use core::{ffi::CStr, mem::MaybeUninit, slice};

#[repr(C)]
pub struct Context {
    state: [u32; 5],
    blocks: u32,
    buf: [u8; 64],
    count: i32,
}

impl Context {
    fn transform(&mut self) {
        let mut words = [0u32; 80];
        for (word, &bytes) in words.iter_mut().zip(self.buf.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(bytes);
        }
        for i in 16..80 {
            words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, word) in words.into_iter().enumerate() {
            let (f, k) = match i {
                0..=19 => (d ^ (b & (c ^ d)), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (d & (b | c)), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(k)
                .wrapping_add(e)
                .wrapping_add(word);
            [a, b, c, d, e] = [next, a, b.rotate_right(2), c, d];
        }
        for (word, extra) in self.state.iter_mut().zip([a, b, c, d, e]) {
            *word = word.wrapping_add(extra);
        }
    }

    fn flush(&mut self) {
        if self.count == 64 {
            self.transform();
            self.blocks = self.blocks.wrapping_add(1);
            self.count = 0;
        }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        self.flush();
        while !data.is_empty() {
            let tail = &mut self.buf[self.count as usize..];
            let n = tail.len().min(data.len());
            tail[..n].copy_from_slice(&data[..n]);
            self.count += n as i32;
            self.flush();
            data = &data[n..];
        }
    }
}

#[unsafe(export_name = "SHA1_Init")]
pub extern "C" fn init(ctx: &mut MaybeUninit<Context>) {
    ctx.write(Context {
        state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
        blocks: 0,
        buf: [0; 64],
        count: 0,
    });
}

#[unsafe(export_name = "SHA1_Update")]
pub unsafe extern "C" fn update(ctx: &mut Context, data: *const u8, len: usize) {
    if data.is_null() {
        ctx.flush();
    } else {
        ctx.absorb(unsafe { slice::from_raw_parts(data, len) });
    }
}

#[unsafe(export_name = "SHA1_UpdateInt32")]
pub extern "C" fn integer(ctx: &mut Context, value: u32) {
    ctx.absorb(&value.to_be_bytes());
}

#[unsafe(export_name = "SHA1_UpdateString")]
pub unsafe extern "C" fn name(ctx: &mut Context, text: *const u8) {
    let s = unsafe { CStr::from_ptr(text.cast()) };
    ctx.absorb(s.to_bytes_with_nul());
}

#[unsafe(export_name = "SHA1_Final")]
pub extern "C" fn finish(digest: &mut [u8; 20], ctx: &mut Context) {
    ctx.flush();
    let bits = (u64::from(ctx.blocks) * 64 + ctx.count as u64) * 8;
    let extra = ctx.count >= 56;
    ctx.absorb(&[0x80]);
    if extra && ctx.count > 0 {
        ctx.buf[ctx.count as usize..].fill(0);
        ctx.count = 64;
        ctx.flush();
    }
    ctx.buf[ctx.count as usize..56].fill(0);
    ctx.count = if extra { 0 } else { 56 };
    ctx.buf[56..].copy_from_slice(&bits.to_be_bytes());
    ctx.transform();
    for (word, bytes) in ctx.state.iter().zip(digest.as_chunks_mut::<4>().0) {
        *bytes = word.to_be_bytes();
    }
    ctx.buf[..20].copy_from_slice(digest);
}
