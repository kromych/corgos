//! Screen capture utility (`/bin/screenshot`).
//!
//! Captures either the Wayland compositor backbuffer (default) or a direct
//! hardware readback of physical BAR2/GOP VRAM (`--vram` un-rotated to logical
//! coordinates, `--raw-vram` raw physical scanout), encodes an 8-bit RGB PNG via
//! `corgos_gfx::png::encode_argb_png`, and writes it to disk.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CAP_GFX_ENDPOINT, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{O_CREAT, O_TRUNC, O_WRONLY};
use corgos_abi::vm::VmPerms;
use corgos_gfx::png::encode_argb_png;
use corgos_gfx::wayland::{
    WL_CAPTURE_COMPOSITOR, WL_CAPTURE_VRAM_LOGICAL, WL_CAPTURE_VRAM_RAW, WL_OP_CAPTURE_SCREENSHOT,
};
use libcorgo::{heap, sys};
use libposix::{self as posix, pprintln};

const CHUNK_PIXELS: usize = 16384; // 64 KiB = 16 pages
const CHUNK_PAGES: usize = (CHUNK_PIXELS * 4) / 4096;

pub fn capture_to_png_file(source: u64, out_path: &str) -> Result<(u32, u32, usize), &'static str> {
    let (shm_cap, _) = sys::frame_alloc(CHUNK_PAGES).map_err(|_| "frame_alloc failed")?;
    let shm_va = heap::reserve_va_range((CHUNK_PAGES * 4096) as u64);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        shm_cap,
        shm_va,
        VmPerms::READ | VmPerms::WRITE,
        CHUNK_PAGES as u64,
    )
    .is_err()
    {
        let _ = sys::cap_delete(shm_cap);
        return Err("vm_map failed");
    }

    let mut pixels: Vec<u32> = Vec::new();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut total = 0usize;
    let mut offset = 0usize;

    loop {
        let mut req = IpcMsg {
            tag: WL_OP_CAPTURE_SCREENSHOT,
            ..IpcMsg::default()
        };
        req.words[0] = source;
        req.words[1] = offset as u64;
        req.words[2] = CHUNK_PIXELS as u64;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        let Ok(rep) = sys::ipc_call(CAP_GFX_ENDPOINT, &req) else {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64);
            let _ = sys::cap_delete(shm_cap);
            return Err("gfxd capture IPC failed");
        };
        let written = rep.words[0] as i64;
        if written <= 0 {
            if offset == 0 {
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64);
                let _ = sys::cap_delete(shm_cap);
                return Err("capture returned no pixels (VRAM unavailable?)");
            }
            break;
        }
        let n = (written as usize).min(CHUNK_PIXELS);
        if offset == 0 {
            width = (rep.words[1] & 0xFFFF_FFFF) as u32;
            height = (rep.words[1] >> 32) as u32;
            total = rep.words[2] as usize;
            pixels = vec![0u32; total];
        }
        // SAFETY: `shm_va` maps `CHUNK_PAGES * 4096 = CHUNK_PIXELS * 4` bytes RW exclusively.
        let src = unsafe { core::slice::from_raw_parts(shm_va as *const u32, n) };
        let end = (offset + n).min(pixels.len());
        pixels[offset..end].copy_from_slice(&src[..(end - offset)]);
        offset += n;
        if offset >= total {
            break;
        }
    }

    let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64);
    let _ = sys::cap_delete(shm_cap);

    if width == 0 || height == 0 || pixels.len() < (width as usize) * (height as usize) {
        return Err("incomplete capture");
    }
    let png = encode_argb_png(&pixels, width, height);
    if png.is_empty() {
        return Err("PNG encoding failed");
    }
    let fd = posix::open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if fd < 0 {
        return Err("failed to open output file");
    }
    let mut off = 0usize;
    while off < png.len() {
        let chunk = (png.len() - off).min(32768);
        let w = posix::write(fd, &png[off..off + chunk]);
        if w <= 0 {
            let _ = posix::close(fd);
            return Err("write failed");
        }
        off += w as usize;
    }
    let _ = posix::close(fd);
    Ok((width, height, png.len()))
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut source = WL_CAPTURE_COMPOSITOR;
    let mut out_path = String::from("/tmp/screenshot.png");

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: screenshot [--vram | --raw-vram] [output.png]");
                pprintln!("  Default captures the Wayland compositor backbuffer to /tmp/screenshot.png.");
                pprintln!("  --vram      Read back physical BAR2/GOP VRAM (un-rotated to logical layout)");
                pprintln!("  --raw-vram  Read back physical BAR2/GOP VRAM in native scanout orientation");
                posix::exit(0);
            }
            "--vram" => {
                source = WL_CAPTURE_VRAM_LOGICAL;
                i += 1;
            }
            "--raw-vram" => {
                source = WL_CAPTURE_VRAM_RAW;
                i += 1;
            }
            other if !other.starts_with('-') => {
                out_path = String::from(other);
                i += 1;
            }
            _ => i += 1,
        }
    }

    posix::require_console_display("screenshot");
    let label = match source {
        WL_CAPTURE_VRAM_LOGICAL => "vram",
        WL_CAPTURE_VRAM_RAW => "raw-vram",
        _ => "compositor",
    };
    match capture_to_png_file(source, &out_path) {
        Ok((w, h, bytes)) => {
            pprintln!("[screenshot] Saved {out_path} ({w}x{h}, {bytes} bytes PNG, source={label})");
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("[screenshot] FAIL: {e}");
            posix::exit(1);
        }
    }
}
