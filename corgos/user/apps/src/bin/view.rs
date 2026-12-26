//! View images on CorgOS consoles and SSH terminals. SIXEL is explicit
//! because many terminals (including the native console) lack DCS support.
#![no_std]
#![no_main]

extern crate alloc;
use alloc::string::String;
use core::fmt::Write;
use corgos_abi::fbcon_glyphs::rgb_to_xterm256;
use corgos_gfx::picture::Picture;
use libposix::{self as posix, pprintln};

fn emit(out: &str) {
    let mut bytes = out.as_bytes();
    while !bytes.is_empty() {
        let n = posix::write(1, bytes);
        if n <= 0 {
            posix::exit(1);
        }
        bytes = &bytes[n as usize..];
    }
}

fn blocks(pic: &Picture, cols: usize, lines: usize) {
    let (w, h) = pic.fit(cols, lines * 2);
    let mut out = String::new();
    for y in (0..h).step_by(2) {
        let mut pair = None;
        for x in 0..w {
            let index = |row| {
                let [_, r, g, b] = pic.sample(x, row, w, h).to_be_bytes();
                rgb_to_xterm256(r, g, b)
            };
            let fg = index(y);
            let bg = index((y + 1).min(h - 1));
            if pair != Some((fg, bg)) {
                let _ = write!(out, "\x1b[38;5;{fg};48;5;{bg}m");
                pair = Some((fg, bg));
            }
            out.push('▀');
        }
        out.push_str("\x1b[0m\n");
        emit(&out);
        out.clear();
    }
}

fn sixel(pic: &Picture, cols: usize, lines: usize) {
    let (w, h) = pic.fit(
        (cols * 8).min(1024).min(pic.width),
        (lines * 16).min(768).min(pic.height),
    );
    let mut out = alloc::format!("\x1bPq\"1;1;{w};{h}");
    for i in 0..64 {
        let pct = |shift| ((i >> shift) & 3) * 100 / 3;
        let _ = write!(out, "#{i};2;{};{};{}", pct(4), pct(2), pct(0));
    }
    let mut band = alloc::vec![0u8; w * 64];
    for y in (0..h).step_by(6) {
        if y != 0 {
            out.push('-');
        }
        band.fill(0);
        for row in y..(y + 6).min(h) {
            for x in 0..w {
                let [_, r, g, b] = pic.sample(x, row, w, h).to_be_bytes();
                let color = ((r >> 6) << 4) | ((g >> 6) << 2) | (b >> 6);
                band[color as usize * w + x] |= 1 << (row - y);
            }
        }
        for (color, plane) in band.chunks(w).enumerate() {
            let Some(last) = plane.iter().rposition(|&v| v != 0) else {
                continue;
            };
            let _ = write!(out, "$#{color}");
            let mut i = 0;
            while i <= last {
                let v = plane[i];
                let n = plane[i..=last]
                    .iter()
                    .take(255)
                    .take_while(|&&x| x == v)
                    .count();
                let ch = char::from(v + 63);
                if n >= 4 {
                    let _ = write!(out, "!{n}{ch}");
                } else {
                    for _ in 0..n {
                        out.push(ch);
                    }
                }
                i += n;
            }
        }
        emit(&out);
        out.clear();
    }
    emit("\x1b\\\n");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let (mode, path) = match args.get(1..).unwrap_or_default() {
        [path] if !path.starts_with('-') => ("", path),
        [option, path] if matches!(option.as_str(), "--sixel" | "--info" | "--") => {
            (option.as_str(), path)
        }
        _ => {
            pprintln!("Usage: view [--sixel | --info] FILE");
            posix::exit(if args.get(1).is_some_and(|arg| arg == "--help") {
                0
            } else {
                2
            })
        }
    };
    let pic = corgos_apps::load_picture(path).unwrap_or_else(|e| {
        pprintln!("view: {e}");
        posix::exit(1);
    });
    let (cols, rows) = posix::tty_size(1).unwrap_or((80, 24));
    let (w, h) = (
        cols.saturating_sub(1).clamp(1, 360),
        rows.saturating_sub(2).clamp(1, 180),
    );
    match mode {
        "--info" => pprintln!("{}x{}", pic.width, pic.height),
        "--sixel" => sixel(&pic, w, h),
        _ => blocks(&pic, w, h),
    }
    posix::exit(0)
}
