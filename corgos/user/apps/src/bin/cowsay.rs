//! Classic `cowsay` utility (`/bin/cowsay`) with cow, corgi, tux, and small figures.
//!
//! Reads the message from command-line arguments or from stdin when no message
//! arguments are supplied. Supports `-f <figure>`, `-e <eyes>`, `-T <tongue>`,
//! `-W <width>`, `-n` (preserve lines), `-l` (list figures), and `-h`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

fn read_stdin_all() -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = posix::read(0, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= 16384 {
            break;
        }
    }
    String::from(core::str::from_utf8(&out).unwrap_or(""))
}

fn wrap_text(text: &str, max_width: usize, preserve_lines: bool) -> Vec<String> {
    let width = max_width.clamp(8, 120);
    if preserve_lines {
        let mut lines: Vec<String> = text.lines().map(|l| String::from(l.trim_end())).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        return lines;
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.len() + 1 + word.len() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(cur);
            cur = String::from(word);
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn print_bubble(lines: &[String]) {
    let max_len = lines.iter().map(String::len).max().unwrap_or(0).max(1);
    let top: String = core::iter::repeat_n('_', max_len + 2).collect();
    let bot: String = core::iter::repeat_n('-', max_len + 2).collect();
    pprintln!(" {top}");
    if lines.len() == 1 {
        let pad = max_len.saturating_sub(lines[0].len());
        let sp: String = core::iter::repeat_n(' ', pad).collect();
        pprintln!("< {}{sp} >", lines[0]);
    } else {
        for (idx, line) in lines.iter().enumerate() {
            let (l, r) = if idx == 0 {
                ('/', '\\')
            } else if idx + 1 == lines.len() {
                ('\\', '/')
            } else {
                ('|', '|')
            };
            let pad = max_len.saturating_sub(line.len());
            let sp: String = core::iter::repeat_n(' ', pad).collect();
            pprintln!("{l} {line}{sp} {r}");
        }
    }
    pprintln!(" {bot}");
}

fn print_figure(figure: &str, eyes: &str, tongue: &str) {
    let e: String = eyes.chars().chain(core::iter::repeat(' ')).take(2).collect();
    let t: String = tongue
        .chars()
        .chain(core::iter::repeat(' '))
        .take(2)
        .collect();
    match figure {
        "corgi" => {
            pprintln!("        \\   /\\____/\\");
            pprintln!("         \\ /  {e}  \\");
            pprintln!("          ( == ^ == )");
            pprintln!("           )  {t}   (");
            pprintln!("          /  /   \\  \\____");
            pprintln!("         (  ( ### )      )\\");
            pprintln!("          \\__\\___/______/  \\");
            pprintln!("            ||  ||  ||  ||");
            pprintln!("            ^^  ^^  ^^  ^^");
        }
        "tux" => {
            pprintln!("   \\");
            pprintln!("    \\");
            pprintln!("        .--.");
            pprintln!("       |{e} |");
            pprintln!("       |:_/ |");
            pprintln!("      //   \\ \\");
            pprintln!("     (|     | )");
            pprintln!("    /'\\_   _/`\\");
            pprintln!("    \\___)=(___/");
        }
        "small" => {
            pprintln!("       \\   ,__,");
            pprintln!("        \\  ({e})____");
            pprintln!("           (__)    )\\");
            pprintln!("            {t}||--|| *");
        }
        _ => {
            pprintln!("        \\   ^__^");
            pprintln!("         \\  ({e})\\_______");
            pprintln!("            (__)\\       )\\/\\");
            pprintln!("             {t} ||----w |");
            pprintln!("                ||     ||");
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut figure = String::from("cow");
    let mut eyes = String::from("oo");
    let mut tongue = String::from("  ");
    let mut width: usize = 40;
    let mut preserve = false;
    let mut msg_parts: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("usage: cowsay [-f cow|corgi|tux|small] [-e eyes] [-T tongue] [-W width] [-n] [-l] [message]");
                posix::exit(0);
            }
            "-l" => {
                pprintln!("Figures: cow corgi tux small");
                posix::exit(0);
            }
            "-n" => {
                preserve = true;
                i += 1;
            }
            "-f" if i + 1 < args.len() => {
                figure = args[i + 1].clone();
                i += 2;
            }
            "-e" if i + 1 < args.len() => {
                eyes = args[i + 1].clone();
                i += 2;
            }
            "-T" if i + 1 < args.len() => {
                tongue = args[i + 1].clone();
                i += 2;
            }
            "-W" if i + 1 < args.len() => {
                width = args[i + 1].parse::<usize>().unwrap_or(40);
                i += 2;
            }
            _ => {
                msg_parts.push(args[i].clone());
                i += 1;
            }
        }
    }

    let raw_msg = if msg_parts.is_empty() {
        read_stdin_all()
    } else {
        msg_parts.join(" ")
    };
    let text = if raw_msg.trim().is_empty() {
        String::from("Moo from CorgOS!")
    } else {
        raw_msg
    };
    let lines = wrap_text(&text, width, preserve);
    print_bubble(&lines);
    print_figure(&figure, &eyes, &tongue);
    posix::exit(0);
}
