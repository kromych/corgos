//! Bounded line input for the serial console, SSH PTYs and stdin pipes.
use crate::lines::Lines;
use alloc::string::String;
use libposix as posix;

pub struct Input {
    raw: bool,
    echo: bool,
    line: Lines,
}

impl Input {
    pub fn new() -> Self {
        let raw = posix::isatty(0) && posix::set_tty_mode(0, false, false) == 0;
        Self {
            raw,
            echo: raw && posix::isatty(2),
            line: Lines::default(),
        }
    }

    pub fn push(&mut self, b: u8) -> Option<Result<String, &'static str>> {
        if self.raw {
            match b {
                3 | 4 => return Some(Err("cancelled")),
                8 | 127 => {
                    if self.line.backspace() && self.echo {
                        posix::write(2, b"\x08 \x08");
                    }
                    return None;
                }
                b'\r' | b'\n' if self.echo => {
                    posix::write(2, b"\n");
                }
                32..=126 if self.echo => {
                    posix::write(2, &[b]);
                }
                _ => {}
            }
        }
        self.line
            .push(if self.raw && b == b'\r' { b'\n' } else { b })
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if self.raw {
            posix::set_tty_mode(0, true, true);
        }
    }
}
