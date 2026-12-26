use alloc::{string::String, vec::Vec};

// Drop an entire oversize record, including fragments after the limit. A suffix
// must never be interpreted as a command.
#[derive(Default)]
pub struct Lines {
    buf: Vec<u8>,
    overflow: bool,
}

impl Lines {
    pub fn backspace(&mut self) -> bool {
        if self.buf.pop().is_none() {
            return false;
        }
        while !self.buf.is_empty() && core::str::from_utf8(&self.buf).is_err() {
            self.buf.pop();
        }
        true
    }

    pub fn push(&mut self, b: u8) -> Option<Result<String, &'static str>> {
        if b == b'\n' {
            if core::mem::take(&mut self.overflow) {
                self.buf.clear();
                return Some(Err("line too long"));
            }
            if self.buf.last() == Some(&b'\r') {
                self.buf.pop();
            }
            return Some(
                String::from_utf8(core::mem::take(&mut self.buf)).map_err(|_| "non UTF-8 line"),
            );
        }
        if self.buf.len() >= 4096 {
            self.overflow = true;
        } else {
            self.buf.push(b);
        }
        None
    }
}
