//! Byte stream handling independent of IPC and terminal drivers.
use alloc::collections::VecDeque;

pub const WINDOWS: usize = 8;
pub const HISTORY: usize = 64 * 1024;
const PREFIX: u8 = 2;

#[derive(Default)]
pub struct History(VecDeque<u8>);

impl History {
    pub fn record(&mut self, data: &[u8]) {
        let tail = &data[data.len().saturating_sub(HISTORY)..];
        let discard = (self.0.len() + tail.len()).saturating_sub(HISTORY);
        self.0.drain(..discard);
        self.0.extend(tail);
    }

    pub fn slices(&self) -> (&[u8], &[u8]) {
        self.0.as_slices()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grid {
    Off,
    Four,
    Six,
}

impl Grid {
    pub fn toggle(self, next: Grid) -> Grid {
        if self == next { Grid::Off } else { next }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action<'a> {
    Send(&'a [u8]),
    Detach,
    Create,
    Toggle(Grid),
    Close,
    Select(usize),
    Cycle(bool),
    Help,
}

#[derive(Default)]
pub struct Keys(bool);

impl Keys {
    pub fn next<'a>(&mut self, bytes: &mut &'a [u8]) -> Option<Action<'a>> {
        use Action::*;
        while !bytes.is_empty() {
            if self.0 {
                self.0 = false;
                let (key, rest) = bytes.split_at(1);
                *bytes = rest;
                return Some(match key[0] {
                    b'd' => Detach,
                    b'c' => Create,
                    b'g' => Toggle(Grid::Four),
                    b'G' => Toggle(Grid::Six),
                    b'&' => Close,
                    b'n' => Cycle(true),
                    b'p' => Cycle(false),
                    b'0'..=b'7' => Select(usize::from(key[0] - b'0')),
                    PREFIX => Send(key),
                    _ => Help,
                });
            }
            let count = bytes
                .iter()
                .position(|&b| b == PREFIX)
                .unwrap_or(bytes.len());
            if count > 0 {
                let (data, rest) = bytes.split_at(count);
                *bytes = rest;
                return Some(Send(data));
            }
            *bytes = &bytes[1..];
            self.0 = true;
        }
        None
    }
}
