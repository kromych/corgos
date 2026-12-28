//! A clone updates one terminal line at most once a second. Never include
//! remote data, URLs, or paths in it. The next ordinary message owns the line.
use alloc::{format, string::String};

pub trait Progress {
    /// Monotonic milliseconds. The origin may be arbitrary.
    fn now_ms(&self) -> u64;
    /// Best effort. A failed progress write disables further updates.
    fn write_status(&self, bytes: &[u8]) -> bool;
}

pub(crate) struct Meter<'a> {
    terminal: Option<&'a dyn Progress>,
    last_ms: u64,
    last_bytes: u64,
    width: usize,
}

fn size(n: u64) -> String {
    let (unit, suffix) = match n {
        0..1024 => return format!("{n} B"),
        1024..1_048_576 => (1024, "KiB"),
        _ => (1_048_576, "MiB"),
    };
    format!("{}.{} {suffix}", n / unit, (n % unit) * 10 / unit)
}

impl<'a> Meter<'a> {
    pub fn new(terminal: Option<&'a dyn Progress>) -> Self {
        Self {
            terminal,
            last_ms: terminal.map_or(0, Progress::now_ms),
            last_bytes: 0,
            width: 0,
        }
    }

    pub fn enabled(&self) -> bool {
        self.terminal.is_some()
    }

    pub fn bytes(&mut self, phase: &'static str, bytes: u64) {
        let previous = self.last_bytes;
        self.update(bytes, |ms| {
            let per_sec = bytes.saturating_sub(previous).saturating_mul(1000) / ms;
            format!("{phase}  {}  {}/s", size(bytes), size(per_sec))
        });
    }

    pub fn count(&mut self, phase: &'static str, done: usize, total: usize) {
        self.last_bytes = 0;
        self.update(0, |_| format!("{phase}  {done}/{total}"));
    }

    fn update(&mut self, bytes: u64, line: impl FnOnce(u64) -> String) {
        let Some(terminal) = self.terminal else {
            return;
        };
        let now = terminal.now_ms();
        let elapsed = now.saturating_sub(self.last_ms);
        if elapsed < 1000 {
            return;
        }
        self.last_ms = now;
        self.last_bytes = bytes;
        let line = line(elapsed);
        // Avoid a full-screen clear or a second write to erase the old tail.
        let text = format!("\r{line:width$}", width = self.width);
        if terminal.write_status(text.as_bytes()) {
            self.width = line.len();
        } else {
            self.terminal = None;
        }
    }
}

impl Drop for Meter<'_> {
    fn drop(&mut self) {
        if let Some(terminal) = self.terminal.filter(|_| self.width != 0) {
            terminal.write_status(format!("\r{:width$}\r", "", width = self.width).as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};

    #[derive(Default)]
    struct Terminal {
        now: Cell<u64>,
        text: RefCell<String>,
        failed: Cell<bool>,
    }

    impl Progress for Terminal {
        fn now_ms(&self) -> u64 {
            self.now.get()
        }

        fn write_status(&self, bytes: &[u8]) -> bool {
            self.text
                .borrow_mut()
                .push_str(core::str::from_utf8(bytes).unwrap());
            !self.failed.get()
        }
    }

    #[test]
    fn one_line_reports_interval_rate_and_clears_on_exit() {
        let tty = Terminal::default();
        let mut meter = Meter::new(Some(&tty));
        let gib = 1u64 << 30;
        tty.now.set(999);
        meter.bytes("Receiving pack", gib);
        assert!(tty.text.borrow().is_empty());
        tty.now.set(1000);
        meter.bytes("Receiving pack", 5 * gib);
        assert_eq!(
            *tty.text.borrow(),
            "\rReceiving pack  5120.0 MiB  5120.0 MiB/s"
        );
        tty.now.set(2500);
        meter.bytes("Receiving pack", 5 * gib + 768);
        assert!(tty.text.borrow().contains("512 B/s"));
        tty.now.set(3500);
        meter.count("Indexing objects", 42, 99);
        drop(meter);
        let text = tty.text.borrow();
        assert!(text.contains("\rIndexing objects  42/99"));
        assert!(text.ends_with('\r'));
        assert_eq!(text.matches('\r').count(), 5);
        assert!(!text.contains(['\n', '\x1b']));
    }

    #[test]
    fn short_clones_stay_quiet_and_closed_terminals_are_not_retried() {
        let tty = Terminal::default();
        Meter::new(Some(&tty)).count("Checking out files", 1, 2);
        assert!(tty.text.borrow().is_empty());
        tty.failed.set(true);
        let mut meter = Meter::new(Some(&tty));
        tty.now.set(1500);
        meter.count("Checking out files", 1, 2);
        tty.now.set(3000);
        meter.count("Checking out files", 2, 2);
        drop(meter);
        assert_eq!(*tty.text.borrow(), "\rChecking out files  1/2");
    }
}
