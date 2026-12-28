//! Announce each clone stage immediately. Refresh counters at most once a
//! second, keeping only the timings of long stages in the scrollback.
use alloc::{boxed::Box, format, string::String};
use core::sync::atomic::{AtomicUsize, Ordering};

pub trait Progress {
    /// Monotonic milliseconds. The origin may be arbitrary.
    fn now_ms(&self) -> u64;
    /// Best effort. A failed progress write disables further updates.
    fn write_status(&self, bytes: &[u8]) -> bool;
    /// Optional ticker for a blocking transport. The returned function
    /// stops it synchronously before another phase owns the line.
    fn start_timer(&self, _phase: &'static str) -> Option<Box<dyn FnOnce()>> {
        None
    }
}

pub(crate) struct Meter<'a> {
    terminal: Option<&'a dyn Progress>,
    phase: &'static str,
    start_ms: u64,
    last_ms: u64,
    last_bytes: u64,
    width: usize,
    stop: Option<Box<dyn FnOnce()>>,
    pub(crate) scanned: Option<&'a AtomicUsize>,
}

/// Only show a short, printable basename supplied by the caller. Never
/// echo an authority, a complete path or any text returned by the server.
pub(crate) fn announce(terminal: Option<&dyn Progress>, path: &str) {
    let Some(terminal) = terminal else { return };
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let name = name.strip_suffix(".git").unwrap_or(name);
    let label = if (1..=60).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        name
    } else {
        "repository"
    };
    terminal.write_status(format!("Cloning {label}...\n").as_bytes());
}

pub(crate) fn size(n: u64) -> String {
    let (unit, suffix) = match n {
        0..1024 => return format!("{n} B"),
        1024..1_048_576 => (1024, "KiB"),
        _ => (1_048_576, "MiB"),
    };
    format!("{}.{} {suffix}", n / unit, (n % unit) * 10 / unit)
}

impl<'a> Meter<'a> {
    pub fn new(terminal: Option<&'a dyn Progress>, phase: &'static str) -> Self {
        let mut meter = Self {
            terminal,
            phase,
            start_ms: 0,
            last_ms: 0,
            last_bytes: 0,
            width: 0,
            stop: None,
            scanned: None,
        };
        meter.stage(phase);
        meter
    }

    pub fn waiting(terminal: Option<&'a dyn Progress>, phase: &'static str) -> Self {
        let mut meter = Self::new(terminal, phase);
        meter.stop = meter.terminal.and_then(|tty| tty.start_timer(phase));
        meter
    }

    pub fn stage(&mut self, phase: &'static str) {
        let Some(now) = self.finish() else {
            return;
        };
        self.phase = phase;
        self.start_ms = now;
        self.last_ms = now;
        self.last_bytes = 0;
        self.display(&format!("{phase}..."));
    }

    /// After a fork the child owned the last terminal update. Clear its
    /// line without replaying a stale parent timer or padding width.
    pub(crate) fn resume(&mut self, phase: &'static str) {
        self.write(b"\r\x1b[K");
        self.width = 0;
        self.stage(phase);
    }

    fn finish(&mut self) -> Option<u64> {
        if let Some(stop) = self.stop.take() {
            stop();
        }
        let now = self.terminal?.now_ms();
        let elapsed = now.saturating_sub(self.start_ms);
        if self.width != 0 && elapsed >= 1000 {
            self.display(&format!(
                "{}  {}.{}s",
                self.phase,
                elapsed / 1000,
                elapsed / 100 % 10
            ));
            self.write(b"\n");
            self.width = 0;
        }
        Some(now)
    }

    pub fn enabled(&self) -> bool {
        self.terminal.is_some()
    }

    pub fn bytes(&mut self, bytes: u64) {
        self.transfer(bytes, None);
    }

    pub fn transfer(&mut self, bytes: u64, indexed: Option<(usize, usize)>) {
        let previous = self.last_bytes;
        let phase = self.phase;
        self.update(bytes, |ms| {
            let per_sec = bytes.saturating_sub(previous).saturating_mul(1000) / ms;
            let mut line = format!("{phase}  {}  {}/s", size(bytes), size(per_sec));
            if let Some((done, total)) = indexed {
                line.push_str(&format!("  indexed {done}/{total}"));
            }
            line
        });
    }

    pub fn count(&mut self, done: usize, total: usize) {
        if let Some(counter) = self.scanned {
            counter.store(done, Ordering::Relaxed);
        }
        let phase = self.phase;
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
        self.display(&line(elapsed));
    }

    fn display(&mut self, line: &str) {
        // Avoid a full-screen clear or a second write to erase the old tail.
        let text = format!("\r{line:width$}", width = self.width);
        self.write(text.as_bytes());
        self.width = line.len();
    }

    fn write(&mut self, bytes: &[u8]) {
        if self.terminal.is_some_and(|tty| !tty.write_status(bytes)) {
            self.terminal = None;
        }
    }
}

impl Drop for Meter<'_> {
    fn drop(&mut self) {
        if self.finish().is_some() && self.width != 0 {
            self.write(format!("\r{:width$}\r", "", width = self.width).as_bytes());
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
    fn banner_only_names_the_repository() {
        for (path, expected) in [
            ("https://git.example.org/team/linux.git/", "linux"),
            ("owner/lib-x", "lib-x"),
            ("../checkout/", "checkout"),
            ("./bad\x1b[0m", "repository"),
            ("secret?token=abc", "repository"),
            (".", "repository"),
        ] {
            let tty = Terminal::default();
            announce(Some(&tty), path);
            assert_eq!(*tty.text.borrow(), format!("Cloning {expected}...\n"));
        }
    }

    #[test]
    fn stages_are_immediate_and_waiting_does_not_dilute_the_rate() {
        let tty = Terminal::default();
        let mut meter = Meter::waiting(Some(&tty), "Waiting for pack");
        assert_eq!(*tty.text.borrow(), "\rWaiting for pack...");
        tty.now.set(60_000);
        meter.stage("Receiving pack");
        assert!(tty
            .text
            .borrow()
            .ends_with("Waiting for pack  60.0s\n\rReceiving pack..."));
        let gib = 1u64 << 30;
        tty.now.set(60_999);
        meter.bytes(gib);
        assert!(!tty.text.borrow().contains("/s"));
        tty.now.set(61_000);
        meter.bytes(5 * gib);
        assert!(tty
            .text
            .borrow()
            .ends_with("\rReceiving pack  5120.0 MiB  5120.0 MiB/s"));
        tty.now.set(62_500);
        meter.bytes(5 * gib + 768);
        assert!(tty.text.borrow().contains("512 B/s"));
        meter.stage("Indexing objects");
        assert!(tty.text.borrow().ends_with("\rIndexing objects..."));
        tty.now.set(63_500);
        meter.count(42, 99);
        drop(meter);
        let text = tty.text.borrow();
        assert!(text.contains("\rIndexing objects  42/99"));
        assert!(text.contains("Indexing objects  1.0s"));
        assert_eq!(text.matches('\n').count(), 3);
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn short_stages_clear_and_closed_terminals_are_not_retried() {
        let tty = Terminal::default();
        Meter::new(Some(&tty), "Checking out files").count(1, 2);
        assert!(tty.text.borrow().ends_with('\r'));
        assert!(!tty.text.borrow().contains('\n'));
        tty.text.borrow_mut().clear();
        tty.failed.set(true);
        let mut meter = Meter::new(Some(&tty), "Checking out files");
        tty.now.set(1500);
        meter.count(1, 2);
        tty.now.set(3000);
        meter.count(2, 2);
        drop(meter);
        assert_eq!(*tty.text.borrow(), "\rChecking out files...");
    }
}
