//! Per-address-space budget for best-effort SYS_DEBUG_WRITE traffic.
//! Kernel diagnostics, panic output and the debugger use the console directly.

const WINDOW_NS: u64 = 1_000_000_000;
const MAX_WRITES: u32 = 256;
const MAX_BYTES: usize = 32 * 1024;
// console::format_uptime_prefix inserts up to 15 bytes at each line start.
const PREFIX_BYTES: usize = 15;

#[derive(Default)]
pub(crate) struct DebugLimit {
    start_ns: u64,
    writes: u32,
    charged: usize,
    suppressed: Suppressed,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Suppressed {
    pub writes: u64,
    pub bytes: u64,
}

impl DebugLimit {
    /// Called after copying up to 512 bytes from userspace. Once either limit
    /// is reached, suppress whole writes until the window expires. Return the
    /// preceding window's counts once, on the first write that resumes output.
    pub fn admit(&mut self, now_ns: u64, bytes: &[u8]) -> Option<Suppressed> {
        if bytes.is_empty() {
            return None;
        }
        let mut previous = Suppressed::default();
        if now_ns.saturating_sub(self.start_ns) >= WINDOW_NS {
            previous = core::mem::take(&mut self.suppressed);
            self.start_ns = now_ns;
            self.writes = 0;
            self.charged = 0;
        }
        if self.suppressed.writes == 0 && self.writes < MAX_WRITES {
            let lines = 1 + bytes.iter().filter(|&&b| b == b'\n').count();
            let charge = bytes.len() + lines * PREFIX_BYTES;
            if self.charged + charge <= MAX_BYTES {
                self.writes += 1;
                self.charged += charge;
                return Some(previous);
            }
        }
        self.suppressed.writes = self.suppressed.writes.saturating_add(1);
        self.suppressed.bytes = self.suppressed.bytes.saturating_add(bytes.len() as u64);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_write_bursts_are_isolated_and_resume_once() {
        let mut first = DebugLimit::default();
        let mut other = DebugLimit::default();
        for _ in 0..MAX_WRITES {
            assert_eq!(first.admit(0, b"ready\n"), Some(Suppressed::default()));
        }
        let msg = b"[USER PANIC tid=7] message";
        assert_eq!(first.admit(WINDOW_NS - 1, msg), None);
        assert_eq!(other.admit(WINDOW_NS - 1, msg), Some(Suppressed::default()));
        assert_eq!(first.admit(WINDOW_NS, b""), None);
        assert_eq!(first.admit(WINDOW_NS - 1, b"x"), None);
        let summary = first.admit(WINDOW_NS, b"resumed").unwrap();
        assert_eq!(summary.writes, 2);
        assert_eq!(summary.bytes, msg.len() as u64 + 1);
        assert_eq!(first.admit(WINDOW_NS, b"next"), Some(Suppressed::default()));
    }

    #[test]
    fn debug_write_charges_fragments_and_multiline_prefixes() {
        let mut limit = DebugLimit::default();
        // 512-byte fragments from libcorgo's buffered DebugWriter.
        for _ in 0..62 {
            assert!(limit.admit(0, &[b'a'; 512]).is_some());
        }
        assert!(limit.admit(0, &[b'z'; 79]).is_some());
        assert_eq!(limit.charged, MAX_BYTES);
        assert!(limit.admit(0, b"x").is_none());
        let mut multiline = DebugLimit::default();
        for _ in 0..60 {
            multiline.admit(0, b"a\nb\nc\n").unwrap();
        }
        assert_eq!(multiline.charged, 60 * (6 + 4 * PREFIX_BYTES));
    }

    #[test]
    fn debug_write_stale_clock_cannot_reset_or_wrap_counts() {
        let mut limit = DebugLimit {
            start_ns: WINDOW_NS,
            suppressed: Suppressed {
                writes: u64::MAX,
                bytes: u64::MAX,
            },
            ..DebugLimit::default()
        };
        assert!(limit.admit(0, b"stale").is_none());
        assert!(limit.admit(2 * WINDOW_NS - 1, b"late").is_none());
        let summary = limit.admit(5 * WINDOW_NS, b"resumed").unwrap();
        assert_eq!((summary.writes, summary.bytes), (u64::MAX, u64::MAX));
    }
}
