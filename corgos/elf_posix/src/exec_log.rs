//! Host-root diagnostics for successful UID 0 program launches.
//! Keep the hot path independent of the console, disk and login history.
use alloc::collections::VecDeque;
use alloc::string::String;
use core::fmt::{self, Write};

const RETAINED: usize = 256;
const PATH_BYTES: usize = 192;

// Encode bytes outside the safe token alphabet, including spaces, %, '='
// and terminal controls. Never split an escape when imposing the limit.
pub(crate) struct PathToken {
    bytes: [u8; PATH_BYTES],
    len: usize,
    truncated: bool,
}

impl PathToken {
    pub(crate) fn new(path: &str) -> Self {
        let mut token = Self {
            bytes: [0; PATH_BYTES],
            len: 0,
            truncated: false,
        };
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for b in path.bytes() {
            let escape = [b'%', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]];
            let next = if b.is_ascii_alphanumeric() || b"/._+-".contains(&b) {
                core::slice::from_ref(&b)
            } else {
                &escape[..]
            };
            let end = token.len + next.len();
            if end > PATH_BYTES {
                token.truncated = true;
                break;
            }
            token.bytes[token.len..end].copy_from_slice(next);
            token.len = end;
        }
        token
    }
}

impl fmt::Display for PathToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(core::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default())?;
        if self.truncated {
            f.write_str("[truncated]")?;
        }
        Ok(())
    }
}

pub struct Launch {
    pub unix: u64,
    pub pid: u32,
    pub ppid: u32,
    pub origin_uid: u32,
    pub jail: u32,
}

struct Entry {
    sequence: u64,
    launch: Launch,
    path: PathToken,
    image: Option<PathToken>,
}

pub struct ExecLog {
    total: u64,
    history: VecDeque<Entry>,
}

impl Default for ExecLog {
    fn default() -> Self {
        Self {
            total: 0,
            history: VecDeque::with_capacity(RETAINED),
        }
    }
}

impl ExecLog {
    pub fn record(&mut self, launch: Launch, path: &str, image: &str) {
        if self.history.len() == RETAINED {
            self.history.pop_front();
        }
        self.total = self.total.saturating_add(1);
        self.history.push_back(Entry {
            sequence: self.total,
            launch,
            path: PathToken::new(path),
            image: (image != path).then(|| PathToken::new(image)),
        });
    }

    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "exec total={} retained={}",
            self.total,
            self.history.len()
        );
        for entry in &self.history {
            let Launch {
                unix,
                pid,
                ppid,
                origin_uid,
                jail,
            } = entry.launch;
            let _ = write!(out, "seq={} unix={unix} pid={pid} ppid={ppid} uid=0 origin_uid={origin_uid} jail={jail} path={}", entry.sequence, entry.path);
            if let Some(image) = &entry.image {
                let _ = write!(out, " image={image}");
            }
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch() -> Launch {
        Launch {
            unix: u64::MAX,
            pid: u32::MAX,
            ppid: u32::MAX,
            origin_uid: 1000,
            jail: 3,
        }
    }

    #[test]
    fn paths_cannot_add_records_or_terminal_controls() {
        let mut log = ExecLog::default();
        log.record(launch(), "/tmp/foo bar\npid=0%\x1b", "/bin/sh");
        let out = log.snapshot();
        assert_eq!(out.lines().count(), 2);
        assert!(out.contains(
            "origin_uid=1000 jail=3 path=/tmp/foo%20bar%0Apid%3D0%25%1B image=/bin/sh\n"
        ));
    }

    #[test]
    fn overflow_preserves_total_order_and_fits_one_reply() {
        let mut log = ExecLog::default();
        let long = "x".repeat(191) + "\n";
        let other = "z".repeat(193);
        log.record(launch(), "/evicted", "/evicted");
        for _ in 0..RETAINED {
            log.record(launch(), &long, &other);
        }
        let out = log.snapshot();
        assert!(out.starts_with("exec total=257 retained=256\nseq=2 "));
        assert!(!out.contains("evicted"));
        assert_eq!(out.matches("[truncated]").count(), 512);
        assert!(out.len() < 262_144);
    }
}
