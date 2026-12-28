//! Host-root history of per-user limit denials. Recording a denial must
//! not allocate, write to the filesystem, or print to the console.
use crate::exec_log::PathToken;
use alloc::collections::VecDeque;
use alloc::string::String;
use core::fmt::Write;

const RETAINED: usize = 64;
const WINDOW_MS: u64 = 60_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Processes,
    OpenFiles,
    FileBytes,
}

impl Resource {
    fn name(self) -> &'static str {
        match self {
            Self::Processes => "processes",
            Self::OpenFiles => "open_files",
            Self::FileBytes => "file_bytes",
        }
    }
}

pub struct Denial {
    pub uid: u32,
    pub resource: Resource,
    pub limit: u64,
    pub requested: u64,
    pub pid: u32,
}

struct Entry {
    first_ms: u64,
    last_ms: u64,
    count: u64,
    last: Denial,
    comm: PathToken,
}

pub struct LimitLog {
    total: u64,
    history: VecDeque<Entry>,
}

impl Default for LimitLog {
    fn default() -> Self {
        Self {
            total: 0,
            history: VecDeque::with_capacity(RETAINED),
        }
    }
}

impl LimitLog {
    pub fn record(&mut self, now_ms: u64, denial: Denial, exe: &str) {
        self.total = self.total.saturating_add(1);
        let comm = PathToken::new(
            exe.rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("-"),
        );
        // A new process or program name must not defeat coalescing. Anchor
        // each window at the first denial even if attempts never stop.
        if let Some(entry) = self.history.iter_mut().rev().find(|e| {
            e.last.uid == denial.uid
                && e.last.resource == denial.resource
                && e.last.limit == denial.limit
                && now_ms >= e.last_ms
                && now_ms - e.first_ms < WINDOW_MS
        }) {
            entry.last_ms = now_ms;
            entry.count = entry.count.saturating_add(1);
            entry.last = denial;
            entry.comm = comm;
            return;
        }
        if self.history.len() == RETAINED {
            self.history.pop_front();
        }
        self.history.push_back(Entry {
            first_ms: now_ms,
            last_ms: now_ms,
            count: 1,
            last: denial,
            comm,
        });
    }

    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "limits total={} retained={} window_ms={WINDOW_MS}",
            self.total,
            self.history.len()
        );
        for e in &self.history {
            let Denial {
                uid,
                resource,
                limit,
                requested,
                pid,
            } = e.last;
            let _ = writeln!(out,
                "first_ms={} last_ms={} uid={uid} resource={} limit={limit} requested={requested} count={} last_pid={pid} last_comm={}",
                e.first_ms, e.last_ms, resource.name(), e.count, e.comm);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write() -> Denial {
        Denial {
            uid: 1000,
            resource: Resource::FileBytes,
            limit: 16,
            requested: 24,
            pid: 7,
        }
    }

    #[test]
    fn retries_share_a_fixed_window_across_processes() {
        let mut log = LimitLog::default();
        for ms in 0..WINDOW_MS {
            log.record(
                ms,
                Denial {
                    pid: ms as u32,
                    requested: ms + 17,
                    ..write()
                },
                "/bin/corgit",
            );
        }
        log.record(WINDOW_MS, write(), "/bin/sh");
        let s = log.snapshot();
        assert_eq!(s.lines().count(), 3);
        assert!(s.starts_with("limits total=60001 retained=2 window_ms=60000\n"));
        assert!(s.contains("first_ms=0 last_ms=59999 uid=1000 resource=file_bytes limit=16 requested=60016 count=60000 last_pid=59999 last_comm=corgit\n"));
        assert!(s.contains("first_ms=60000 last_ms=60000"));
    }

    #[test]
    fn distinct_limits_and_users_remain_visible() {
        let mut log = LimitLog::default();
        log.record(0, write(), "/bin/a");
        log.record(
            1,
            Denial {
                uid: 1001,
                ..write()
            },
            "/private/a\n\x1b=",
        );
        log.record(
            2,
            Denial {
                resource: Resource::OpenFiles,
                ..write()
            },
            "/bin/b",
        );
        log.record(
            3,
            Denial {
                limit: 20,
                ..write()
            },
            "/bin/c",
        );
        log.record(4, write(), "/bin/d");
        let s = log.snapshot();
        assert_eq!(s.lines().count(), 5);
        assert!(s.contains("last_comm=a%0A%1B%3D\n"));
        assert!(!s.contains("private"));
        assert!(s.contains("count=2 last_pid=7 last_comm=d"));
    }

    #[test]
    fn eviction_preserves_totals_and_bounds_the_reply() {
        let mut log = LimitLog::default();
        let name = "x".repeat(4096);
        for uid in 0..=RETAINED as u32 {
            log.record(u64::MAX, Denial { uid, ..write() }, &name);
        }
        let s = log.snapshot();
        assert!(s.starts_with("limits total=65 retained=64 "));
        assert!(!s.contains(" uid=0 "));
        assert!(s.contains(" uid=64 "));
        assert!(s.len() < 64 * 1024);
    }
}
