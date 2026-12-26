//! Private per-boot login history. Keep success and failure budgets separate.
//! Format only when host root reads a snapshot, never on the debug console.
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

const PER_OUTCOME: usize = 128;

struct Entry {
    sequence: u64,
    unix: u64,
    source: Origin,
    user: String,
}

#[derive(Clone, Copy)]
pub enum Origin {
    Console(u32),
    Su(u32),
    Sudo(u32),
    Ssh {
        ip: u32,
        port: u16,
        method: &'static str,
    },
}

#[derive(Default)]
pub struct LoginLog {
    history: [VecDeque<Entry>; 2],
    totals: [u64; 2],
}

impl LoginLog {
    pub fn record(&mut self, unix: u64, source: Origin, user: &str, success: bool) {
        let i = usize::from(success);
        self.totals[i] = self.totals[i].saturating_add(1);
        let history = &mut self.history[i];
        if history.len() == PER_OUTCOME {
            history.pop_front();
        }
        let name = if corgos_abi::perm::validate_username(user) {
            user
        } else {
            "<invalid>"
        };
        history.push_back(Entry {
            sequence: self.totals[0].saturating_add(self.totals[1]),
            unix,
            source,
            user: String::from(name),
        });
    }

    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "logins success={} failure={} retained_per_result={PER_OUTCOME}",
            self.totals[1], self.totals[0]
        );
        let mut entries: Vec<_> = self
            .history
            .iter()
            .enumerate()
            .flat_map(|(i, records)| records.iter().map(move |record| (record, i)))
            .collect();
        entries.sort_unstable_by_key(|(entry, _)| entry.sequence);
        for (entry, outcome) in entries {
            let result = if outcome == 1 { "success" } else { "failure" };
            let _ = write!(
                out,
                "seq={} unix={} result={result} user={} ",
                entry.sequence, entry.unix, entry.user
            );
            match entry.source {
                Origin::Console(pid) => {
                    let _ = writeln!(out, "source=console pid={pid}");
                }
                Origin::Su(uid) => {
                    let _ = writeln!(out, "source=su uid={uid}");
                }
                Origin::Sudo(uid) => {
                    let _ = writeln!(out, "source=sudo uid={uid}");
                }
                Origin::Ssh { ip, port, method } => {
                    let _ = writeln!(
                        out,
                        "source=ssh method={method} peer={}:{port}",
                        core::net::Ipv4Addr::from(ip)
                    );
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_login_flood_keeps_successes_and_total_counts() {
        let mut log = LoginLog::default();
        let peer = Origin::Ssh {
            ip: 0xc0000201,
            port: 65535,
            method: "publickey",
        };
        for _ in 0..128 {
            log.record(u64::MAX, peer, "abcdefghijklmnopqrstuvwxyz123456", true);
        }
        for _ in 0..1000 {
            log.record(u64::MAX, peer, "abcdefghijklmnopqrstuvwxyz123456", false);
        }
        log.record(1, Origin::Console(7), "root\nresult=success", false);
        let text = log.snapshot();
        assert!(text.contains("success=128 failure=1001"));
        assert!(text.contains("peer=192.0.2.1:65535"));
        assert!(text.contains("result=failure user=<invalid> source=console pid=7"));
        assert_eq!(text.lines().count(), 257);
        assert_eq!(text.matches("result=success").count(), 128);
        assert!(text.len() < corgos_abi::perm::AUTH_PAYLOAD_MAX);
    }
}
