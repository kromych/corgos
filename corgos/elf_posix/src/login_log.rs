//! Private per-boot login history. Keep success and failure budgets separate.
//! Format only when host root reads a snapshot, never on the debug console.
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

const PER_OUTCOME: usize = 128;
const OFFERS: usize = 32;

struct Entry {
    sequence: u64,
    unix: u64,
    source: Origin,
    user: String,
}

#[derive(Clone, Copy)]
pub enum Origin {
    Console(u32),
    Unlock(u8),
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
    history: [VecDeque<Entry>; 3],
    totals: [u64; 3],
}

impl LoginLog {
    pub fn record(&mut self, unix: u64, source: Origin, user: &str, success: bool) {
        let (i, limit) = match source {
            Origin::Ssh {
                method: "key-offer",
                ..
            } => (2, OFFERS),
            _ => (usize::from(success), PER_OUTCOME),
        };
        self.totals[i] = self.totals[i].saturating_add(1);
        let history = &mut self.history[i];
        if history.len() == limit {
            history.pop_front();
        }
        let name = if corgos_abi::perm::validate_username(user) {
            user
        } else {
            "<invalid>"
        };
        history.push_back(Entry {
            sequence: self.totals.iter().copied().fold(0, u64::saturating_add),
            unix,
            source,
            user: String::from(name),
        });
    }

    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "logins success={} failure={} declined_offers={} retained_per_result={PER_OUTCOME} retained_offers={OFFERS}",
            self.totals[1], self.totals[0], self.totals[2]
        );
        let mut entries: Vec<_> = self
            .history
            .iter()
            .enumerate()
            .flat_map(|(i, records)| records.iter().map(move |record| (record, i)))
            .collect();
        entries.sort_unstable_by_key(|(entry, _)| entry.sequence);
        for (entry, outcome) in entries {
            let result = ["failure", "success", "declined"][outcome];
            let _ = write!(
                out,
                "seq={} unix={} result={result} user={} ",
                entry.sequence, entry.unix, entry.user
            );
            match entry.source {
                Origin::Console(pid) => {
                    let _ = writeln!(out, "source=console pid={pid}");
                }
                Origin::Unlock(tty) => {
                    let _ = writeln!(out, "source=unlock tty={tty}");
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
    fn unlock_outcomes_identify_the_login_and_terminal() {
        let mut log = LoginLog::default();
        log.record(1, Origin::Unlock(2), "alice", false);
        log.record(2, Origin::Unlock(2), "alice", true);
        let text = log.snapshot();
        assert!(text.contains("success=1 failure=1"));
        assert!(text.contains("result=failure user=alice source=unlock tty=2"));
        assert!(text.contains("result=success user=alice source=unlock tty=2"));
    }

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
        for _ in 0..500 {
            let offer = Origin::Ssh {
                ip: 0xc0000201,
                port: 65535,
                method: "key-offer",
            };
            log.record(u64::MAX, offer, "abcdefghijklmnopqrstuvwxyz123456", false);
        }
        let text = log.snapshot();
        assert_eq!(text.matches("result=declined").count(), OFFERS);
        assert!(text.contains("declined_offers=500"));
        assert!(text.contains("success=128 failure=1001"));
        assert!(text.contains("peer=192.0.2.1:65535"));
        assert!(text.contains("result=failure user=<invalid> source=console pid=7"));
        assert_eq!(text.lines().count(), 257 + OFFERS);
        assert_eq!(text.matches("result=success").count(), 128);
        assert!(text.len() < corgos_abi::perm::AUTH_PAYLOAD_MAX);
    }
}
