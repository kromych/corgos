//! Host-only per-jail process, socket and filter snapshots.
use crate::posix_state::{FdKind, PosixState};
use alloc::{collections::VecDeque, string::String};
use core::{fmt::Write, net::Ipv4Addr};
use corgos_abi::jail::{FILTER_DIR_INGRESS, FILTER_PROTO_ICMP, FILTER_PROTO_TCP, FILTER_PROTO_UDP};
use corgos_abi::posix::{ENOENT, EPERM};
use libcorgo::sys;

const HISTORY: usize = 32;
const MAX_REPORT: usize = 32 * 1024;

struct Decision {
    ms: u64,
    operation: &'static str,
    proto: u8,
    ip: u32,
    port: u16,
    allowed: bool,
    rule: Option<usize>,
}

#[derive(Default)]
pub(super) struct Activity(VecDeque<Decision>);

fn protocol(proto: u8) -> &'static str {
    match proto {
        FILTER_PROTO_TCP => "tcp",
        FILTER_PROTO_UDP => "udp",
        FILTER_PROTO_ICMP => "icmp",
        _ => "other",
    }
}

impl super::JailEntry {
    fn record(&mut self, decision: Decision) {
        let events = &mut self.activity.0;
        if events.len() == HISTORY {
            events.pop_front();
        }
        events.push_back(decision);
    }

    pub(super) fn check_bind(&mut self, proto: u8, port: u16) -> bool {
        let (allowed, rule) = self.filter.evaluate_bind_with_rule(proto, port);
        if !allowed {
            self.record(Decision {
                ms: sys::clock_ns() / 1_000_000,
                operation: "bind",
                proto,
                ip: 0,
                port,
                allowed,
                rule,
            });
        }
        allowed
    }

    pub(super) fn check(&mut self, dir: u8, proto: u8, ip: u32, port: u16) -> bool {
        let (allowed, rule) = self.filter.evaluate_with_rule(dir, proto, ip, port);
        self.record(Decision {
            ms: sys::clock_ns() / 1_000_000,
            operation: if dir == FILTER_DIR_INGRESS { "in" } else { "out" },
            proto,
            ip,
            port,
            allowed,
            rule,
        });
        allowed
    }
}

impl super::JailManager {
    /// One immutable snapshot per open, in jail ID order.
    pub fn snapshot(&self) -> String {
        let mut out = String::from(
            "ID NAME PROCS CPU_MS MEM_BYTES DISK_BYTES TX_BYTES RX_BYTES FILTERED\n",
        );
        for entry in self.jails.values() {
            let u = entry.to_info().usage;
            let _ = write!(out, "{} ", u.jail_id);
            for b in entry.name.bytes() {
                if b.is_ascii_graphic() && b != b'\\' {
                    out.push(b as char);
                } else {
                    let _ = write!(out, "\\x{b:02x}");
                }
            }
            let _ = writeln!(
                out,
                " {} {} {} {} {} {} {}",
                u.proc_count,
                u.cpu_ns / 1_000_000,
                u.mem_bytes,
                u.disk_bytes,
                u.net_tx_bytes,
                u.net_rx_bytes,
                u.net_filtered_count,
            );
        }
        out
    }
}

impl PosixState {
    pub fn inspect_jail(&self, caller: u32, name: &str) -> Result<String, i32> {
        if !self.is_host_root(caller) {
            return Err(-EPERM);
        }
        let id = self.jails.find_by_name(name).ok_or(-ENOENT)?;
        let entry = self.jails.get(id).ok_or(-ENOENT)?;
        let mut out = String::new();
        if let Ok(bytes) = sys::jail_peak_mem(super::SLOT_JAIL_CTRL, id) {
            let _ = writeln!(out, "Peak charges since creation: mem_bytes={bytes} procs={}", entry.peak_procs);
        }
        out.push_str("Recent network policy decisions (uptime ms, oldest first)\n");
        for e in &entry.activity.0 {
            let verdict = if e.allowed { "allow" } else { "deny" };
            let _ = write!(out, "  {} {} {}", e.ms, e.operation, protocol(e.proto));
            if e.operation != "bind" {
                let _ = write!(out, " peer={}", Ipv4Addr::from(e.ip));
            }
            let _ = write!(out, " port={} {verdict} ", e.port);
            match e.rule {
                Some(index) => {
                    let _ = writeln!(out, "rule={index}");
                }
                None => out.push_str("default\n"),
            }
        }
        out.push_str("Processes and sockets\n");
        for p in self.procs.values().filter(|p| !p.exited && p.jail_id == id) {
            use corgos_elf_posix::elf_loader::ImageAbi;
            let abi = match p.abi {
                ImageAbi::FreeBsd => "FreeBSD",
                ImageAbi::Linux => "Linux",
                ImageAbi::Native => "CorgOS",
            };
            let _ = write!(
                out,
                "  pid={} ppid={} uid={} abi={abi} exe=",
                p.pid, p.ppid, p.euid
            );
            for ch in p.exe_path.chars().take(256) {
                out.push(if ch.is_ascii_graphic() || ch == ' ' {
                    ch
                } else {
                    '?'
                });
            }
            out.push('\n');
            for (fd, item) in p.fds.iter().enumerate() {
                let Some(FdKind::Socket(sid)) = item else {
                    continue;
                };
                if let Some(m) = self.socket_meta.get(sid) {
                    let _ = writeln!(
                        out,
                        "    fd={fd} {} local_port={} peer={}:{}",
                        protocol(m.proto),
                        m.local_port,
                        Ipv4Addr::from(m.peer_ip),
                        m.peer_port
                    );
                }
                if out.len() >= MAX_REPORT {
                    break;
                }
            }
            if out.len() >= MAX_REPORT {
                out.push_str("  (snapshot truncated)\n");
                break;
            }
        }
        Ok(out)
    }
}
