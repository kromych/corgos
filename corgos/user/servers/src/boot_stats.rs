//! Previous-boot counters. Checkpoints and forced resets only query the kernel.
//! Orderly shutdown also records the drained NICs and the attached block devices.

use crate::posix_state::PosixState;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::PosixOp;
use corgos_abi::previous::{BootReason, BootStats};
use corgos_elf_posix::btop::parse_disks;
use libcorgo::sys;

impl PosixState {
    pub(crate) fn boot_stats(&self, reason: BootReason) -> BootStats {
        let info = sys::sysinfo().unwrap_or_default();
        let mut stats = BootStats {
            reason: reason as u64,
            generation: u64::from(info.boot_generation),
            uptime_ms: info.uptime_ns / 1_000_000,
            unix_secs: sys::clock_realtime_ns() / 1_000_000_000,
            cpus: u64::from(info.cpu_count),
            online: u64::from(info.online_cpus),
            usable_bytes: info.total_ram_bytes,
            free_bytes: info.free_ram_bytes,
            procs: self.procs.values().filter(|p| !p.exited).count() as u64,
            ..BootStats::default()
        };
        if let Ok(mem) = sys::mem_stats() {
            stats.total_bytes = mem.phys_total_bytes;
            stats.usable_bytes = mem.usable_ram_bytes;
            stats.free_bytes = mem.free_ram_bytes;
        }
        for cpu in 0..info.cpu_count {
            let Ok(readout) = sys::perf_read(CAP_PERF_READER, cpu) else {
                continue;
            };
            let s = readout.latest;
            if s.sample_seq == 0 {
                continue;
            }
            stats.cpu_samples += 1;
            stats.irqs = stats.irqs.saturating_add(s.irqs);
            stats.ipis = stats.ipis.saturating_add(s.ipis_recv);
            stats.switches = stats.switches.saturating_add(s.ctx_switches);
            stats.syscalls = stats.syscalls.saturating_add(s.syscalls);
        }
        stats
    }

    pub(crate) fn publish_boot_stats(&self, stats: &BootStats) -> bool {
        let len = self.write_shm_data(&stats.encode());
        self.vfs_call(PosixOp::BootSnapshot, "/", len as u64, 0)
            .is_ok_and(|reply| reply.words[0] == 0)
    }

    pub(crate) fn sync_shutdown(&self, stats: &BootStats) -> bool {
        use corgos_abi::efi::{CORGOS_VENDOR_GUID, EFI_SUCCESS, EFI_VARIABLE_DEFAULT_NV_BS_RT};
        // Leave the previous running checkpoint intact if data writeback
        // fails. An orderly marker must never overtake pending user writes.
        let sync = || self.vfs_call(PosixOp::Sync, "/", 0, 0).is_ok_and(|r| r.words[0] == 0);
        let drained = sync();
        let saved = drained && self.publish_boot_stats(stats);
        let synced = drained && sync();
        let mut summary = *stats;
        if !synced {
            summary.reason = BootReason::SyncFailed as u64;
            libcorgo::uprintln!("[posixd] Warning: shutdown sync failed");
        }
        // Only fall back to firmware on a failed final save or barrier.
        // Periodic samples never write flash.
        if !(saved && synced) {
            let fallback = stats.generation != 0 && sys::efi_var_set(
                CAP_PERF_READER, corgos_abi::previous::FIRMWARE_NAME, &CORGOS_VENDOR_GUID,
                EFI_VARIABLE_DEFAULT_NV_BS_RT, &summary.encode(),
            ) == Ok(EFI_SUCCESS);
            libcorgo::uprintln!("[posixd] Shutdown summary disk save failed, UEFI fallback={fallback}");
        }
        synced
    }

    pub fn checkpoint_boot_stats(&self) {
        self.publish_boot_stats(&self.boot_stats(BootReason::Running));
    }

    pub(crate) fn finish_boot_stats(&self, mut stats: BootStats, net: Option<IpcMsg>) -> bool {
        // netd includes the counters in its existing NetCtl shutdown reply.
        if let Some(reply) = net.filter(|r| r.words[5] == 1 && (r.words[0] as i64) >= 0) {
            stats.net_valid = 1;
            stats.rx_packets = reply.words[1];
            stats.tx_packets = reply.words[2];
            stats.rx_bytes = reply.words[3];
            stats.tx_bytes = reply.words[4];
        }
        // One bounded read avoids querying each driver twice via stat + read.
        if let Ok(reply) = self.vfs_call(PosixOp::Read, "/proc/iostat", 0, 4096) {
            let n = reply.words[0] as usize;
            if (1..=4096).contains(&n) {
                let text = core::str::from_utf8(self.read_shm_data(n)).unwrap_or_default();
                for disk in parse_disks(text, "", None) {
                    stats.io_devices += 1;
                    stats.read_ops = stats.read_ops.saturating_add(disk.read_ops);
                    stats.write_ops = stats.write_ops.saturating_add(disk.write_ops);
                    stats.read_bytes = stats.read_bytes.saturating_add(disk.read_bytes);
                    stats.write_bytes = stats.write_bytes.saturating_add(disk.write_bytes);
                }
            }
        }
        self.sync_shutdown(&stats)
    }
}
