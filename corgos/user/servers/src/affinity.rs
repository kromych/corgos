//! Choose one stable CPU per driver before programming MSI and starting daemons.

use corgos_abi::acpi::MAX_ACPI_CPUS;
use corgos_abi::syscall::{CpuHardwareIds, CPU_OFFLINE};

#[derive(Default)]
pub struct Devices {
    pub nvme: bool,
    pub primary_blk: bool,
    pub xhci: bool,
    pub virtio_net: bool,
    pub wifi: bool,
    pub ethernet: bool,
    pub hda: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Placement {
    pub nvme: u32,
    pub primary_blk: u32,
    pub xhci: u32,
    pub net: u32,
    pub wifi: u32,
    pub ethernet: u32,
    pub audio: u32,
    pub vfs: u32,
    pub gfx: u32,
    pub serial1: u32,
}

impl Devices {
    pub fn place(self, ids: &CpuHardwareIds, smt_shift: u32) -> Placement {
        // The BSP already handles the primary console and posixd. Give each
        // other core a turn before selecting a second thread on any core.
        // MADT ordering can be core-first, sibling-first, or sparse.
        let mut order = [0u32; MAX_ACPI_CPUS];
        let mut count = 0;
        for (cpu, &id) in ids.iter().enumerate().skip(1) {
            // Our x86 MSI and I/O APIC destinations are 8 bits. 255 broadcasts.
            if id == CPU_OFFLINE || (cfg!(target_arch = "x86_64") && id >= 255) {
                continue;
            }
            order[count] = cpu as u32;
            count += 1;
        }
        let core = |id: u64| id >> smt_shift.min(31);
        order[..count].sort_unstable_by_key(|&cpu| {
            let id = core(ids[cpu as usize]);
            let mut first = cpu;
            let mut rank = 0;
            for (other, &hw) in ids[..cpu as usize].iter().enumerate() {
                if hw != CPU_OFFLINE && core(hw) == id {
                    first = first.min(other as u32);
                    rank += 1;
                }
            }
            (rank, first)
        });
        // The zero-filled final slot adds CPU 0 last, including on uniprocessors.
        let mut cycle = order[..=count].iter().copied().cycle();
        let mut next = |present: bool| if present { cycle.next().unwrap() } else { 0 };

        // Reserve a position only for active hardware. The idle block stub,
        // virtual audio sink and absent NICs must not shift the other drivers.
        let nvme = next(self.nvme);
        let mut xhci = next(self.nvme && self.xhci);
        let primary_blk = next(self.primary_blk);
        let mut net = next(self.virtio_net);
        if !self.nvme {
            xhci = next(self.xhci);
        }
        let wifi = next(!self.virtio_net && self.wifi);
        let ethernet = next(!self.virtio_net && self.ethernet);
        let audio = next(self.hda);
        if !self.virtio_net {
            net = next(true);
        }
        Placement {
            nvme,
            primary_blk,
            xhci,
            net,
            wifi,
            ethernet,
            audio,
            vfs: next(true),
            gfx: next(true),
            serial1: next(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topology(ids: &[u64]) -> CpuHardwareIds {
        let mut map = [CPU_OFFLINE; MAX_ACPI_CPUS];
        map[..ids.len()].copy_from_slice(ids);
        map
    }

    fn laptop() -> Devices {
        Devices {
            nvme: true,
            xhci: true,
            wifi: true,
            hda: true,
            ..Devices::default()
        }
    }

    #[test]
    fn xps_9370_separates_fast_devices_by_core_in_either_firmware_order() {
        for ids in [
            topology(&[0, 2, 4, 6, 1, 3, 5, 7]),
            topology(&[0, 1, 2, 3, 4, 5, 6, 7]),
        ] {
            let p = laptop().place(&ids, 1);
            let hardware = |cpu: u32| ids[cpu as usize];
            assert_eq!(
                [p.nvme, p.xhci, p.wifi, p.audio].map(hardware),
                [2, 4, 6, 1]
            );
            assert_eq!([p.net, p.vfs, p.gfx].map(hardware), [3, 5, 7]);
            assert_eq!(p, laptop().place(&ids, 1));
        }
    }

    #[test]
    fn gpd_micropc_shares_only_after_all_four_cpus_have_a_driver() {
        let ids = topology(&[0, 2, 4, 6]);
        let p = Devices {
            primary_blk: true,
            xhci: true,
            ethernet: true,
            wifi: true,
            hda: true,
            ..Devices::default()
        }
        .place(&ids, 0);
        assert_eq!([p.primary_blk, p.xhci, p.wifi, p.ethernet], [1, 2, 3, 0]);
        assert_eq!([p.audio, p.net, p.vfs, p.gfx], [1, 2, 3, 0]);
    }

    #[test]
    fn virtio_preserves_console_block_network_and_vfs_split() {
        let p = Devices {
            primary_blk: true,
            virtio_net: true,
            ..Devices::default()
        }
        .place(&topology(&[0, 1, 2, 3]), 0);
        assert_eq!([p.primary_blk, p.net, p.vfs], [1, 2, 3]);
    }

    #[test]
    fn skips_unavailable_processors_and_wraps_on_small_machines() {
        let ids = topology(&[6, CPU_OFFLINE, 4, CPU_OFFLINE]);
        let p = laptop().place(&ids, 0);
        assert_eq!([p.nvme, p.xhci, p.wifi, p.audio], [2, 0, 2, 0]);
        let p = laptop().place(&topology(&[0]), 0);
        assert_eq!(
            [p.nvme, p.xhci, p.wifi, p.audio, p.net, p.vfs, p.gfx, p.serial1],
            [0; 8]
        );
    }

    #[test]
    fn first_two_devices_are_distinct_even_at_maximum_cpu_count() {
        let ids = core::array::from_fn(|i| i as u64);
        let p = Devices {
            primary_blk: true,
            ..laptop()
        }
        .place(&ids, 1);
        assert_eq!([p.nvme, p.xhci, p.primary_blk], [2, 4, 6]);
    }
}
