//! Root userspace bootstrap and supervision process (`init`).
//!
//! - Discovers PCIe ECAM devices via ACPI and gets online CPU hardware IDs from
//!   the scheduler, minting scoped MMIO, I/O port, IRQ, clock-control, and
//!   jail-control capabilities for each driver/server.
//! - Registers every present daemon into [`corgos_abi::daemon::DaemonSupervisor`] with
//!   explicit dependency masks and crash policies, validates the dependency DAG, and
//!   starts daemons strictly as their dependencies signal readiness (no fixed sleeps).
//! - Continuously supervises all live daemons via `SYS_ASPACE_WATCH`, logging durable
//!   crash events and recovering via dependency-ordered restart or sync + panic reboot.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::acpi;
use corgos_abi::boot::{
    Iwl8265Mode, BOOT_FLAG_TEST_RESILIENCE, SERIAL_GOP_FB, SERIAL_PL011_MMIO,
    SERIAL_UART16550_IO, SERIAL_VIRTIO_CONSOLE,
};
use corgos_abi::cap::{CapId, CapKind, CapRights, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::daemon::{DaemonId, DaemonPolicy, DaemonSpec};
use corgos_abi::syscall::{CpuHardwareIds, CPU_OFFLINE};
use corgos_abi::tar::TarIter;
use corgos_abi::vm::{align_down, VmPerms, PAGE_SIZE};
use corgos_servers::input_ring::InputShmRing;
use corgos_servers::desktop_hid as hid;
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES};
use corgos_servers::supervisor::{DaemonRuntime, SupervisorRuntime};
#[cfg(target_arch = "x86_64")]
use corgos_servers::TbtHotplugCfg;
use corgos_servers::{
    ServerBootConfig, VirtioExtraNicCfg, SERVER_CFG_MAGIC, SLOT_AUDIO_EP, SLOT_AUX_IRQ,
    SLOT_BLK_EP, SLOT_CLOCK_CTRL, SLOT_CON_INPUT_NOTIF, SLOT_EC_CMD_IO, SLOT_EC_DATA_IO,
    SLOT_FB_MMIO, SLOT_GFX_EP, SLOT_HW_IRQ,
    SLOT_HW_IRQ1, SLOT_HW_IRQ2, SLOT_HW_IRQ3, SLOT_HW_REG, SLOT_HW_REG1, SLOT_HW_REG2,
    SLOT_HW_REG3, SLOT_INPUT_NOTIF, SLOT_INPUT_SHM, SLOT_JAIL_CTRL, SLOT_NET_EP,
    SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF, SLOT_NIC1_RX_NOTIF, SLOT_NIC1_SHM,
    SLOT_NIC1_TX_NOTIF, SLOT_NIC2_RX_NOTIF, SLOT_NIC2_SHM, SLOT_NIC2_TX_NOTIF, SLOT_NIC3_RX_NOTIF,
    SLOT_NIC3_SHM, SLOT_NIC3_TX_NOTIF, SLOT_NVME_EP,
    SLOT_SERIAL1_EP, SLOT_SERIAL_EP, SLOT_SVC_EP, SLOT_USB_BLK_EP, SLOT_VFS_EP, SLOT_WAKE_NOTIF,
};
use libcorgo::pci::{
    self, DiscoveredPciDev, DiscoveredVirtioDev, PCI_CLASS_DISPLAY, PCI_CLASS_MASS_STORAGE,
    PCI_CLASS_MULTIMEDIA, PCI_CLASS_SERIAL_BUS, PCI_DEV_IWL7265, PCI_DEV_IWL7265_B,
    PCI_DEV_QCA6174, PCI_DEV_RTL8168, PCI_PROGIF_AHCI, PCI_PROGIF_NVME, PCI_PROGIF_XHCI,
    PCI_SUBCLASS_HDA, PCI_SUBCLASS_NVME, PCI_SUBCLASS_SATA, PCI_SUBCLASS_USB, PCI_VENDOR_INTEL,
    PCI_VENDOR_QCA, PCI_VENDOR_REALTEK, VIRTIO_DEV_BLK_MODERN, VIRTIO_DEV_BLK_TRANS,
    VIRTIO_DEV_CONSOLE_MODERN, VIRTIO_DEV_CONSOLE_TRANS, VIRTIO_DEV_NET_MODERN,
    VIRTIO_DEV_NET_TRANS,
};
use libcorgo::{heap, sys, uprintln};

const CAP_ROOT_CPU_CONTROL: CapId = 6;
/// Dedicated MSI/MSI-X IRQ range (`>= 128`, IDT vectors `0xA0..0xCF`), disjoint from
/// both legacy 24-pin and 120-pin Intel PCH IOAPIC GSIs.
const MSI_IRQ_BLK: u32 = 128;
const MSI_IRQ_NET: u32 = 129;
const MSI_IRQ_CON0: u32 = 130;
const MSI_IRQ_CON1: u32 = 131;
const MSI_IRQ_WIFI: u32 = 132;
const MSI_IRQ_XHCI: u32 = 133;
const MSI_IRQ_NVME: u32 = 134;
const MSI_IRQ_XHCI1: u32 = 135;
const MSI_IRQ_GFX: u32 = 136;
const MSI_IRQ_AUDIO: u32 = 137;
const MSI_IRQ_NET1: u32 = 138;
const MSI_IRQ_NET2: u32 = 139;
const MSI_IRQ_NET3: u32 = 140;
const IWL8265_BAR_BYTES: u64 = 8192;
#[cfg(target_arch = "x86_64")]
const MSI_IRQ_PCIE_HP: u32 = 141;

const RESTART_WINDOW_NS: u64 = 30_000_000_000;
const RESTART_POLICY: DaemonPolicy = DaemonPolicy::Restart {
    max_restarts: 3,
    window_ns: RESTART_WINDOW_NS,
};

struct DiscoveredHardware {
    ecam_phys: u64,
    ecam_bus_va: [u64; 256],
    cpu_ids: CpuHardwareIds,
    blk_dev: Option<DiscoveredVirtioDev>,
    net_devs: [Option<DiscoveredVirtioDev>; 4],
    console_dev: Option<DiscoveredVirtioDev>,
    console_dev_1: Option<DiscoveredVirtioDev>,
    ahci_dev: Option<DiscoveredPciDev>,
    nvme_dev: Option<DiscoveredPciDev>,
    rtl8168_dev: Option<DiscoveredPciDev>,
    iwl7265_dev: Option<DiscoveredPciDev>,
    iwl8265_dev: Option<DiscoveredPciDev>,
    qca6174_dev: Option<DiscoveredPciDev>,
    intel_gfx_dev: Option<DiscoveredPciDev>,
    hda_dev: Option<DiscoveredPciDev>,
    xhci_devs: [Option<DiscoveredPciDev>; 2],
    #[cfg(target_arch = "x86_64")]
    tbt_hp_rp: Option<(DiscoveredPciDev, u16, u8, u8, u64, u64)>,
    pci_table: String,
}

impl DiscoveredHardware {
    fn hw_lapic(&self, cpu: u32) -> u32 {
        self.cpu_ids[cpu as usize] as u32
    }

    fn bus_va(&self, bus: u8) -> u64 {
        self.ecam_bus_va[bus as usize]
    }
}

fn alloc_nic_shm_channel() -> (CapId, CapId, CapId, CapId, CapId) {
    let (shm, _) = sys::frame_alloc(NIC_RING_PAGES).expect("alloc nic shm ring");
    let va = heap::reserve_va_range((NIC_RING_PAGES * PAGE_SIZE) as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        shm,
        va,
        VmPerms::READ | VmPerms::WRITE,
        NIC_RING_PAGES as u64,
    )
    .expect("map nic shm init");
    // SAFETY: `va` maps freshly allocated `NIC_RING_PAGES` RW exclusively in `init`.
    let ring = unsafe { NicShmRing::from_mapped(va) };
    ring.init_header();
    if sys::vm_unmap(CAP_SELF_ASPACE, va, NIC_RING_PAGES as u64).is_ok() {
        heap::release_va_range(va, (NIC_RING_PAGES * PAGE_SIZE) as u64);
    }

    let rx_n = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("nic rx notif");
    let rx_sig = sys::cap_derive(rx_n, CapRights::SIGNAL | CapRights::GRANT, 0).expect("rx sig");
    let rx_wait = sys::cap_derive(rx_n, CapRights::WAIT | CapRights::GRANT, 0).expect("rx wait");
    let tx_n = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("nic tx notif");
    let tx_sig = sys::cap_derive(tx_n, CapRights::SIGNAL | CapRights::GRANT, 0).expect("tx sig");
    let tx_wait = sys::cap_derive(tx_n, CapRights::WAIT | CapRights::GRANT, 0).expect("tx wait");
    let _ = sys::cap_delete(rx_n);
    let _ = sys::cap_delete(tx_n);
    (shm, rx_sig, rx_wait, tx_sig, tx_wait)
}

fn alloc_input_shm_channel() -> (CapId, CapId, CapId) {
    let (shm, _) = sys::frame_alloc(1).expect("alloc input shm ring");
    let va = heap::reserve_va_range(PAGE_SIZE as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        shm,
        va,
        VmPerms::READ | VmPerms::WRITE,
        1,
    )
    .expect("map input shm init");
    // SAFETY: `va` maps a freshly allocated 4 KiB RW page exclusively in `init`.
    let ring = unsafe { InputShmRing::from_mapped(va) };
    ring.init_header();
    if sys::vm_unmap(CAP_SELF_ASPACE, va, 1).is_ok() {
        heap::release_va_range(va, PAGE_SIZE as u64);
    }

    let notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("input notif");
    let sig =
        sys::cap_derive(notif, CapRights::SIGNAL | CapRights::GRANT, 0).expect("input sig");
    let wait = sys::cap_derive(notif, CapRights::WAIT | CapRights::GRANT, 0).expect("input wait");
    let _ = sys::cap_delete(notif);
    (shm, sig, wait)
}

fn discover_ecam(rsdp_phys: u64) -> Option<(u64, u8)> {
    if rsdp_phys == 0 {
        return None;
    }
    let acpi_va = heap::reserve_va_range(2 * 1024 * 1024);
    let base_pa = align_down(rsdp_phys, 1024 * 1024);
    sys::boot_info_map(
        CAP_SELF_ASPACE,
        CAP_ROOT_CPU_CONTROL,
        base_pa,
        acpi_va,
        2 * 1024 * 1024,
    )
    .ok()?;

    // SAFETY: The closure maps firmware ACPI physical pages read-only via `SYS_BOOT_INFO_MAP`
    // before returning their virtual addresses.
    let info = unsafe {
        acpi::parse_platform(rsdp_phys, |phys| {
            if phys >= base_pa && phys < base_pa + 2 * 1024 * 1024 {
                (acpi_va + (phys - base_pa)) as *const u8
            } else {
                let va = heap::reserve_va_range(65536);
                let aligned = align_down(phys, PAGE_SIZE as u64);
                let _ =
                    sys::boot_info_map(CAP_SELF_ASPACE, CAP_ROOT_CPU_CONTROL, aligned, va, 65536);
                (va + (phys - aligned)) as *const u8
            }
        })
    }?;
    info.ecams[..info.ecam_count].first().map(|ecam| (ecam.base_phys, ecam.end_bus))
}

fn map_ecam_bus(ecam_phys: u64, bus: u8) -> Option<u64> {
    const BUS_BYTES: u64 = 1024 * 1024;
    let phys = ecam_phys.checked_add((bus as u64) << 20)?;
    let cap = sys::cap_create(
        CapKind::MmioRegion,
        CAP_ROOT_CPU_CONTROL as u64,
        phys,
        BUS_BYTES,
    )
    .ok()?;
    let va = heap::reserve_va_range(BUS_BYTES);
    if sys::mmio_map(CAP_SELF_ASPACE, cap, va, BUS_BYTES / PAGE_SIZE as u64).is_err() {
        let _ = sys::cap_delete(cap);
        return None;
    }
    Some(va)
}

struct BridgeAllocState {
    next_bus: u8,
    max_bus: u8,
    mem_cursor: u64,
    mem_limit: u64,
}

/// Recursively assign bus numbers, non-prefetchable 32-bit MMIO windows, and endpoint BARs
/// beneath an unconfigured Type-1 PCI-to-PCI bridge (`sec_bus == 0`, such as an Intel Alpine
/// Ridge Thunderbolt switch unmasked via `PCIE2TBT_OS_UP` without BIOS SMI resource allocation).
#[allow(clippy::too_many_arguments)]
fn enumerate_unconfigured_bridge(
    ecam_phys: u64,
    end_bus: u8,
    hw: &mut DiscoveredHardware,
    pri_bus: u8,
    bridge_va: u64,
    bridge_dev: u8,
    bridge_func: u8,
    alloc: &mut BridgeAllocState,
    pci_devs: &mut [Option<DiscoveredPciDev>],
    pci_cnt: &mut usize,
    visited: &mut [bool; 256],
    depth: u8,
) {
    if depth >= 6 || alloc.next_bus > alloc.max_bus || alloc.next_bus > end_bus {
        return;
    }
    let sec = alloc.next_bus;
    alloc.next_bus = alloc.next_bus.saturating_add(1);
    visited[sec as usize] = true;

    let win_start = (alloc.mem_cursor + 0x000F_FFFF) & !0x000F_FFFF;
    alloc.mem_cursor = win_start;
    let prov_win = if win_start <= alloc.mem_limit {
        Some((win_start, alloc.mem_limit))
    } else {
        None
    };

    // SAFETY: `bridge_va` maps 1 MiB of ECAM for `pri_bus`.
    unsafe {
        pci::program_bridge_buses(bridge_va, bridge_dev, bridge_func, pri_bus, sec, alloc.max_bus);
        pci::program_bridge_mem_window(bridge_va, bridge_dev, bridge_func, prov_win);
    }
    sys::thread_sleep_ns(15_000_000);

    let child_va = if hw.ecam_bus_va[sec as usize] != 0 {
        hw.ecam_bus_va[sec as usize]
    } else if let Some(va) = map_ecam_bus(ecam_phys, sec) {
        hw.ecam_bus_va[sec as usize] = va;
        va
    } else {
        // SAFETY: `bridge_va` maps 1 MiB of ECAM for `pri_bus`.
        unsafe {
            pci::program_bridge_buses(bridge_va, bridge_dev, bridge_func, pri_bus, sec, sec);
            pci::program_bridge_mem_window(bridge_va, bridge_dev, bridge_func, None);
        }
        return;
    };

    let prev_cnt = *pci_cnt;
    let mut dummy_bridges = [0u8; 32];
    let mut dummy_bcnt = 0usize;
    // SAFETY: `child_va` maps 1 MiB of ECAM for `sec`.
    unsafe {
        pci::scan_single_ecam_bus(
            child_va,
            sec,
            pci_devs,
            pci_cnt,
            &mut dummy_bridges,
            &mut dummy_bcnt,
        );
    }

    let child_end = *pci_cnt;
    for idx in prev_cnt..child_end {
        let Some(mut d) = pci_devs[idx] else {
            continue;
        };
        // SAFETY: `child_va` maps 1 MiB of ECAM for `sec`.
        let (woke, _, _, _, _) = unsafe { pci::wake_device_d0(child_va, d.dev, d.func) };
        if woke {
            sys::thread_sleep_ns(15_000_000);
        }
        if d.is_bridge {
            enumerate_unconfigured_bridge(
                ecam_phys,
                end_bus,
                hw,
                sec,
                child_va,
                d.dev,
                d.func,
                alloc,
                pci_devs,
                pci_cnt,
                visited,
                depth + 1,
            );
        } else {
            // SAFETY: `child_va` maps 1 MiB of ECAM for `sec`.
            unsafe {
                pci::assign_endpoint_mmio_bars(
                    child_va,
                    &mut d,
                    &mut alloc.mem_cursor,
                    alloc.mem_limit,
                );
            }
            pci_devs[idx] = Some(d);
        }
    }

    let sub = alloc.next_bus.saturating_sub(1).max(sec);
    let final_win = if alloc.mem_cursor > win_start {
        alloc.mem_cursor = (alloc.mem_cursor + 0x000F_FFFF) & !0x000F_FFFF;
        Some((win_start, alloc.mem_cursor - 1))
    } else {
        None
    };
    // SAFETY: `bridge_va` maps 1 MiB of ECAM for `pri_bus`.
    unsafe {
        pci::program_bridge_buses(bridge_va, bridge_dev, bridge_func, pri_bus, sec, sub);
        pci::program_bridge_mem_window(bridge_va, bridge_dev, bridge_func, final_win);
    }
    if let Some((b, l)) = final_win {
        uprintln!(
            "[init] Assigned PCIe bridge {:02x}:{:02x}.{} -> bus {:02x}..{:02x} mem {:#x}..{:#x}",
            pri_bus, bridge_dev, bridge_func, sec, sub, b, l
        );
    }
}

fn discover_hardware(info: &corgos_abi::syscall::SysInfo, cpu_ids: CpuHardwareIds) -> DiscoveredHardware {
    let ecam_opt = discover_ecam(info.rsdp_phys);
    let mut hw = DiscoveredHardware {
        ecam_phys: 0,
        ecam_bus_va: [0; 256],
        cpu_ids,
        blk_dev: None,
        net_devs: [None; 4],
        console_dev: None,
        console_dev_1: None,
        ahci_dev: None,
        nvme_dev: None,
        rtl8168_dev: None,
        iwl7265_dev: None,
        iwl8265_dev: None,
        qca6174_dev: None,
        intel_gfx_dev: None,
        hda_dev: None,
        xhci_devs: [None; 2],
        #[cfg(target_arch = "x86_64")]
        tbt_hp_rp: None,
        pci_table: String::new(),
    };

    let Some((ecam_phys, end_bus)) = ecam_opt else {
        return hw;
    };
    hw.ecam_phys = ecam_phys;
    let Some(bus0_va) = map_ecam_bus(ecam_phys, 0) else {
        return hw;
    };
    hw.ecam_bus_va[0] = bus0_va;
    uprintln!("[init] ACPI MCFG PCIe ECAM @ {ecam_phys:#012x} (bridge walk up to bus {end_bus})");

    // SAFETY: `bus0_va` maps 1 MiB of bus-0 PCIe ECAM Device MMIO.
    let (devs, cnt) = unsafe { pci::scan_bus0_virtio(bus0_va) };
    for d in devs.iter().take(cnt).flatten() {
        let irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        uprintln!(
            "[init] PCIe 00:{:02x}.0 VirtIO dev={:#06x} pin={} -> IRQ={} BAR{}={:#x}",
            d.dev,
            d.device_id,
            d.irq_pin,
            irq,
            d.common.bar,
            d.bar_phys[d.common.bar as usize]
        );
        if matches!(d.device_id, VIRTIO_DEV_BLK_MODERN | VIRTIO_DEV_BLK_TRANS)
            && hw.blk_dev.is_none()
        {
            hw.blk_dev = Some(*d);
        } else if matches!(d.device_id, VIRTIO_DEV_NET_MODERN | VIRTIO_DEV_NET_TRANS) {
            if let Some(slot) = hw.net_devs.iter_mut().find(|s| s.is_none()) {
                *slot = Some(*d);
            }
        } else if matches!(
            d.device_id,
            VIRTIO_DEV_CONSOLE_MODERN | VIRTIO_DEV_CONSOLE_TRANS
        ) {
            if hw.console_dev.is_none() {
                hw.console_dev = Some(*d);
            } else if hw.console_dev_1.is_none() {
                hw.console_dev_1 = Some(*d);
            }
        }
    }

    // BFS walk starting from bus 0 over Type-1 PCI-to-PCI bridge secondary buses.
    let mut pci_devs = [None; 64];
    let mut pci_cnt = 0usize;
    let mut queue = [0u8; 64];
    type ParentBridgeInfo = (u8, u8, u8, u16, u8, u16, u16, u16, bool);
    let mut q_parent: [Option<ParentBridgeInfo>; 64] = [None; 64];
    let mut q_head = 0usize;
    let mut q_tail = 1usize;
    let mut visited = [false; 256];
    visited[0] = true;

    while q_head < q_tail {
        let bus = queue[q_head];
        let parent_info = q_parent[q_head];
        q_head += 1;
        if bus > end_bus {
            continue;
        }
        let bva = if hw.ecam_bus_va[bus as usize] != 0 {
            hw.ecam_bus_va[bus as usize]
        } else if let Some(va) = map_ecam_bus(ecam_phys, bus) {
            hw.ecam_bus_va[bus as usize] = va;
            va
        } else {
            continue;
        };
        let prev_cnt = pci_cnt;
        let mut bridges = [0u8; 32];
        let mut b_cnt = 0usize;
        let mut bus_is_tbt = parent_info.is_some_and(|p| p.8);
        // SAFETY: `bva` maps 1 MiB of PCIe ECAM Device MMIO exclusively for `bus`.
        unsafe {
            pci::scan_single_ecam_bus(bva, bus, &mut pci_devs, &mut pci_cnt, &mut bridges, &mut b_cnt);
        }
        // When an active downstream PCIe link (`DLLLA = 1`) or Thunderbolt switch bus initially
        // yields no devices, first check for an Intel Thunderbolt 3 switch waiting for the
        // BIOS-assist `PCIE2TBT_OS_UP` handshake, then fall back to a bounded CRS poll.
        if pci_cnt == prev_cnt {
            if let Some((pb, pd, pf, cmd_before, sub_bus, pmcsr, lnk, slt, from_tbt)) = parent_info {
                if (lnk & (1 << 13)) != 0 || from_tbt {
                    // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
                    if let Some((id0, ack_polls)) = unsafe {
                        pci::tbt_pcie_os_up(bva, |ms| sys::thread_sleep_ns(ms * 1_000_000))
                    } {
                        bus_is_tbt = true;
                        uprintln!(
                            "[init] PCIe {:02x}:{:02x}.{} -> bus {:02x} Thunderbolt OS_UP acknowledged (id0={:#010x}, polls={})",
                            pb, pd, pf, bus, id0, ack_polls
                        );
                        // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
                        unsafe {
                            pci::scan_single_ecam_bus(
                                bva,
                                bus,
                                &mut pci_devs,
                                &mut pci_cnt,
                                &mut bridges,
                                &mut b_cnt,
                            );
                        }
                    }
                    if pci_cnt == prev_cnt {
                        let max_polls = if from_tbt { 12 } else { 10 };
                        for _ in 0..max_polls {
                            sys::thread_sleep_ns(50_000_000);
                            // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
                            unsafe {
                                pci::scan_single_ecam_bus(
                                    bva,
                                    bus,
                                    &mut pci_devs,
                                    &mut pci_cnt,
                                    &mut bridges,
                                    &mut b_cnt,
                                );
                            }
                            if pci_cnt > prev_cnt {
                                break;
                            }
                        }
                    }
                    if pci_cnt == prev_cnt {
                        // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
                        let last_id0 = unsafe { pci::cfg_read32(bva, 0, 0, 0, 0x00) };
                        uprintln!(
                            "[init] Bridge {:02x}:{:02x}.{} -> bus {:02x}..{:02x} empty (cmd={:#x} pmcsr={:#x} lnk={:#x} slt={:#x} tbt={} id0={:#x})",
                            pb, pd, pf, bus, sub_bus, cmd_before, pmcsr, lnk, slt, from_tbt, last_id0
                        );
                    }
                }
            }
        }
        // Wake every discovered Type-1 bridge from D3hot -> D0 and enable routing before scanning its secondary bus.
        let mut bus_alloc = parent_info.and_then(|(pb, pd, pf, _, parent_sub, _, _, _, _)| {
            if parent_sub <= bus {
                return None;
            }
            let pva = hw.bus_va(pb);
            if pva == 0 {
                return None;
            }
            // SAFETY: `pva` maps 1 MiB of ECAM for parent bus `pb`.
            let (mem_base, mem_limit) = unsafe { pci::read_bridge_mem_window(pva, pd, pf) }?;
            Some(BridgeAllocState {
                next_bus: bus.saturating_add(1),
                max_bus: parent_sub,
                mem_cursor: mem_base,
                mem_limit,
            })
        });
        let bus_dev_end = pci_cnt;
        for idx in prev_cnt..bus_dev_end {
            let Some(d) = pci_devs[idx] else {
                continue;
            };
            if !d.is_bridge {
                // Also ensure endpoints (such as Thunderbolt xHCI controllers) are in D0 before BAR access.
                // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
                let (woke, _, _, _, _) = unsafe { pci::wake_device_d0(bva, d.dev, d.func) };
                if woke {
                    sys::thread_sleep_ns(15_000_000);
                }
                continue;
            }
            // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
            let (woke, pmcsr_before, mut lnksta, sltsta, pcie_cap) =
                unsafe { pci::wake_device_d0(bva, d.dev, d.func) };
            // SAFETY: `bva` maps 1 MiB of ECAM for `bus`.
            let cmd_before = unsafe { pci::enable_bridge_routing(bva, d.dev, d.func) };
            if woke {
                sys::thread_sleep_ns(20_000_000);
            }
            // If a hotplug/Thunderbolt port reports Presence Detect with link still training, wait up to 150 ms.
            if pcie_cap != 0 && (sltsta & 0x0040) != 0 && (lnksta & (1 << 13)) == 0 {
                for _ in 0..15 {
                    sys::thread_sleep_ns(10_000_000);
                    // SAFETY: `pcie_cap + 0x12` is LnkSta inside `bva`.
                    lnksta = unsafe { pci::cfg_read16(bva, 0, d.dev, d.func, pcie_cap + 0x12) };
                    if (lnksta & (1 << 13)) != 0 {
                        break;
                    }
                }
            }
            // Re-read secondary/subordinate bus after wake/OS_UP in case firmware programmed them.
            // SAFETY: Offset `0x19`/`0x1A` are Secondary/Subordinate Bus inside `bva`.
            let sec = unsafe { pci::cfg_read8(bva, 0, d.dev, d.func, 0x19) };
            let sub = unsafe { pci::cfg_read8(bva, 0, d.dev, d.func, 0x1A) };
            if sec == 0 {
                if let Some(ref mut alloc) = bus_alloc {
                    enumerate_unconfigured_bridge(
                        ecam_phys,
                        end_bus,
                        &mut hw,
                        bus,
                        bva,
                        d.dev,
                        d.func,
                        alloc,
                        &mut pci_devs,
                        &mut pci_cnt,
                        &mut visited,
                        0,
                    );
                }
                continue;
            }
            if sec > bus && sec <= end_bus && !visited[sec as usize] && q_tail < queue.len() {
                visited[sec as usize] = true;
                queue[q_tail] = sec;
                q_parent[q_tail] = Some((
                    bus,
                    d.dev,
                    d.func,
                    cmd_before,
                    sub,
                    pmcsr_before,
                    lnksta,
                    sltsta,
                    bus_is_tbt,
                ));
                q_tail += 1;
            }
        }
    }

    for d in pci_devs.iter().take(pci_cnt).flatten() {
        hw.pci_table.push_str(&format!(
            "{:02x}:{:02x}.{} {:04x}:{:04x} {:02x}{:02x}{:02x} {} {:x} {:x} {:x} {:04x}:{:04x}\n",
            d.bus,
            d.dev,
            d.func,
            d.vendor_id,
            d.device_id,
            d.class_code,
            d.subclass,
            d.prog_if,
            d.irq_line,
            d.bar_phys[0],
            d.bar_phys[2],
            d.bar_phys[5],
            d.subsys_vendor_id,
            d.subsys_device_id,
        ));
        if d.is_bridge {
            continue;
        }
        if d.class_code == PCI_CLASS_MASS_STORAGE
            && d.subclass == PCI_SUBCLASS_SATA
            && d.prog_if == PCI_PROGIF_AHCI
            && d.bar_phys[5] != 0
            && hw.ahci_dev.is_none()
        {
            hw.ahci_dev = Some(*d);
        } else if d.class_code == PCI_CLASS_MASS_STORAGE
            && d.subclass == PCI_SUBCLASS_NVME
            && d.prog_if == PCI_PROGIF_NVME
            && d.bar_phys[0] != 0
            && hw.nvme_dev.is_none()
        {
            uprintln!(
                "[init] PCIe {:02x}:{:02x}.{} NVMe ({:#06x}:{:#06x}) BAR0={:#x} MSI-X={:#x} MSI={:#x}",
                d.bus,
                d.dev,
                d.func,
                d.vendor_id,
                d.device_id,
                d.bar_phys[0],
                d.msix_cap_off,
                d.msi_cap_off
            );
            hw.nvme_dev = Some(*d);
        } else if d.vendor_id == PCI_VENDOR_REALTEK
            && d.device_id == PCI_DEV_RTL8168
            && hw.rtl8168_dev.is_none()
        {
            hw.rtl8168_dev = Some(*d);
        } else if d.vendor_id == PCI_VENDOR_INTEL
            && matches!(d.device_id, PCI_DEV_IWL7265 | PCI_DEV_IWL7265_B)
            && hw.iwl7265_dev.is_none()
        {
            hw.iwl7265_dev = Some(*d);
        } else if corgos_wifi::iwl8265_fw::PROFILE.matches(d.vendor_id, d.device_id) {
            // The 8000 family has a separate two-CPU firmware transport.
            let profile = corgos_wifi::iwl8265_fw::PROFILE;
            let mode = Iwl8265Mode::from_flags(info.boot_flags);
            let eligible = cfg!(target_arch = "x86_64")
                && mode != Iwl8265Mode::Off
                && hw.iwl8265_dev.is_none()
                && d.class_code == 0x02 && d.subclass == 0x80 && !d.is_bridge
                && d.bar_phys[0] != 0 && d.bar_phys[0] & (IWL8265_BAR_BYTES - 1) == 0
                && hw.bus_va(d.bus) != 0;
            if eligible {
                hw.iwl8265_dev = Some(*d);
            }
            uprintln!(
                "[init] PCIe {:02x}:{:02x}.{} {} detected, {} (firmware API {} {})",
                d.bus, d.dev, d.func, profile.name,
                match (eligible, mode) {
                    (true, Iwl8265Mode::Probe) => "probe requested",
                    (true, Iwl8265Mode::Station) => "station requested",
                    _ => "driver offline",
                },
                profile.api, profile.firmware_path
            );
        } else if d.vendor_id == PCI_VENDOR_QCA
            && d.device_id == PCI_DEV_QCA6174
            && hw.qca6174_dev.is_none()
        {
            uprintln!(
                "[init] PCIe {:02x}:{:02x}.{} Qualcomm QCA6174 Wi-Fi BAR0={:#x} MSI={:#x}",
                d.bus,
                d.dev,
                d.func,
                d.bar_phys[0],
                d.msi_cap_off
            );
            hw.qca6174_dev = Some(*d);
        } else if d.class_code == PCI_CLASS_DISPLAY
            && d.bar_phys[0] != 0
            && hw.intel_gfx_dev.is_none()
            && corgos_gfx::intel_gen9::lookup_intel_gpu(d.vendor_id, d.device_id).is_some()
        {
            uprintln!(
                "[init] PCIe {:02x}:{:02x}.{} Intel Gen9 GPU ({:#06x}:{:#06x}) BAR0={:#x} BAR2={:#x} MSI={:#x}",
                d.bus,
                d.dev,
                d.func,
                d.vendor_id,
                d.device_id,
                d.bar_phys[0],
                d.bar_phys[2],
                d.msi_cap_off
            );
            hw.intel_gfx_dev = Some(*d);
        } else if d.class_code == PCI_CLASS_MULTIMEDIA
            && d.subclass == PCI_SUBCLASS_HDA
            && d.bar_phys[0] != 0
            && hw.hda_dev.is_none()
        {
            uprintln!(
                "[init] PCIe {:02x}:{:02x}.{} Intel HDA Audio ({:#06x}:{:#06x}) BAR0={:#x} MSI={:#x}",
                d.bus,
                d.dev,
                d.func,
                d.vendor_id,
                d.device_id,
                d.bar_phys[0],
                d.msi_cap_off
            );
            hw.hda_dev = Some(*d);
        } else if d.class_code == PCI_CLASS_SERIAL_BUS
            && d.subclass == PCI_SUBCLASS_USB
            && d.prog_if == PCI_PROGIF_XHCI
            && d.bar_phys[0] != 0
        {
            let dbc_active_bar = if info.serial_kind == corgos_abi::boot::SERIAL_XHCI_DBC {
                align_down(info.serial_base, 65536)
            } else {
                0
            };
            if dbc_active_bar != 0 && align_down(d.bar_phys[0], 65536) == dbc_active_bar {
                uprintln!(
                    "[init] PCIe {:02x}:{:02x}.{} USB xHCI BAR0={:#x} reserved for kernel USB3 DbC; skipping xhcid",
                    d.bus,
                    d.dev,
                    d.func,
                    d.bar_phys[0]
                );
            } else if let Some(slot) = hw.xhci_devs.iter_mut().find(|s| s.is_none()) {
                uprintln!(
                    "[init] PCIe {:02x}:{:02x}.{} USB xHCI ({:#06x}:{:#06x}) BAR0={:#x} MSI-X={:#x} MSI={:#x}",
                    d.bus,
                    d.dev,
                    d.func,
                    d.vendor_id,
                    d.device_id,
                    d.bar_phys[0],
                    d.msix_cap_off,
                    d.msi_cap_off
                );
                *slot = Some(*d);
            }
        }
    }

    // Resolve conflicts before assigning a CPU or programming the device.
    if Iwl8265Mode::from_flags(info.boot_flags) != Iwl8265Mode::Off {
        if hw.iwl8265_dev.is_none() {
            uprintln!("[init] 8265 skipped: no eligible PCI endpoint");
        } else if hw.net_devs[0].is_some() {
            hw.iwl8265_dev = None;
            uprintln!("[init] 8265 skipped: VirtIO network takes priority");
        } else if hw.iwl7265_dev.is_some() || hw.qca6174_dev.is_some() {
            hw.iwl8265_dev = None;
            uprintln!("[init] 8265 skipped: existing Wi-Fi adapter takes priority");
        }
    }

    // Identify a Hot-Plug Capable bus-0 PCIe Root Port carrying either `xhci_devs[1]` or a
    // Thunderbolt 3 bridge sleeping in RTD3 D3cold (Hot-Plug Surprise + >= 4 buses + >= 16 MiB).
    #[cfg(target_arch = "x86_64")]
    {
        let mut fallback_hp_rp = None;
        for d in pci_devs.iter().take(pci_cnt).flatten() {
            let sub_bus = d.sub_bus.min(end_bus);
            if d.bus != 0 || !d.is_bridge || d.sec_bus == 0 || sub_bus.saturating_sub(d.sec_bus) < 3 {
                continue;
            }
            // A surprise-capable root port might serve ordinary PCIe storage or a NIC.
            // Only consider an identified Thunderbolt switch or an empty Intel port.
            let child = pci_devs.iter().take(pci_cnt).flatten().find(|c| c.bus == d.sec_bus);
            if child.is_some_and(|c| {
                c.dev != 0 || c.func != 0 || !c.is_bridge || !pci::is_tbt_bridge(c.vendor_id, c.device_id)
            }) {
                continue;
            }
            // SAFETY: `bus0_va` maps 1 MiB of bus-0 PCIe ECAM Device MMIO.
            let Some((pcie_cap, sltcap)) =
                (unsafe { pci::probe_pcie_hotplug_root_port(bus0_va, d.dev, d.func) })
            else {
                continue;
            };
            // SAFETY: `bus0_va` maps bus-0 PCIe ECAM.
            let Some((mem_base, mem_limit)) =
                (unsafe { pci::read_bridge_mem_window(bus0_va, d.dev, d.func) })
            else {
                continue;
            };
            if mem_limit.saturating_sub(mem_base) < 0x000F_FFFF {
                continue;
            }
            let owns_xhci1 = hw
                .xhci_devs[1]
                .is_some_and(|x| child.is_some() && x.bus >= d.sec_bus && x.bus <= sub_bus);
            if owns_xhci1 {
                hw.tbt_hp_rp = Some((*d, pcie_cap, d.sec_bus, sub_bus, mem_base, mem_limit));
                break;
            }
            let is_surprise_tbt = d.vendor_id == pci::PCI_VENDOR_INTEL
                && (sltcap & (1 << 5)) != 0
                && mem_limit.saturating_sub(mem_base) >= 0x00FF_FFFF;
            if is_surprise_tbt && fallback_hp_rp.is_none() {
                fallback_hp_rp = Some((*d, pcie_cap, d.sec_bus, sub_bus, mem_base, mem_limit));
            }
        }
        if hw.tbt_hp_rp.is_none() && hw.xhci_devs[1].is_none() {
            hw.tbt_hp_rp = fallback_hp_rp;
        }
    }

    hw
}

fn virtio_cfg(dev: &DiscoveredVirtioDev, irq_num: u32, cpu: u32, use_msix: bool) -> ServerBootConfig {
    let bar_idx = dev.common.bar as usize;
    let bar_phys = dev.bar_phys[bar_idx.min(5)];
    let bar_size = dev.bar_size[bar_idx.min(5)].max(65536);
    ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        serial_kind: 0,
        irq_num,
        target_cpu: cpu,
        hw_present: if bar_phys != 0 { 1 } else { 0 },
        bar_phys,
        bar_size,
        common_off: dev.common.offset,
        notify_off: dev.notify.offset,
        notify_mult: dev.notify.notify_off_multiplier,
        isr_off: dev.isr.offset,
        device_cfg_off: dev.device_cfg.offset,
        use_msix: if use_msix { 1 } else { 0 },
        ..Default::default()
    }
}

#[cfg(target_arch = "x86_64")]
fn setup_x64_msix(ecam_va: u64, dev: &DiscoveredVirtioDev, irq_num: u32, dest_lapic_id: u32) -> bool {
    if dev.msix_cap_off == 0 || ecam_va == 0 {
        return false;
    }
    let bar_phys = dev.bar_phys[(dev.msix_table_bar as usize).min(5)];
    if bar_phys == 0 {
        return false;
    }
    let table_phys = bar_phys + dev.msix_table_off as u64;
    let page_phys = align_down(table_phys, PAGE_SIZE as u64);
    let page_off = table_phys - page_phys;
    let Ok(mmio) = sys::cap_create(
        CapKind::MmioRegion,
        CAP_ROOT_CPU_CONTROL as u64,
        page_phys,
        4096,
    ) else {
        return false;
    };
    let va = heap::reserve_va_range(4096);
    if sys::mmio_map(CAP_SELF_ASPACE, mmio, va, 1).is_err() {
        let _ = sys::cap_delete(mmio);
        return false;
    }
    // SAFETY: `ecam_va` maps bus-0 PCIe ECAM and `va + page_off` maps `dev`'s MSI-X table page.
    unsafe {
        pci::enable_msix_entry0(ecam_va, dev, va + page_off, dest_lapic_id, (0x20 + irq_num) as u8);
    }
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, 1);
    let _ = sys::cap_delete(mmio);
    true
}

#[cfg(not(target_arch = "x86_64"))]
fn setup_x64_msix(_ecam_va: u64, _dev: &DiscoveredVirtioDev, _irq_num: u32, _dest_lapic_id: u32) -> bool {
    false
}

#[cfg(target_arch = "x86_64")]
fn setup_x64_msix_pci(
    bus_va: u64,
    dev: &DiscoveredPciDev,
    irq_num: u32,
    dest_lapic_id: u32,
) -> bool {
    if bus_va == 0 || dev.msix_cap_off == 0 {
        return false;
    }
    let bar_phys = dev.bar_phys[(dev.msix_table_bar as usize).min(5)];
    if bar_phys == 0 {
        return false;
    }
    let table_phys = bar_phys + dev.msix_table_off as u64;
    let page_phys = align_down(table_phys, PAGE_SIZE as u64);
    let page_off = table_phys - page_phys;
    let Ok(mmio) = sys::cap_create(
        CapKind::MmioRegion,
        CAP_ROOT_CPU_CONTROL as u64,
        page_phys,
        4096,
    ) else {
        return false;
    };
    let va = heap::reserve_va_range(4096);
    if sys::mmio_map(CAP_SELF_ASPACE, mmio, va, 1).is_err() {
        let _ = sys::cap_delete(mmio);
        return false;
    }
    let mut rel = *dev;
    rel.bus = 0;
    // SAFETY: `bus_va` maps the 1 MiB PCIe ECAM window for `dev.bus` and `va + page_off` maps entry 0.
    unsafe {
        pci::enable_msix_entry0_pci(
            bus_va,
            &rel,
            va + page_off,
            dest_lapic_id,
            (0x20 + irq_num) as u8,
        );
    }
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, 1);
    let _ = sys::cap_delete(mmio);
    true
}

#[cfg(not(target_arch = "x86_64"))]
fn setup_x64_msix_pci(
    _bus_va: u64,
    _dev: &DiscoveredPciDev,
    _irq_num: u32,
    _dest_lapic_id: u32,
) -> bool {
    false
}

#[cfg(target_arch = "x86_64")]
fn setup_x64_msi(bus_va: u64, dev: &DiscoveredPciDev, irq_num: u32, dest_lapic_id: u32) -> bool {
    if bus_va == 0 || dev.msi_cap_off == 0 {
        return false;
    }
    let mut rel = *dev;
    rel.bus = 0;
    // SAFETY: `bus_va` maps the 1 MiB PCIe ECAM window for `dev.bus`.
    unsafe { pci::enable_msi_x64(bus_va, &rel, dest_lapic_id, (0x20 + irq_num) as u8) }
}

#[cfg(not(target_arch = "x86_64"))]
fn setup_x64_msi(_bus_va: u64, _dev: &DiscoveredPciDev, _irq_num: u32, _dest_lapic_id: u32) -> bool {
    false
}

#[path = "init/iwl8265.rs"]
mod iwl8265;

#[cfg(target_arch = "x86_64")]
fn read_acpi_table_by_sig(
    tables: &[corgos_abi::acpi::AcpiTableSummary],
    sig: &[u8; 4],
) -> Option<Vec<u8>> {
    let (idx, t) = tables
        .iter()
        .enumerate()
        .find(|(_, e)| &e.signature == sig && e.instance == 0)?;
    let len = (t.length as usize).min(512 * 1024);
    let mut buf = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let chunk = (len - off).min(65536);
        let Ok(n) = sys::acpi_read_table(CAP_PERF_READER, idx, off, &mut buf[off..off + chunk])
        else {
            return None;
        };
        if n == 0 {
            break;
        }
        off += n;
    }
    buf.truncate(off);
    Some(buf)
}

#[cfg(target_arch = "x86_64")]
fn ec_wait_ibf_clear(cmd_cap: CapId) -> bool {
    for _ in 0..50 {
        if (sys::ioport_in(cmd_cap, 0, 1) & 0x02) == 0 {
            return true;
        }
        sys::thread_sleep_ns(1_000_000);
    }
    false
}

#[cfg(target_arch = "x86_64")]
fn ec_wait_obf_set(cmd_cap: CapId) -> bool {
    for _ in 0..50 {
        if (sys::ioport_in(cmd_cap, 0, 1) & 0x01) != 0 {
            return true;
        }
        sys::thread_sleep_ns(1_000_000);
    }
    false
}

#[cfg(target_arch = "x86_64")]
fn ec_read_byte(cmd_cap: CapId, data_cap: CapId, offset: u8) -> Option<u8> {
    if !ec_wait_ibf_clear(cmd_cap) {
        return None;
    }
    sys::ioport_out(cmd_cap, 0, 1, 0x80); // RD_EC
    if !ec_wait_ibf_clear(cmd_cap) {
        return None;
    }
    sys::ioport_out(data_cap, 0, 1, offset as u32);
    if !ec_wait_obf_set(cmd_cap) {
        return None;
    }
    Some(sys::ioport_in(data_cap, 0, 1) as u8)
}

#[cfg(target_arch = "x86_64")]
fn ec_write_byte(cmd_cap: CapId, data_cap: CapId, offset: u8, val: u8) -> bool {
    if !ec_wait_ibf_clear(cmd_cap) {
        return false;
    }
    sys::ioport_out(cmd_cap, 0, 1, 0x81); // WR_EC
    if !ec_wait_ibf_clear(cmd_cap) {
        return false;
    }
    sys::ioport_out(data_cap, 0, 1, offset as u32);
    if !ec_wait_ibf_clear(cmd_cap) {
        return false;
    }
    sys::ioport_out(data_cap, 0, 1, val as u32);
    ec_wait_ibf_clear(cmd_cap)
}

/// Initialize an ACPI Embedded Controller (`ECDT` or DSDT `PNP0C09`) using scoped temporary
/// `IoPort` capabilities when firmware defines a keyboard-disable EC field (such as GPD
/// MicroPC `ECF2.KBCD` cleared by ACPI `BAT0._BIF`).
///
/// Leaves `FADT.SMI_CMD` / `SCI_EN` untouched on platforms without an AML/SCI interpreter
/// so SMM-managed laptop hardware (e.g. Dell XPS OpRegion/audio/hotplug) is never disrupted.
#[cfg(target_arch = "x86_64")]
fn init_acpi_and_ec() -> acpi::AcpiBatteryDiscovery {
    use corgos_abi::acpi::{
        discover_dsdt_ec, parse_ecdt_table, AcpiTableSummary, MAX_ACPI_TABLES,
    };

    let mut tables = vec![AcpiTableSummary::default(); MAX_ACPI_TABLES];
    let Ok(cnt) = sys::acpi_list_tables(CAP_PERF_READER, &mut tables) else {
        return acpi::AcpiBatteryDiscovery::default();
    };
    tables.truncate(cnt.min(MAX_ACPI_TABLES));

    let mut ec_ports: Option<(u16, u16)> = None;
    let mut kbcd_off: Option<u8> = None;
    let mut ecwr_off: Option<u8> = None;

    let ecdt = read_acpi_table_by_sig(&tables, b"ECDT");
    if let Some(ecdt_raw) = ecdt.as_deref() {
        if let Some(ecdt) = parse_ecdt_table(ecdt_raw) {
            if ecdt.ec_data_space == 1
                && ecdt.ec_control_space == 1
                && ecdt.ec_data_addr <= u16::MAX as u64
                && ecdt.ec_control_addr <= u16::MAX as u64
            {
                ec_ports = Some((ecdt.ec_data_addr as u16, ecdt.ec_control_addr as u16));
            }
        }
    }
    let mut bat_discovery = acpi::AcpiBatteryDiscovery::default();
    if let Some(dsdt_raw) = read_acpi_table_by_sig(&tables, b"DSDT") {
        // N23 needs neither EC event draining nor GPD keyboard setup.
        if let Some(bat) = ecdt.as_deref().and_then(|e| acpi::thinkpad::discover(&dsdt_raw, e)) {
            uprintln!("[init] ThinkPad N23 BAT0 telemetry supported");
            return bat;
        }
        if let Some(ec) = discover_dsdt_ec(&dsdt_raw) {
            if ec_ports.is_none() {
                ec_ports = Some((ec.data_port, ec.cmd_port));
            }
            kbcd_off = ec.kbcd_offset;
            ecwr_off = ec.ecwr_offset;
        }
        if let Some(mut bat) = acpi::discover_dsdt_battery(&dsdt_raw) {
            if let Some((dp, cp)) = ec_ports {
                if bat.kind == acpi::BATTERY_KIND_GPD_ECF2 {
                    bat.data_port = dp;
                    bat.cmd_port = cp;
                }
            }
            bat_discovery = bat;
        }
    }

    let (Some((data_port, cmd_port)), Some(off)) = (ec_ports, kbcd_off) else {
        return bat_discovery;
    };
    let (Ok(data_cap), Ok(cmd_cap)) = (
        sys::cap_create(CapKind::IoPort, CAP_ROOT_CPU_CONTROL as u64, data_port as u64, 1),
        sys::cap_create(CapKind::IoPort, CAP_ROOT_CPU_CONTROL as u64, cmd_port as u64, 1),
    ) else {
        return bat_discovery;
    };

    let sts0 = sys::ioport_in(cmd_cap, 0, 1) as u8;
    if sts0 != 0xFF {
        // Drain stale OBF bytes and queued SCI_EVT notifications so EC transactions succeed.
        for _ in 0..16 {
            if (sys::ioport_in(cmd_cap, 0, 1) & 0x01) == 0 {
                break;
            }
            let _ = sys::ioport_in(data_cap, 0, 1);
        }
        let mut drained_q = 0u32;
        for _ in 0..16 {
            if (sys::ioport_in(cmd_cap, 0, 1) & 0x20) == 0 {
                break;
            }
            if !ec_wait_ibf_clear(cmd_cap) {
                break;
            }
            sys::ioport_out(cmd_cap, 0, 1, 0x84); // QR_EC
            if !ec_wait_obf_set(cmd_cap) {
                break;
            }
            let _q = sys::ioport_in(data_cap, 0, 1);
            drained_q += 1;
        }

        let ecwr_val = ecwr_off.and_then(|o| ec_read_byte(cmd_cap, data_cap, o));
        let old_val = ec_read_byte(cmd_cap, data_cap, off);
        let wrote = ec_write_byte(cmd_cap, data_cap, off, 0x00);
        let new_val = ec_read_byte(cmd_cap, data_cap, off);
        uprintln!(
            "[init] ACPI EC ({:#x}/{:#x}) sts={:#04x} q_drained={} ECWR={:?} KBCD[{:#x}] {:?} -> {:?} (wr={})",
            data_port,
            cmd_port,
            sts0,
            drained_q,
            ecwr_val,
            off,
            old_val,
            new_val,
            wrote
        );
    }

    let _ = sys::cap_delete(data_cap);
    let _ = sys::cap_delete(cmd_cap);
    bat_discovery
}

/// The lowest topology level describes how many APIC ID bits identify SMT
/// siblings. A missing topology leaf gives a logical-CPU rotation.
fn smt_shift() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{__cpuid, __cpuid_count};
        let max = __cpuid(0).eax;
        for leaf in [0x1f, 0x0b] {
            if max >= leaf {
                let level = __cpuid_count(leaf, 0);
                if (level.ecx >> 8) & 0xff == 1 && level.ebx & 0xffff != 0 {
                    return level.eax & 0x1f;
                }
            }
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(initrd_va: u64) -> ! {
    let (info, mut cpu_ids) = sys::sysinfo_with_cpu_ids().expect("init: SYS_SYSINFO failed");
    if cpu_ids[0] == CPU_OFFLINE {
        // An older kernel did not supply CPU IDs. Stay on the BSP for IRQs.
        #[cfg(target_arch = "x86_64")]
        let boot_id = (core::arch::x86_64::__cpuid(1).ebx >> 24) as u64;
        #[cfg(not(target_arch = "x86_64"))]
        let boot_id = 0;
        cpu_ids[0] = boot_id;
    }
    let test_resilience = (info.boot_flags & BOOT_FLAG_TEST_RESILIENCE) != 0;
    uprintln!(
        "[init] Root supervisor started (CPUs={}/{}, RAM={} MiB, initrd={} KiB, resilience_test={})",
        info.online_cpus,
        info.cpu_count,
        info.total_ram_bytes >> 20,
        info.initrd_size >> 10,
        test_resilience
    );

    // SAFETY: Kernel mapped the read-only initrd image at `initrd_va` with length `info.initrd_size`.
    let initrd =
        unsafe { core::slice::from_raw_parts(initrd_va as *const u8, info.initrd_size as usize) };
    #[cfg(target_arch = "x86_64")]
    let battery_cfg = init_acpi_and_ec();
    let hw = discover_hardware(&info, cpu_ids);
    // Plan once. MSI destinations and the supervised boot configs (including
    // later Thunderbolt hotplug and restarts) must keep the same logical CPU.
    let smt = smt_shift();
    let cpus = corgos_servers::affinity::Devices {
        nvme: hw.nvme_dev.is_some(),
        primary_blk: hw.blk_dev.is_some() || hw.ahci_dev.is_some(),
        xhci: hw.xhci_devs[0].is_some(),
        virtio_net: hw.net_devs[0].is_some(),
        wifi: hw.iwl7265_dev.or(hw.qca6174_dev).or(hw.iwl8265_dev)
            .is_some_and(|dev| dev.bar_phys[0] != 0),
        ethernet: hw.rtl8168_dev.is_some_and(|dev| dev.bar_phys[2] != 0),
        hda: hw.hda_dev.is_some(),
    }.place(&hw.cpu_ids, smt);
    uprintln!(
        "[init] IRQ affinity: SMT shift={}, CPU hardware IDs={:?}",
        smt,
        &hw.cpu_ids[..(info.cpu_count as usize).min(hw.cpu_ids.len())]
    );

    // Allocate persistent service IPC endpoints owned by `/init` so restarted daemons
    // re-attach directly to the same endpoints held by clients.
    let serial_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("serial ep");
    let serial1_ep = if hw.console_dev_1.is_some() {
        Some(sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("serial1 ep"))
    } else {
        None
    };
    let blk_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("blk ep");
    let net_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("net ep");
    let vfs_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("vfs ep");
    let posix_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("posix ep");
    let gfx_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("gfx ep");
    let audio_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("audio ep");
    let (input_shm, input_sig, input_wait) = alloc_input_shm_channel();
    let con_input_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("con input notif");
    let con_input_sig =
        sys::cap_derive(con_input_notif, CapRights::SIGNAL | CapRights::GRANT, 0)
            .expect("con input sig");
    let con_input_wait =
        sys::cap_derive(con_input_notif, CapRights::WAIT | CapRights::GRANT, 0)
            .expect("con input wait");
    let wake_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("wake notif");
    let wake_sig =
        sys::cap_derive(wake_notif, CapRights::SIGNAL | CapRights::GRANT, 0).expect("wake sig");
    let wake_wait =
        sys::cap_derive(wake_notif, CapRights::WAIT | CapRights::GRANT, 0).expect("wake wait");

    let live_ramdisk: Option<&[u8]> = TarIter::find(initrd, "live_rootfs.img").map(|e| e.data);

    let mut sup = SupervisorRuntime::new(
        initrd,
        live_ramdisk,
        CAP_ROOT_CPU_CONTROL,
        vfs_ep,
        blk_ep,
        posix_ep,
        serial1_ep.is_some(),
        hw.pci_table.clone(),
        hw.xhci_devs[0].is_some(),
        info.arch,
        test_resilience,
    );

    // 1. Register `Serial0` (and optional `Serial1`) — root daemons (`deps_mask = 0`).
    let (mut serial_cfg, serial_hw, serial_irq, serial_aux_irq, serial_ps2_hw, serial_ps2_irq) = if let Some(d) = hw.console_dev {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix = if setup_x64_msix(hw.bus_va(0), &d, MSI_IRQ_CON0, hw.hw_lapic(0)) {
            irq = MSI_IRQ_CON0;
            true
        } else {
            false
        };
        let mut c = virtio_cfg(&d, irq, 0, use_msix);
        c.serial_kind = SERIAL_VIRTIO_CONSOLE;
        let mmio = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            c.bar_phys,
            c.bar_size,
        )
        .expect("mint virtio-console mmio");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint virtio-console irq");
        (c, mmio, ic, 0 as CapId, 0 as CapId, 0 as CapId)
    } else {
        let h = if info.serial_kind == SERIAL_UART16550_IO {
            sys::cap_create(CapKind::IoPort, CAP_ROOT_CPU_CONTROL as u64, info.serial_base, 8)
                .expect("mint COM1 ioport")
        } else if info.serial_kind == SERIAL_GOP_FB {
            sys::cap_create(CapKind::IoPort, CAP_ROOT_CPU_CONTROL as u64, 0x60, 8)
                .expect("mint i8042 kbd ioport")
        } else if info.serial_kind == SERIAL_PL011_MMIO {
            sys::cap_create(
                CapKind::MmioRegion,
                CAP_ROOT_CPU_CONTROL as u64,
                info.serial_base,
                4096,
            )
            .expect("mint PL011 mmio")
        } else {
            0
        };
        let irq_num = if info.serial_kind == SERIAL_GOP_FB {
            1
        } else {
            info.serial_irq
        };
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq_num as u64, 0)
            .expect("mint serial irq");
        let aux_ic = if info.serial_kind == SERIAL_GOP_FB && h != 0 {
            sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, 12, 0).unwrap_or(0)
        } else {
            0
        };
        // On x86 laptops booted with a UART debug console plus UEFI GOP framebuffer
        // (e.g. GPD MicroPC COM2 + PNP0303 i8042), also grant i8042 (`0x60..0x67`, IRQ 1)
        // so the integrated PS/2 keyboard works on both the console and desktop.
        let has_sideband_ps2 = cfg!(target_arch = "x86_64")
            && info.serial_kind == SERIAL_UART16550_IO
            && info.fb_phys != 0
            && info.fb_width > 0
            && info.fb_height > 0;
        let (ps2_h, ps2_ic) = if has_sideband_ps2 {
            let ph = sys::cap_create(CapKind::IoPort, CAP_ROOT_CPU_CONTROL as u64, 0x60, 8)
                .unwrap_or(0);
            let pi = if ph != 0 {
                sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, 1, 0).unwrap_or(0)
            } else {
                0
            };
            if ph != 0 && pi != 0 {
                (ph, pi)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        let c = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            serial_kind: info.serial_kind,
            irq_num,
            target_cpu: 0,
            hw_present: (if h != 0 { 1 } else { 0 })
                | (if aux_ic != 0 { 8 } else { 0 })
                | (if ps2_h != 0 && ps2_ic != 0 { 128 } else { 0 }),
            ..Default::default()
        };
        (c, h, ic, aux_ic, ps2_h, ps2_ic)
    };
    serial_cfg.hw_present |= 4 | 16 | 32 | 64;
    let vfs_serial =
        sys::cap_derive(vfs_ep, CapRights::SEND | CapRights::GRANT, 0).expect("vfs serial send");
    let audio_serial =
        sys::cap_derive(audio_ep, CapRights::SEND | CapRights::GRANT, 0).expect("audio serial send");
    let perf_srv_cap = sys::cap_derive(
        CAP_PERF_READER,
        CapRights::READ | CapRights::CONTROL | CapRights::GRANT | CapRights::DERIVE,
        0,
    )
    .expect("derive perf_srv_cap");
    let perf_gfx_cap = sys::cap_derive(
        CAP_PERF_READER,
        CapRights::READ | CapRights::WRITE | CapRights::CONTROL | CapRights::GRANT,
        0,
    )
    .expect("derive perf_gfx_cap");

    let mut serial0_caps = vec![
        (serial_ep, SLOT_SVC_EP),
        (serial_hw, SLOT_HW_REG),
        (serial_irq, SLOT_HW_IRQ),
        (wake_sig, SLOT_WAKE_NOTIF),
        (perf_srv_cap, CAP_PERF_READER),
        (input_shm, SLOT_INPUT_SHM),
        (input_sig, SLOT_INPUT_NOTIF),
        (con_input_wait, SLOT_CON_INPUT_NOTIF),
        (vfs_serial, SLOT_VFS_EP),
        (audio_serial, SLOT_AUDIO_EP),
    ];
    if serial_aux_irq != 0 {
        serial0_caps.push((serial_aux_irq, SLOT_AUX_IRQ));
    }
    if serial_ps2_hw != 0 && serial_ps2_irq != 0 {
        serial0_caps.push((serial_ps2_hw, SLOT_HW_REG1));
        serial0_caps.push((serial_ps2_irq, SLOT_HW_IRQ1));
    }
    sup.register(
        DaemonSpec {
            id: DaemonId::Serial0,
            name: "seriald",
            deps_mask: 0,
            policy: RESTART_POLICY,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Serial0,
            binary: "seriald",
            cfg: serial_cfg,
            caps: serial0_caps,
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    if let (Some(d1), Some(ep1)) = (hw.console_dev_1, serial1_ep) {
        let ser1_cpu = cpus.serial1;
        let mut irq1 = pci::resolve_pci_irq(d1.dev, d1.irq_pin, d1.irq_line);
        let use_msix1 =
            if setup_x64_msix(hw.bus_va(0), &d1, MSI_IRQ_CON1, hw.hw_lapic(ser1_cpu)) {
                irq1 = MSI_IRQ_CON1;
                true
            } else {
                false
            };
        let mut c1 = virtio_cfg(&d1, irq1, ser1_cpu, use_msix1);
        c1.serial_kind = SERIAL_VIRTIO_CONSOLE;
        c1.hw_present |= 2; // Bit 1 marks secondary console (`ttyS1`) for per-console SIGINT routing.
        let mmio1 = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            c1.bar_phys,
            c1.bar_size,
        )
        .expect("mint virtio-console1 mmio");
        let ic1 = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq1 as u64, 0)
            .expect("mint virtio-console1 irq");
        sup.register(
            DaemonSpec {
                id: DaemonId::Serial1,
                name: "seriald1",
                deps_mask: 0,
                policy: RESTART_POLICY,
                cascade_on_restart: false,
            },
            DaemonRuntime {
                id: DaemonId::Serial1,
                binary: "seriald",
                cfg: c1,
                caps: vec![
                    (ep1, SLOT_SVC_EP),
                    (mmio1, SLOT_HW_REG),
                    (ic1, SLOT_HW_IRQ),
                    (wake_sig, SLOT_WAKE_NOTIF),
                    (perf_srv_cap, CAP_PERF_READER),
                ],
                has_ramdisk: false,
                aspace_cap: 0,
                tid: 0,
            },
        );
    }

    // 2. Register `PrimaryBlk` (`blkdevd` or `ahcid`) — root storage daemon (`deps_mask = 0`,
    //    `cascade_on_restart = true` so `vfsd` stops and remounts if storage restarts).
    //    When booted from the Live ISO, `live_rootfs.img` is mapped directly into `vfsd` so
    //    `PrimaryBlk` remains free to drive real VirtIO-Blk / AHCI installation target disks.
    let blk_cpu = cpus.primary_blk;
    let has_live_rd = live_ramdisk.is_some();
    let storage_mode = if has_live_rd { corgos_servers::STORAGE_LIVE } else { 0 };
    let (blk_driver_name, blk_cfg, blk_mmio, blk_irq_cap) =
        if let Some(d) = hw.blk_dev {
            let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
            let use_msix =
                if setup_x64_msix(hw.bus_va(0), &d, MSI_IRQ_BLK, hw.hw_lapic(blk_cpu)) {
                    irq = MSI_IRQ_BLK;
                    true
                } else {
                    false
                };
            let c = virtio_cfg(&d, irq, blk_cpu, use_msix);
            let mmio = sys::cap_create(
                CapKind::MmioRegion,
                CAP_ROOT_CPU_CONTROL as u64,
                c.bar_phys,
                c.bar_size,
            )
            .expect("mint blk mmio");
            let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
                .expect("mint blk irq");
            ("blkdevd", c, mmio, ic)
        } else if let Some(ad) = hw.ahci_dev {
            let msi_ok = setup_x64_msi(hw.bus_va(ad.bus), &ad, MSI_IRQ_BLK, hw.hw_lapic(blk_cpu));
            let irq = if msi_ok { MSI_IRQ_BLK } else { ad.irq_line as u32 };
            let bar5_phys = align_down(ad.bar_phys[5], PAGE_SIZE as u64);
            let c = ServerBootConfig {
                magic: SERVER_CFG_MAGIC,
                irq_num: irq,
                target_cpu: blk_cpu,
                hw_present: 1 | storage_mode,
                bar_phys: bar5_phys,
                bar_size: 4096,
                use_msix: if msi_ok { 1 } else { 0 },
                ..Default::default()
            };
            let mmio = sys::cap_create(
                CapKind::MmioRegion,
                CAP_ROOT_CPU_CONTROL as u64,
                bar5_phys,
                4096,
            )
            .expect("mint ahci bar5 mmio");
            let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
                .expect("mint ahci irq");
            ("ahcid", c, mmio, ic)
        } else {
            (
                "blkdevd",
                ServerBootConfig {
                    magic: SERVER_CFG_MAGIC,
                    target_cpu: blk_cpu,
                    ..Default::default()
                },
                0,
                0,
            )
        };
    sup.register(
        DaemonSpec {
            id: DaemonId::PrimaryBlk,
            name: blk_driver_name,
            deps_mask: 0,
            policy: RESTART_POLICY,
            cascade_on_restart: true,
        },
        DaemonRuntime {
            id: DaemonId::PrimaryBlk,
            binary: blk_driver_name,
            cfg: blk_cfg,
            caps: vec![
                (blk_ep, SLOT_SVC_EP),
                (blk_mmio, SLOT_HW_REG),
                (blk_irq_cap, SLOT_HW_IRQ),
            ],
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // 2b. Spawn `nvmed` when a PCIe NVMe controller is present (read-only probe unless
    //     a verified GPT root partition exists). Registered ahead of `Vfs` so `vfsd` can
    //     mount the selected root and serve `/dev/nvme0n1` + live `/proc/nvme` telemetry.
    let mut nvme_blk_ep: CapId = 0;
    if let Some(nd) = hw.nvme_dev {
        let nvme_cpu = cpus.nvme;
        let nbva = hw.bus_va(nd.bus);
        let msix_ok = setup_x64_msix_pci(nbva, &nd, MSI_IRQ_NVME, hw.hw_lapic(nvme_cpu));
        let msi_ok = !msix_ok && setup_x64_msi(nbva, &nd, MSI_IRQ_NVME, hw.hw_lapic(nvme_cpu));
        let irq = if msix_ok || msi_ok {
            MSI_IRQ_NVME
        } else {
            if nbva != 0 {
                let mut rel = nd;
                rel.bus = 0;
                // SAFETY: `nbva` maps the 1 MiB PCIe ECAM window for `nd.bus`.
                unsafe { pci::enable_pci_bus_master(nbva, &rel) };
            }
            nd.irq_line as u32
        };
        let bar0 = align_down(nd.bar_phys[0], PAGE_SIZE as u64);
        let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, bar0, 16384)
            .expect("mint nvme bar0");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint nvme irq");
        let nvme_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("nvme ep");
        let nvme_cfg = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            irq_num: irq,
            target_cpu: nvme_cpu,
            hw_present: 1 | storage_mode,
            bar_phys: bar0,
            bar_size: 16384,
            use_msix: if msix_ok || msi_ok { 1 } else { 0 },
            ..Default::default()
        };
        sup.register(
            DaemonSpec {
                id: DaemonId::Nvme,
                name: "nvmed",
                deps_mask: 0,
                policy: RESTART_POLICY,
                cascade_on_restart: false,
            },
            DaemonRuntime {
                id: DaemonId::Nvme,
                binary: "nvmed",
                cfg: nvme_cfg,
                caps: vec![
                    (nvme_ep, SLOT_SVC_EP),
                    (mmio, SLOT_HW_REG),
                    (ic, SLOT_HW_IRQ),
                ],
                has_ramdisk: false,
                aspace_cap: 0,
                tid: 0,
            },
        );
        nvme_blk_ep = nvme_ep;
    }

    // 3. Register optional PCIe/USB hardware drivers (`rtl8168d`, `iwlwifid`, `xhcid`).
    let net_cpu = cpus.net;
    let mut nic0_caps = (0 as CapId, 0 as CapId, 0 as CapId);
    let mut nic1_caps = (0 as CapId, 0 as CapId, 0 as CapId);
    let mut nic2_caps = (0 as CapId, 0 as CapId, 0 as CapId);
    let mut nic3_caps = (0 as CapId, 0 as CapId, 0 as CapId);
    let mut usb_blk_ep: CapId = 0;
    let mut net_deps = 0u32;
    let mut bluetooth_transport = None;

    let (mut net_cfg, net_mmio, net_irq_cap, extra_net_caps) = if let Some(d) = hw.net_devs[0] {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix =
            if setup_x64_msix(hw.bus_va(0), &d, MSI_IRQ_NET, hw.hw_lapic(net_cpu)) {
                irq = MSI_IRQ_NET;
                true
            } else {
                false
            };
        let mut c = virtio_cfg(&d, irq, net_cpu, use_msix);
        let mmio = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            c.bar_phys,
            c.bar_size,
        )
        .expect("mint net mmio");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint net irq");
        let extra_msix_irqs = [MSI_IRQ_NET1, MSI_IRQ_NET2, MSI_IRQ_NET3];
        let extra_slots = [
            (SLOT_HW_REG1, SLOT_HW_IRQ1),
            (SLOT_HW_REG2, SLOT_HW_IRQ2),
            (SLOT_HW_REG3, SLOT_HW_IRQ3),
        ];
        let mut extra_caps: Vec<(CapId, CapId)> = Vec::new();
        for (i, dev_opt) in hw.net_devs[1..].iter().enumerate() {
            let Some(ed) = *dev_opt else {
                break;
            };
            // Keep VirtIO-Net MSI-X vectors on `net_cpu` so `netd`'s lock-free round-robin NAPI
            // loop coalesces bursts across all NICs without cross-CPU TX locks or KVM halt-poll
            // thrashing, leaving other CPUs dedicated to `posixd`, `tcpdump`, `blkdevd`, and `vfsd`.
            let extra_cpu = net_cpu;
            let mut eirq = pci::resolve_pci_irq(ed.dev, ed.irq_pin, ed.irq_line);
            let emsix = if setup_x64_msix(
                hw.bus_va(0),
                &ed,
                extra_msix_irqs[i],
                hw.hw_lapic(extra_cpu),
            ) {
                eirq = extra_msix_irqs[i];
                true
            } else {
                false
            };
            let ec = virtio_cfg(&ed, eirq, extra_cpu, emsix);
            let emmio = sys::cap_create(
                CapKind::MmioRegion,
                CAP_ROOT_CPU_CONTROL as u64,
                ec.bar_phys,
                ec.bar_size,
            )
            .expect("mint extra net mmio");
            let eic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, eirq as u64, 0)
                .expect("mint extra net irq");
            let idx = c.extra_virtio_nics as usize;
            c.extra_nics[idx] = VirtioExtraNicCfg {
                bar_phys: ec.bar_phys,
                bar_size: ec.bar_size,
                common_off: ec.common_off,
                notify_off: ec.notify_off,
                notify_mult: ec.notify_mult,
                isr_off: ec.isr_off,
                device_cfg_off: ec.device_cfg_off,
                irq_num: eirq,
                use_msix: if emsix { 1 } else { 0 },
                target_cpu: extra_cpu,
            };
            c.extra_virtio_nics += 1;
            extra_caps.push((emmio, extra_slots[idx].0));
            extra_caps.push((eic, extra_slots[idx].1));
        }
        (c, mmio, ic, extra_caps)
    } else {
        (
            ServerBootConfig {
                magic: SERVER_CFG_MAGIC,
                target_cpu: net_cpu,
                ..Default::default()
            },
            0,
            0,
            Vec::new(),
        )
    };

    if hw.net_devs[0].is_none() {
        if let Some(rd) = hw.rtl8168_dev {
            if rd.bar_phys[2] != 0 {
                let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
                let eth_cpu = cpus.ethernet;
                let rbva = hw.bus_va(rd.bus);
                if rbva != 0 {
                    let mut rel = rd;
                    rel.bus = 0;
                    // SAFETY: `rbva` maps the 1 MiB PCIe ECAM window for `rd.bus`.
                    let _ = unsafe { pci::disable_pci_nosnoop(rbva, &rel) };
                    // SAFETY: `rbva` maps the 1 MiB PCIe ECAM window for `rd.bus`.
                    unsafe { pci::disable_pci_aspm(rbva, &rel) };
                }
                let msix_ok = setup_x64_msix_pci(rbva, &rd, MSI_IRQ_NET, hw.hw_lapic(eth_cpu));
                let msi_ok =
                    !msix_ok && setup_x64_msi(rbva, &rd, MSI_IRQ_NET, hw.hw_lapic(eth_cpu));
                let irq = if msix_ok || msi_ok {
                    MSI_IRQ_NET
                } else {
                    rd.irq_line as u32
                };
                let bar2 = align_down(rd.bar_phys[2], PAGE_SIZE as u64);
                let mmio = sys::cap_create(
                    CapKind::MmioRegion,
                    CAP_ROOT_CPU_CONTROL as u64,
                    bar2,
                    4096,
                )
                .expect("mint rtl8168 bar2");
                let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
                    .expect("mint rtl8168 irq");
                let eth_cfg = ServerBootConfig {
                    magic: SERVER_CFG_MAGIC,
                    irq_num: irq,
                    target_cpu: eth_cpu,
                    hw_present: 1,
                    bar_phys: bar2,
                    bar_size: 4096,
                    use_msix: if msix_ok || msi_ok { 1 } else { 0 },
                    ..Default::default()
                };
                sup.register(
                    DaemonSpec {
                        id: DaemonId::Rtl8168,
                        name: "rtl8168d",
                        deps_mask: 0,
                        policy: RESTART_POLICY,
                        cascade_on_restart: false,
                    },
                    DaemonRuntime {
                        id: DaemonId::Rtl8168,
                        binary: "rtl8168d",
                        cfg: eth_cfg,
                        caps: vec![
                            (mmio, SLOT_HW_REG),
                            (ic, SLOT_HW_IRQ),
                            (shm, SLOT_NIC0_SHM),
                            (rx_sig, SLOT_NIC0_RX_NOTIF),
                            (tx_wait, SLOT_NIC0_TX_NOTIF),
                        ],
                        has_ramdisk: false,
                        aspace_cap: 0,
                        tid: 0,
                    },
                );
                nic0_caps = (shm, rx_wait, tx_sig);
                net_cfg.hw_present |= 2;
                net_deps |= DaemonId::Rtl8168.bit();
            }
        }
        if let Some(wd) = hw.iwl7265_dev {
            if wd.bar_phys[0] != 0 {
                let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
                let wifi_cpu = cpus.wifi;
                let msi_ok =
                    setup_x64_msi(hw.bus_va(wd.bus), &wd, MSI_IRQ_WIFI, hw.hw_lapic(wifi_cpu));
                let irq = if msi_ok { MSI_IRQ_WIFI } else { wd.irq_line as u32 };
                let bar0 = align_down(wd.bar_phys[0], PAGE_SIZE as u64);
                let mmio = sys::cap_create(
                    CapKind::MmioRegion,
                    CAP_ROOT_CPU_CONTROL as u64,
                    bar0,
                    8192,
                )
                .expect("mint iwl7265 bar0");
                let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
                    .expect("mint iwl7265 irq");
                let vfs_wifi = sys::cap_derive(vfs_ep, CapRights::SEND | CapRights::GRANT, 0)
                    .expect("vfs wifi send");
                let wifi_cfg = ServerBootConfig {
                    magic: SERVER_CFG_MAGIC,
                    irq_num: irq,
                    target_cpu: wifi_cpu,
                    hw_present: 1,
                    bar_phys: bar0,
                    bar_size: 8192,
                    pci_vendor_id: wd.vendor_id,
                    pci_device_id: wd.device_id,
                    use_msix: if msi_ok { 1 } else { 0 },
                    ..Default::default()
                };
                // `iwlwifid` reads `/etc/wifi.conf` and TLV microcode from `vfsd`, so it explicitly depends on `Vfs`.
                sup.register(
                    DaemonSpec {
                        id: DaemonId::IwlWifi,
                        name: "iwlwifid",
                        deps_mask: DaemonId::Vfs.bit(),
                        policy: RESTART_POLICY,
                        cascade_on_restart: false,
                    },
                    DaemonRuntime {
                        id: DaemonId::IwlWifi,
                        binary: "iwlwifid",
                        cfg: wifi_cfg,
                        caps: vec![
                            (mmio, SLOT_HW_REG),
                            (ic, SLOT_HW_IRQ),
                            (vfs_wifi, SLOT_VFS_EP),
                            (shm, SLOT_NIC0_SHM),
                            (rx_sig, SLOT_NIC0_RX_NOTIF),
                            (tx_wait, SLOT_NIC0_TX_NOTIF),
                        ],
                        has_ramdisk: false,
                        aspace_cap: 0,
                        tid: 0,
                    },
                );
                nic1_caps = (shm, rx_wait, tx_sig);
                net_cfg.hw_present |= 4;
                net_deps |= DaemonId::IwlWifi.bit();
            }
        } else if let Some(qd) = hw.qca6174_dev {
            if qd.bar_phys[0] != 0 {
                let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
                let wifi_cpu = cpus.wifi;
                let qbva = hw.bus_va(qd.bus);
                if qbva != 0 {
                    let mut rel = qd;
                    rel.bus = 0;
                    // SAFETY: `qbva` maps the 1 MiB PCIe ECAM window for `qd.bus`.
                    unsafe { pci::disable_pci_aspm(qbva, &rel) };
                }
                let msi_ok = setup_x64_msi(qbva, &qd, MSI_IRQ_WIFI, hw.hw_lapic(wifi_cpu));
                let irq = if msi_ok {
                    MSI_IRQ_WIFI
                } else {
                    if qbva != 0 {
                        let mut rel = qd;
                        rel.bus = 0;
                        // SAFETY: `qbva` maps the 1 MiB PCIe ECAM window for `qd.bus`.
                        unsafe { pci::enable_pci_bus_master(qbva, &rel) };
                    }
                    qd.irq_line as u32
                };
                let bar0 = align_down(qd.bar_phys[0], PAGE_SIZE as u64);
                let bar_size = 2 * 1024 * 1024u64;
                let mmio = sys::cap_create(
                    CapKind::MmioRegion,
                    CAP_ROOT_CPU_CONTROL as u64,
                    bar0,
                    bar_size,
                )
                .expect("mint qca6174 bar0");
                let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
                    .expect("mint qca6174 irq");
                let vfs_wifi = sys::cap_derive(vfs_ep, CapRights::SEND | CapRights::GRANT, 0)
                    .expect("vfs ath10k send");
                let wifi_cfg = ServerBootConfig {
                    magic: SERVER_CFG_MAGIC,
                    irq_num: irq,
                    target_cpu: wifi_cpu,
                    hw_present: 1,
                    bar_phys: bar0,
                    bar_size,
                    use_msix: if msi_ok { 1 } else { 0 },
                    ..Default::default()
                };
                // `ath10kd` reads `/etc/wifi.conf`, `firmware-6.bin`, and `board-2.bin` from `vfsd`.
                sup.register(
                    DaemonSpec {
                        id: DaemonId::Ath10k,
                        name: "ath10kd",
                        deps_mask: DaemonId::Vfs.bit(),
                        policy: RESTART_POLICY,
                        cascade_on_restart: false,
                    },
                    DaemonRuntime {
                        id: DaemonId::Ath10k,
                        binary: "ath10kd",
                        cfg: wifi_cfg,
                        caps: vec![
                            (mmio, SLOT_HW_REG),
                            (ic, SLOT_HW_IRQ),
                            (vfs_wifi, SLOT_VFS_EP),
                            (shm, SLOT_NIC0_SHM),
                            (rx_sig, SLOT_NIC0_RX_NOTIF),
                            (tx_wait, SLOT_NIC0_TX_NOTIF),
                        ],
                        has_ramdisk: false,
                        aspace_cap: 0,
                        tid: 0,
                    },
                );
                nic1_caps = (shm, rx_wait, tx_sig);
                net_cfg.hw_present |= 4;
                net_deps |= DaemonId::Ath10k.bit();
            }
        } else if let Some(wd) = hw.iwl8265_dev {
            let mode = Iwl8265Mode::from_flags(info.boot_flags);
            if let Some(nic) = iwl8265::register(&mut sup, &wd, &hw, cpus.wifi, vfs_ep, mode) {
                nic1_caps = nic;
                net_cfg.hw_present |= 4;
                net_deps |= DaemonId::IwlWifi.bit();
            }
        }
    }

    if let Some(xd) = hw.xhci_devs[0] {
        let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
        let (shm1, rx_sig1, rx_wait1, tx_sig1, tx_wait1) = alloc_nic_shm_channel();
        let xhci_cpu = cpus.xhci;
        let setup_xhci_irq = |dev: &DiscoveredPciDev, msi_irq: u32| -> (u32, bool) {
            let bva = hw.bus_va(dev.bus);
            let msix_ok = setup_x64_msix_pci(bva, dev, msi_irq, hw.hw_lapic(xhci_cpu));
            let msi_ok = !msix_ok && setup_x64_msi(bva, dev, msi_irq, hw.hw_lapic(xhci_cpu));
            if msix_ok || msi_ok {
                (msi_irq, true)
            } else {
                if bva != 0 {
                    let mut rel = *dev;
                    rel.bus = 0;
                    // SAFETY: `bva` maps the 1 MiB PCIe ECAM window for `dev.bus`.
                    unsafe { pci::enable_pci_bus_master(bva, &rel) };
                }
                (pci::resolve_pci_irq(dev.dev, dev.irq_pin, dev.irq_line), false)
            }
        };
        let (irq, msi_used) = setup_xhci_irq(&xd, MSI_IRQ_XHCI);
        let bar0 = align_down(xd.bar_phys[0], PAGE_SIZE as u64);
        let bar_size = 65536u64;
        let mmio = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            bar0,
            bar_size,
        )
        .expect("mint xhci bar0");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint xhci irq");
        let uep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("usb blk ep");
        let mut xhci_cfg = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            irq_num: irq,
            target_cpu: xhci_cpu,
            hw_present: 1 | 2 | 8 | 16 | 32,
            bar_phys: bar0,
            bar_size,
            use_msix: if msi_used { 1 } else { 0 },
            ..Default::default()
        };
        let hci_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("USB Bluetooth endpoint");
        bluetooth_transport = Some(
            sys::cap_derive(hci_ep, CapRights::SEND | CapRights::GRANT, 0)
                .expect("Bluetooth USB send"),
        );
        xhci_cfg.hw_present |= corgos_abi::bt_usb::PRESENT;
        let mut xhci_caps = vec![
            (hci_ep, corgos_abi::bt_usb::SLOT),
            (uep, SLOT_SVC_EP),
            (mmio, SLOT_HW_REG),
            (ic, SLOT_HW_IRQ),
            (shm, SLOT_NIC0_SHM),
            (rx_sig, SLOT_NIC0_RX_NOTIF),
            (tx_wait, SLOT_NIC0_TX_NOTIF),
            (shm1, SLOT_NIC1_SHM),
            (rx_sig1, SLOT_NIC1_RX_NOTIF),
            (tx_wait1, SLOT_NIC1_TX_NOTIF),
            (input_shm, SLOT_INPUT_SHM),
            (input_sig, SLOT_INPUT_NOTIF),
            (con_input_sig, SLOT_CON_INPUT_NOTIF),
            (perf_srv_cap, CAP_PERF_READER),
        ];
        if let Some(xd1) = hw.xhci_devs[1] {
            let (irq1, msi1_used) = setup_xhci_irq(&xd1, MSI_IRQ_XHCI1);
            let bar1 = align_down(xd1.bar_phys[0], PAGE_SIZE as u64);
            let mmio1 = sys::cap_create(
                CapKind::MmioRegion,
                CAP_ROOT_CPU_CONTROL as u64,
                bar1,
                bar_size,
            )
            .expect("mint xhci bar1");
            let ic1 =
                sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq1 as u64, 0)
                    .expect("mint xhci irq1");
            xhci_cfg.bar1_phys = bar1;
            xhci_cfg.bar1_size = bar_size;
            xhci_cfg.irq1_num = irq1;
            xhci_cfg.use_msix1 = if msi1_used { 1 } else { 0 };
            xhci_cfg.hw_present |= 4;
            xhci_caps.push((mmio1, SLOT_HW_REG1));
            xhci_caps.push((ic1, SLOT_HW_IRQ1));
        }
        #[cfg(target_arch = "x86_64")]
        if let Some((rp_dev, rp_pcie_cap, sec_bus, sub_bus, mem_base, mem_limit)) = hw.tbt_hp_rp {
            let bus0_va = hw.bus_va(0);
            let lapic = hw.hw_lapic(xhci_cpu);
            // SAFETY: `bus0_va` maps bus-0 PCIe ECAM where Root Port `rp_dev` resides.
            let hp_msi_ok = unsafe {
                pci::enable_pcie_native_hotplug_msi(
                    bus0_va,
                    rp_dev.dev,
                    rp_dev.func,
                    rp_pcie_cap,
                    rp_dev.vendor_id,
                    lapic,
                    (0x20 + MSI_IRQ_PCIE_HP) as u8,
                )
            };
            if hp_msi_ok && hw.ecam_phys != 0 {
                // If Bus 2 started asleep in D3cold, pre-mint its BAR1 MMIO + MSI IRQ capabilities
                // at `mem_base` so `xhcid` can initialize it on hotplug link-up.
                let bar1 = if xhci_cfg.bar1_phys != 0 {
                    xhci_cfg.bar1_phys
                } else {
                    let b1 = align_down(mem_base, PAGE_SIZE as u64);
                    let mmio1 = sys::cap_create(
                        CapKind::MmioRegion,
                        CAP_ROOT_CPU_CONTROL as u64,
                        b1,
                        bar_size,
                    )
                    .expect("mint tbt xhci bar1");
                    let ic1 = sys::cap_create(
                        CapKind::Irq,
                        CAP_ROOT_CPU_CONTROL as u64,
                        MSI_IRQ_XHCI1 as u64,
                        0,
                    )
                    .expect("mint tbt xhci irq1");
                    xhci_cfg.bar1_phys = b1;
                    xhci_cfg.bar1_size = bar_size;
                    xhci_cfg.irq1_num = MSI_IRQ_XHCI1;
                    xhci_cfg.use_msix1 = 1;
                    xhci_caps.push((mmio1, SLOT_HW_REG1));
                    xhci_caps.push((ic1, SLOT_HW_IRQ1));
                    b1
                };
                let ecam_buses = sub_bus.saturating_sub(sec_bus).saturating_add(1).min(8);
                let rp_page_phys = hw.ecam_phys
                    + ((rp_dev.dev as u64) << 15)
                    + ((rp_dev.func as u64) << 12);
                let sub_ecam_phys = hw.ecam_phys + ((sec_bus as u64) << 20);
                let sub_ecam_size = (ecam_buses as u64) * 0x0010_0000;
                if let (Ok(rp_mmio), Ok(sub_mmio), Ok(hp_ic)) = (
                    sys::cap_create(
                        CapKind::MmioRegion,
                        CAP_ROOT_CPU_CONTROL as u64,
                        rp_page_phys,
                        4096,
                    ),
                    sys::cap_create(
                        CapKind::MmioRegion,
                        CAP_ROOT_CPU_CONTROL as u64,
                        sub_ecam_phys,
                        sub_ecam_size,
                    ),
                    sys::cap_create(
                        CapKind::Irq,
                        CAP_ROOT_CPU_CONTROL as u64,
                        MSI_IRQ_PCIE_HP as u64,
                        0,
                    ),
                ) {
                    xhci_cfg.tbt_hp = TbtHotplugCfg {
                        enabled: 1,
                        hp_irq_num: MSI_IRQ_PCIE_HP,
                        rp_vendor_id: rp_dev.vendor_id,
                        rp_pcie_cap,
                        rp_bdf: ((rp_dev.dev as u16) << 3) | (rp_dev.func as u16),
                        sec_bus,
                        sub_bus,
                        ecam_bus_count: ecam_buses,
                        _pad: [0; 3],
                        xhci_lapic_id: lapic,
                        mem_base: bar1,
                        mem_limit,
                    };
                    xhci_caps.push((rp_mmio, SLOT_HW_REG2));
                    xhci_caps.push((hp_ic, SLOT_HW_IRQ2));
                    xhci_caps.push((sub_mmio, SLOT_HW_REG3));
                    uprintln!(
                        "[init] PCIe Native Hotplug MSI armed on 00:{:02x}.{} (bus {:02x}..{:02x}, bar1={:#x}, hp_irq={})",
                        rp_dev.dev,
                        rp_dev.func,
                        sec_bus,
                        sub_bus,
                        bar1,
                        MSI_IRQ_PCIE_HP
                    );
                }
            }
        }
        sup.register(
            DaemonSpec {
                id: DaemonId::Xhci,
                name: "xhcid",
                deps_mask: 0,
                policy: RESTART_POLICY,
                cascade_on_restart: false,
            },
            DaemonRuntime {
                id: DaemonId::Xhci,
                binary: "xhcid",
                cfg: xhci_cfg,
                caps: xhci_caps,
                has_ramdisk: false,
                aspace_cap: 0,
                tid: 0,
            },
        );
        nic2_caps = (shm, rx_wait, tx_sig);
        nic3_caps = (shm1, rx_wait1, tx_sig1);
        net_cfg.hw_present |= 8 | 16;
        usb_blk_ep = uep;
        net_deps |= DaemonId::Xhci.bit();
    }

    // 3b. Register `Gfx` (`gfxd`) — Intel Gen9/Gen9LP/Gen9.5 2D hardware driver + UEFI GOP
    //     Wayland compositor (`deps_mask = 0` so it initializes concurrently at boot).
    let gfx_cpu = cpus.gfx;
    // Dedicated endpoint: bluetoothd can neither see the keyboard password
    // queue nor talk to Wayland. Only posixd can authorize a local login.
    let hid_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("desktop HID endpoint");
    let hid_control = sys::cap_derive(hid_ep, CapRights::SEND | CapRights::GRANT, hid::CONSOLE)
        .expect("desktop HID consent");
    let hid_input = sys::cap_derive(hid_ep, CapRights::SEND | CapRights::GRANT, hid::RADIO)
        .expect("desktop HID input");
    let mut gfx_hw_present = 8u32 | 32u32; // InputShmRing + Audio hotkeys
    let audio_gfx =
        sys::cap_derive(audio_ep, CapRights::SEND | CapRights::GRANT, 0).expect("audio gfx send");
    let mut gfx_caps = vec![
        (gfx_ep, SLOT_SVC_EP),
        (hid_ep, hid::SLOT),
        (perf_gfx_cap, CAP_PERF_READER),
        (input_shm, SLOT_INPUT_SHM),
        (input_wait, SLOT_INPUT_NOTIF),
        (audio_gfx, SLOT_AUDIO_EP),
    ];
    let mut gfx_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: gfx_cpu,
        bar1_size: 256 * 1024 * 1024,
        ..Default::default()
    };
    if info.fb_phys != 0 && info.fb_width > 0 && info.fb_height > 0 {
        let stride = info.fb_stride.max(info.fb_width) as u64;
        let fb_bytes = (info.fb_height as u64)
            .saturating_mul(stride)
            .saturating_mul(4);
        if fb_bytes > 0 {
            if let Ok(fb_mmio) = sys::cap_create(
                CapKind::MmioRegion,
                CAP_ROOT_CPU_CONTROL as u64,
                align_down(info.fb_phys, PAGE_SIZE as u64),
                fb_bytes,
            ) {
                gfx_caps.push((fb_mmio, SLOT_FB_MMIO));
                gfx_hw_present |= 4;
            }
        }
    }
    if let Some(gd) = hw.intel_gfx_dev {
        let bar0 = align_down(gd.bar_phys[0], PAGE_SIZE as u64);
        let bar0_size = corgos_gfx::intel_gen9::GEN9_BAR0_SIZE as u64;
        if let Ok(gtt_mmio) = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            bar0,
            bar0_size,
        ) {
            gfx_caps.push((gtt_mmio, SLOT_HW_REG));
            gfx_cfg.bar_phys = bar0;
            gfx_cfg.bar_size = bar0_size;
            gfx_cfg.common_off = gd.device_id as u32;
            gfx_hw_present |= 1;
            if setup_x64_msi(hw.bus_va(gd.bus), &gd, MSI_IRQ_GFX, hw.hw_lapic(gfx_cpu)) {
                if let Ok(ic) = sys::cap_create(
                    CapKind::Irq,
                    CAP_ROOT_CPU_CONTROL as u64,
                    MSI_IRQ_GFX as u64,
                    0,
                ) {
                    gfx_caps.push((ic, SLOT_HW_IRQ));
                    gfx_cfg.irq_num = MSI_IRQ_GFX;
                    gfx_hw_present |= 2;
                }
            }
        }
    }
    gfx_cfg.hw_present = gfx_hw_present;
    sup.register(
        DaemonSpec {
            id: DaemonId::Gfx,
            name: "gfxd",
            deps_mask: 0,
            policy: RESTART_POLICY,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Gfx,
            binary: "gfxd",
            cfg: gfx_cfg,
            caps: gfx_caps,
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // 3b. Register `Audio` (`audiod`) — Intel HDA controller (default 10% volume) or virtual sink.
    let audio_cpu = cpus.audio;
    let mut audio_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: audio_cpu,
        ..Default::default()
    };
    let mut audio_caps = vec![(audio_ep, SLOT_SVC_EP)];
    if let Some(hd) = hw.hda_dev {
        let hbva = hw.bus_va(hd.bus);
        if hbva != 0 {
            let mut rel = hd;
            rel.bus = 0;
            // SAFETY: `hbva` maps the 1 MiB PCIe ECAM window for `hd.bus`.
            unsafe {
                pci::enable_pci_bus_master(hbva, &rel);
                if hd.vendor_id == PCI_VENDOR_INTEL {
                    // Clear TCSEL bits 2:0 (PCI config 0x44) to select TC0 for isochronous HDA DMA.
                    let tcsel = pci::cfg_read8(hbva, 0, rel.dev, rel.func, 0x44);
                    let w32 = pci::cfg_read32(hbva, 0, rel.dev, rel.func, 0x44);
                    pci::cfg_write32(
                        hbva,
                        0,
                        rel.dev,
                        rel.func,
                        0x44,
                        (w32 & !0xFF) | ((tcsel & !0x07) as u32),
                    );
                }
            }
        }
        let msi_ok = setup_x64_msi(hbva, &hd, MSI_IRQ_AUDIO, hw.hw_lapic(audio_cpu));
        let irq = if msi_ok {
            MSI_IRQ_AUDIO
        } else {
            pci::resolve_pci_irq(hd.dev, hd.irq_pin, hd.irq_line)
        };
        let bar0 = align_down(hd.bar_phys[0], PAGE_SIZE as u64);
        if let (Ok(mmio), Ok(ic)) = (
            sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, bar0, 16384),
            sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0),
        ) {
            audio_cfg.hw_present = 1;
            audio_cfg.irq_num = irq;
            audio_cfg.bar_phys = bar0;
            audio_cfg.bar_size = 16384;
            audio_cfg.device_cfg_off = (hd.vendor_id as u32) | ((hd.device_id as u32) << 16);
            audio_cfg.use_msix = u32::from(msi_ok);
            audio_caps.push((mmio, SLOT_HW_REG));
            audio_caps.push((ic, SLOT_HW_IRQ));
        }
    }
    sup.register(
        DaemonSpec {
            id: DaemonId::Audio,
            name: "audiod",
            deps_mask: 0,
            policy: RESTART_POLICY,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Audio,
            binary: "audiod",
            cfg: audio_cfg,
            caps: audio_caps,
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // Only bluetoothd can reach xhcid's HCI endpoint. The host also runs
    // without a controller for offline diagnostics and deterministic replay.
    let bt_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("Bluetooth control");
    // init needs GRANT to install the client endpoint in posixd.
    let bt_send = sys::cap_derive(bt_ep, CapRights::SEND | CapRights::GRANT, 0)
        .expect("Bluetooth send");
    let mut bt_caps = vec![(bt_ep, SLOT_SVC_EP), (hid_input, hid::SLOT)];
    let mut bt_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: cpus.xhci,
        ..Default::default()
    };
    if let Some(transport) = bluetooth_transport {
        bt_caps.push((transport, corgos_abi::bt_usb::SLOT));
        bt_cfg.hw_present |= corgos_abi::bt_usb::PRESENT;
    }
    sup.register(
        DaemonSpec {
            id: DaemonId::Bluetooth,
            name: "bluetoothd",
            deps_mask: if bluetooth_transport.is_some() { DaemonId::Xhci.bit() } else { 0 },
            policy: RESTART_POLICY,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Bluetooth,
            binary: "bluetoothd",
            cfg: bt_cfg,
            caps: bt_caps,
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // 4. Register `Vfs` with all synchronous block and /proc providers.
    let vfs_cpu = cpus.vfs;
    #[cfg(target_arch = "x86_64")]
    let (vfs_battery_cfg, ec_data_cap, ec_cmd_cap) = if battery_cfg.kind != acpi::BATTERY_KIND_NONE
        && battery_cfg.data_port != 0
        && battery_cfg.cmd_port != 0
    {
        if let (Ok(dc), Ok(cc)) = (
            sys::cap_create(
                CapKind::IoPort,
                CAP_ROOT_CPU_CONTROL as u64,
                battery_cfg.data_port as u64,
                1,
            ),
            sys::cap_create(
                CapKind::IoPort,
                CAP_ROOT_CPU_CONTROL as u64,
                battery_cfg.cmd_port as u64,
                1,
            ),
        ) {
            uprintln!(
                "[init] ACPI battery EC granted to vfsd (kind={}, ports={:#x}/{:#x})",
                battery_cfg.kind,
                battery_cfg.data_port,
                battery_cfg.cmd_port
            );
            (battery_cfg, dc, cc)
        } else {
            (acpi::AcpiBatteryDiscovery::default(), 0, 0)
        }
    } else {
        (acpi::AcpiBatteryDiscovery::default(), 0, 0)
    };
    #[cfg(not(target_arch = "x86_64"))]
    let (vfs_battery_cfg, ec_data_cap, ec_cmd_cap) =
        (acpi::AcpiBatteryDiscovery::default(), 0 as CapId, 0 as CapId);

    let vfs_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: vfs_cpu,
        hw_present: (if usb_blk_ep != 0 { 1 } else { 0 })
            | (if nvme_blk_ep != 0 { 2 } else { 0 })
            | 4
            | 8
            | storage_mode,
        bar_phys: 0 /* supervisor fills the per-instance RAM disk VA */,
        bar_size: live_ramdisk.map_or(0, |rd| rd.len() as u64),
        battery: vfs_battery_cfg,
        ..Default::default()
    };
    let gfx_send_vfs =
        sys::cap_derive(gfx_ep, CapRights::SEND | CapRights::GRANT, 0).expect("gfx vfs send");
    let audio_send_vfs =
        sys::cap_derive(audio_ep, CapRights::SEND | CapRights::GRANT, 0).expect("audio vfs send");
    let blk_send =
        sys::cap_derive(blk_ep, CapRights::SEND | CapRights::GRANT, 0).expect("blk send");
    let usb_blk_send = if usb_blk_ep != 0 {
        sys::cap_derive(usb_blk_ep, CapRights::SEND | CapRights::GRANT, 0).expect("usb blk send")
    } else {
        0
    };
    let nvme_blk_send = if nvme_blk_ep != 0 {
        sys::cap_derive(nvme_blk_ep, CapRights::SEND | CapRights::GRANT, 0).expect("nvme blk send")
    } else {
        0
    };
    // VFS may be blocked querying /proc/gfx or /proc/audio when a daemon exits.
    // The supervisor must be able to restart that provider before logging to VFS.
    let mut vfs_deps = DaemonId::PrimaryBlk.bit() | DaemonId::Gfx.bit() | DaemonId::Audio.bit();
    if usb_blk_ep != 0 {
        vfs_deps |= DaemonId::Xhci.bit();
    }
    if nvme_blk_ep != 0 {
        vfs_deps |= DaemonId::Nvme.bit();
    }
    sup.register(
        DaemonSpec {
            id: DaemonId::Vfs,
            name: "vfsd",
            deps_mask: vfs_deps,
            policy: if has_live_rd {
                DaemonPolicy::PanicReboot
            } else {
                RESTART_POLICY
            },
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Vfs,
            binary: "vfsd",
            cfg: vfs_cfg,
            caps: vec![
                (vfs_ep, SLOT_SVC_EP),
                (blk_send, SLOT_BLK_EP),
                (usb_blk_send, SLOT_USB_BLK_EP),
                (nvme_blk_send, SLOT_NVME_EP),
                (gfx_send_vfs, SLOT_GFX_EP),
                (audio_send_vfs, SLOT_AUDIO_EP),
                (ec_data_cap, SLOT_EC_DATA_IO),
                (ec_cmd_cap, SLOT_EC_CMD_IO),
                (perf_srv_cap, CAP_PERF_READER),
            ],
            has_ramdisk: has_live_rd,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // 5. Register `Net` — depends on all present NIC drivers (`rtl8168d`, `iwlwifid`, `xhcid`).
    net_cfg.netconsole_ip = info.netconsole_ip;
    net_cfg.netconsole_port = info.netconsole_port;
    let clock_ctrl = sys::cap_create(CapKind::ClockControl, CAP_ROOT_CPU_CONTROL as u64, 0, 0)
        .expect("mint clock ctrl");
    let mut net_caps = vec![
        (net_ep, SLOT_SVC_EP),
        (net_mmio, SLOT_HW_REG),
        (net_irq_cap, SLOT_HW_IRQ),
        (wake_sig, SLOT_WAKE_NOTIF),
        (clock_ctrl, SLOT_CLOCK_CTRL),
        (perf_srv_cap, CAP_PERF_READER),
        (nic0_caps.0, SLOT_NIC0_SHM),
        (nic0_caps.1, SLOT_NIC0_RX_NOTIF),
        (nic0_caps.2, SLOT_NIC0_TX_NOTIF),
        (nic1_caps.0, SLOT_NIC1_SHM),
        (nic1_caps.1, SLOT_NIC1_RX_NOTIF),
        (nic1_caps.2, SLOT_NIC1_TX_NOTIF),
        (nic2_caps.0, SLOT_NIC2_SHM),
        (nic2_caps.1, SLOT_NIC2_RX_NOTIF),
        (nic2_caps.2, SLOT_NIC2_TX_NOTIF),
        (nic3_caps.0, SLOT_NIC3_SHM),
        (nic3_caps.1, SLOT_NIC3_RX_NOTIF),
        (nic3_caps.2, SLOT_NIC3_TX_NOTIF),
    ];
    net_caps.extend(extra_net_caps);
    sup.register(
        DaemonSpec {
            id: DaemonId::Net,
            name: "netd",
            deps_mask: net_deps,
            policy: RESTART_POLICY,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Net,
            binary: "netd",
            cfg: net_cfg,
            caps: net_caps,
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // 6. Register `Posix` — depends on `Serial0`, optional `Serial1`, `Vfs`, and `Net`.
    //    Fatal policy: syncs `vfsd`, logs durable crash event, and panics/reboots.
    let posix_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: 0,
        ..Default::default()
    };
    let vfs_send = sys::cap_derive(
        vfs_ep, CapRights::SEND | CapRights::GRANT, corgos_abi::posix::POSIX_VFS_BADGE,
    ).expect("vfs send");
    let ser_send =
        sys::cap_derive(serial_ep, CapRights::SEND | CapRights::GRANT, 0).expect("ser send");
    let ser1_send = serial1_ep
        .map(|ep1| sys::cap_derive(ep1, CapRights::SEND | CapRights::GRANT, 0).expect("ser1 send"))
        .unwrap_or(0);
    let net_send =
        sys::cap_derive(net_ep, CapRights::SEND | CapRights::GRANT, 0).expect("net send");
    let gfx_send =
        sys::cap_derive(gfx_ep, CapRights::SEND | CapRights::GRANT | CapRights::DERIVE, 0)
            .expect("gfx send");
    // posixd derives a badged playback relay. The raw endpoint remains
    // restricted to host root with client_cap reducing rights to SEND.
    let audio_send =
        sys::cap_derive(audio_ep, CapRights::SEND | CapRights::GRANT | CapRights::DERIVE, 0)
            .expect("audio send");
    let jail_ctrl = sys::cap_create(CapKind::JailControl, CAP_ROOT_CPU_CONTROL as u64, 0, 0)
        .expect("mint jail ctrl");
    let mut posix_deps = DaemonId::Serial0.bit()
        | DaemonId::Vfs.bit()
        | DaemonId::Net.bit()
        | DaemonId::Gfx.bit()
        | DaemonId::Audio.bit();
    if serial1_ep.is_some() {
        posix_deps |= DaemonId::Serial1.bit();
    }
    sup.register(
        DaemonSpec {
            id: DaemonId::Posix,
            name: "posixd",
            deps_mask: posix_deps,
            policy: DaemonPolicy::PanicReboot,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::Posix,
            binary: "posixd",
            cfg: posix_cfg,
            caps: vec![
                (posix_ep, SLOT_SVC_EP),
                (vfs_send, SLOT_VFS_EP),
                (ser_send, SLOT_SERIAL_EP),
                (ser1_send, SLOT_SERIAL1_EP),
                (net_send, SLOT_NET_EP),
                (gfx_send, SLOT_GFX_EP),
                (audio_send, SLOT_AUDIO_EP),
                (bt_send, corgos_servers::SLOT_BLUETOOTH_EP),
                (hid_control, hid::SLOT),
                (perf_srv_cap, CAP_PERF_READER),
                (wake_wait, SLOT_WAKE_NOTIF),
                (jail_ctrl, SLOT_JAIL_CTRL),
            ],
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );

    // Validate DAG, start root daemons, and enter the supervision loop.
    sup.validate_and_boot();
    if test_resilience {
        sup.run_resilience_self_test();
    }
    sup.run_forever();
}
