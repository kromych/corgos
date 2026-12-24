//! Root userspace bootstrap process (`init`).
//!
//! - Maps firmware ACPI tables (`MCFG`) to locate PCIe ECAM and scans bus 0 for
//!   VirtIO block, network, and console devices (enabling MSI-X on x86_64 when available).
//! - Creates service IPC endpoints up front and mints scoped MMIO, I/O port, IRQ,
//!   clock-control, and jail-control capabilities for each driver/server.
//! - Loads `seriald`, `blkdevd`, `netd`, `vfsd`, and `posixd` from `initrd.tar` and
//!   assigns them across available CPUs.
//! - Requests `posixd` to launch `/bin/sh` on the primary console (and on `/dev/ttyS1`
//!   if a second VirtIO-Console device is present), then sleeps indefinitely.
//!
//! Limitations: waits a fixed 150 ms after spawning servers for `vfsd` to mount the
//! root filesystem rather than using an explicit readiness handshake, and does not
//! monitor or restart crashed servers.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use corgos_abi::acpi;
use corgos_abi::boot::{SERIAL_PL011_MMIO, SERIAL_UART16550_IO, SERIAL_VIRTIO_CONSOLE};
use corgos_abi::cap::{
    CapId, CapKind, CapRights, CAP_PERF_READER, CAP_SELF_ASPACE,
};
use corgos_abi::elf64::{Elf64, EM_AARCH64, EM_X86_64, PT_LOAD};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::PosixOp;
use corgos_abi::tar::TarIter;
use corgos_abi::vm::{
    align_down, align_up, VmPerms, PAGE_SIZE, USER_STACK_BOTTOM, USER_STACK_PAGES, USER_STACK_TOP,
};
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES};
use corgos_servers::{
    ServerBootConfig, SERVER_CFG_MAGIC, SERVER_CFG_VA, SLOT_BLK_EP, SLOT_CLOCK_CTRL, SLOT_HW_IRQ,
    SLOT_HW_REG, SLOT_JAIL_CTRL, SLOT_NET_EP, SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM,
    SLOT_NIC0_TX_NOTIF, SLOT_NIC1_RX_NOTIF, SLOT_NIC1_SHM, SLOT_NIC1_TX_NOTIF,
    SLOT_NIC2_RX_NOTIF, SLOT_NIC2_SHM, SLOT_NIC2_TX_NOTIF, SLOT_SERIAL1_EP, SLOT_SERIAL_EP,
    SLOT_SVC_EP, SLOT_USB_BLK_EP, SLOT_VFS_EP, SLOT_WAKE_NOTIF,
};
use libcorgo::pci::{
    self, DiscoveredPciDev, DiscoveredVirtioDev, PCI_CLASS_MASS_STORAGE, PCI_CLASS_SERIAL_BUS,
    PCI_DEV_IWL7265, PCI_DEV_IWL7265_B, PCI_DEV_RTL8168, PCI_PROGIF_AHCI, PCI_PROGIF_XHCI,
    PCI_SUBCLASS_SATA, PCI_SUBCLASS_USB, PCI_VENDOR_INTEL, PCI_VENDOR_REALTEK,
    VIRTIO_DEV_BLK_MODERN, VIRTIO_DEV_BLK_TRANS, VIRTIO_DEV_CONSOLE_MODERN,
    VIRTIO_DEV_CONSOLE_TRANS, VIRTIO_DEV_NET_MODERN, VIRTIO_DEV_NET_TRANS,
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

/// Allocate and initialize one shared-memory Ethernet frame channel (`shm`, `rx_sig`, `rx_wait`,
/// `tx_sig`, `tx_wait`) bridging a demand-loaded NIC driver to `netd`.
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
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, NIC_RING_PAGES as u64);

    let rx_n = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("nic rx notif");
    let rx_sig = sys::cap_derive(rx_n, CapRights::SIGNAL | CapRights::GRANT, 0).expect("rx sig");
    let rx_wait = sys::cap_derive(rx_n, CapRights::WAIT | CapRights::GRANT, 0).expect("rx wait");
    let tx_n = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("nic tx notif");
    let tx_sig = sys::cap_derive(tx_n, CapRights::SIGNAL | CapRights::GRANT, 0).expect("tx sig");
    let tx_wait = sys::cap_derive(tx_n, CapRights::WAIT | CapRights::GRANT, 0).expect("tx wait");
    (shm, rx_sig, rx_wait, tx_sig, tx_wait)
}

/// Parse ACPI MCFG + MADT tables to discover PCIe ECAM base and per-CPU hardware LAPIC IDs
/// (critical on bare-metal platforms with non-contiguous APIC IDs such as `0, 2, 4, 6`).
fn discover_acpi_platform(rsdp_phys: u64) -> (Option<u64>, [u32; 64]) {
    let mut lapic_ids = [0u32; 64];
    for (i, slot) in lapic_ids.iter_mut().enumerate() {
        *slot = i as u32;
    }
    if rsdp_phys == 0 {
        return (None, lapic_ids);
    }
    // Map ACPI tables in 2 MiB window around RSDP/XSDT.
    let acpi_va = heap::reserve_va_range(2 * 1024 * 1024);
    let base_pa = align_down(rsdp_phys, 1024 * 1024);
    if sys::boot_info_map(CAP_SELF_ASPACE, CAP_ROOT_CPU_CONTROL, base_pa, acpi_va, 2 * 1024 * 1024)
        .is_err()
    {
        return (None, lapic_ids);
    }

    // SAFETY: The closure maps firmware ACPI physical pages read-only via `SYS_BOOT_INFO_MAP`
    // before returning their virtual addresses.
    let Some(info) = (unsafe {
        acpi::parse_platform(rsdp_phys, |phys| {
            if phys >= base_pa && phys < base_pa + 2 * 1024 * 1024 {
                (acpi_va + (phys - base_pa)) as *const u8
            } else {
                // Map an additional page on the fly if a table sits outside the 2 MiB window.
                let va = heap::reserve_va_range(65536);
                let aligned = align_down(phys, PAGE_SIZE as u64);
                let _ = sys::boot_info_map(CAP_SELF_ASPACE, CAP_ROOT_CPU_CONTROL, aligned, va, 65536);
                (va + (phys - aligned)) as *const u8
            }
        })
    }) else {
        return (None, lapic_ids);
    };

    let mut idx = 0usize;
    for c in &info.cpus[..info.cpu_count] {
        if c.enabled && idx < lapic_ids.len() {
            lapic_ids[idx] = c.hw_id as u32;
            idx += 1;
        }
    }
    let ecam = if info.ecam_count > 0 {
        Some(info.ecams[0].base_phys)
    } else {
        None
    };
    (ecam, lapic_ids)
}

fn spawn_server_from_initrd(
    initrd: &[u8],
    name: &str,
    cfg: &ServerBootConfig,
    caps: &[(CapId, CapId)], // (src_cap_in_init, dst_slot_in_child)
) -> u32 {
    spawn_server_from_initrd_with_ramdisk(initrd, name, cfg, caps, None)
}

const LIVE_RAMDISK_VA: u64 = 0x0000_0004_0000_0000;

fn spawn_server_from_initrd_with_ramdisk(
    initrd: &[u8],
    name: &str,
    cfg: &ServerBootConfig,
    caps: &[(CapId, CapId)],
    ramdisk: Option<&[u8]>,
) -> u32 {
    let entry = TarIter::find(initrd, name).expect("Missing server binary in initrd.tar");
    let expected_machine = if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else {
        EM_AARCH64
    };
    let elf = Elf64::parse(entry.data, expected_machine).expect("Invalid server ELF64");
    let aspace = sys::cap_create(CapKind::AddressSpace, 0, 0, 0).expect("alloc server aspace");
    let scratch_va = heap::reserve_va_range(PAGE_SIZE as u64);

    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i).expect("phdr");
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let perms = ph.vm_perms(true).expect("server violates W^X");
        let seg_start = align_down(ph.p_vaddr, PAGE_SIZE as u64);
        let seg_end = align_up(ph.p_vaddr + ph.p_memsz, PAGE_SIZE as u64);
        let src = elf.segment_bytes(&ph).expect("seg bytes");

        let mut va = seg_start;
        while va < seg_end {
            let (frame, _) = sys::frame_alloc(1).expect("OOM loading server");
            sys::vm_map(CAP_SELF_ASPACE, frame, scratch_va, VmPerms::READ | VmPerms::WRITE, 1)
                .expect("map scratch");
            // SAFETY: `scratch_va` maps freshly allocated `frame` RW for `PAGE_SIZE` bytes exclusively in `init`.
            let dst = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, PAGE_SIZE) };
            dst.fill(0);

            let cs = va.max(ph.p_vaddr);
            let ce = (va + PAGE_SIZE as u64).min(ph.p_vaddr + ph.p_filesz);
            if ce > cs {
                let doff = (cs - va) as usize;
                let soff = (cs - ph.p_vaddr) as usize;
                dst[doff..doff + (ce - cs) as usize]
                    .copy_from_slice(&src[soff..soff + (ce - cs) as usize]);
            }
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
            sys::vm_map(aspace, frame, va, perms, 1).expect("map server seg");
            let _ = sys::cap_delete(frame);
            va += PAGE_SIZE as u64;
        }
    }

    // Map 2 MiB demand-zero user stack for server in one batched syscall.
    sys::vm_map(
        aspace,
        corgos_abi::cap::CAP_NULL,
        USER_STACK_BOTTOM,
        VmPerms::READ | VmPerms::WRITE,
        USER_STACK_PAGES as u64,
    )
    .expect("map stack");

    // Map read-only ServerBootConfig page at SERVER_CFG_VA.
    let (cfg_frame, _) = sys::frame_alloc(1).expect("OOM cfg page");
    sys::vm_map(CAP_SELF_ASPACE, cfg_frame, scratch_va, VmPerms::READ | VmPerms::WRITE, 1)
        .expect("map cfg scratch");
    // SAFETY: `scratch_va` maps freshly allocated `cfg_frame` RW and is 4 KiB-aligned for `ServerBootConfig`.
    unsafe { core::ptr::write(scratch_va as *mut ServerBootConfig, *cfg) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
    sys::vm_map(aspace, cfg_frame, SERVER_CFG_VA, VmPerms::READ, 1).expect("map server cfg");
    let _ = sys::cap_delete(cfg_frame);

    // Optional Live ISO RAM disk mapped directly RW at `LIVE_RAMDISK_VA` via demand-zero pages.
    if let Some(rd) = ramdisk {
        let rd_pages = rd.len().div_ceil(PAGE_SIZE);
        sys::vm_map(
            aspace,
            0,
            LIVE_RAMDISK_VA,
            VmPerms::READ | VmPerms::WRITE,
            rd_pages as u64,
        )
        .expect("map live ramdisk in blkdevd");
        let mut off = 0usize;
        while off < rd.len() {
            let chunk = (rd.len() - off).min(65536);
            sys::vm_write(aspace, LIVE_RAMDISK_VA + off as u64, &rd[off..off + chunk])
                .expect("populate live ramdisk");
            off += chunk;
        }
    }

    // Copy only the explicitly listed capabilities into the server's CSpace.
    let _ = sys::aspace_set_name(aspace, name);
    for &(src_cap, dst_slot) in caps {
        if src_cap != 0 {
            sys::cap_copy(src_cap, aspace, dst_slot).expect("grant cap to server");
        }
    }

    // x86-64 System V ABI expects `rsp % 16 == 8` on entry to an `extern "C" fn` (as after `call`).
    let srv_sp = if cfg!(target_arch = "x86_64") {
        USER_STACK_TOP - 24
    } else {
        USER_STACK_TOP - 16
    };
    let tid = sys::thread_spawn(
        aspace,
        elf.header().e_entry,
        srv_sp,
        SERVER_CFG_VA,
        cfg.target_cpu,
    )
    .expect("spawn server thread");
    let _ = sys::cap_delete(aspace);
    tid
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
    let page_off = (table_phys - page_phys) as u64;
    let Ok(mmio) = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, page_phys, 4096) else {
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
    ecam_va: u64,
    dev: &DiscoveredPciDev,
    irq_num: u32,
    dest_lapic_id: u32,
) -> bool {
    if ecam_va == 0 || dev.msix_cap_off == 0 {
        return false;
    }
    let bar_phys = dev.bar_phys[(dev.msix_table_bar as usize).min(5)];
    if bar_phys == 0 {
        return false;
    }
    let table_phys = bar_phys + dev.msix_table_off as u64;
    let page_phys = align_down(table_phys, PAGE_SIZE as u64);
    let page_off = table_phys - page_phys;
    let Ok(mmio) =
        sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, page_phys, 4096)
    else {
        return false;
    };
    let va = heap::reserve_va_range(4096);
    if sys::mmio_map(CAP_SELF_ASPACE, mmio, va, 1).is_err() {
        let _ = sys::cap_delete(mmio);
        return false;
    }
    // SAFETY: `ecam_va` maps PCIe ECAM for `dev` and `va + page_off` maps its MSI-X table entry 0.
    unsafe {
        pci::enable_msix_entry0_pci(ecam_va, dev, va + page_off, dest_lapic_id, (0x20 + irq_num) as u8);
    }
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, 1);
    let _ = sys::cap_delete(mmio);
    true
}

#[cfg(not(target_arch = "x86_64"))]
fn setup_x64_msix_pci(
    _ecam_va: u64,
    _dev: &DiscoveredPciDev,
    _irq_num: u32,
    _dest_lapic_id: u32,
) -> bool {
    false
}

#[cfg(target_arch = "x86_64")]
fn setup_x64_msi(ecam_va: u64, dev: &DiscoveredPciDev, irq_num: u32, dest_lapic_id: u32) -> bool {
    if ecam_va == 0 || dev.msi_cap_off == 0 {
        return false;
    }
    // SAFETY: `ecam_va` maps PCIe buses `0..=4` covering `(dev.bus, dev.dev, dev.func)`.
    unsafe { pci::enable_msi_x64(ecam_va, dev, dest_lapic_id, (0x20 + irq_num) as u8) }
}

#[cfg(not(target_arch = "x86_64"))]
fn setup_x64_msi(_ecam_va: u64, _dev: &DiscoveredPciDev, _irq_num: u32, _dest_lapic_id: u32) -> bool {
    false
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(initrd_va: u64) -> ! {
    let info = sys::sysinfo().expect("init: SYS_SYSINFO failed");
    let n_cpus = info.cpu_count.max(1);
    uprintln!(
        "[init] Root supervisor started (CPUs={}/{}, RAM={} MiB, initrd={} KiB)",
        info.online_cpus,
        n_cpus,
        info.total_ram_bytes >> 20,
        info.initrd_size >> 10
    );

    // SAFETY: Kernel mapped the read-only initrd image at `initrd_va` with length `info.initrd_size`.
    let initrd = unsafe { core::slice::from_raw_parts(initrd_va as *const u8, info.initrd_size as usize) };

    // 1. Discover PCIe ECAM via ACPI MCFG + LAPIC IDs via MADT, and scan buses 0..=4 for
    //    VirtIO, SATA AHCI, Realtek RTL8168 Ethernet, and Intel 7265 Wi-Fi devices.
    let mut blk_dev: Option<DiscoveredVirtioDev> = None;
    let mut net_dev: Option<DiscoveredVirtioDev> = None;
    let mut console_dev: Option<DiscoveredVirtioDev> = None;
    let mut console_dev_1: Option<DiscoveredVirtioDev> = None;
    let mut ahci_dev: Option<DiscoveredPciDev> = None;
    let mut rtl8168_dev: Option<DiscoveredPciDev> = None;
    let mut iwl7265_dev: Option<DiscoveredPciDev> = None;
    let mut xhci_dev: Option<DiscoveredPciDev> = None;
    let mut pci_table = String::new();
    let mut ecam_mapped_va = 0u64;
    let (ecam_opt, lapic_ids) = discover_acpi_platform(info.rsdp_phys);
    let hw_lapic = |cpu: u32| lapic_ids[(cpu as usize).min(63)];
    if let Some(ecam_phys) = ecam_opt {
        const ECAM_BUSES: u8 = 4; // Buses 0..=4 (5 MiB)
        let ecam_bytes = ((ECAM_BUSES as u64) + 1) * 1024 * 1024;
        uprintln!("[init] ACPI MCFG PCIe ECAM @ {ecam_phys:#012x} (scanning buses 0..={ECAM_BUSES})");
        let ecam_cap = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            ecam_phys,
            ecam_bytes,
        )
        .expect("mint ECAM mmio cap");
        let ecam_va = heap::reserve_va_range(ecam_bytes);
        sys::mmio_map(CAP_SELF_ASPACE, ecam_cap, ecam_va, ecam_bytes / PAGE_SIZE as u64)
            .expect("map ECAM");
        ecam_mapped_va = ecam_va;

        // SAFETY: `ecam_va` was just mapped to 5 MiB of PCIe ECAM Device MMIO (buses 0..=4).
        let (devs, cnt) = unsafe { pci::scan_bus0_virtio(ecam_va) };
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
            if matches!(d.device_id, VIRTIO_DEV_BLK_MODERN | VIRTIO_DEV_BLK_TRANS) && blk_dev.is_none() {
                blk_dev = Some(*d);
            } else if matches!(d.device_id, VIRTIO_DEV_NET_MODERN | VIRTIO_DEV_NET_TRANS) && net_dev.is_none() {
                net_dev = Some(*d);
            } else if matches!(d.device_id, VIRTIO_DEV_CONSOLE_MODERN | VIRTIO_DEV_CONSOLE_TRANS) {
                if console_dev.is_none() {
                    console_dev = Some(*d);
                } else if console_dev_1.is_none() {
                    console_dev_1 = Some(*d);
                }
            }
        }

        // SAFETY: `ecam_va` maps 5 MiB covering buses `0..=ECAM_BUSES`.
        let (pci_devs, pci_cnt) = unsafe { pci::scan_ecam_buses(ecam_va, ECAM_BUSES) };
        for d in pci_devs.iter().take(pci_cnt).flatten() {
            pci_table.push_str(&format!(
                "{:02x}:{:02x}.{} {:04x}:{:04x} {:02x}{:02x}{:02x} {} {:x} {:x} {:x}\n",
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
            ));
            if d.class_code == PCI_CLASS_MASS_STORAGE
                && d.subclass == PCI_SUBCLASS_SATA
                && d.prog_if == PCI_PROGIF_AHCI
                && d.bar_phys[5] != 0
                && ahci_dev.is_none()
            {
                uprintln!(
                    "[init] PCIe {:02x}:{:02x}.{} SATA AHCI ({:#06x}:{:#06x}) BAR5={:#x} MSI={:#x}",
                    d.bus,
                    d.dev,
                    d.func,
                    d.vendor_id,
                    d.device_id,
                    d.bar_phys[5],
                    d.msi_cap_off
                );
                ahci_dev = Some(*d);
            } else if d.vendor_id == PCI_VENDOR_REALTEK
                && d.device_id == PCI_DEV_RTL8168
                && rtl8168_dev.is_none()
            {
                uprintln!(
                    "[init] PCIe {:02x}:{:02x}.{} Realtek RTL8168 GbE BAR2={:#x} MSI={:#x}",
                    d.bus,
                    d.dev,
                    d.func,
                    d.bar_phys[2],
                    d.msi_cap_off
                );
                rtl8168_dev = Some(*d);
            } else if d.vendor_id == PCI_VENDOR_INTEL
                && matches!(d.device_id, PCI_DEV_IWL7265 | PCI_DEV_IWL7265_B)
                && iwl7265_dev.is_none()
            {
                uprintln!(
                    "[init] PCIe {:02x}:{:02x}.{} Intel Wireless-AC 7265 ({:#06x}) BAR0={:#x} MSI={:#x}",
                    d.bus,
                    d.dev,
                    d.func,
                    d.device_id,
                    d.bar_phys[0],
                    d.msi_cap_off
                );
                iwl7265_dev = Some(*d);
            } else if d.class_code == PCI_CLASS_SERIAL_BUS
                && d.subclass == PCI_SUBCLASS_USB
                && d.prog_if == PCI_PROGIF_XHCI
                && d.bar_phys[0] != 0
                && xhci_dev.is_none()
            {
                let dbc_active_bar = if info.serial_kind == corgos_abi::boot::SERIAL_XHCI_DBC {
                    align_down(info.serial_base, 65536)
                } else {
                    0
                };
                if dbc_active_bar != 0 && align_down(d.bar_phys[0], 65536) == dbc_active_bar {
                    uprintln!(
                        "[init] PCIe {:02x}:{:02x}.{} USB xHCI BAR0={:#x} reserved for kernel USB3 DbC console; skipping xhcid",
                        d.bus,
                        d.dev,
                        d.func,
                        d.bar_phys[0]
                    );
                } else {
                    uprintln!(
                        "[init] PCIe {:02x}:{:02x}.{} USB xHCI ({:#06x}:{:#06x}) BAR0={:#x} MSI={:#x} MSI-X={:#x}",
                        d.bus,
                        d.dev,
                        d.func,
                        d.vendor_id,
                        d.device_id,
                        d.bar_phys[0],
                        d.msi_cap_off,
                        d.msix_cap_off
                    );
                    xhci_dev = Some(*d);
                }
            }
        }
    }

    // 2. Create all service IPC endpoints up front so servers can hold peer caps before launch.
    let serial_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("serial ep");
    let serial1_ep = if console_dev_1.is_some() {
        Some(sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("serial1 ep"))
    } else {
        None
    };
    let blk_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("blk ep");
    let net_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("net ep");
    let vfs_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("vfs ep");
    let posix_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("posix ep");
    let wake_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("wake notif");
    let wake_sig = sys::cap_derive(wake_notif, CapRights::SIGNAL | CapRights::GRANT, 0).expect("wake sig");
    let wake_wait = sys::cap_derive(wake_notif, CapRights::WAIT | CapRights::GRANT, 0).expect("wake wait");

    // 3. Spawn `seriald` on CPU 0: prefer VirtIO-Console DMA when present,
    //    otherwise fall back to 16550A COM1 or PrimeCell PL011 UART.
    let (serial_cfg, serial_hw, serial_irq) = if let Some(d) = console_dev {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix = if setup_x64_msix(ecam_mapped_va, &d, MSI_IRQ_CON0, hw_lapic(0)) {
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
        (c, mmio, ic)
    } else {
        let hw = if info.serial_kind == SERIAL_UART16550_IO {
            sys::cap_create(CapKind::IoPort, CAP_ROOT_CPU_CONTROL as u64, info.serial_base, 8)
                .expect("mint COM1 ioport")
        } else if info.serial_kind == SERIAL_PL011_MMIO {
            sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, info.serial_base, 4096)
                .expect("mint PL011 mmio")
        } else {
            0
        };
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, info.serial_irq as u64, 0)
            .expect("mint serial irq");
        let c = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            serial_kind: info.serial_kind,
            irq_num: info.serial_irq,
            target_cpu: 0,
            hw_present: if hw != 0 { 1 } else { 0 },
            ..Default::default()
        };
        (c, hw, ic)
    };
    spawn_server_from_initrd(
        initrd,
        "seriald",
        &serial_cfg,
        &[
            (serial_ep, SLOT_SVC_EP),
            (serial_hw, SLOT_HW_REG),
            (serial_irq, SLOT_HW_IRQ),
            (wake_sig, SLOT_WAKE_NOTIF),
        ],
    );

    // 3b. Optional secondary VirtIO-Console (`tty1` / `/dev/ttyS1`) for a second interactive shell.
    if let (Some(d1), Some(ep1)) = (console_dev_1, serial1_ep) {
        let ser1_cpu = 3 % n_cpus;
        let mut irq1 = pci::resolve_pci_irq(d1.dev, d1.irq_pin, d1.irq_line);
        let use_msix1 = if setup_x64_msix(ecam_mapped_va, &d1, MSI_IRQ_CON1, hw_lapic(ser1_cpu)) {
            irq1 = MSI_IRQ_CON1;
            true
        } else {
            false
        };
        let mut c1 = virtio_cfg(&d1, irq1, ser1_cpu, use_msix1);
        c1.serial_kind = SERIAL_VIRTIO_CONSOLE;
        let mmio1 = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            c1.bar_phys,
            c1.bar_size,
        )
        .expect("mint virtio-console1 mmio");
        let ic1 = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq1 as u64, 0)
            .expect("mint virtio-console1 irq");
        spawn_server_from_initrd(
            initrd,
            "seriald",
            &c1,
            &[
                (ep1, SLOT_SVC_EP),
                (mmio1, SLOT_HW_REG),
                (ic1, SLOT_HW_IRQ),
                (wake_sig, SLOT_WAKE_NOTIF),
            ],
        );
    }

    // 4. Demand-load storage driver on CPU 1:
    //    - `blkdevd` when VirtIO-Blk is present
    //    - `ahcid` (GPT-confined to `CorgOS-Scratch`) when bare-metal SATA AHCI is present
    let blk_cpu = 1 % n_cpus;
    let mut live_ramdisk: Option<&[u8]> = None;
    let (blk_driver_name, blk_cfg, blk_mmio, blk_irq_cap) = if let Some(d) = blk_dev {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix = if setup_x64_msix(ecam_mapped_va, &d, MSI_IRQ_BLK, hw_lapic(blk_cpu)) {
            irq = MSI_IRQ_BLK;
            true
        } else {
            false
        };
        let c = virtio_cfg(&d, irq, blk_cpu, use_msix);
        let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, c.bar_phys, c.bar_size)
            .expect("mint blk mmio");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint blk irq");
        ("blkdevd", c, mmio, ic)
    } else if let Some(live_img) = TarIter::find(initrd, "live_rootfs.img") {
        live_ramdisk = Some(live_img.data);
        let c = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            target_cpu: blk_cpu,
            hw_present: 2, // Live ISO RAM disk pre-mapped at `LIVE_RAMDISK_VA`
            bar_phys: LIVE_RAMDISK_VA,
            bar_size: live_img.data.len() as u64,
            ..Default::default()
        };
        uprintln!(
            "[init] Starting live ISO RAM disk in blkdevd ({} KiB from initrd)",
            live_img.data.len() / 1024
        );
        ("blkdevd", c, 0, 0)
    } else if let Some(ad) = ahci_dev {
        let msi_ok = setup_x64_msi(ecam_mapped_va, &ad, MSI_IRQ_BLK, hw_lapic(blk_cpu));
        let irq = if msi_ok { MSI_IRQ_BLK } else { ad.irq_line as u32 };
        let bar5_phys = align_down(ad.bar_phys[5], PAGE_SIZE as u64);
        let c = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            irq_num: irq,
            target_cpu: blk_cpu,
            hw_present: 1,
            bar_phys: bar5_phys,
            bar_size: 4096,
            use_msix: if msi_ok { 1 } else { 0 },
            ..Default::default()
        };
        let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, bar5_phys, 4096)
            .expect("mint ahci bar5 mmio");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint ahci irq");
        uprintln!(
            "[init] Demand-loading ahcid on CPU {} (LAPIC={}, BAR5={:#x}, MSI={})",
            blk_cpu,
            hw_lapic(blk_cpu),
            bar5_phys,
            msi_ok
        );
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
    spawn_server_from_initrd_with_ramdisk(
        initrd,
        blk_driver_name,
        &blk_cfg,
        &[
            (blk_ep, SLOT_SVC_EP),
            (blk_mmio, SLOT_HW_REG),
            (blk_irq_cap, SLOT_HW_IRQ),
        ],
        live_ramdisk,
    );

    // 5. Spawn `netd` on CPU 2 (VirtIO-Net directly in QEMU, or bridged to demand-loaded
    //    `rtl8168d` Ethernet and/or `iwlwifid` Wi-Fi drivers on bare metal).
    let net_cpu = 2 % n_cpus;
    let mut nic0_caps = (0 as CapId, 0 as CapId, 0 as CapId); // (shm, rx_wait, tx_sig) for netd
    let mut nic1_caps = (0 as CapId, 0 as CapId, 0 as CapId);
    let mut nic2_caps = (0 as CapId, 0 as CapId, 0 as CapId);
    let mut usb_blk_ep: CapId = 0;
    let (mut net_cfg, net_mmio, net_irq_cap) = if let Some(d) = net_dev {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix = if setup_x64_msix(ecam_mapped_va, &d, MSI_IRQ_NET, hw_lapic(net_cpu)) {
            irq = MSI_IRQ_NET;
            true
        } else {
            false
        };
        let c = virtio_cfg(&d, irq, net_cpu, use_msix);
        let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, c.bar_phys, c.bar_size)
            .expect("mint net mmio");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint net irq");
        (c, mmio, ic)
    } else {
        (
            ServerBootConfig {
                magic: SERVER_CFG_MAGIC,
                target_cpu: net_cpu,
                ..Default::default()
            },
            0,
            0,
        )
    };

    if net_dev.is_none() {
        if let Some(rd) = rtl8168_dev {
            if rd.bar_phys[2] != 0 {
                let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
                let eth_cpu = 2 % n_cpus;
                let msi_ok = setup_x64_msi(ecam_mapped_va, &rd, MSI_IRQ_NET, hw_lapic(eth_cpu));
                let irq = if msi_ok { MSI_IRQ_NET } else { rd.irq_line as u32 };
                let bar2 = align_down(rd.bar_phys[2], PAGE_SIZE as u64);
                let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, bar2, 4096)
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
                    use_msix: if msi_ok { 1 } else { 0 },
                    ..Default::default()
                };
                uprintln!(
                    "[init] Demand-loading rtl8168d on CPU {} (LAPIC={}, BAR2={:#x}, MSI={})",
                    eth_cpu,
                    hw_lapic(eth_cpu),
                    bar2,
                    msi_ok
                );
                spawn_server_from_initrd(
                    initrd,
                    "rtl8168d",
                    &eth_cfg,
                    &[
                        (mmio, SLOT_HW_REG),
                        (ic, SLOT_HW_IRQ),
                        (shm, SLOT_NIC0_SHM),
                        (rx_sig, SLOT_NIC0_RX_NOTIF),
                        (tx_wait, SLOT_NIC0_TX_NOTIF),
                    ],
                );
                nic0_caps = (shm, rx_wait, tx_sig);
                net_cfg.hw_present |= 2;
            }
        }
        if let Some(wd) = iwl7265_dev {
            if wd.bar_phys[0] != 0 {
                let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
                let wifi_cpu = 3 % n_cpus;
                let msi_ok = setup_x64_msi(ecam_mapped_va, &wd, MSI_IRQ_WIFI, hw_lapic(wifi_cpu));
                let irq = if msi_ok { MSI_IRQ_WIFI } else { wd.irq_line as u32 };
                let bar0 = align_down(wd.bar_phys[0], PAGE_SIZE as u64);
                let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, bar0, 8192)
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
                    use_msix: if msi_ok { 1 } else { 0 },
                    ..Default::default()
                };
                uprintln!(
                    "[init] Demand-loading iwlwifid on CPU {} (LAPIC={}, BAR0={:#x}, MSI={})",
                    wifi_cpu,
                    hw_lapic(wifi_cpu),
                    bar0,
                    msi_ok
                );
                spawn_server_from_initrd(
                    initrd,
                    "iwlwifid",
                    &wifi_cfg,
                    &[
                        (mmio, SLOT_HW_REG),
                        (ic, SLOT_HW_IRQ),
                        (vfs_wifi, SLOT_VFS_EP),
                        (shm, SLOT_NIC0_SHM),
                        (rx_sig, SLOT_NIC0_RX_NOTIF),
                        (tx_wait, SLOT_NIC0_TX_NOTIF),
                    ],
                );
                nic1_caps = (shm, rx_wait, tx_sig);
                net_cfg.hw_present |= 4;
            }
        }
    }

    if let Some(xd) = xhci_dev {
        let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
        let xhci_cpu = 1 % n_cpus;
        let msix_ok = setup_x64_msix_pci(ecam_mapped_va, &xd, MSI_IRQ_XHCI, hw_lapic(xhci_cpu));
        let msi_ok = !msix_ok && setup_x64_msi(ecam_mapped_va, &xd, MSI_IRQ_XHCI, hw_lapic(xhci_cpu));
        let irq = if msix_ok || msi_ok {
            MSI_IRQ_XHCI
        } else {
            if ecam_mapped_va != 0 {
                // SAFETY: `ecam_mapped_va` covers `xd`'s PCI configuration space.
                unsafe { pci::enable_pci_bus_master(ecam_mapped_va, &xd) };
            }
            pci::resolve_pci_irq(xd.dev, xd.irq_pin, xd.irq_line)
        };
        let bar0 = align_down(xd.bar_phys[0], PAGE_SIZE as u64);
        let bar_size = 65536u64;
        let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, bar0, bar_size)
            .expect("mint xhci bar0");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint xhci irq");
        let uep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("usb blk ep");
        let vfs_usb = sys::cap_derive(vfs_ep, CapRights::SEND | CapRights::GRANT, 0)
            .expect("vfs usb send");
        let xhci_cfg = ServerBootConfig {
            magic: SERVER_CFG_MAGIC,
            irq_num: irq,
            target_cpu: xhci_cpu,
            hw_present: 1 | 2, // bit 0: xHCI MMIO, bit 1: USB NIC SHM channel
            bar_phys: bar0,
            bar_size,
            use_msix: if msix_ok || msi_ok { 1 } else { 0 },
            ..Default::default()
        };
        uprintln!(
            "[init] Demand-loading xhcid on CPU {} (BAR0={:#x}, IRQ={}, MSI-X={}, MSI={})",
            xhci_cpu,
            bar0,
            irq,
            msix_ok,
            msi_ok
        );
        spawn_server_from_initrd(
            initrd,
            "xhcid",
            &xhci_cfg,
            &[
                (uep, SLOT_SVC_EP),
                (mmio, SLOT_HW_REG),
                (ic, SLOT_HW_IRQ),
                (vfs_usb, SLOT_VFS_EP),
                (shm, SLOT_NIC0_SHM),
                (rx_sig, SLOT_NIC0_RX_NOTIF),
                (tx_wait, SLOT_NIC0_TX_NOTIF),
            ],
        );
        nic2_caps = (shm, rx_wait, tx_sig);
        net_cfg.hw_present |= 8;
        usb_blk_ep = uep;
    }

    net_cfg.netconsole_ip = info.netconsole_ip;
    net_cfg.netconsole_port = info.netconsole_port;
    let clock_ctrl = sys::cap_create(CapKind::ClockControl, CAP_ROOT_CPU_CONTROL as u64, 0, 0)
        .expect("mint clock ctrl");
    spawn_server_from_initrd(
        initrd,
        "netd",
        &net_cfg,
        &[
            (net_ep, SLOT_SVC_EP),
            (net_mmio, SLOT_HW_REG),
            (net_irq_cap, SLOT_HW_IRQ),
            (wake_sig, SLOT_WAKE_NOTIF),
            (clock_ctrl, SLOT_CLOCK_CTRL),
            (CAP_PERF_READER, CAP_PERF_READER),
            (nic0_caps.0, SLOT_NIC0_SHM),
            (nic0_caps.1, SLOT_NIC0_RX_NOTIF),
            (nic0_caps.2, SLOT_NIC0_TX_NOTIF),
            (nic1_caps.0, SLOT_NIC1_SHM),
            (nic1_caps.1, SLOT_NIC1_RX_NOTIF),
            (nic1_caps.2, SLOT_NIC1_TX_NOTIF),
            (nic2_caps.0, SLOT_NIC2_SHM),
            (nic2_caps.1, SLOT_NIC2_RX_NOTIF),
            (nic2_caps.2, SLOT_NIC2_TX_NOTIF),
        ],
    );

    // 6. Spawn `vfsd` on CPU 3 without hardware MMIO/IRQ caps (storage access goes through `blkdevd` IPC).
    let vfs_cpu = 3 % n_cpus;
    let vfs_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: vfs_cpu,
        hw_present: if usb_blk_ep != 0 { 1 } else { 0 },
        ..Default::default()
    };
    let blk_send = sys::cap_derive(blk_ep, CapRights::SEND | CapRights::GRANT, 0).expect("blk send");
    let usb_blk_send = if usb_blk_ep != 0 {
        sys::cap_derive(usb_blk_ep, CapRights::SEND | CapRights::GRANT, 0).expect("usb blk send")
    } else {
        0
    };
    spawn_server_from_initrd(
        initrd,
        "vfsd",
        &vfs_cfg,
        &[
            (vfs_ep, SLOT_SVC_EP),
            (blk_send, SLOT_BLK_EP),
            (usb_blk_send, SLOT_USB_BLK_EP),
            (CAP_PERF_READER, CAP_PERF_READER),
        ],
    );

    // 7. Spawn `posixd` on CPU 0 without hardware MMIO/IRQ caps (talks to `vfsd`, `seriald`, and `netd` via IPC).
    let posix_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: 0,
        ..Default::default()
    };
    let vfs_send = sys::cap_derive(vfs_ep, CapRights::SEND | CapRights::GRANT, 0).expect("vfs send");
    let ser_send = sys::cap_derive(serial_ep, CapRights::SEND | CapRights::GRANT, 0).expect("ser send");
    let ser1_send = serial1_ep
        .map(|ep1| sys::cap_derive(ep1, CapRights::SEND | CapRights::GRANT, 0).expect("ser1 send"))
        .unwrap_or(0);
    let net_send = sys::cap_derive(net_ep, CapRights::SEND | CapRights::GRANT, 0).expect("net send");
    let jail_ctrl = sys::cap_create(CapKind::JailControl, CAP_ROOT_CPU_CONTROL as u64, 0, 0)
        .expect("mint jail ctrl");
    spawn_server_from_initrd(
        initrd,
        "posixd",
        &posix_cfg,
        &[
            (posix_ep, SLOT_SVC_EP),
            (vfs_send, SLOT_VFS_EP),
            (ser_send, SLOT_SERIAL_EP),
            (ser1_send, SLOT_SERIAL1_EP),
            (net_send, SLOT_NET_EP),
            (CAP_PERF_READER, CAP_PERF_READER),
            (wake_wait, SLOT_WAKE_NOTIF),
            (jail_ctrl, SLOT_JAIL_CTRL),
        ],
    );

    // Allow drivers & vfsd to mount root ext2 (including AHCI GPT probe) before launching `/bin/sh`.
    sys::thread_sleep_ns(300_000_000);

    // Publish hardware PCIe ECAM inventory and default USB bus table into `vfsd` `/proc`.
    let publish_proc = |key: &str, payload: &[u8]| {
        let (kcap, _) = sys::frame_alloc(1).expect("init proc key shm");
        let kva = heap::reserve_va_range(4096);
        let _ = sys::vm_map(CAP_SELF_ASPACE, kcap, kva, VmPerms::READ | VmPerms::WRITE, 1);
        let klen = key.len().min(4095);
        // SAFETY: `kva` maps 4 KiB RW exclusively in `init` (`klen < 4096`).
        unsafe { core::ptr::copy_nonoverlapping(key.as_ptr(), kva as *mut u8, klen) };
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, kva, 1);

        let dlen = payload.len().min(65536);
        let dpages = dlen.div_ceil(4096).clamp(1, 16);
        let (dcap, _) = sys::frame_alloc(dpages).expect("init proc data shm");
        let dva = heap::reserve_va_range((dpages * 4096) as u64);
        let _ = sys::vm_map(
            CAP_SELF_ASPACE,
            dcap,
            dva,
            VmPerms::READ | VmPerms::WRITE,
            dpages as u64,
        );
        if dlen > 0 {
            // SAFETY: `dva` maps `dpages * 4096 >= dlen` bytes RW exclusively in `init`.
            unsafe { core::ptr::copy_nonoverlapping(payload.as_ptr(), dva as *mut u8, dlen) };
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, dva, dpages as u64);

        let mut msg = IpcMsg {
            tag: PosixOp::ProcPublish as u64,
            ..IpcMsg::default()
        };
        msg.words[0] = klen as u64;
        msg.words[1] = dlen as u64;
        msg.caps[0] = kcap;
        msg.caps[1] = dcap;
        msg.cap_count = 2;
        let _ = sys::ipc_call(vfs_ep, &msg);
        let _ = sys::cap_delete(kcap);
        let _ = sys::cap_delete(dcap);
    };
    publish_proc("pci", pci_table.as_bytes());
    if xhci_dev.is_none() {
        publish_proc("usb", b"");
    }

    // 8. Launch `/bin/sh` via `posixd` as PID 1.
    let (shm, _) = sys::frame_alloc(1).expect("init exec shm");
    let va = heap::reserve_va_range(4096);
    sys::vm_map(CAP_SELF_ASPACE, shm, va, VmPerms::READ | VmPerms::WRITE, 1).expect("map shm");
    let cmd = b"/bin/sh\0sh\0";
    // SAFETY: `va` maps freshly allocated `shm` RW for 4096 bytes (`cmd.len() <= 4096`).
    unsafe { core::ptr::copy_nonoverlapping(cmd.as_ptr(), va as *mut u8, cmd.len()) };

    let mut req = IpcMsg {
        tag: PosixOp::ExecVe as u64,
        ..IpcMsg::default()
    };
    req.words[0] = cmd.len() as u64;
    req.caps[0] = shm;
    req.cap_count = 1;
    let rep = sys::ipc_call(posix_ep, &req).expect("init: launch /bin/sh failed");
    uprintln!("[init] Launched POSIX /bin/sh as PID {}", rep.words[0] as i64);

    // 8b. If a secondary VirtIO-Console (`tty1`) is attached, launch a shell on `/dev/ttyS1`.
    if serial1_ep.is_some() {
        let (shm2, _) = sys::frame_alloc(1).expect("init exec2 shm");
        let va2 = heap::reserve_va_range(4096);
        sys::vm_map(CAP_SELF_ASPACE, shm2, va2, VmPerms::READ | VmPerms::WRITE, 1).expect("map shm2");
        let cmd2 = b"/bin/sh\0sh\0--tty1\0";
        // SAFETY: `va2` maps freshly allocated `shm2` RW for 4096 bytes (`cmd2.len() <= 4096`).
        unsafe { core::ptr::copy_nonoverlapping(cmd2.as_ptr(), va2 as *mut u8, cmd2.len()) };
        let mut req2 = IpcMsg {
            tag: PosixOp::ExecVe as u64,
            ..IpcMsg::default()
        };
        req2.words[0] = cmd2.len() as u64;
        req2.words[1] = 1; // Bind fds 0/1/2 to secondary console `/dev/ttyS1`
        req2.caps[0] = shm2;
        req2.cap_count = 1;
        let rep2 = sys::ipc_call(posix_ep, &req2).expect("init: launch tty1 /bin/sh failed");
        uprintln!(
            "[init] Launched secondary console /bin/sh (--tty1) as PID {}",
            rep2.words[0] as i64
        );
    }

    // Sleep indefinitely on a private notification now that boot handoff is complete.
    let idle_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("idle notif");
    loop {
        let _ = sys::notify_wait(idle_notif);
    }
}
