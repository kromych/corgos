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
use corgos_servers::{
    ServerBootConfig, SERVER_CFG_MAGIC, SERVER_CFG_VA, SLOT_BLK_EP, SLOT_CLOCK_CTRL, SLOT_HW_IRQ,
    SLOT_HW_REG, SLOT_JAIL_CTRL, SLOT_NET_EP, SLOT_SERIAL1_EP, SLOT_SERIAL_EP, SLOT_SVC_EP,
    SLOT_VFS_EP, SLOT_WAKE_NOTIF,
};
use libcorgo::pci::{
    self, DiscoveredVirtioDev, VIRTIO_DEV_BLK_MODERN, VIRTIO_DEV_BLK_TRANS,
    VIRTIO_DEV_CONSOLE_MODERN, VIRTIO_DEV_CONSOLE_TRANS, VIRTIO_DEV_NET_MODERN,
    VIRTIO_DEV_NET_TRANS,
};
use libcorgo::{heap, sys, uprintln};

const CAP_ROOT_CPU_CONTROL: CapId = 6;

fn discover_ecam_base(rsdp_phys: u64) -> Option<u64> {
    if rsdp_phys == 0 {
        return None;
    }
    // Map ACPI tables in 64 KiB slices on demand around RSDP/XSDT.
    let acpi_va = heap::reserve_va_range(2 * 1024 * 1024);
    let base_pa = align_down(rsdp_phys, 1024 * 1024);
    sys::boot_info_map(CAP_SELF_ASPACE, CAP_ROOT_CPU_CONTROL, base_pa, acpi_va, 2 * 1024 * 1024)
        .ok()?;

    // SAFETY: The closure maps firmware ACPI physical pages read-only via `SYS_BOOT_INFO_MAP`
    // before returning their virtual addresses.
    let info = unsafe {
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
    }?;

    if info.ecam_count > 0 {
        Some(info.ecams[0].base_phys)
    } else {
        None
    }
}

fn spawn_server_from_initrd(
    initrd: &[u8],
    name: &str,
    cfg: &ServerBootConfig,
    caps: &[(CapId, CapId)], // (src_cap_in_init, dst_slot_in_child)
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

    // Copy only the explicitly listed capabilities into the server's CSpace.
    let _ = sys::aspace_set_name(aspace, name);
    for &(src_cap, dst_slot) in caps {
        if src_cap != 0 {
            sys::cap_copy(src_cap, aspace, dst_slot).expect("grant cap to server");
        }
    }

    let tid = sys::thread_spawn(
        aspace,
        elf.header().e_entry,
        USER_STACK_TOP - 16,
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
    }
}

#[cfg(target_arch = "x86_64")]
fn setup_x64_msix(ecam_va: u64, dev: &DiscoveredVirtioDev, irq_num: u32, target_cpu: u32) -> bool {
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
        pci::enable_msix_entry0(ecam_va, dev, va + page_off, target_cpu, (0x20 + irq_num) as u8);
    }
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, 1);
    let _ = sys::cap_delete(mmio);
    true
}

#[cfg(not(target_arch = "x86_64"))]
fn setup_x64_msix(_ecam_va: u64, _dev: &DiscoveredVirtioDev, _irq_num: u32, _target_cpu: u32) -> bool {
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

    // 1. Discover PCIe ECAM via ACPI MCFG and scan bus 0 for VirtIO-Blk, VirtIO-Net, and VirtIO-Console.
    let mut blk_dev: Option<DiscoveredVirtioDev> = None;
    let mut net_dev: Option<DiscoveredVirtioDev> = None;
    let mut console_dev: Option<DiscoveredVirtioDev> = None;
    let mut console_dev_1: Option<DiscoveredVirtioDev> = None;
    let mut ecam_mapped_va = 0u64;
    if let Some(ecam_phys) = discover_ecam_base(info.rsdp_phys) {
        uprintln!("[init] ACPI MCFG PCIe ECAM @ {ecam_phys:#012x}");
        let ecam_cap = sys::cap_create(
            CapKind::MmioRegion,
            CAP_ROOT_CPU_CONTROL as u64,
            ecam_phys,
            1024 * 1024,
        )
        .expect("mint ECAM mmio cap");
        let ecam_va = heap::reserve_va_range(1024 * 1024);
        sys::mmio_map(CAP_SELF_ASPACE, ecam_cap, ecam_va, 256).expect("map ECAM");
        ecam_mapped_va = ecam_va;

        // SAFETY: `ecam_va` was just mapped to 1 MiB of PCIe bus-0 ECAM Device MMIO.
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
        let use_msix = if setup_x64_msix(ecam_mapped_va, &d, 34, 0) {
            irq = 34;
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
        let use_msix1 = if setup_x64_msix(ecam_mapped_va, &d1, 35, ser1_cpu) {
            irq1 = 35;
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

    // 4. Spawn `blkdevd` on CPU 1 with only the VirtIO-Blk BAR MMIO and IRQ caps.
    let blk_cpu = 1 % n_cpus;
    let (blk_cfg, blk_mmio, blk_irq_cap) = if let Some(d) = blk_dev {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix = if setup_x64_msix(ecam_mapped_va, &d, 32, blk_cpu) {
            irq = 32;
            true
        } else {
            false
        };
        let c = virtio_cfg(&d, irq, blk_cpu, use_msix);
        let mmio = sys::cap_create(CapKind::MmioRegion, CAP_ROOT_CPU_CONTROL as u64, c.bar_phys, c.bar_size)
            .expect("mint blk mmio");
        let ic = sys::cap_create(CapKind::Irq, CAP_ROOT_CPU_CONTROL as u64, irq as u64, 0)
            .expect("mint blk irq");
        (c, mmio, ic)
    } else {
        (
            ServerBootConfig {
                magic: SERVER_CFG_MAGIC,
                target_cpu: blk_cpu,
                ..Default::default()
            },
            0,
            0,
        )
    };
    spawn_server_from_initrd(
        initrd,
        "blkdevd",
        &blk_cfg,
        &[
            (blk_ep, SLOT_SVC_EP),
            (blk_mmio, SLOT_HW_REG),
            (blk_irq_cap, SLOT_HW_IRQ),
        ],
    );

    // 5. Spawn `netd` on CPU 2 with only the VirtIO-Net BAR MMIO, IRQ, wakeup, and clock caps.
    let net_cpu = 2 % n_cpus;
    let (net_cfg, net_mmio, net_irq_cap) = if let Some(d) = net_dev {
        let mut irq = pci::resolve_pci_irq(d.dev, d.irq_pin, d.irq_line);
        let use_msix = if setup_x64_msix(ecam_mapped_va, &d, 33, net_cpu) {
            irq = 33;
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
        ],
    );

    // 6. Spawn `vfsd` on CPU 3 without hardware MMIO/IRQ caps (storage access goes through `blkdevd` IPC).
    let vfs_cpu = 3 % n_cpus;
    let vfs_cfg = ServerBootConfig {
        magic: SERVER_CFG_MAGIC,
        target_cpu: vfs_cpu,
        ..Default::default()
    };
    let blk_send = sys::cap_derive(blk_ep, CapRights::SEND | CapRights::GRANT, 0).expect("blk send");
    spawn_server_from_initrd(
        initrd,
        "vfsd",
        &vfs_cfg,
        &[
            (vfs_ep, SLOT_SVC_EP),
            (blk_send, SLOT_BLK_EP),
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

    // Allow drivers & vfsd to mount root ext2 before launching `/bin/sh`.
    sys::thread_sleep_ns(150_000_000);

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
