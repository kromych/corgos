//! Userspace PCIe ECAM configuration-space accessors and VirtIO PCI Modern discovery.
//!
//! Scans bus 0, function 0 across slots `0..32` for VirtIO transitional and modern
//! block, network, and console devices, parsing vendor-specific capability pointers
//! (common config, notify, ISR, device config) and optional MSI-X capability metadata.
//!
//! Limitations: only bus 0, function 0 is scanned (no multi-function devices or PCIe
//! bridges), and BAR sizes default to a fixed 64 KiB window rather than probing BAR
//! masks. Legacy INTx swizzle assumes QEMU Q35 (x86_64) or QEMU `virt` (aarch64).

use core::ptr::{read_volatile, write_volatile};

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_VENDOR_REALTEK: u16 = 0x10EC;
pub const PCI_VENDOR_QCA: u16 = 0x168C;
pub const PCI_DEV_RTL8168: u16 = 0x8168;
pub const PCI_DEV_IWL7265: u16 = 0x095A;
pub const PCI_DEV_IWL7265_B: u16 = 0x095B;
pub const PCI_DEV_QCA6174: u16 = 0x003E;

pub const PCI_CLASS_MASS_STORAGE: u8 = 0x01;
pub const PCI_CLASS_DISPLAY: u8 = 0x03;
pub const PCI_CLASS_MULTIMEDIA: u8 = 0x04;
pub const PCI_SUBCLASS_HDA: u8 = 0x03;
pub const PCI_SUBCLASS_SATA: u8 = 0x06;
pub const PCI_PROGIF_AHCI: u8 = 0x01;
pub const PCI_SUBCLASS_NVME: u8 = 0x08;
pub const PCI_PROGIF_NVME: u8 = 0x02;
pub const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
pub const PCI_SUBCLASS_USB: u8 = 0x03;
pub const PCI_PROGIF_XHCI: u8 = 0x30;

pub const VIRTIO_DEV_NET_TRANS: u16 = 0x1000;
pub const VIRTIO_DEV_BLK_TRANS: u16 = 0x1001;
pub const VIRTIO_DEV_CONSOLE_TRANS: u16 = 0x1003;
pub const VIRTIO_DEV_NET_MODERN: u16 = 0x1041;
pub const VIRTIO_DEV_BLK_MODERN: u16 = 0x1042;
pub const VIRTIO_DEV_CONSOLE_MODERN: u16 = 0x1043;

pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Generic discovered PCIe device (Type-0 endpoint or Type-1 PCI-to-PCI bridge).
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscoveredPciDev {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsys_vendor_id: u16,
    pub subsys_device_id: u16,
    pub is_bridge: bool,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub irq_line: u8,
    pub irq_pin: u8,
    pub bar_phys: [u64; 6],
    pub msi_cap_off: u16,
    pub msi_is_64: bool,
    pub msi_maskable: bool,
    pub msix_cap_off: u16,
    pub msix_table_bar: u8,
    pub msix_table_off: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct VirtioPciCap {
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    pub notify_off_multiplier: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DiscoveredVirtioDev {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub device_id: u16,
    pub irq_line: u8,
    pub irq_pin: u8,
    pub bar_phys: [u64; 6],
    pub bar_size: [u64; 6],
    pub common: VirtioPciCap,
    pub notify: VirtioPciCap,
    pub isr: VirtioPciCap,
    pub device_cfg: VirtioPciCap,
    pub msix_cap_off: u16,
    pub msix_table_bar: u8,
    pub msix_table_off: u32,
}

#[inline]
fn ecam_addr(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16) -> usize {
    ecam_va as usize
        + ((bus as usize) << 20)
        + ((dev as usize) << 15)
        + ((func as usize) << 12)
        + (off as usize)
}

/// Read an 8-bit PCIe configuration register via ECAM.
///
/// # Safety
/// `ecam_va` must be the mapped base of PCIe ECAM covering `(bus, dev, func, off)`.
pub unsafe fn cfg_read8(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16) -> u8 {
    // SAFETY: Caller guarantees `(bus, dev, func, off)` lies within mapped ECAM Device MMIO.
    unsafe { read_volatile(ecam_addr(ecam_va, bus, dev, func, off) as *const u8) }
}

/// Read a 16-bit PCIe configuration register via ECAM.
///
/// # Safety
/// `ecam_va` must be the mapped base of PCIe ECAM covering `(bus, dev, func, off)` (2-byte aligned).
pub unsafe fn cfg_read16(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16) -> u16 {
    // SAFETY: Caller guarantees `(bus, dev, func, off)` lies within mapped ECAM Device MMIO.
    unsafe { read_volatile(ecam_addr(ecam_va, bus, dev, func, off) as *const u16) }
}

/// Read a 32-bit PCIe configuration register via ECAM.
///
/// # Safety
/// `ecam_va` must be the mapped base of PCIe ECAM covering `(bus, dev, func, off)` (4-byte aligned).
pub unsafe fn cfg_read32(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16) -> u32 {
    // SAFETY: Caller guarantees `(bus, dev, func, off)` lies within mapped ECAM Device MMIO.
    unsafe { read_volatile(ecam_addr(ecam_va, bus, dev, func, off) as *const u32) }
}

/// Write a 16-bit PCIe configuration register via ECAM.
///
/// # Safety
/// `ecam_va` must be the mapped base of PCIe ECAM covering `(bus, dev, func, off)` (2-byte aligned).
pub unsafe fn cfg_write16(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16, val: u16) {
    // SAFETY: Caller guarantees `(bus, dev, func, off)` lies within mapped ECAM Device MMIO.
    unsafe { write_volatile(ecam_addr(ecam_va, bus, dev, func, off) as *mut u16, val) }
}

/// Write a 32-bit PCIe configuration register via ECAM.
///
/// # Safety
/// `ecam_va` must be the mapped base of PCIe ECAM covering `(bus, dev, func, off)` (4-byte aligned).
pub unsafe fn cfg_write32(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16, val: u32) {
    // SAFETY: Caller guarantees `(bus, dev, func, off)` lies within mapped ECAM Device MMIO.
    unsafe { write_volatile(ecam_addr(ecam_va, bus, dev, func, off) as *mut u32, val) }
}

/// Accessor over a mapped 1 MiB PCIe bus-0 ECAM window (debug-asserts slot and register bounds).
struct Bus0Ecam {
    base_va: u64,
}

impl Bus0Ecam {
    /// # Safety
    /// `base_va` must point to at least 1 MiB of mapped PCIe ECAM Device MMIO for bus 0.
    unsafe fn new(base_va: u64) -> Self {
        Self { base_va }
    }

    fn r8(&self, dev: u8, off: u16) -> u8 {
        debug_assert!(dev < 32 && off < 4096);
        // SAFETY: `Bus0Ecam::new` guarantees `[base_va, base_va + 1 MiB)` covers bus 0, dev < 32, off < 4096.
        unsafe { cfg_read8(self.base_va, 0, dev, 0, off) }
    }

    fn r16(&self, dev: u8, off: u16) -> u16 {
        debug_assert!(dev < 32 && off + 2 <= 4096 && off.is_multiple_of(2));
        // SAFETY: `Bus0Ecam::new` guarantees bus-0 ECAM mapping; offset is within function 0's 4 KiB space.
        unsafe { cfg_read16(self.base_va, 0, dev, 0, off) }
    }

    fn r32(&self, dev: u8, off: u16) -> u32 {
        debug_assert!(dev < 32 && off + 4 <= 4096 && off.is_multiple_of(4));
        // SAFETY: `Bus0Ecam::new` guarantees bus-0 ECAM mapping; offset is within function 0's 4 KiB space.
        unsafe { cfg_read32(self.base_va, 0, dev, 0, off) }
    }

    fn w16(&self, dev: u8, off: u16, val: u16) {
        debug_assert!(dev < 32 && off + 2 <= 4096 && off.is_multiple_of(2));
        // SAFETY: `Bus0Ecam::new` guarantees bus-0 ECAM mapping; offset is within function 0's 4 KiB space.
        unsafe { cfg_write16(self.base_va, 0, dev, 0, off, val) }
    }
}

/// Scan PCIe bus 0 (function 0) via mapped ECAM for VirtIO block, network, and console devices.
///
/// # Safety
/// `ecam_va` must point to at least 1 MiB of mapped Device MMIO for bus 0.
pub unsafe fn scan_bus0_virtio(ecam_va: u64) -> ([Option<DiscoveredVirtioDev>; 8], usize) {
    // SAFETY: Caller guarantees `ecam_va` maps at least 1 MiB of bus-0 ECAM Device MMIO.
    let ecam = unsafe { Bus0Ecam::new(ecam_va) };
    let mut found = [None; 8];
    let mut count = 0usize;

    for dev in 0..32u8 {
        let vendor = ecam.r16(dev, 0x00);
        if vendor == 0xFFFF || vendor != VIRTIO_VENDOR_ID {
            continue;
        }
        let device_id = ecam.r16(dev, 0x02);
        if !matches!(
            device_id,
            VIRTIO_DEV_BLK_TRANS
                | VIRTIO_DEV_BLK_MODERN
                | VIRTIO_DEV_NET_TRANS
                | VIRTIO_DEV_NET_MODERN
                | VIRTIO_DEV_CONSOLE_TRANS
                | VIRTIO_DEV_CONSOLE_MODERN
        ) {
            continue;
        }

        // Enable Memory Space (bit 1), Bus Master (bit 2), and clear Interrupt Disable (bit 10).
        let cmd = ecam.r16(dev, 0x04);
        ecam.w16(dev, 0x04, (cmd | 0x0006) & !(1 << 10));

        let irq_line = ecam.r8(dev, 0x3C);
        let irq_pin = ecam.r8(dev, 0x3D);

        let mut d = DiscoveredVirtioDev {
            bus: 0,
            dev,
            func: 0,
            device_id,
            irq_line,
            irq_pin,
            ..Default::default()
        };

        // Read 32-bit / 64-bit MMIO BARs (0..6).
        let mut bar_i = 0usize;
        while bar_i < 6 {
            let off = (0x10 + bar_i * 4) as u16;
            let raw = ecam.r32(dev, off);
            if (raw & 1) == 0 && raw != 0 {
                let is_64 = ((raw >> 1) & 0x3) == 0x2;
                let lo = (raw & !0xF) as u64;
                let hi = if is_64 && bar_i + 1 < 6 {
                    (ecam.r32(dev, off + 4) as u64) << 32
                } else {
                    0
                };
                d.bar_phys[bar_i] = lo | hi;
                d.bar_size[bar_i] = 0x10000; // 64 KiB default window sufficient for VirtIO modern BAR
                bar_i += if is_64 { 2 } else { 1 };
            } else {
                bar_i += 1;
            }
        }

        // Walk PCI capabilities list to locate VirtIO Modern vendor-specific capabilities (id = 0x09).
        let status = ecam.r16(dev, 0x06);
        if (status & (1 << 4)) != 0 {
            let mut ptr = ecam.r8(dev, 0x34) & !0x3;
            let mut hops = 0;
            while ptr != 0 && hops < 48 {
                hops += 1;
                let cap_id = ecam.r8(dev, ptr as u16);
                let next = ecam.r8(dev, ptr as u16 + 1) & !0x3;
                if cap_id == 0x11 {
                    // PCIe MSI-X Capability (ID 0x11)
                    let tbl_bir_off = ecam.r32(dev, ptr as u16 + 4);
                    d.msix_cap_off = ptr as u16;
                    d.msix_table_bar = (tbl_bir_off & 0x7) as u8;
                    d.msix_table_off = tbl_bir_off & !0x7;
                } else if cap_id == 0x09 {
                    let cfg_type = ecam.r8(dev, ptr as u16 + 3);
                    let bar = ecam.r8(dev, ptr as u16 + 4);
                    let offset = ecam.r32(dev, ptr as u16 + 8);
                    let length = ecam.r32(dev, ptr as u16 + 12);
                    let cap = VirtioPciCap {
                        bar,
                        offset,
                        length,
                        notify_off_multiplier: if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG {
                            ecam.r32(dev, ptr as u16 + 16)
                        } else {
                            0
                        },
                    };
                    match cfg_type {
                        VIRTIO_PCI_CAP_COMMON_CFG => d.common = cap,
                        VIRTIO_PCI_CAP_NOTIFY_CFG => d.notify = cap,
                        VIRTIO_PCI_CAP_ISR_CFG => d.isr = cap,
                        VIRTIO_PCI_CAP_DEVICE_CFG => d.device_cfg = cap,
                        _ => {}
                    }
                }
                ptr = next;
            }
        }

        if count < found.len() {
            found[count] = Some(d);
            count += 1;
        }
    }
    (found, count)
}

/// Program MSI-X Table Entry 0 in a PCIe device's mapped MSI-X BAR and enable MSI-X.
/// Routes interrupts directly to `dest_lapic_id` on x86_64 IDT vector `vector` (edge-triggered).
///
/// # Safety
/// `ecam_va` and `msix_table_va` must be valid mapped Device MMIO windows.
pub unsafe fn enable_msix_entry0(
    ecam_va: u64,
    dev: &DiscoveredVirtioDev,
    msix_table_va: u64,
    dest_lapic_id: u32,
    vector: u8,
) {
    // SAFETY: Caller guarantees `ecam_va` and `msix_table_va` are valid mapped Device MMIO windows
    // covering `dev`'s MSI-X capability and entry 0 (16 bytes).
    unsafe {
        // Mask global MSI-X function while configuring entry 0.
        let ctrl = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, dev.msix_cap_off + 2);
        cfg_write16(
            ecam_va,
            dev.bus,
            dev.dev,
            dev.func,
            dev.msix_cap_off + 2,
            ctrl | 0xC000, // Enable + Function Mask
        );

        let entry = msix_table_va as *mut u32;
        let msg_addr_lo = 0xFEE0_0000u32 | ((dest_lapic_id & 0xFF) << 12);
        write_volatile(entry.add(0), msg_addr_lo);
        write_volatile(entry.add(1), 0);
        write_volatile(entry.add(2), vector as u32);
        write_volatile(entry.add(3), 0); // Unmask vector 0

        // Unmask MSI-X Function Mask while keeping MSI-X Enable (bit 15) set.
        cfg_write16(
            ecam_va,
            dev.bus,
            dev.dev,
            dev.func,
            dev.msix_cap_off + 2,
            (ctrl | 0x8000) & !0x4000,
        );
        // Disable legacy INTx (Command bit 10) while keeping Memory + Bus Master set.
        let cmd = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x04);
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, 0x04, cmd | 0x0406);
    }
}

/// Scan a single 1 MiB mapped ECAM bus window (`bus_va` = `ecam_phys + (bus << 20)`).
/// Appends discovered Type-0 endpoints into `out_devs` (returning new total `dev_count`)
/// and appends any downstream Type-1 PCI-to-PCI bridge `secondary_bus` numbers into `out_bridges`.
///
/// # Safety
/// `bus_va` must map the 1 MiB PCIe ECAM Device MMIO window for `bus`.
pub unsafe fn scan_single_ecam_bus(
    bus_va: u64,
    bus: u8,
    out_devs: &mut [Option<DiscoveredPciDev>],
    dev_count: &mut usize,
    out_bridges: &mut [u8],
    bridge_count: &mut usize,
) {
    for dev in 0..32u8 {
        // SAFETY: `bus_va` maps 1 MiB for this single bus (pass `bus = 0` relative to `bus_va`).
        let vendor0 = unsafe { cfg_read16(bus_va, 0, dev, 0, 0x00) };
        if vendor0 == 0xFFFF {
            continue;
        }
        // SAFETY: Function 0 exists within `bus_va`.
        let hdr0 = unsafe { cfg_read8(bus_va, 0, dev, 0, 0x0E) };
        let max_func = if (hdr0 & 0x80) != 0 { 8u8 } else { 1u8 };

        for func in 0..max_func {
            // SAFETY: `(dev, func)` lies within the mapped 1 MiB `bus_va` window.
            let vendor_id = unsafe { cfg_read16(bus_va, 0, dev, func, 0x00) };
            if vendor_id == 0xFFFF {
                continue;
            }
            // SAFETY: Header Type register at offset `0x0E`.
            let hdr_type = unsafe { cfg_read8(bus_va, 0, dev, func, 0x0E) } & 0x7F;
            if hdr_type == 1 {
                // Type-1 PCI-to-PCI bridge: record bridge for `/proc/pci` and queue Secondary Bus (`0x19`).
                // SAFETY: Valid Type-1 bridge header within `bus_va`.
                let (device_id, prog_if, subclass, class_code, sec_bus, irq_line, irq_pin) = unsafe {
                    (
                        cfg_read16(bus_va, 0, dev, func, 0x02),
                        cfg_read8(bus_va, 0, dev, func, 0x09),
                        cfg_read8(bus_va, 0, dev, func, 0x0A),
                        cfg_read8(bus_va, 0, dev, func, 0x0B),
                        cfg_read8(bus_va, 0, dev, func, 0x19),
                        cfg_read8(bus_va, 0, dev, func, 0x3C),
                        cfg_read8(bus_va, 0, dev, func, 0x3D),
                    )
                };
                if *dev_count < out_devs.len() {
                    out_devs[*dev_count] = Some(DiscoveredPciDev {
                        bus,
                        dev,
                        func,
                        vendor_id,
                        device_id,
                        is_bridge: true,
                        class_code,
                        subclass,
                        prog_if,
                        irq_line,
                        irq_pin,
                        ..Default::default()
                    });
                    *dev_count += 1;
                }
                if sec_bus > bus
                    && *bridge_count < out_bridges.len()
                    && !out_bridges[..*bridge_count].contains(&sec_bus)
                {
                    out_bridges[*bridge_count] = sec_bus;
                    *bridge_count += 1;
                }
                continue;
            }
            if hdr_type != 0 {
                continue;
            }
            // SAFETY: Valid Type-0 PCIe endpoint configuration space within `bus_va`.
            let (
                device_id,
                prog_if,
                subclass,
                class_code,
                subsys_vendor_id,
                subsys_device_id,
                irq_line,
                irq_pin,
                status,
            ) = unsafe {
                (
                    cfg_read16(bus_va, 0, dev, func, 0x02),
                    cfg_read8(bus_va, 0, dev, func, 0x09),
                    cfg_read8(bus_va, 0, dev, func, 0x0A),
                    cfg_read8(bus_va, 0, dev, func, 0x0B),
                    cfg_read16(bus_va, 0, dev, func, 0x2C),
                    cfg_read16(bus_va, 0, dev, func, 0x2E),
                    cfg_read8(bus_va, 0, dev, func, 0x3C),
                    cfg_read8(bus_va, 0, dev, func, 0x3D),
                    cfg_read16(bus_va, 0, dev, func, 0x06),
                )
            };

            let mut d = DiscoveredPciDev {
                bus,
                dev,
                func,
                vendor_id,
                device_id,
                subsys_vendor_id,
                subsys_device_id,
                is_bridge: false,
                class_code,
                subclass,
                prog_if,
                irq_line,
                irq_pin,
                ..Default::default()
            };

            let mut bar_i = 0usize;
            while bar_i < 6 {
                let off = (0x10 + bar_i * 4) as u16;
                // SAFETY: Type-0 BAR registers sit at offsets `0x10..0x28` inside `bus_va`.
                let raw = unsafe { cfg_read32(bus_va, 0, dev, func, off) };
                if (raw & 1) == 0 && raw != 0 {
                    let is_64 = ((raw >> 1) & 0x3) == 0x2;
                    let lo = (raw & !0xF) as u64;
                    let hi = if is_64 && bar_i + 1 < 6 {
                        // SAFETY: High 32 bits of 64-bit MMIO BAR at `off + 4`.
                        (unsafe { cfg_read32(bus_va, 0, dev, func, off + 4) } as u64) << 32
                    } else {
                        0
                    };
                    d.bar_phys[bar_i] = lo | hi;
                    bar_i += if is_64 { 2 } else { 1 };
                } else {
                    bar_i += 1;
                }
            }

            if (status & (1 << 4)) != 0 {
                // SAFETY: Capabilities list pointer at offset `0x34` is valid when `Status[4] == 1`.
                let mut ptr = unsafe { cfg_read8(bus_va, 0, dev, func, 0x34) } & !0x3;
                let mut hops = 0u8;
                while ptr != 0 && hops < 48 {
                    hops += 1;
                    // SAFETY: Capability header lies within the function's 256-byte legacy config space.
                    let cap_id = unsafe { cfg_read8(bus_va, 0, dev, func, ptr as u16) };
                    // SAFETY: Next capability pointer at `ptr + 1`.
                    let next = unsafe { cfg_read8(bus_va, 0, dev, func, ptr as u16 + 1) } & !0x3;
                    if cap_id == 0x05 {
                        // SAFETY: MSI Message Control register at `ptr + 2`.
                        let mctrl = unsafe { cfg_read16(bus_va, 0, dev, func, ptr as u16 + 2) };
                        d.msi_cap_off = ptr as u16;
                        d.msi_is_64 = (mctrl & (1 << 7)) != 0;
                        d.msi_maskable = (mctrl & (1 << 8)) != 0;
                    } else if cap_id == 0x11 {
                        // SAFETY: MSI-X Table Offset/BIR register at `ptr + 4`.
                        let tbl = unsafe { cfg_read32(bus_va, 0, dev, func, ptr as u16 + 4) };
                        d.msix_cap_off = ptr as u16;
                        d.msix_table_bar = (tbl & 0x7) as u8;
                        d.msix_table_off = tbl & !0x7;
                    }
                    ptr = next;
                }
            }

            if *dev_count < out_devs.len() {
                out_devs[*dev_count] = Some(d);
                *dev_count += 1;
            }
        }
    }
}

/// Scan PCIe buses `0..=max_bus` across all devices and functions via mapped ECAM,
/// returning discovered Type-0 endpoint devices (skipping bridges).
///
/// # Safety
/// `ecam_va` must map `(max_bus as usize + 1) * 1 MiB` of valid PCIe ECAM Device MMIO.
pub unsafe fn scan_ecam_buses(
    ecam_va: u64,
    max_bus: u8,
) -> ([Option<DiscoveredPciDev>; 32], usize) {
    let mut found = [None; 32];
    let mut count = 0usize;

    for bus in 0..=max_bus {
        for dev in 0..32u8 {
            // SAFETY: Caller guarantees `ecam_va` covers `bus <= max_bus`, `dev < 32`, `func < 8`.
            let vendor0 = unsafe { cfg_read16(ecam_va, bus, dev, 0, 0x00) };
            if vendor0 == 0xFFFF {
                continue;
            }
            // SAFETY: Function 0 exists (`vendor0 != 0xFFFF`) within mapped ECAM.
            let hdr0 = unsafe { cfg_read8(ecam_va, bus, dev, 0, 0x0E) };
            let max_func = if (hdr0 & 0x80) != 0 { 8u8 } else { 1u8 };

            for func in 0..max_func {
                // SAFETY: `(bus, dev, func)` lies within mapped ECAM (`bus <= max_bus`).
                let vendor_id = unsafe { cfg_read16(ecam_va, bus, dev, func, 0x00) };
                if vendor_id == 0xFFFF {
                    continue;
                }
                // SAFETY: Valid PCIe function configuration header within mapped ECAM.
                let hdr_type = unsafe { cfg_read8(ecam_va, bus, dev, func, 0x0E) } & 0x7F;
                if hdr_type != 0 {
                    continue; // Skip PCI-to-PCI bridges (type 1) and CardBus bridges (type 2).
                }
                // SAFETY: Valid Type-0 PCIe endpoint configuration space within mapped ECAM.
                let (
                    device_id,
                    prog_if,
                    subclass,
                    class_code,
                    subsys_vendor_id,
                    subsys_device_id,
                    irq_line,
                    irq_pin,
                    status,
                ) = unsafe {
                    (
                        cfg_read16(ecam_va, bus, dev, func, 0x02),
                        cfg_read8(ecam_va, bus, dev, func, 0x09),
                        cfg_read8(ecam_va, bus, dev, func, 0x0A),
                        cfg_read8(ecam_va, bus, dev, func, 0x0B),
                        cfg_read16(ecam_va, bus, dev, func, 0x2C),
                        cfg_read16(ecam_va, bus, dev, func, 0x2E),
                        cfg_read8(ecam_va, bus, dev, func, 0x3C),
                        cfg_read8(ecam_va, bus, dev, func, 0x3D),
                        cfg_read16(ecam_va, bus, dev, func, 0x06),
                    )
                };

                let mut d = DiscoveredPciDev {
                    bus,
                    dev,
                    func,
                    vendor_id,
                    device_id,
                    subsys_vendor_id,
                    subsys_device_id,
                    is_bridge: false,
                    class_code,
                    subclass,
                    prog_if,
                    irq_line,
                    irq_pin,
                    ..Default::default()
                };

                let mut bar_i = 0usize;
                while bar_i < 6 {
                    let off = (0x10 + bar_i * 4) as u16;
                    // SAFETY: Type-0 BAR registers sit at offsets `0x10..0x28` inside mapped ECAM.
                    let raw = unsafe { cfg_read32(ecam_va, bus, dev, func, off) };
                    if (raw & 1) == 0 && raw != 0 {
                        let is_64 = ((raw >> 1) & 0x3) == 0x2;
                        let lo = (raw & !0xF) as u64;
                        let hi = if is_64 && bar_i + 1 < 6 {
                            // SAFETY: High 32 bits of 64-bit MMIO BAR at `off + 4`.
                            (unsafe { cfg_read32(ecam_va, bus, dev, func, off + 4) } as u64) << 32
                        } else {
                            0
                        };
                        d.bar_phys[bar_i] = lo | hi;
                        bar_i += if is_64 { 2 } else { 1 };
                    } else {
                        bar_i += 1;
                    }
                }

                if (status & (1 << 4)) != 0 {
                    // SAFETY: Capabilities list pointer at offset `0x34` is valid when `Status[4] == 1`.
                    let mut ptr = unsafe { cfg_read8(ecam_va, bus, dev, func, 0x34) } & !0x3;
                    let mut hops = 0u8;
                    while ptr != 0 && hops < 48 {
                        hops += 1;
                        // SAFETY: Capability header lies within the function's 256-byte legacy config space.
                        let cap_id = unsafe { cfg_read8(ecam_va, bus, dev, func, ptr as u16) };
                        // SAFETY: Next capability pointer at `ptr + 1`.
                        let next = unsafe { cfg_read8(ecam_va, bus, dev, func, ptr as u16 + 1) } & !0x3;
                        if cap_id == 0x05 {
                            // SAFETY: MSI Message Control register at `ptr + 2`.
                            let mctrl = unsafe { cfg_read16(ecam_va, bus, dev, func, ptr as u16 + 2) };
                            d.msi_cap_off = ptr as u16;
                            d.msi_is_64 = (mctrl & (1 << 7)) != 0;
                            d.msi_maskable = (mctrl & (1 << 8)) != 0;
                        } else if cap_id == 0x11 {
                            // SAFETY: MSI-X Table Offset/BIR register at `ptr + 4`.
                            let tbl = unsafe { cfg_read32(ecam_va, bus, dev, func, ptr as u16 + 4) };
                            d.msix_cap_off = ptr as u16;
                            d.msix_table_bar = (tbl & 0x7) as u8;
                            d.msix_table_off = tbl & !0x7;
                        }
                        ptr = next;
                    }
                }

                if count < found.len() {
                    found[count] = Some(d);
                    count += 1;
                }
            }
        }
    }
    (found, count)
}

/// Enable single-vector x86_64 PCI MSI (32-bit or 64-bit capability ID `0x05`) for `dev`,
/// targeting Local APIC `dest_lapic_id` and IDT vector `vector`, while enabling Memory Space,
/// Bus Master, and masking legacy INTx.
///
/// # Safety
/// `ecam_va` must map the PCIe ECAM configuration space covering `(dev.bus, dev.dev, dev.func)`.
pub unsafe fn enable_msi_x64(
    ecam_va: u64,
    dev: &DiscoveredPciDev,
    dest_lapic_id: u32,
    vector: u8,
) -> bool {
    if dev.msi_cap_off == 0 {
        return false;
    }
    let cap = dev.msi_cap_off;
    // SAFETY: Caller guarantees `ecam_va` covers `dev`'s validated MSI capability registers.
    unsafe {
        let ctrl = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, cap + 2);
        // Disable MSI while reprogramming message address/data.
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, cap + 2, ctrl & !0x0001);

        let msg_addr_lo = 0xFEE0_0000u32 | ((dest_lapic_id & 0xFF) << 12);
        cfg_write32(ecam_va, dev.bus, dev.dev, dev.func, cap + 4, msg_addr_lo);
        if dev.msi_is_64 {
            cfg_write32(ecam_va, dev.bus, dev.dev, dev.func, cap + 8, 0);
            cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, cap + 12, vector as u16);
            if dev.msi_maskable {
                cfg_write32(ecam_va, dev.bus, dev.dev, dev.func, cap + 16, 0);
            }
        } else {
            cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, cap + 8, vector as u16);
            if dev.msi_maskable {
                cfg_write32(ecam_va, dev.bus, dev.dev, dev.func, cap + 12, 0);
            }
        }

        // Select 1 MSI vector (`MME = 0`) and set `MSI Enable` (bit 0).
        let new_ctrl = (ctrl & !0x0070) | 0x0001;
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, cap + 2, new_ctrl);

        // Enable Memory Space (bit 1), Bus Master (bit 2), and disable legacy INTx (bit 10).
        let cmd = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x04);
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, 0x04, cmd | 0x0406);
    }
    true
}

/// Enable PCIe Memory Space (bit 1) and Bus Master (bit 2) for legacy INTx fallback.
///
/// # Safety
/// `ecam_va` must map the PCIe ECAM configuration space covering `(dev.bus, dev.dev, dev.func)`.
pub unsafe fn enable_pci_bus_master(ecam_va: u64, dev: &DiscoveredPciDev) {
    // SAFETY: Caller guarantees `ecam_va` covers `dev`'s PCI Command register (`0x04`).
    unsafe {
        let cmd = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x04);
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, 0x04, (cmd | 0x0006) & !0x0400);
    }
}

/// Disable PCIe ASPM (`LnkCtl` bits `[1:0]`) and clear PCI `RETRY_TIMEOUT` (`0x41`) for `dev`.
///
/// Required before resetting QCA6174 controllers so PCIe L1 power-saving transitions do not
/// stall BAR0 register accesses or Copy Engine DMA during firmware bootstrap.
///
/// # Safety
/// `ecam_va` must map the PCIe ECAM configuration space covering `(dev.bus, dev.dev, dev.func)`.
pub unsafe fn disable_pci_aspm(ecam_va: u64, dev: &DiscoveredPciDev) {
    // SAFETY: Caller guarantees `ecam_va` covers `dev`'s 256-byte legacy PCI config space.
    unsafe {
        // Clear vendor `RETRY_TIMEOUT` byte (`0x41`) inside dword `0x40` if non-zero.
        let r40 = cfg_read32(ecam_va, dev.bus, dev.dev, dev.func, 0x40);
        if (r40 & 0x0000_FF00) != 0 {
            cfg_write32(ecam_va, dev.bus, dev.dev, dev.func, 0x40, r40 & 0xFFFF_00FF);
        }
        // Walk PCI capability list to locate PCI Express Capability (`0x10`) and clear ASPM bits `[1:0]`.
        let status = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x06);
        if (status & (1 << 4)) != 0 {
            let mut ptr = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, 0x34) & !0x3;
            let mut hops = 0u8;
            while ptr != 0 && hops < 48 {
                hops += 1;
                let cap_id = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16);
                let next = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16 + 1) & !0x3;
                if cap_id == 0x10 {
                    let lnkctl = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16 + 0x10);
                    if (lnkctl & 0x0003) != 0 {
                        cfg_write16(
                            ecam_va,
                            dev.bus,
                            dev.dev,
                            dev.func,
                            ptr as u16 + 0x10,
                            lnkctl & !0x0003,
                        );
                    }
                    break;
                }
                ptr = next;
            }
        }
    }
}

/// Enable single-vector x86_64 PCI MSI-X (entry 0) for a generic [`DiscoveredPciDev`],
/// targeting Local APIC `dest_lapic_id` and IDT vector `vector`.
///
/// # Safety
/// `ecam_va` must map `(dev.bus, dev.dev, dev.func)` and `table_entry0_va` must map entry 0
/// of `dev`'s MSI-X table as Device MMIO.
pub unsafe fn enable_msix_entry0_pci(
    ecam_va: u64,
    dev: &DiscoveredPciDev,
    table_entry0_va: u64,
    dest_lapic_id: u32,
    vector: u8,
) {
    if dev.msix_cap_off == 0 {
        return;
    }
    // SAFETY: Caller guarantees `ecam_va` and `table_entry0_va` map valid Device MMIO for `dev`.
    unsafe {
        let ctrl = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, dev.msix_cap_off + 2);
        cfg_write16(
            ecam_va,
            dev.bus,
            dev.dev,
            dev.func,
            dev.msix_cap_off + 2,
            ctrl | 0xC000,
        );
        let msg_addr_lo = 0xFEE0_0000u32 | ((dest_lapic_id & 0xFF) << 12);
        let entry = table_entry0_va as *mut u32;
        write_volatile(entry.add(0), msg_addr_lo);
        write_volatile(entry.add(1), 0);
        write_volatile(entry.add(2), vector as u32);
        write_volatile(entry.add(3), 0);
        cfg_write16(
            ecam_va,
            dev.bus,
            dev.dev,
            dev.func,
            dev.msix_cap_off + 2,
            (ctrl | 0x8000) & !0x4000,
        );
        let cmd = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x04);
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, 0x04, cmd | 0x0406);
    }
}

/// Resolve legacy PCI INTx to the platform interrupt number (IOAPIC `GSI` on QEMU Q35
/// x86_64, or GICv3 `INTID` on QEMU `virt` aarch64).
pub fn resolve_pci_irq(dev_slot: u8, irq_pin: u8, irq_line: u8) -> u32 {
    let pin_idx = irq_pin.saturating_sub(1) as u32;
    #[cfg(target_arch = "x86_64")]
    {
        // QEMU Q35 IOAPIC routes PCIe bus-0 INTx A..D to pins 16..19 via (slot + pin - 1) % 4.
        let _ = irq_line;
        16 + (((dev_slot as u32) + pin_idx) & 3)
    }
    #[cfg(target_arch = "aarch64")]
    {
        // QEMU virt GICv3 routes PCIe INTx A..D to SPI 3..6 (`INTID` 35..38) via standard PCI swizzle.
        let _ = irq_line;
        35 + (((dev_slot as u32) + pin_idx) & 3)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (dev_slot, pin_idx);
        irq_line as u32
    }
}
