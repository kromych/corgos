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
    pub sec_bus: u8,
    pub sub_bus: u8,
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
    pub sec_bus: u8,
    pub sub_bus: u8,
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

/// Intel Thunderbolt 3 (Alpine Ridge / Titan Ridge) PCIe-to-TBT mailbox registers
/// in the upstream switch port's extended PCIe configuration space.
const TBT_REG_TBT2PCIE: u16 = 0x0548;
const TBT_REG_PCIE2TBT: u16 = 0x054C;
/// `PCIE2TBT` command `OS_UP` (`0x06 << 1`) with Valid bit (`0x01`).
const PCIE2TBT_OS_UP: u32 = 0x0000_000D;

/// Transition a PCI/PCIe device or bridge out of D1/D2/D3hot into D0 via its PCI Power
/// Management capability (`cap_id = 0x01`) and return `(woke, pmcsr_before, lnksta, sltsta, pcie_cap)`.
///
/// # Safety
/// `bus_va` must map the 1 MiB ECAM region for the device's PCI bus.
pub unsafe fn wake_device_d0(bus_va: u64, dev: u8, func: u8) -> (bool, u16, u16, u16, u16) {
    // SAFETY: Caller guarantees `bus_va` maps the device's ECAM bus.
    let status = unsafe { cfg_read16(bus_va, 0, dev, func, 0x06) };
    if (status & 0x0010) == 0 {
        return (false, 0, 0, 0, 0);
    }
    // SAFETY: Capability pointer is at offset `0x34` for both Type-0 and Type-1 headers.
    let mut cap = (unsafe { cfg_read8(bus_va, 0, dev, func, 0x34) } & !3) as u16;
    let mut woke = false;
    let mut pmcsr_before = 0u16;
    let mut lnksta = 0u16;
    let mut sltsta = 0u16;
    let mut pcie_cap = 0u16;
    let mut steps = 0usize;
    while (0x40..0xFC).contains(&cap) && steps < 48 {
        // SAFETY: Valid PCI capability pointer within standard 256-byte config space.
        let id = unsafe { cfg_read8(bus_va, 0, dev, func, cap) };
        // SAFETY: Next-capability pointer sits at `cap + 1`.
        let next = (unsafe { cfg_read8(bus_va, 0, dev, func, cap + 1) } & !3) as u16;
        if id == 0x01 {
            // SAFETY: PCI PMCSR sits at `cap + 4`.
            pmcsr_before = unsafe { cfg_read16(bus_va, 0, dev, func, cap + 4) };
            if (pmcsr_before & 0x0003) != 0 {
                // Clear PowerState[1:0] to D0 (0) and W1C PME_Status (bit 15).
                // SAFETY: Valid PMCSR write in ECAM space.
                unsafe { cfg_write16(bus_va, 0, dev, func, cap + 4, (pmcsr_before & !0x0003) | 0x8000) };
                woke = true;
            }
        } else if id == 0x10 {
            pcie_cap = cap;
            // SAFETY: PCIe Link Status (`cap + 0x12`) and Slot Status (`cap + 0x1A`).
            lnksta = unsafe { cfg_read16(bus_va, 0, dev, func, cap + 0x12) };
            sltsta = unsafe { cfg_read16(bus_va, 0, dev, func, cap + 0x1A) };
        }
        if next == cap {
            break;
        }
        cap = next;
        steps += 1;
    }
    (woke, pmcsr_before, lnksta, sltsta, pcie_cap)
}

/// Enable Bus Master, Memory Space, and I/O Space on a Type-1 PCI-to-PCI bridge.
///
/// # Safety
/// `bus_va` must map the 1 MiB ECAM region for the bridge's PCI bus.
pub unsafe fn enable_bridge_routing(bus_va: u64, dev: u8, func: u8) -> u16 {
    // SAFETY: PCI Command register sits at offset `0x04`.
    let cmd = unsafe { cfg_read16(bus_va, 0, dev, func, 0x04) };
    let want = cmd | 0x0007; // I/O | Memory | BusMaster
    if want != cmd {
        // SAFETY: Valid PCI Command register write.
        unsafe { cfg_write16(bus_va, 0, dev, func, 0x04, want) };
    }
    cmd
}

/// Detect an Intel Thunderbolt 3 upstream switch port waiting for the BIOS-assist
/// `OS_UP` handshake (masks `0x00` Vendor/Device ID to `0xFFFF_FFFF` while keeping
/// Command/Status, Type-1 HeaderType, and `0x0548` `TBT2PCIE` responsive) and issue
/// `PCIE2TBT_OS_UP` so the switch unmasks its PCIe topology.
///
/// Returns `Some((id0, ack_polls))` with the unmasked Vendor/Device ID dword and the number
/// of 50 ms polls taken for `TBT2PCIE` acknowledgement if the handshake succeeded.
///
/// # Safety
/// `bus_va` must map the 1 MiB PCIe ECAM Device MMIO window for the bridge's secondary bus.
pub unsafe fn tbt_pcie_os_up(bus_va: u64, sleep_ms: impl Fn(u64)) -> Option<(u32, u32)> {
    // SAFETY: `bus_va` maps at least 4 KiB of ECAM config space for device `00.0`.
    let id0 = unsafe { cfg_read32(bus_va, 0, 0, 0, 0x00) };
    // SAFETY: Offset `0x04` (Command/Status) lies within `bus_va`.
    let cmd_sts = unsafe { cfg_read32(bus_va, 0, 0, 0, 0x04) };
    // SAFETY: Offset `0x0C` (CacheLine/HeaderType) lies within `bus_va`.
    let hdr_dw = unsafe { cfg_read32(bus_va, 0, 0, 0, 0x0C) };
    // SAFETY: Offset `0x0548` (`TBT2PCIE`) lies within the 4 KiB ECAM space for `00.0`.
    let tb2p = unsafe { cfg_read32(bus_va, 0, 0, 0, TBT_REG_TBT2PCIE) };
    let hdr_type = ((hdr_dw >> 16) & 0x7F) as u8;
    if id0 != 0xFFFF_FFFF || cmd_sts == 0xFFFF_FFFF || hdr_type != 1 || tb2p == 0xFFFF_FFFF {
        return None;
    }
    // SAFETY: Offset `0x054C` (`PCIE2TBT`) lies within the 4 KiB ECAM space for `00.0`.
    unsafe { cfg_write32(bus_va, 0, 0, 0, TBT_REG_PCIE2TBT, PCIE2TBT_OS_UP) };
    let mut acked = false;
    let mut ack_polls = 0u32;
    for i in 0..140u32 {
        // SAFETY: Reading `TBT2PCIE` status register in `bus_va`.
        let st = unsafe { cfg_read32(bus_va, 0, 0, 0, TBT_REG_TBT2PCIE) };
        if st == 0xFFFF_FFFF {
            break;
        }
        if (st & 1) != 0 {
            acked = true;
            ack_polls = i;
            break;
        }
        sleep_ms(50);
    }
    // SAFETY: Clearing `PCIE2TBT` completes the mailbox handshake per Intel Thunderbolt ACPI `OSUP`.
    unsafe { cfg_write32(bus_va, 0, 0, 0, TBT_REG_PCIE2TBT, 0) };
    if !acked {
        return None;
    }
    // Allow the Thunderbolt switch firmware to finish unmasking downstream ports (`bus 04..`).
    sleep_ms(100);
    for _ in 0..40 {
        // SAFETY: Reading Vendor/Device ID at offset `0x00` in `bus_va`.
        let now = unsafe { cfg_read32(bus_va, 0, 0, 0, 0x00) };
        let vid = (now & 0xFFFF) as u16;
        if vid != 0xFFFF && vid != 0x0001 && vid != 0x0000 {
            return Some((now, ack_polls));
        }
        sleep_ms(25);
    }
    None
}

/// Read the non-prefetchable 32-bit MMIO window `[base, limit_inclusive]` programmed in a
/// Type-1 PCI-to-PCI bridge's Memory Base / Memory Limit register (`offset 0x20`).
///
/// # Safety
/// `bus_va` must map the 1 MiB ECAM region for the bridge's PCI bus.
pub unsafe fn read_bridge_mem_window(bus_va: u64, dev: u8, func: u8) -> Option<(u64, u64)> {
    // SAFETY: Offset `0x20` holds Memory Base (low 16) and Memory Limit (high 16).
    let reg = unsafe { cfg_read32(bus_va, 0, dev, func, 0x20) };
    let base = ((reg & 0xFFF0) as u64) << 16;
    let limit = (((reg >> 16) & 0xFFF0) as u64) << 16 | 0x000F_FFFF;
    if base != 0 && base <= limit {
        Some((base, limit))
    } else {
        None
    }
}

/// Program Primary, Secondary, and Subordinate bus numbers (`offset 0x18`) on a Type-1 bridge.
///
/// # Safety
/// `bus_va` must map the 1 MiB ECAM region for the bridge's PCI bus.
pub unsafe fn program_bridge_buses(bus_va: u64, dev: u8, func: u8, pri: u8, sec: u8, sub: u8) {
    let val = (pri as u32) | ((sec as u32) << 8) | ((sub as u32) << 16);
    // SAFETY: Offset `0x18` is the Type-1 bridge Primary/Secondary/Subordinate Bus register.
    unsafe { cfg_write32(bus_va, 0, dev, func, 0x18, val) };
}

/// Program a Type-1 bridge's 32-bit non-prefetchable MMIO window (`offset 0x20`), close unused
/// I/O and prefetchable apertures, and enable Memory Space + Bus Master routing.
///
/// # Safety
/// `bus_va` must map the 1 MiB ECAM region for the bridge's PCI bus.
pub unsafe fn program_bridge_mem_window(
    bus_va: u64,
    dev: u8,
    func: u8,
    win: Option<(u64, u64)>,
) {
    let mem_reg = match win {
        Some((base, limit)) if base <= limit => {
            let b = ((base >> 16) as u32) & 0xFFF0;
            let l = ((limit >> 16) as u32) & 0xFFF0;
            (l << 16) | b
        }
        _ => 0x0000_FFF0, // Closed window (`base > limit`)
    };
    // SAFETY: Standard Type-1 bridge aperture registers (`0x1C`, `0x20..0x2C`) within `bus_va`.
    unsafe {
        cfg_write16(bus_va, 0, dev, func, 0x1C, 0x00F0); // Close I/O window
        cfg_write32(bus_va, 0, dev, func, 0x20, mem_reg);
        cfg_write32(bus_va, 0, dev, func, 0x24, 0x0000_FFF0); // Close Prefetchable window
        cfg_write32(bus_va, 0, dev, func, 0x28, 0);
        cfg_write32(bus_va, 0, dev, func, 0x2C, 0);
        let cmd = cfg_read16(bus_va, 0, dev, func, 0x04);
        cfg_write16(bus_va, 0, dev, func, 0x04, (cmd | 0x0006) & !(1 << 10));
    }
}

/// Probe and assign any unprogrammed (`0`) MMIO BARs on a Type-0 endpoint from the parent
/// bridge's remaining 32-bit MMIO aperture `[mem_cursor..=mem_limit]`, then enable Memory Space
/// and Bus Master decoding.
///
/// # Safety
/// `bus_va` must map the 1 MiB ECAM region for the endpoint's PCI bus.
pub unsafe fn assign_endpoint_mmio_bars(
    bus_va: u64,
    dev: &mut DiscoveredPciDev,
    mem_cursor: &mut u64,
    mem_limit: u64,
) {
    // SAFETY: Offset `0x04` is the PCI Command register inside `bus_va`.
    let orig_cmd = unsafe { cfg_read16(bus_va, 0, dev.dev, dev.func, 0x04) };
    // Disable I/O and Memory Space decoding while probing BAR size masks per PCI spec.
    // SAFETY: Valid PCI Command register write.
    unsafe { cfg_write16(bus_va, 0, dev.dev, dev.func, 0x04, orig_cmd & !0x0003) };

    let mut bar_i = 0usize;
    while bar_i < 6 {
        let off = (0x10 + bar_i * 4) as u16;
        // SAFETY: Type-0 BAR registers reside at offsets `0x10..0x28` inside `bus_va`.
        let orig_lo = unsafe { cfg_read32(bus_va, 0, dev.dev, dev.func, off) };
        let is_io = (orig_lo & 1) != 0;
        let is_64 = !is_io && ((orig_lo >> 1) & 0x3) == 0x2 && bar_i + 1 < 6;
        let orig_hi = if is_64 {
            // SAFETY: High 32 bits of 64-bit BAR at `off + 4`.
            unsafe { cfg_read32(bus_va, 0, dev.dev, dev.func, off + 4) }
        } else {
            0
        };
        if !is_io && dev.bar_phys[bar_i] == 0 {
            // SAFETY: Standard PCI BAR size probe while decode is disabled.
            let (mask_lo, mask_hi) = unsafe {
                cfg_write32(bus_va, 0, dev.dev, dev.func, off, 0xFFFF_FFFF);
                if is_64 {
                    cfg_write32(bus_va, 0, dev.dev, dev.func, off + 4, 0xFFFF_FFFF);
                }
                let ml = cfg_read32(bus_va, 0, dev.dev, dev.func, off);
                let mh = if is_64 {
                    cfg_read32(bus_va, 0, dev.dev, dev.func, off + 4)
                } else {
                    0xFFFF_FFFF
                };
                (ml, mh)
            };
            let mask_addr = if is_64 {
                ((mask_hi as u64) << 32) | ((mask_lo & !0xF) as u64)
            } else {
                0xFFFF_FFFF_0000_0000u64 | ((mask_lo & !0xF) as u64)
            };
            let size = (!mask_addr).wrapping_add(1);
            if (16..=0x1000_0000).contains(&size) && size.is_power_of_two() {
                let align = size.max(4096);
                let addr = (*mem_cursor + align - 1) & !(align - 1);
                if addr.checked_add(size - 1).is_some_and(|end| end <= mem_limit) {
                    // SAFETY: Programming assigned MMIO base into BAR while decode is disabled.
                    unsafe {
                        cfg_write32(
                            bus_va,
                            0,
                            dev.dev,
                            dev.func,
                            off,
                            (addr as u32 & !0xF) | (orig_lo & 0xF),
                        );
                        if is_64 {
                            cfg_write32(bus_va, 0, dev.dev, dev.func, off + 4, (addr >> 32) as u32);
                        }
                    }
                    dev.bar_phys[bar_i] = addr;
                    *mem_cursor = addr + size;
                } else {
                    // SAFETY: Restore original BAR value when aperture is exhausted.
                    unsafe {
                        cfg_write32(bus_va, 0, dev.dev, dev.func, off, orig_lo);
                        if is_64 {
                            cfg_write32(bus_va, 0, dev.dev, dev.func, off + 4, orig_hi);
                        }
                    }
                }
            } else {
                // SAFETY: Restore original BAR value for unimplemented BARs.
                unsafe {
                    cfg_write32(bus_va, 0, dev.dev, dev.func, off, orig_lo);
                    if is_64 {
                        cfg_write32(bus_va, 0, dev.dev, dev.func, off + 4, orig_hi);
                    }
                }
            }
        }
        bar_i += if is_64 { 2 } else { 1 };
    }

    // SAFETY: Re-enable Memory Space + Bus Master on the configured endpoint.
    unsafe { cfg_write16(bus_va, 0, dev.dev, dev.func, 0x04, (orig_cmd | 0x0006) & !(1 << 10)) };
}

/// Probe whether Type-1 bridge `(dev, func)` on `bus_va` is a PCIe Hot-Plug Capable Root Port.
/// Returns `Some((pcie_cap_offset, sltcap))` when the PCIe capability (`0x10`) advertises
/// Device/Port Type = Root Port (`4`), `Slot Implemented` (bit 8), and `SltCap.HPC` (bit 6).
///
/// # Safety
/// `bus_va` must map the 1 MiB PCIe ECAM window for the bridge's PCI bus.
pub unsafe fn probe_pcie_hotplug_root_port(bus_va: u64, dev: u8, func: u8) -> Option<(u16, u32)> {
    // SAFETY: PCI Status (`0x06`) and Capability Pointer (`0x34`) lie inside `bus_va`.
    let status = unsafe { cfg_read16(bus_va, 0, dev, func, 0x06) };
    if (status & (1 << 4)) == 0 {
        return None;
    }
    // SAFETY: Valid PCI Capability Pointer offset.
    let mut cap = (unsafe { cfg_read8(bus_va, 0, dev, func, 0x34) } & !0x3) as u16;
    let mut steps = 0u8;
    while cap >= 0x40 && steps < 48 {
        // SAFETY: Valid capability header within 256-byte PCI config space.
        let cap_id = unsafe { cfg_read8(bus_va, 0, dev, func, cap) };
        let next = (unsafe { cfg_read8(bus_va, 0, dev, func, cap + 1) } & !0x3) as u16;
        if cap_id == 0x10 {
            // SAFETY: PCIe Capabilities (`+0x02`) and Slot Capabilities (`+0x14`) lie in config space.
            let pcie_caps = unsafe { cfg_read16(bus_va, 0, dev, func, cap + 2) };
            let port_type = (pcie_caps >> 4) & 0xF;
            let slot_impl = (pcie_caps & (1 << 8)) != 0;
            if port_type == 4 && slot_impl {
                let sltcap = unsafe { cfg_read32(bus_va, 0, dev, func, cap + 0x14) };
                if (sltcap & (1 << 6)) != 0 {
                    return Some((cap, sltcap));
                }
            }
            return None;
        }
        if next == cap {
            break;
        }
        cap = next;
        steps += 1;
    }
    None
}

/// Enable PCIe Native Hot-Plug interrupts routed via x86-64 MSI on Root Port `(dev, func)`.
/// On Intel PCH Root Ports (`0x8086`), clears `MPC.HPCE` (bit 30, Hot-Plug SCI Enable) and
/// `MPC.HPME` (bit 1, Hot-Plug SMI Enable) so hotplug transitions assert PCIe MSI rather than
/// ACPI SCI/SMI, then enables `SltCtl` (`PDCE | HPIE | DLLSCE`).
///
/// # Safety
/// `bus_va` must map the 1 MiB PCIe ECAM window for the Root Port's PCI bus, and `pcie_cap`
/// must be the validated offset of its PCIe Capability structure (`0x10`).
pub unsafe fn enable_pcie_native_hotplug_msi(
    bus_va: u64,
    dev: u8,
    func: u8,
    pcie_cap: u16,
    vendor_id: u16,
    dest_lapic_id: u32,
    msi_vector: u8,
) -> bool {
    // Walk capability list to locate and program standard PCI MSI (`0x05`).
    // SAFETY: Capability Pointer (`0x34`) lies within `bus_va`.
    let mut cap = (unsafe { cfg_read8(bus_va, 0, dev, func, 0x34) } & !0x3) as u16;
    let mut msi_off = 0u16;
    let mut steps = 0u8;
    while cap >= 0x40 && steps < 48 {
        // SAFETY: Valid capability header within 256-byte PCI config space.
        let cap_id = unsafe { cfg_read8(bus_va, 0, dev, func, cap) };
        let next = (unsafe { cfg_read8(bus_va, 0, dev, func, cap + 1) } & !0x3) as u16;
        if cap_id == 0x05 {
            msi_off = cap;
            break;
        }
        if next == cap {
            break;
        }
        cap = next;
        steps += 1;
    }
    if msi_off == 0 {
        return false;
    }
    // SAFETY: Valid MSI capability registers at `msi_off` inside `bus_va`.
    unsafe {
        let ctrl = cfg_read16(bus_va, 0, dev, func, msi_off + 2);
        let is_64 = (ctrl & (1 << 7)) != 0;
        let maskable = (ctrl & (1 << 8)) != 0;
        cfg_write16(bus_va, 0, dev, func, msi_off + 2, ctrl & !0x0001);
        let msg_addr_lo = 0xFEE0_0000u32 | ((dest_lapic_id & 0xFF) << 12);
        cfg_write32(bus_va, 0, dev, func, msi_off + 4, msg_addr_lo);
        if is_64 {
            cfg_write32(bus_va, 0, dev, func, msi_off + 8, 0);
            cfg_write16(bus_va, 0, dev, func, msi_off + 12, msi_vector as u16);
            if maskable {
                cfg_write32(bus_va, 0, dev, func, msi_off + 16, 0);
            }
        } else {
            cfg_write16(bus_va, 0, dev, func, msi_off + 8, msi_vector as u16);
            if maskable {
                cfg_write32(bus_va, 0, dev, func, msi_off + 12, 0);
            }
        }
        cfg_write16(bus_va, 0, dev, func, msi_off + 2, (ctrl & !0x0070) | 0x0001);
        // Disable legacy INTx while preserving Memory/IO/BusMaster routing on the Root Port.
        let cmd = cfg_read16(bus_va, 0, dev, func, 0x04);
        cfg_write16(bus_va, 0, dev, func, 0x04, cmd | 0x0407);
    }

    if vendor_id == PCI_VENDOR_INTEL {
        // Intel PCH Root Port MPC (`0xD8`): clear HPCE (bit 30, SCI) and HPME (bit 1, SMI)
        // so hotplug transitions assert native PCIe MSI instead of firmware SCI/SMI.
        // SAFETY: Offset `0xD8`/`0xDC` are standard Intel PCH Root Port MPC/SMSCS registers.
        unsafe {
            let mpc = cfg_read32(bus_va, 0, dev, func, 0xD8);
            cfg_write32(bus_va, 0, dev, func, 0xD8, mpc & !((1 << 30) | (1 << 1)));
            cfg_write32(bus_va, 0, dev, func, 0xDC, 1 << 30); // RW1C SMSCS.HPCS
        }
    }

    // Clear latched SltSta RW1C change bits (`ABP|PFD|MRLSC|PDC|CC|DLLSC`) and enable
    // `PDCE (1<<3) | HPIE (1<<5) | DLLSCE (1<<12)` in SltCtl.
    // SAFETY: `pcie_cap + 0x18` (`SltCtl`) and `pcie_cap + 0x1A` (`SltSta`) lie in `bus_va`.
    unsafe {
        cfg_write16(bus_va, 0, dev, func, pcie_cap + 0x1A, 0x011F);
        let sctl = cfg_read16(bus_va, 0, dev, func, pcie_cap + 0x18);
        cfg_write16(
            bus_va,
            0,
            dev,
            func,
            pcie_cap + 0x18,
            sctl | (1 << 3) | (1 << 5) | (1 << 12),
        );
    }
    true
}

/// Read and acknowledge PCIe Native Hot-Plug status from a Root Port's single 4 KiB ECAM page.
/// Returns `(dllla, pds, lnksta, sltsta)` where `dllla` is `LnkSta.DLLLA` (bit 13) and `pds` is
/// `SltSta.PDS` (bit 6).
///
/// # Safety
/// `rp_cfg_va` must map the 4 KiB PCIe ECAM page of the Root Port (`dev=0, func=0` relative to
/// `rp_cfg_va`), and `pcie_cap` must be its validated PCIe Capability offset.
pub unsafe fn ack_pcie_hotplug_status(
    rp_cfg_va: u64,
    pcie_cap: u16,
    vendor_id: u16,
) -> (bool, bool, u16, u16) {
    // SAFETY: `rp_cfg_va` maps the Root Port's 4 KiB PCIe ECAM page.
    unsafe {
        let lnksta = cfg_read16(rp_cfg_va, 0, 0, 0, pcie_cap + 0x12);
        let sltsta = cfg_read16(rp_cfg_va, 0, 0, 0, pcie_cap + 0x1A);
        cfg_write16(rp_cfg_va, 0, 0, 0, pcie_cap + 0x1A, 0x011F);
        if vendor_id == PCI_VENDOR_INTEL {
            cfg_write32(rp_cfg_va, 0, 0, 0, 0xDC, 1 << 30);
        }
        ((lnksta & (1 << 13)) != 0, (sltsta & (1 << 6)) != 0, lnksta, sltsta)
    }
}

/// Bring up a Thunderbolt 3 / Alpine Ridge PCIe switch and its downstream xHCI controller
/// beneath a Hot-Plug Root Port after wake from RTD3 D3cold.
///
/// Assigns `target_bar0` (`[target_bar0, target_bar0 + 1 MiB)`) to the xHCI endpoint so it
/// matches the pre-minted MMIO capability, programs x86-64 MSI to `(dest_lapic_id, msi_vector)`,
/// and closes unused sibling downstream bridge windows.
///
/// # Safety
/// `rp_cfg_va` must map the 4 KiB ECAM page of the Root Port, and `sub_ecam_va` must map
/// `ecam_bus_count` contiguous 1 MiB ECAM bus windows starting at `sec_bus` (`ecam_bus_count >= 4`).
#[allow(clippy::too_many_arguments)]
pub unsafe fn bringup_tbt_xhci_under_root_port(
    rp_cfg_va: u64,
    rp_pcie_cap: u16,
    sub_ecam_va: u64,
    sec_bus: u8,
    ecam_bus_count: u8,
    target_bar0: u64,
    dest_lapic_id: u32,
    msi_vector: u8,
    sleep_ms: impl Fn(u64),
) -> Option<DiscoveredPciDev> {
    if rp_cfg_va == 0 || sub_ecam_va == 0 || ecam_bus_count < 4 || target_bar0 == 0 {
        return None;
    }
    let bus_va = |b: u8| -> u64 { sub_ecam_va + ((b - sec_bus) as u64) * 0x0010_0000 };
    let max_bus = sec_bus.saturating_add(ecam_bus_count - 1);

    // 1. Ensure Root Port is in D0 with bridge routing active and DLLLA asserted.
    // SAFETY: `rp_cfg_va` maps the Root Port's 4 KiB ECAM config page.
    unsafe {
        let (woke, _, _, _, _) = wake_device_d0(rp_cfg_va, 0, 0);
        let _ = enable_bridge_routing(rp_cfg_va, 0, 0);
        if woke {
            sleep_ms(20);
        }
    }
    let mut link_up = false;
    for _ in 0..20 {
        // SAFETY: `rp_pcie_cap + 0x12` is LnkSta inside `rp_cfg_va`.
        let lnk = unsafe { cfg_read16(rp_cfg_va, 0, 0, 0, rp_pcie_cap + 0x12) };
        if (lnk & (1 << 13)) != 0 {
            link_up = true;
            break;
        }
        sleep_ms(25);
    }
    if !link_up {
        return None;
    }

    // 2. Wake/unmask the upstream Thunderbolt switch (`03:00.0`) and scan downstream ports
    // (`04:xx.0`) for the xHCI endpoint (`07:00.0`). Alpine Ridge firmware takes up to ~5-6 s
    // on RTD3 D3cold cold wake and may transiently reset `03:00.0`'s Secondary Bus register
    // while unmasking its downstream switch ports, so re-verify `03:00.0` routing on every pass.
    let b_up = bus_va(sec_bus);
    let bus_mid = sec_bus.saturating_add(1);
    let b_mid = bus_va(bus_mid);
    let win = Some((target_bar0, target_bar0 + 0x000F_FFFF));
    let mut link_down_streak = 0u32;

    for _pass in 0..80u32 {
        // Alpine Ridge briefly bounces `LnkSta.DLLLA` (1 -> 0 -> 1) while resetting its switch
        // during cold power-on; only abort if the link stays down for 1.5 s consecutively.
        // SAFETY: `rp_pcie_cap + 0x12` is LnkSta inside `rp_cfg_va`.
        if (unsafe { cfg_read16(rp_cfg_va, 0, 0, 0, rp_pcie_cap + 0x12) } & (1 << 13)) == 0 {
            link_down_streak += 1;
            if link_down_streak >= 15 {
                return None;
            }
            sleep_ms(100);
            continue;
        }
        link_down_streak = 0;

        // SAFETY: `b_up` maps the 1 MiB ECAM window for `sec_bus`.
        let id0 = unsafe { cfg_read32(b_up, 0, 0, 0, 0x00) };
        let vid = (id0 & 0xFFFF) as u16;
        if id0 == 0xFFFF_FFFF {
            // SAFETY: `b_up` maps `sec_bus` ECAM.
            if unsafe { tbt_pcie_os_up(b_up, &sleep_ms) }.is_none() {
                sleep_ms(100);
                continue;
            }
        } else if vid == 0xFFFF || vid == 0x0000 {
            sleep_ms(100);
            continue;
        }

        // Ensure `03:00.0` is in D0 and routes `bus_mid..=max_bus` and `[target_bar0, +1 MiB)`.
        // SAFETY: `b_up` maps `sec_bus` ECAM where upstream switch `00.0` resides.
        let reconfigured_up = unsafe {
            let cur_sec = cfg_read8(b_up, 0, 0, 0, 0x19);
            let cur_sub = cfg_read8(b_up, 0, 0, 0, 0x1A);
            let cur_cmd = cfg_read16(b_up, 0, 0, 0, 0x04);
            let cur_win = read_bridge_mem_window(b_up, 0, 0);
            let need = cur_sec != bus_mid
                || cur_sub < max_bus
                || (cur_cmd & 0x0006) != 0x0006
                || cur_win != win;
            if need {
                let _ = wake_device_d0(b_up, 0, 0);
                program_bridge_buses(b_up, 0, 0, sec_bus, bus_mid, max_bus);
                program_bridge_mem_window(b_up, 0, 0, win);
            }
            need
        };
        if reconfigured_up {
            sleep_ms(20);
        }

        let mut mid_devs = [None; 32];
        let mut mid_cnt = 0usize;
        let mut dummy_b = [0u8; 32];
        let mut dummy_bc = 0usize;
        // SAFETY: `b_mid` maps the 1 MiB ECAM window for `bus_mid`.
        unsafe {
            scan_single_ecam_bus(
                b_mid,
                bus_mid,
                &mut mid_devs,
                &mut mid_cnt,
                &mut dummy_b,
                &mut dummy_bc,
            );
        }

        let mut next_bus = sec_bus.saturating_add(2);
        for br in mid_devs.iter().take(mid_cnt).flatten() {
            if !br.is_bridge || next_bus > max_bus {
                continue;
            }
            let cur_bus = next_bus;
            next_bus = next_bus.saturating_add(1);
            // SAFETY: `b_mid` maps `bus_mid` ECAM where downstream bridge `(br.dev, br.func)` resides.
            let need_br_settle = unsafe {
                let prev_sec = cfg_read8(b_mid, 0, br.dev, br.func, 0x19);
                let _ = wake_device_d0(b_mid, br.dev, br.func);
                program_bridge_buses(b_mid, br.dev, br.func, bus_mid, cur_bus, cur_bus);
                program_bridge_mem_window(b_mid, br.dev, br.func, win);
                prev_sec != cur_bus
            };
            if need_br_settle {
                sleep_ms(15);
            }

            let b_cur = bus_va(cur_bus);
            let mut ep_devs = [None; 16];
            let mut ep_cnt = 0usize;
            let mut ep_b = [0u8; 8];
            let mut ep_bc = 0usize;
            // SAFETY: `b_cur` maps the 1 MiB ECAM window for `cur_bus`.
            unsafe {
                scan_single_ecam_bus(
                    b_cur,
                    cur_bus,
                    &mut ep_devs,
                    &mut ep_cnt,
                    &mut ep_b,
                    &mut ep_bc,
                );
            }
            let found_xhci = ep_devs.iter().take(ep_cnt).flatten().find(|d| {
                !d.is_bridge
                    && d.class_code == PCI_CLASS_SERIAL_BUS
                    && d.subclass == PCI_SUBCLASS_USB
                    && d.prog_if == PCI_PROGIF_XHCI
            });
            if let Some(mut xd) = found_xhci.copied() {
                // SAFETY: `b_cur` maps `cur_bus` ECAM where the xHCI endpoint resides.
                unsafe {
                    let (woke, _, _, _, _) = wake_device_d0(b_cur, xd.dev, xd.func);
                    if woke {
                        sleep_ms(15);
                    }
                    // Force assignment of BAR0 to `target_bar0` matching the pre-minted MMIO capability.
                    xd.bar_phys[0] = 0;
                    let mut cursor = target_bar0;
                    assign_endpoint_mmio_bars(b_cur, &mut xd, &mut cursor, target_bar0 + 0x000F_FFFF);
                    let mut rel = xd;
                    rel.bus = 0;
                    let _ = enable_msi_x64(b_cur, &rel, dest_lapic_id, msi_vector);
                }
                if xd.bar_phys[0] == target_bar0 {
                    return Some(xd);
                }
            }
            // Close non-xHCI bridge window so only the xHCI bridge claims `[target_bar0, +1 MiB)`.
            // SAFETY: `b_mid` maps `bus_mid` ECAM.
            unsafe {
                program_bridge_mem_window(b_mid, br.dev, br.func, None);
            }
        }
        sleep_ms(100);
    }
    None
}

/// Scan a single 1 MiB mapped ECAM bus window (`bus_va` = `ecam_phys + (bus << 20)`).
/// Appends discovered Type-0 endpoints and Type-1 PCI-to-PCI bridges into `out_devs`
/// and records downstream bridge `secondary_bus` numbers into `out_bridges`.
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
                let (device_id, prog_if, subclass, class_code, sec_bus, sub_bus, irq_line, irq_pin) = unsafe {
                    (
                        cfg_read16(bus_va, 0, dev, func, 0x02),
                        cfg_read8(bus_va, 0, dev, func, 0x09),
                        cfg_read8(bus_va, 0, dev, func, 0x0A),
                        cfg_read8(bus_va, 0, dev, func, 0x0B),
                        cfg_read8(bus_va, 0, dev, func, 0x19),
                        cfg_read8(bus_va, 0, dev, func, 0x1A),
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
                        sec_bus,
                        sub_bus,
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
        // Ensure MSI-X is disabled before enabling single-vector MSI so hardware cannot stay
        // routed to stale firmware/OS MSI-X vectors on warm reboot.
        if dev.msix_cap_off != 0 {
            let xctrl = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, dev.msix_cap_off + 2);
            cfg_write16(
                ecam_va,
                dev.bus,
                dev.dev,
                dev.func,
                dev.msix_cap_off + 2,
                xctrl & !0x8000,
            );
        }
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

        // Clear PCIe NoSnoop so Write-Back DMA buffers remain cache-coherent.
        let _ = disable_pci_nosnoop(ecam_va, dev);
        // Enable Memory Space (bit 1), Bus Master (bit 2), and disable legacy INTx (bit 10).
        let cmd = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x04);
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, 0x04, cmd | 0x0406);
    }
    true
}

/// Clear `PCI_EXP_DEVCTL_NOSNOOP_EN` (bit 11 of PCIe `DevCtl` at Cap `0x10` + `0x08`)
/// so hardware PCIe DMA writes always snoop CPU caches when DMA pages are mapped Write-Back.
/// Returns `(before, after)` of `DevCtl` when the PCIe capability is present.
///
/// # Safety
/// `ecam_va` must map the PCIe ECAM configuration space covering `(dev.bus, dev.dev, dev.func)`.
pub unsafe fn disable_pci_nosnoop(ecam_va: u64, dev: &DiscoveredPciDev) -> Option<(u16, u16)> {
    // SAFETY: Caller guarantees `ecam_va` covers `dev`'s 256-byte legacy PCI config space.
    unsafe {
        let status = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x06);
        if (status & (1 << 4)) == 0 {
            return None;
        }
        let mut ptr = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, 0x34) & !0x3;
        let mut hops = 0u8;
        while ptr != 0 && hops < 48 {
            hops += 1;
            let cap_id = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16);
            let next = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16 + 1) & !0x3;
            if cap_id == 0x10 {
                let devctl_off = ptr as u16 + 0x08;
                let before = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, devctl_off);
                // Clear NoSnoop (bit 11) and raise MaxReadReq (bits 14:12) to 4096 bytes (5)
                // for Realtek NICs matching Linux `r8169` (`pcie_set_readrq(pdev, 4096)`).
                let mut after = before & !(1 << 11);
                if dev.vendor_id == PCI_VENDOR_REALTEK {
                    after = (after & !0x7000) | 0x5000;
                }
                if after != before {
                    cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, devctl_off, after);
                }
                let readback = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, devctl_off);
                return Some((before, readback));
            }
            ptr = next;
        }
        None
    }
}

/// Enable PCIe Memory Space (bit 1) and Bus Master (bit 2) for legacy INTx fallback,
/// and clear PCIe `NoSnoop` so Write-Back DMA buffers remain cache-coherent.
///
/// # Safety
/// `ecam_va` must map the PCIe ECAM configuration space covering `(dev.bus, dev.dev, dev.func)`.
pub unsafe fn enable_pci_bus_master(ecam_va: u64, dev: &DiscoveredPciDev) {
    // SAFETY: Caller guarantees `ecam_va` covers `dev`'s PCI config space.
    unsafe {
        let _ = disable_pci_nosnoop(ecam_va, dev);
        let cmd = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x04);
        cfg_write16(ecam_va, dev.bus, dev.dev, dev.func, 0x04, (cmd | 0x0006) & !0x0400);
    }
}

/// Disable PCIe ASPM (`LnkCtl` bits `[1:0]`), clear PCIe `NoSnoop` (`DevCtl` bit 11),
/// and clear QCA6174 `RETRY_TIMEOUT` (`0x41`) when applicable.
///
/// # Safety
/// `ecam_va` must map the PCIe ECAM configuration space covering `(dev.bus, dev.dev, dev.func)`.
pub unsafe fn disable_pci_aspm(ecam_va: u64, dev: &DiscoveredPciDev) {
    // SAFETY: Caller guarantees `ecam_va` covers `dev`'s 256-byte legacy PCI config space.
    unsafe {
        if dev.vendor_id == PCI_VENDOR_QCA {
            // Clear vendor `RETRY_TIMEOUT` byte (`0x41`) inside dword `0x40` if non-zero.
            let r40 = cfg_read32(ecam_va, dev.bus, dev.dev, dev.func, 0x40);
            if (r40 & 0x0000_FF00) != 0 {
                cfg_write32(ecam_va, dev.bus, dev.dev, dev.func, 0x40, r40 & 0xFFFF_00FF);
            }
        }
        // Walk PCI capability list to locate PCI Express Capability (`0x10`) and clear NoSnoop + ASPM.
        let status = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, 0x06);
        if (status & (1 << 4)) != 0 {
            let mut ptr = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, 0x34) & !0x3;
            let mut hops = 0u8;
            while ptr != 0 && hops < 48 {
                hops += 1;
                let cap_id = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16);
                let next = cfg_read8(ecam_va, dev.bus, dev.dev, dev.func, ptr as u16 + 1) & !0x3;
                if cap_id == 0x10 {
                    let devctl_off = ptr as u16 + 0x08;
                    let devctl = cfg_read16(ecam_va, dev.bus, dev.dev, dev.func, devctl_off);
                    if (devctl & (1 << 11)) != 0 {
                        cfg_write16(
                            ecam_va,
                            dev.bus,
                            dev.dev,
                            dev.func,
                            devctl_off,
                            devctl & !(1 << 11),
                        );
                    }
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
        // Clear PCIe NoSnoop so Write-Back DMA buffers remain cache-coherent.
        let _ = disable_pci_nosnoop(ecam_va, dev);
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
