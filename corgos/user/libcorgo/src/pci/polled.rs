//! PCIe setup for polled and MSI transports. The driver receives only its function's
//! configuration page and must reset the device before enabling DMA.

use super::{cfg_read16, cfg_read32, cfg_write16, DiscoveredPciDev};

const MEMORY: u16 = 1 << 1;
const MASTER: u16 = 1 << 2;
const INTX_DISABLE: u16 = 1 << 10;
const NO_SNOOP: u16 = 1 << 11;
const TX_PENDING: u16 = 1 << 5;

struct Caps {
    pm: u16,
    msi: u16,
    msix: u16,
    pcie: u16,
}

impl Caps {
    /// The register offsets and bits that must be clear before enabling DMA.
    fn controls(&self) -> [(u16, u16); 3] {
        [
            (self.msi + 2, u16::from(self.msi != 0)),
            (self.msix + 2, u16::from(self.msix != 0) << 15),
            (self.pcie + 8, NO_SNOOP),
        ]
    }
}

/// Walk only aligned, non-overlapping control registers within conventional
/// configuration space. The bitmap limits the walk to 48 headers.
fn capabilities(read: impl Fn(u16) -> u16) -> Option<Caps> {
    if read(0x06) & (1 << 4) == 0 || read(0x0e) & 0x7f != 0 {
        return None;
    }
    let mut caps = Caps {
        pm: 0,
        msi: 0,
        msix: 0,
        pcie: 0,
    };
    let mut occupied = 0u64;
    let mut ptr = read(0x34) & 0xff;
    while ptr != 0 {
        if ptr < 0x40 || ptr & 3 != 0 {
            return None;
        }
        let header = read(ptr);
        let (slot, words) = match header & 0xff {
            0x01 => (Some(&mut caps.pm), 2),
            0x05 => {
                let ctrl = read(ptr + 2);
                let addr64 = u16::from(ctrl & (1 << 7) != 0);
                let masks = 2 * u16::from(ctrl & (1 << 8) != 0);
                (Some(&mut caps.msi), 3 + addr64 + masks)
            }
            0x10 => (Some(&mut caps.pcie), 3),
            0x11 => (Some(&mut caps.msix), 3),
            0xff => return None,
            _ => (None, 1),
        };
        if let Some(slot) = slot {
            if *slot != 0 {
                return None;
            }
            *slot = ptr;
        }
        if ptr + 4 * words > 256 {
            return None;
        }
        let mask = ((1u64 << words) - 1) << (ptr / 4);
        if occupied & mask != 0 {
            return None;
        }
        occupied |= mask;
        ptr = header >> 8;
    }
    (caps.pm != 0 && caps.pcie != 0 && read(caps.pm + 4) & 3 == 0).then_some(caps)
}

/// Disable mastering and interrupts, then enable only BAR access. Refuse a
/// changed endpoint, an invalid capability list, non-D0 or pending transactions.
///
/// # Safety
/// `page` maps the 4 KiB ECAM page of the exclusively owned PCIe endpoint `d`.
pub unsafe fn prepare_polled_pcie(page: u64, d: &DiscoveredPciDev) -> Result<(), &'static str> {
    // SAFETY: Each access is naturally aligned and inside the selected function.
    unsafe {
        let read = |off| cfg_read16(page, 0, 0, 0, off);
        let write = |off, value| cfg_write16(page, 0, 0, 0, off, value);
        if page == 0 || read(0) != d.vendor_id || read(2) != d.device_id {
            return Err("PCI identity changed");
        }
        let command = read(4);
        if command == u16::MAX {
            return Err("PCI command unreadable");
        }
        let bar = cfg_read32(page, 0, 0, 0, 0x10);
        let hi = match bar & 7 {
            0 => 0,
            4 => (cfg_read32(page, 0, 0, 0, 0x14) as u64) << 32,
            _ => return Err("invalid MMIO BAR0"),
        };
        if d.bar_phys[0] == 0 || hi | u64::from(bar & !0xf) != d.bar_phys[0] {
            return Err("BAR0 changed");
        }
        let caps = capabilities(read).ok_or("invalid PCI capabilities or device not in D0")?;
        if caps.msi != d.msi_cap_off || caps.msix != d.msix_cap_off {
            return Err("interrupt capabilities changed");
        }
        let cmd = (command | INTX_DISABLE) & !MASTER;
        write(4, cmd);
        if read(4) != cmd || read(caps.pcie + 10) & TX_PENDING != 0 {
            return Err("PCIe DMA not quiescent");
        }
        for (off, mask) in caps.controls() {
            if mask != 0 && read(off) & mask != 0 {
                write(off, read(off) & !mask);
                if read(off) & mask != 0 {
                    return Err("cannot mask interrupts or clear NoSnoop");
                }
            }
        }
        write(4, cmd | MEMORY);
        if read(4) != cmd | MEMORY {
            return Err("cannot enable MMIO without DMA");
        }
        Ok(())
    }
}

/// Configure a single physical-destination MSI, leaving DMA off until the driver
/// has replaced all firmware descriptors. The kernel maps IRQs at vector 0x20.
///
/// # Safety
/// As for prepare_polled_pcie. The IRQ and LAPIC must be assigned to this driver.
pub unsafe fn prepare_msi_pcie(
    page: u64,
    d: &DiscoveredPciDev,
    lapic: u32,
    irq: u8,
) -> Result<(), &'static str> {
    let vector = irq.checked_add(0x20).ok_or("invalid MSI vector")?;
    if irq == 0 || vector == 0xff || lapic >= 255 || d.msi_cap_off == 0 {
        return Err("invalid MSI destination");
    }
    // SAFETY: The function is exclusively mapped. Preparation checks the offsets
    // and lengths before any MSI access. Read layout bits from the same mapping.
    unsafe {
        prepare_polled_pcie(page, d)?;
        let mut local = *d;
        local.bus = 0;
        local.dev = 0;
        local.func = 0;
        let ctrl = cfg_read16(page, 0, 0, 0, d.msi_cap_off + 2);
        local.msi_is_64 = ctrl & 0x80 != 0;
        local.msi_maskable = ctrl & 0x100 != 0;
        if !super::route_msi_x64(page, &local, lapic, vector, false)
            || cfg_read32(page, 0, 0, 0, d.msi_cap_off + 4) != 0xfee0_0000 | lapic << 12
            || !set_msi_dma(page, d.vendor_id, d.device_id, irq, false)
        {
            prepare_polled_pcie(page, d)?;
            return Err("MSI route readback failed");
        }
    }
    Ok(())
}

fn msi_matches(read: impl Fn(u16) -> u16, cap: u16, irq: u8) -> bool {
    if cap == 0 || !(1..223).contains(&irq) {
        return false;
    }
    let ctrl = read(cap + 2);
    let wide = ctrl & 0x80 != 0;
    let data = cap + if wide { 12 } else { 8 };
    let addr = u32::from(read(cap + 4)) | u32::from(read(cap + 6)) << 16;
    ctrl & 0x71 == 1
        && addr & 0xfff0_0fff == 0xfee0_0000
        && addr != 0xfeef_f000
        && (!wide || (read(cap + 8) | read(cap + 10)) == 0)
        && read(data) == 0x20 + u16::from(irq)
        && (ctrl & 0x100 == 0 || read(data + 4) & 1 == 0)
}

/// Set PCI bus mastering. On shutdown clear the master bit first, then verify
/// the command, power, interrupt and transaction state. Keep buffers pinned if
/// verification fails. The caller must separately verify device-specific stop.
///
/// # Safety
/// `page` is the function page passed to `prepare_polled_pcie`. Before enabling,
/// reset the endpoint and replace any firmware descriptors with owned DMA memory.
pub unsafe fn set_polled_dma(page: u64, vendor_id: u16, device_id: u16, enabled: bool) -> bool {
    // SAFETY: inherited polled function page and DMA contract.
    unsafe { set_dma(page, vendor_id, device_id, None, enabled) }
}

/// Verify the single live MSI route and set bus mastering.
///
/// # Safety
/// As for set_polled_dma, with a function configured by prepare_msi_pcie.
pub unsafe fn set_msi_dma(page: u64, vendor: u16, device: u16, irq: u8, enabled: bool) -> bool {
    // SAFETY: inherited MSI function page and DMA contract.
    unsafe { set_dma(page, vendor, device, Some(irq), enabled) }
}

unsafe fn set_dma(
    page: u64,
    vendor_id: u16,
    device_id: u16,
    irq: Option<u8>,
    enabled: bool,
) -> bool {
    // SAFETY: All register accesses are within the supplied function page.
    unsafe {
        let read = |off| cfg_read16(page, 0, 0, 0, off);
        if page == 0 || read(0) != vendor_id || read(2) != device_id {
            return false;
        }
        let cmd = read(4);
        if cmd == u16::MAX {
            return false;
        }
        if !enabled || cmd & MASTER != 0 {
            cfg_write16(page, 0, 0, 0, 4, cmd & !MASTER);
            if read(4) != cmd & !MASTER || enabled {
                return false;
            }
        }
        let Some(caps) = capabilities(read) else {
            return false;
        };
        if cmd & (INTX_DISABLE | MEMORY) != INTX_DISABLE | MEMORY
            || read(caps.pcie + 10) & TX_PENDING != 0
            || read(caps.pcie + 8) & NO_SNOOP != 0
            || (caps.msix != 0 && read(caps.msix + 2) & 0x8000 != 0)
            || match irq {
                Some(n) => !msi_matches(read, caps.msi, n),
                None => caps.msi != 0 && read(caps.msi + 2) & 1 != 0,
            }
        {
            return false;
        }
        if enabled {
            cfg_write16(page, 0, 0, 0, 4, cmd | MASTER);
            if read(4) != cmd | MASTER {
                cfg_write16(page, 0, 0, 0, 4, cmd);
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::{prepare_polled_pcie, set_polled_dma, DiscoveredPciDev};
    use super::super::{prepare_msi_pcie, set_msi_dma};

    fn fixture() -> ([u32; 1024], DiscoveredPciDev) {
        let mut page = [0; 1024];
        page[0] = 0x24fd_8086;
        page[1] = 0x0010_0146; // capabilities list, bus master inherited
        page[4] = 0xa000_0004;
        page[5] = 1;
        page[0x34 / 4] = 0x40;
        page[0x40 / 4] = 0x5001; // PM, D0
        page[0x50 / 4] = 0x0081_7010; // PCIe
        page[0x58 / 4] = 0x2830; // NoSnoop
        page[0x70 / 4] = 0x0081_9005; // MSI enabled
        page[0x90 / 4] = 0xc001_0011; // MSI-X enabled
        let d = DiscoveredPciDev {
            bus: 4,
            vendor_id: 0x8086,
            device_id: 0x24fd,
            msi_cap_off: 0x70,
            msix_cap_off: 0x90,
            bar_phys: [0x1_a000_0000, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        (page, d)
    }

    #[test]
    fn msi_route_must_match_before_mastering_and_during_drain() {
        for layout in [0, 0x80, 0x100, 0x180] {
            let (mut page, d) = fixture();
            page[0x70 / 4] = (layout << 16) | 0x9005;
            let va = page.as_mut_ptr() as u64;
            let data = if layout & 0x80 != 0 { 0x7c } else { 0x78 };
            // SAFETY: Exclusively owned mock ECAM function page.
            unsafe {
                prepare_msi_pcie(va, &d, 7, 132).unwrap();
                assert_eq!(page[1] & 4, 0);
                assert_eq!(page[0x74 / 4], 0xfee0_7000);
                assert_eq!(page[data / 4], 164);
                assert!(!set_polled_dma(va, d.vendor_id, d.device_id, true));
                assert!(!set_msi_dma(va, d.vendor_id, d.device_id, 131, true));
                for (off, mask) in [
                    (0x70, 1 << 16),
                    (0x70, 1 << 20),
                    (0x74, 4),
                    (data, 1),
                    (0x90, 1 << 31),
                    (0x58, 1 << 11),
                ] {
                    page[off / 4] ^= mask;
                    assert!(!set_msi_dma(va, d.vendor_id, d.device_id, 132, true));
                    assert_eq!(page[1] & 4, 0);
                    page[off / 4] ^= mask;
                }
                assert!(set_msi_dma(va, d.vendor_id, d.device_id, 132, true));
                assert_ne!(page[1] & 4, 0);
                page[data / 4] ^= 1;
                assert!(!set_msi_dma(va, d.vendor_id, d.device_id, 132, false));
                assert_eq!(page[1] & 4, 0);
            }
        }
    }

    #[test]
    fn registration_quiesces_without_routing_or_rearming_dma() {
        let (mut page, d) = fixture();
        let va = page.as_mut_ptr() as u64;
        let mut expected = page;
        expected[1] = 0x0010_0542; // INTx disabled, bus master off
        expected[0x58 / 4] = 0x2030;
        expected[0x70 / 4] = 0x0080_9005;
        expected[0x90 / 4] = 0x4001_0011;
        // SAFETY: Exclusive access to the mock ECAM function page.
        unsafe {
            prepare_polled_pcie(va, &d).unwrap();
            assert_eq!(page, expected);
            assert!(set_polled_dma(va, d.vendor_id, d.device_id, true));
            assert_eq!(page[1], 0x0010_0546);
            assert!(set_polled_dma(va, d.vendor_id, d.device_id, false));
            assert_eq!(page, expected);
        }
    }

    #[test]
    fn msi_only_endpoint_must_drain_before_registration() {
        let (mut page, mut d) = fixture();
        page[0x70 / 4] = 0x0081_0005;
        d.msix_cap_off = 0;
        let va = page.as_mut_ptr() as u64;
        page[0x58 / 4] |= 1 << 21;
        // SAFETY: Exclusive access to the mock ECAM function page.
        unsafe {
            assert!(prepare_polled_pcie(va, &d).is_err());
            assert_eq!(page[1] & 4, 0);
            page[0x58 / 4] &= !(1 << 21);
            prepare_polled_pcie(va, &d).unwrap();
            assert_eq!(page[0x70 / 4], 0x0080_0005);
            assert_eq!(page[0x90 / 4], 0xc001_0011);
            assert!(set_polled_dma(va, d.vendor_id, d.device_id, true));
            assert!(set_polled_dma(va, d.vendor_id, d.device_id, false));
        }
    }

    #[test]
    fn disabling_stops_mastering_even_if_device_does_not_drain() {
        for (off, bits) in [(0x44, 3), (0x58, 1 << 21), (0x70, 1 << 16)] {
            let (mut page, d) = fixture();
            let va = page.as_mut_ptr() as u64;
            // SAFETY: Exclusive access to the mock ECAM function page.
            unsafe {
                prepare_polled_pcie(va, &d).unwrap();
                let stopped = page;
                assert!(set_polled_dma(va, d.vendor_id, d.device_id, true));
                page[off / 4] |= bits;
                assert!(!set_polled_dma(va, d.vendor_id, d.device_id, false));
                assert_eq!(page[1] & 4, 0);
                page[off / 4] &= !bits;
                assert!(set_polled_dma(va, d.vendor_id, d.device_id, false));
                assert_eq!(page, stopped);
            }
        }
    }

    #[test]
    fn malformed_or_stale_endpoint_is_never_programmed() {
        for (off, val) in [
            (0, 0x095a_8086),
            (4, u32::MAX),
            (0x10, 1),
            (0x14, 2),
            (0x34, 0x3c),
            (0x34, 0x41),
            (0x40, 0x4001),
            (0x44, 3),
            (0x50, 0x5410),
            (0x50, 0x7011),
            (0x70, 0x9000),
            (0x90, 0x7011),
        ] {
            let (mut page, d) = fixture();
            page[off / 4] = val;
            let before = page;
            // SAFETY: Exclusive access to the mock ECAM function page.
            assert!(unsafe { prepare_polled_pcie(page.as_mut_ptr() as u64, &d) }.is_err());
            assert_eq!(page, before);
        }
    }

    #[test]
    fn unsafe_changes_block_mastering() {
        for (off, bit) in [
            (0, 1),
            (4, 1 << 10),
            (4, 2),
            (0x44, 3),
            (0x58, 1 << 21),
            (0x58, 1 << 11),
            (0x70, 1 << 16),
            (0x90, 1 << 31),
        ] {
            let (mut page, d) = fixture();
            let va = page.as_mut_ptr() as u64;
            // SAFETY: Exclusive access to the mock ECAM function page.
            unsafe {
                prepare_polled_pcie(va, &d).unwrap();
                page[off / 4] ^= bit;
                assert!(!set_polled_dma(va, d.vendor_id, d.device_id, true));
                assert_eq!(page[1] & 4, 0);
            }
        }
    }
}
