//! PCIe setup for a polled transport. The driver receives only its function's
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

/// Set PCI bus mastering. On shutdown clear the master bit first, then verify
/// the command, power, interrupt and transaction state. Keep buffers pinned if
/// verification fails. The caller must separately verify device-specific stop.
///
/// # Safety
/// `page` is the function page passed to `prepare_polled_pcie`. Before enabling,
/// reset the endpoint and replace any firmware descriptors with owned DMA memory.
pub unsafe fn set_polled_dma(page: u64, vendor_id: u16, device_id: u16, enabled: bool) -> bool {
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
            || caps
                .controls()
                .iter()
                .any(|&(off, mask)| mask != 0 && read(off) & mask != 0)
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
