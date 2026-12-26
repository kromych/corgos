//! xHCI MMIO abstraction, Capability / Extended Capability walker, and PCIe class constants.

pub const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
pub const PCI_SUBCLASS_USB: u8 = 0x03;
pub const PCI_PROGIF_XHCI: u8 = 0x30;

/// xHCI Extended Capability IDs (xHCI 1.2 Table 7-1).
pub const XHCI_EXT_CAP_LEGACY: u8 = 1;
pub const XHCI_EXT_CAP_PROTOCOL: u8 = 2;
pub const XHCI_EXT_CAP_DBC: u8 = 10; // 0x0A: USB3 Debug Capability (Synopsys/Intel DbC)

/// Capability Register offsets (BAR0 + offset).
pub const CAP_CAPLENGTH: usize = 0x00;
pub const CAP_HCIVERSION: usize = 0x02;
pub const CAP_HCSPARAMS1: usize = 0x04;
pub const CAP_HCCPARAMS1: usize = 0x10;
pub const CAP_DBOFF: usize = 0x14;
pub const CAP_RTSOFF: usize = 0x18;

/// Trait abstracting MMIO register access so xHCI & DbC logic runs identically
/// on bare-metal hardware (raw volatile MMIO) and in host unit/integration tests.
pub trait MmioSpace {
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, val: u32);
    fn read64(&self, offset: usize) -> u64 {
        let lo = self.read32(offset) as u64;
        let hi = self.read32(offset + 4) as u64;
        lo | (hi << 32)
    }
    fn write64(&self, offset: usize, val: u64) {
        self.write32(offset, val as u32);
        self.write32(offset + 4, (val >> 32) as u32);
    }
}

/// Raw hardware MMIO window backed by a mapped virtual base address.
#[derive(Clone, Copy)]
pub struct RawMmio {
    base_va: usize,
    size: usize,
}

impl RawMmio {
    /// # Safety
    /// Caller must ensure `[base_va, base_va + size)` is mapped as Device MMIO.
    pub const unsafe fn new(base_va: usize, size: usize) -> Self {
        Self { base_va, size }
    }
}

impl MmioSpace for RawMmio {
    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        if offset + 4 > self.size {
            return 0xFFFF_FFFF;
        }
        // SAFETY: `RawMmio::new` guarantees `[base_va, base_va + size)` is mapped Device MMIO,
        // and the bounds check above ensures `[offset, offset + 4)` lies within the window.
        unsafe { core::ptr::read_volatile((self.base_va + offset) as *const u32) }
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        if offset + 4 <= self.size {
            // SAFETY: `RawMmio::new` guarantees `[base_va, base_va + size)` is mapped Device MMIO,
            // and the bounds check above ensures `[offset, offset + 4)` lies within the window.
            unsafe { core::ptr::write_volatile((self.base_va + offset) as *mut u32, val) }
        }
    }

    #[inline]
    fn read64(&self, offset: usize) -> u64 {
        if offset.is_multiple_of(8) && offset + 8 <= self.size {
            // SAFETY: `RawMmio::new` guarantees `[base_va, base_va + size)` is mapped Device MMIO;
            // `offset` is 8-byte aligned and `[offset, offset + 8)` lies within the window.
            unsafe { core::ptr::read_volatile((self.base_va + offset) as *const u64) }
        } else {
            let lo = self.read32(offset) as u64;
            let hi = self.read32(offset + 4) as u64;
            lo | (hi << 32)
        }
    }

    #[inline]
    fn write64(&self, offset: usize, val: u64) {
        if offset.is_multiple_of(8) && offset + 8 <= self.size {
            // SAFETY: `RawMmio::new` guarantees `[base_va, base_va + size)` is mapped Device MMIO;
            // `offset` is 8-byte aligned and `[offset, offset + 8)` lies within the window.
            // Atomic 64-bit MMIO writes avoid partial ERDP/EHB updates on Intel xHCI silicon.
            unsafe { core::ptr::write_volatile((self.base_va + offset) as *mut u64, val) }
        } else {
            self.write32(offset, val as u32);
            self.write32(offset + 4, (val >> 32) as u32);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XhciCapsInfo {
    pub cap_length: u8,
    pub hci_version: u16,
    pub max_slots: u8,
    pub max_ports: u8,
    pub ext_caps_offset: usize,
    pub dbc_offset: Option<usize>,
}

/// Inspect xHCI capability registers and walk `HCCPARAMS1.xECP` to locate USB3 Debug Capability.
pub fn probe_xhci_caps<M: MmioSpace>(mmio: &M) -> Option<XhciCapsInfo> {
    let cap0 = mmio.read32(CAP_CAPLENGTH);
    let cap_length = (cap0 & 0xFF) as u8;
    let hci_version = (cap0 >> 16) as u16;
    if cap_length < 0x20 || hci_version == 0xFFFF || hci_version == 0 {
        return None;
    }
    let hcsparams1 = mmio.read32(CAP_HCSPARAMS1);
    let max_slots = (hcsparams1 & 0xFF) as u8;
    let max_ports = ((hcsparams1 >> 24) & 0xFF) as u8;

    let hccparams1 = mmio.read32(CAP_HCCPARAMS1);
    let xecp_dwords = ((hccparams1 >> 16) & 0xFFFF) as usize;
    let ext_caps_offset = xecp_dwords * 4;

    let dbc_offset = if ext_caps_offset != 0 {
        find_extended_cap(mmio, ext_caps_offset, XHCI_EXT_CAP_DBC)
    } else {
        None
    };

    Some(XhciCapsInfo {
        cap_length,
        hci_version,
        max_slots,
        max_ports,
        ext_caps_offset,
        dbc_offset,
    })
}

/// Walk the xHCI Extended Capabilities linked list starting at `start_offset`.
/// Bounded to 64 hops to prevent infinite loops on malformed hardware.
pub fn find_extended_cap<M: MmioSpace>(
    mmio: &M,
    start_offset: usize,
    target_id: u8,
) -> Option<usize> {
    let mut off = start_offset;
    for _ in 0..64 {
        let hdr = mmio.read32(off);
        if hdr == 0 || hdr == 0xFFFF_FFFF {
            return None;
        }
        let id = (hdr & 0xFF) as u8;
        if id == target_id {
            return Some(off);
        }
        let next_dwords = ((hdr >> 8) & 0xFF) as usize;
        if next_dwords == 0 {
            return None;
        }
        off = off.checked_add(next_dwords * 4)?;
    }
    None
}
