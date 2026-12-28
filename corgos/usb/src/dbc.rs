//! xHCI USB3 Debug Capability (DbC, xHCI 1.2 §7.6) driver core.
//!
//! Targets systems without legacy COM ports (e.g. Dell XPS 8970 with Synopsys/Intel xHCI).
//! Uses 16 KiB (4 contiguous 4 KiB DMA pages) for DbC Context, String Descriptors, ERST,
//! Event Ring, Bulk `OUT` Ring, Bulk `IN` Ring, and TX/RX DMA staging buffers.
//!
//! Bulk `IN` writes are non-blocking and may be partial. Poll `drain_events`
//! to recover transmit space. Only one Bulk `OUT` receive may be pending.

use crate::descriptors::{encode_usb_langid_desc, encode_usb_string_desc};
use crate::xhci::MmioSpace;
use core::sync::atomic::{fence, Ordering};

/// DbC Register offsets relative to `dbc_offset` (xHCI 1.2 Table 7-15).
pub const DBC_DCID: usize = 0x00;
pub const DBC_DCDB: usize = 0x04;
pub const DBC_DCERSTSZ: usize = 0x08;
pub const DBC_DCERSTBA: usize = 0x10;
pub const DBC_DCERDP: usize = 0x18;
pub const DBC_DCCTRL: usize = 0x20;
pub const DBC_DCST: usize = 0x24;
pub const DBC_DCPORTSC: usize = 0x28;
pub const DBC_DCCP: usize = 0x30;
pub const DBC_DCDDI1: usize = 0x38;
pub const DBC_DCDDI2: usize = 0x3C;

/// `DCCTRL` bits (xHCI 1.2 §7.6.8.5).
pub const DCCTRL_DCR: u32 = 1 << 0; // Debug Capability Run (host connected and configured)
pub const DCCTRL_LSE: u32 = 1 << 1; // Link Status Event Enable
pub const DCCTRL_HOT: u32 = 1 << 2; // Halt `OUT` transfer ring
pub const DCCTRL_HIT: u32 = 1 << 3; // Halt `IN` transfer ring
pub const DCCTRL_DRC: u32 = 1 << 4; // DbC Run Change (RW1C)
pub const DCCTRL_DCE: u32 = 1 << 31; // Debug Capability Enable

/// `DCDB` Doorbell Targets (bits 15:8).
pub const DCDB_TARGET_OUT: u32 = 0 << 8; // Bulk `OUT` endpoint (host -> CorgOS RX)
pub const DCDB_TARGET_IN: u32 = 1 << 8;  // Bulk `IN` endpoint (CorgOS TX -> host)

/// TRB Types (xHCI 1.2 Table 6-91).
pub const TRB_TYPE_NORMAL: u32 = 1;
pub const TRB_TYPE_LINK: u32 = 6;
pub const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
pub const TRB_TYPE_PORT_STATUS_CHANGE: u32 = 34;

pub const TRB_FLAG_CYCLE: u32 = 1 << 0;
pub const TRB_FLAG_TOGGLE_CYCLE: u32 = 1 << 1;
pub const TRB_FLAG_IOC: u32 = 1 << 5;

pub const RING_TRBS: usize = 64; // 63 usable + 1 Link TRB = 1024 bytes per ring
pub const DMA_BYTES: usize = 4 * 4096; // 16 KiB contiguous DMA arena

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

impl Trb {
    pub const fn trb_type(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    pub const fn cycle(&self) -> bool {
        (self.control & TRB_FLAG_CYCLE) != 0
    }

    pub const fn completion_code(&self) -> u8 {
        ((self.status >> 24) & 0xFF) as u8
    }

    pub const fn residual_len(&self) -> u32 {
        self.status & 0x00FF_FFFF
    }
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default)]
pub struct ErstEntry {
    pub seg_base: u64,
    pub seg_size: u32,
    pub _res: u32,
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default)]
pub struct DbcInfoContext {
    pub str0_ptr: u64,
    pub mfg_ptr: u64,
    pub prod_ptr: u64,
    pub serial_ptr: u64,
    pub str0_len: u8,
    pub mfg_len: u8,
    pub prod_len: u8,
    pub serial_len: u8,
    pub _res: [u32; 7],
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default)]
pub struct DbcEndpointContext {
    pub dw0: u32,
    pub dw1: u32,
    pub tr_dequeue_ptr: u64,
    pub dw4: u32,
    pub _res: [u32; 11],
}

/// 16 KiB DMA arena layout for one xHCI DbC instance.
#[repr(C, align(4096))]
pub struct DbcDmaArena {
    // Page 0: Contexts (192 B) + ERST (64 B) + String Descriptors
    pub info_ctx: DbcInfoContext,
    pub out_ep_ctx: DbcEndpointContext,
    pub in_ep_ctx: DbcEndpointContext,
    pub erst: [ErstEntry; 1],
    pub str0: [u8; 64],
    pub str_mfg: [u8; 64],
    pub str_prod: [u8; 64],
    pub str_serial: [u8; 64],
    _pad0: [u8; 4096 - 192 - 64 - 256],

    // Page 1: Event Ring (1024 B) + Bulk `OUT` Ring (1024 B) + Bulk `IN` Ring (1024 B)
    pub event_ring: [Trb; RING_TRBS],
    pub out_ring: [Trb; RING_TRBS],
    pub in_ring: [Trb; RING_TRBS],
    _pad1: [u8; 4096 - 3072],

    // Page 2: Bulk `IN` TX buffer (4 KiB, chunked in 1024 B USB3 packets)
    pub tx_buf: [u8; 4096],
    // Page 3: Bulk `OUT` RX buffer (4 KiB)
    pub rx_buf: [u8; 4096],
}

pub struct RingCursor {
    pub index: usize,
    pub cycle: bool,
}

impl Default for RingCursor {
    fn default() -> Self {
        Self::new()
    }
}

impl RingCursor {
    pub const fn new() -> Self {
        Self {
            index: 0,
            cycle: true,
        }
    }
}

/// Stateful `no_std` xHCI USB3 Debug Capability (DbC) controller.
pub struct XhciDbc {
    dbc_offset: usize,
    arena_va: usize,
    arena_pa: u64,
    ev: RingCursor,
    in_ring: RingCursor,
    out_ring: RingCursor,
    tx_buf_pos: usize,
    tx_pending: usize,
    rx_pending: Option<(usize, usize)>,
    pub tx_submitted: u64,
    pub tx_completed: u64,
    pub rx_bytes: u64,
}

impl XhciDbc {
    /// Initialize DbC DMA arena and hardware registers, enabling `DCCTRL.DCE`.
    ///
    /// # Safety
    /// `arena_va` must point to 16 KiB (`DMA_BYTES`) of zeroed, 4 KiB-aligned, uncached/coherent
    /// DMA memory whose physical address is `arena_pa`.
    pub unsafe fn init<M: MmioSpace>(
        mmio: &M,
        dbc_offset: usize,
        arena_va: usize,
        arena_pa: u64,
    ) -> Self {
        // SAFETY: Caller guarantees `arena_va` points to a 4 KiB-aligned, exclusively owned,
        // zeroed `DbcDmaArena` allocation of `DMA_BYTES` bytes.
        let arena = unsafe { &mut *(arena_va as *mut DbcDmaArena) };

        // 1. Populate USB String Descriptors (LangID 0x0409, "CorgOS", "XPS8970-DbC", "0001").
        let l0 = encode_usb_langid_desc(&mut arena.str0) as u8;
        let lm = encode_usb_string_desc("CorgOS", &mut arena.str_mfg) as u8;
        let lp = encode_usb_string_desc("XPS8970-DbC", &mut arena.str_prod) as u8;
        let ls = encode_usb_string_desc("0001", &mut arena.str_serial) as u8;

        let base_ptr = arena as *const DbcDmaArena as usize;
        let phys_of = |ptr: *const u8| -> u64 { arena_pa + (ptr as usize - base_ptr) as u64 };

        arena.info_ctx = DbcInfoContext {
            str0_ptr: phys_of(arena.str0.as_ptr()),
            mfg_ptr: phys_of(arena.str_mfg.as_ptr()),
            prod_ptr: phys_of(arena.str_prod.as_ptr()),
            serial_ptr: phys_of(arena.str_serial.as_ptr()),
            str0_len: l0,
            mfg_len: lm,
            prod_len: lp,
            serial_len: ls,
            _res: [0; 7],
        };

        let ev_pa = phys_of(arena.event_ring.as_ptr() as *const u8);
        let out_pa = phys_of(arena.out_ring.as_ptr() as *const u8);
        let in_pa = phys_of(arena.in_ring.as_ptr() as *const u8);

        // 2. Link TRBs at slot `RING_TRBS - 1` of Bulk `OUT` and Bulk `IN` rings (Toggle Cycle = 1).
        arena.out_ring[RING_TRBS - 1] = Trb {
            param: out_pa,
            status: 0,
            control: (TRB_TYPE_LINK << 10) | TRB_FLAG_TOGGLE_CYCLE,
        };
        arena.in_ring[RING_TRBS - 1] = Trb {
            param: in_pa,
            status: 0,
            control: (TRB_TYPE_LINK << 10) | TRB_FLAG_TOGGLE_CYCLE,
        };

        // 3. Configure Bulk `OUT` (EP Type = 2) and Bulk `IN` (EP Type = 6) Endpoint Contexts.
        // Max Packet Size = 1024 (USB3 SuperSpeed), Max Burst = 0, Average TRB Len = 1024.
        arena.out_ep_ctx = DbcEndpointContext {
            dw0: 0,
            dw1: (2 << 3) | (1024 << 16), // EP Type = Bulk `OUT` (2), Max Packet Size = 1024
            tr_dequeue_ptr: out_pa | 1,   // `DCS` = 1
            dw4: 1024,
            _res: [0; 11],
        };
        arena.in_ep_ctx = DbcEndpointContext {
            dw0: 0,
            dw1: (6 << 3) | (1024 << 16), // EP Type = Bulk `IN` (6), Max Packet Size = 1024
            tr_dequeue_ptr: in_pa | 1,    // `DCS` = 1
            dw4: 1024,
            _res: [0; 11],
        };

        // 4. Configure single-segment Event Ring Segment Table (ERST).
        arena.erst[0] = ErstEntry {
            seg_base: ev_pa,
            seg_size: RING_TRBS as u32,
            _res: 0,
        };

        fence(Ordering::SeqCst);

        // 5. Program xHCI DbC hardware registers (xHCI 1.2 §7.6.4.1).
        mmio.write32(dbc_offset + DBC_DCCTRL, 0); // Ensure disabled while configuring
        mmio.write32(dbc_offset + DBC_DCERSTSZ, 1);
        mmio.write64(dbc_offset + DBC_DCERSTBA, phys_of(arena.erst.as_ptr() as *const u8));
        mmio.write64(dbc_offset + DBC_DCERDP, ev_pa);
        mmio.write64(dbc_offset + DBC_DCCP, arena_pa); // Context Pointer = start of arena
        // USB Device Descriptor Info: standard USB3 Debug Device (`VID=0x1D6B`, `PID=0x0010`, Protocol=0)
        mmio.write32(dbc_offset + DBC_DCDDI1, 0x1D6B_0000);
        mmio.write32(dbc_offset + DBC_DCDDI2, 0x0010_0001);

        // Enable DbC and Link Status Events.
        mmio.write32(dbc_offset + DBC_DCCTRL, DCCTRL_DCE | DCCTRL_LSE);

        Self {
            dbc_offset,
            arena_va,
            arena_pa,
            ev: RingCursor::new(),
            in_ring: RingCursor::new(),
            out_ring: RingCursor::new(),
            tx_buf_pos: 0,
            tx_pending: 0,
            rx_pending: None,
            tx_submitted: 0,
            tx_completed: 0,
            rx_bytes: 0,
        }
    }

    /// Obtain a bounded mutable reference to the DMA arena owned by `XhciDbc`.
    ///
    /// # Safety
    /// Caller must hold `&mut XhciDbc` (guaranteeing exclusive access to the arena) and must not
    /// create overlapping mutable references to the same `arena_va` during lifetime `'a`.
    unsafe fn arena_from<'a>(arena_va: usize) -> &'a mut DbcDmaArena {
        // SAFETY: `XhciDbc::init` verified `arena_va` is a valid, aligned `DbcDmaArena` allocation,
        // and the caller guarantees exclusive access for `'a`.
        unsafe { &mut *(arena_va as *mut DbcDmaArena) }
    }

    /// Returns `true` when the remote debug host has enumerated the USB3 DbC device (`DCCTRL.DCR`).
    pub fn is_connected<M: MmioSpace>(&self, mmio: &M) -> bool {
        (mmio.read32(self.dbc_offset + DBC_DCCTRL) & DCCTRL_DCR) != 0
    }

    fn enqueue_trb(
        ring: &mut [Trb; RING_TRBS],
        cursor: &mut RingCursor,
        buf_pa: u64,
        len: u32,
        ioc: bool,
    ) {
        if cursor.index >= RING_TRBS - 1 {
            // Update Link TRB cycle bit and wrap producer cursor to slot 0.
            let c = if cursor.cycle { TRB_FLAG_CYCLE } else { 0 };
            ring[RING_TRBS - 1].control = (TRB_TYPE_LINK << 10) | TRB_FLAG_TOGGLE_CYCLE | c;
            fence(Ordering::Release);
            cursor.index = 0;
            cursor.cycle = !cursor.cycle;
        }
        let mut ctrl = (TRB_TYPE_NORMAL << 10) | if cursor.cycle { TRB_FLAG_CYCLE } else { 0 };
        if ioc {
            ctrl |= TRB_FLAG_IOC;
        }
        ring[cursor.index] = Trb {
            param: buf_pa,
            status: len & 0x1FFFF,
            control: ctrl,
        };
        fence(Ordering::Release);
        cursor.index += 1;
    }

    /// Enqueue bytes onto the Bulk `IN` ring (CorgOS -> Debug Host) and ring `DCDB_TARGET_IN`.
    /// Returns the accepted prefix. The caller retains the suffix until a later poll.
    pub fn write_bytes<M: MmioSpace>(&mut self, mmio: &M, data: &[u8]) -> usize {
        if data.is_empty() || !self.is_connected(mmio) {
            return 0;
        }
        let mut sent = 0usize;
        let arena_pa = self.arena_pa;
        let tx_base_off = core::mem::offset_of!(DbcDmaArena, tx_buf) as u64;

        // Both queues are FIFO. A short write can run out of descriptors
        // before running out of staging bytes, or vice versa.
        let limit = data.len().min(4096 - self.tx_pending);
        while sent < limit && self.tx_submitted - self.tx_completed < (RING_TRBS - 1) as u64 {
            let chunk = (limit - sent).min(1024);
            let slot_off = self.tx_buf_pos;
            let chunk = chunk.min(4096 - slot_off);
            // SAFETY: `&mut self` guarantees exclusive access to `self.arena_va` for this iteration.
            let arena = unsafe { Self::arena_from(self.arena_va) };
            arena.tx_buf[slot_off..slot_off + chunk].copy_from_slice(&data[sent..sent + chunk]);
            let pa = arena_pa + tx_base_off + slot_off as u64;
            Self::enqueue_trb(&mut arena.in_ring, &mut self.in_ring, pa, chunk as u32, true);
            self.tx_buf_pos = (slot_off + chunk) % 4096;
            self.tx_submitted += 1;
            sent += chunk;
        }

        if sent > 0 {
            self.tx_pending += sent;
            fence(Ordering::SeqCst);
            mmio.write32(self.dbc_offset + DBC_DCDB, DCDB_TARGET_IN);
        }
        sent
    }

    /// Post a Bulk `OUT` RX TRB (Debug Host -> CorgOS) and ring `DCDB_TARGET_OUT`.
    pub fn post_rx_buffer<M: MmioSpace>(&mut self, mmio: &M, buf_offset: usize, len: u32) {
        if self.rx_pending.is_some() || len == 0 || len as usize > 4096usize.saturating_sub(buf_offset) {
            return;
        }
        self.rx_pending = Some((buf_offset, len as usize));
        let rx_base_off = core::mem::offset_of!(DbcDmaArena, rx_buf) as u64;
        let pa = self.arena_pa + rx_base_off + buf_offset as u64;
        // SAFETY: `&mut self` guarantees exclusive access to `self.arena_va` for this call.
        let arena = unsafe { Self::arena_from(self.arena_va) };
        Self::enqueue_trb(&mut arena.out_ring, &mut self.out_ring, pa, len, true);
        fence(Ordering::SeqCst);
        mmio.write32(self.dbc_offset + DBC_DCDB, DCDB_TARGET_OUT);
    }

    /// Drain completed Event Ring TRBs (invoked from an IRQ handler or event loop).
    /// Calls `on_rx` with any newly received Bulk `OUT` bytes from the debug host.
    pub fn drain_events<M: MmioSpace>(
        &mut self,
        mmio: &M,
        mut on_rx: impl FnMut(&[u8]),
    ) -> usize {
        let mut processed = 0usize;
        let ev_base_pa = self.arena_pa + core::mem::offset_of!(DbcDmaArena, event_ring) as u64;

        loop {
            fence(Ordering::Acquire);
            // SAFETY: `&mut self` guarantees exclusive access to `self.arena_va`; copy `Trb` by value.
            let trb = unsafe { Self::arena_from(self.arena_va).event_ring[self.ev.index] };
            if trb.cycle() != self.ev.cycle {
                break;
            }
            processed += 1;
            match trb.trb_type() {
                TRB_TYPE_TRANSFER_EVENT => {
                    // EP ID in `control[20:16]`: 2 = Bulk `OUT` (RX), 3 = Bulk `IN` (TX)
                    let ep_id = (trb.control >> 16) & 0x1F;
                    if ep_id == 3 && self.tx_completed < self.tx_submitted {
                        // This endpoint posts one IOC transfer per normal TRB.
                        // Release its entire reserved span, even on a short completion.
                        let next = (self.tx_completed % (RING_TRBS - 1) as u64) as usize;
                        let offset = core::mem::offset_of!(DbcDmaArena, in_ring)
                            + next * core::mem::size_of::<Trb>();
                        if trb.param == self.arena_pa + offset as u64 {
                            // SAFETY: Completed TRBs remain intact until their slot is reclaimed.
                            let posted = unsafe { Self::arena_from(self.arena_va).in_ring[next] };
                            self.tx_pending -= (posted.status & 0x1ffff) as usize;
                            self.tx_completed += 1;
                        }
                    } else if ep_id == 2 {
                        if let Some((offset, len)) = self.rx_pending.take() {
                            if matches!(trb.completion_code(), 1 | 13) {
                                // Successful or short transfer. Residual is relative to the posted length.
                                let got = len.saturating_sub(trb.residual_len() as usize);
                                self.rx_bytes += got as u64;
                                // SAFETY: DMA completed and the posted span was checked against rx_buf.
                                let rx = unsafe { &Self::arena_from(self.arena_va).rx_buf[offset..offset + got] };
                                on_rx(rx);
                            }
                        }
                    }
                }
                TRB_TYPE_PORT_STATUS_CHANGE => {
                    // Clear RW1C DbC Run Change bit if set.
                    let ctrl = mmio.read32(self.dbc_offset + DBC_DCCTRL);
                    if (ctrl & DCCTRL_DRC) != 0 {
                        mmio.write32(self.dbc_offset + DBC_DCCTRL, ctrl);
                    }
                }
                _ => {}
            }

            self.ev.index += 1;
            if self.ev.index >= RING_TRBS {
                self.ev.index = 0;
                self.ev.cycle = !self.ev.cycle;
            }
        }

        if processed > 0 {
            let new_erdp = ev_base_pa + (self.ev.index * core::mem::size_of::<Trb>()) as u64;
            mmio.write64(self.dbc_offset + DBC_DCERDP, new_erdp);
        }
        processed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xhci::{
        probe_xhci_caps, MmioSpace, CAP_CAPLENGTH, CAP_HCCPARAMS1, CAP_HCSPARAMS1,
        XHCI_EXT_CAP_DBC, XHCI_EXT_CAP_LEGACY, XHCI_EXT_CAP_PROTOCOL,
    };
    use core::cell::RefCell;

    /// Mock Synopsys/Intel xHCI + USB3 DbC controller for host testing.
    struct MockXhciController {
        regs: RefCell<[u32; 4096]>,
        doorbell_in_hits: RefCell<usize>,
        doorbell_out_hits: RefCell<usize>,
    }

    impl MockXhciController {
        fn new_xps8970_synopsys() -> Self {
            let mut regs = [0u32; 4096];
            // `CAPLENGTH=0x20`, `HCIVERSION=0x0120` (xHCI 1.2)
            regs[CAP_CAPLENGTH / 4] = 0x0120_0020;
            // 64 slots, 16 ports
            regs[CAP_HCSPARAMS1 / 4] = (16 << 24) | 64;
            // xECP = 0x400 dwords = byte offset 0x1000
            regs[CAP_HCCPARAMS1 / 4] = 0x0400 << 16;

            // Extended Cap 1 @ 0x1000: Legacy Support (next = +4 dwords -> 0x1010)
            regs[0x1000 / 4] = (XHCI_EXT_CAP_LEGACY as u32) | (4 << 8);
            // Extended Cap 2 @ 0x1010: Supported Protocol (next = +8 dwords -> 0x1030)
            regs[0x1010 / 4] = (XHCI_EXT_CAP_PROTOCOL as u32) | (8 << 8);
            // Extended Cap 3 @ 0x1030: USB3 Debug Capability (ID = 0x0A, next = 0)
            regs[0x1030 / 4] = XHCI_EXT_CAP_DBC as u32;

            Self {
                regs: RefCell::new(regs),
                doorbell_in_hits: RefCell::new(0),
                doorbell_out_hits: RefCell::new(0),
            }
        }

        fn simulate_host_connect(&self, dbc_off: usize) {
            let mut r = self.regs.borrow_mut();
            r[(dbc_off + DBC_DCCTRL) / 4] |= DCCTRL_DCR | DCCTRL_DRC;
        }
    }

    impl MmioSpace for MockXhciController {
        fn read32(&self, offset: usize) -> u32 {
            self.regs.borrow()[offset / 4]
        }
        fn write32(&self, offset: usize, val: u32) {
            if offset == 0x1030 + DBC_DCDB {
                if val == DCDB_TARGET_IN {
                    *self.doorbell_in_hits.borrow_mut() += 1;
                } else if val == DCDB_TARGET_OUT {
                    *self.doorbell_out_hits.borrow_mut() += 1;
                }
            }
            self.regs.borrow_mut()[offset / 4] = val;
        }
    }

    #[test]
    fn dbc_delayed_completions_protect_outstanding_dma() {
        let ctrl = MockXhciController::new_xps8970_synopsys();
        // SAFETY: The arena consists of plain integer fields and accepts an all-zero initial state.
        let mut arena = Box::new(unsafe { core::mem::zeroed::<DbcDmaArena>() });
        let va = arena.as_mut() as *mut DbcDmaArena as usize;
        let pa = 0x0020_0000;
        // SAFETY: The test owns this aligned, zeroed arena until the controller drops.
        let mut dbc = unsafe { XhciDbc::init(&ctrl, 0x1030, va, pa) };
        ctrl.simulate_host_connect(0x1030);
        let mut bytes = [42u8; 5120];
        bytes[4096..].fill(99);
        assert_eq!(dbc.write_bytes(&ctrl, &bytes), 4096);
        assert_eq!(dbc.write_bytes(&ctrl, b"busy"), 0);
        assert_eq!(arena.tx_buf, [42; 4096]);
        assert_eq!(*ctrl.doorbell_in_hits.borrow(), 1);

        // Only the first 1 KiB can be reused. A duplicate event cannot
        // accidentally release the second transfer's bytes.
        let first = Trb {
            param: pa + core::mem::offset_of!(DbcDmaArena, in_ring) as u64,
            status: 1 << 24,
            control: (TRB_TYPE_TRANSFER_EVENT << 10) | (3 << 16) | TRB_FLAG_CYCLE,
        };
        arena.event_ring[..2].fill(first);
        assert_eq!(dbc.drain_events(&ctrl, |_| unreachable!()), 2);
        assert_eq!(dbc.tx_completed, 1);
        assert_eq!(dbc.write_bytes(&ctrl, &bytes[4096..]), 1024);
        assert_eq!(dbc.write_bytes(&ctrl, b"busy"), 0);
        assert_eq!(arena.tx_buf[..1024], [99; 1024]);
        assert_eq!(arena.tx_buf[1024..], [42; 3072]);
    }

    #[test]
    fn test_xps8970_xhci_dbc_probe_tx_rx_and_ring_wraparound() {
        let ctrl = MockXhciController::new_xps8970_synopsys();
        let caps = probe_xhci_caps(&ctrl).expect("probe xHCI");
        assert_eq!(caps.hci_version, 0x0120);
        assert_eq!(caps.max_ports, 16);
        assert_eq!(caps.dbc_offset, Some(0x1030));

        // SAFETY: `DbcDmaArena` is plain-old-data (`#[repr(C)]` integers/arrays); all-zeros is valid.
        let mut arena = Box::new(unsafe { core::mem::zeroed::<DbcDmaArena>() });
        let arena_va = arena.as_mut() as *mut DbcDmaArena as usize;
        let arena_pa = 0x0020_0000u64;

        // SAFETY: `arena` is 4 KiB-aligned (`#[repr(C, align(4096))]`), zeroed, and outlives `dbc`.
        let mut dbc = unsafe { XhciDbc::init(&ctrl, 0x1030, arena_va, arena_pa) };
        assert!(!dbc.is_connected(&ctrl));
        assert_eq!(ctrl.read32(0x1030 + DBC_DCCTRL) & DCCTRL_DCE, DCCTRL_DCE);
        assert_eq!(ctrl.read64(0x1030 + DBC_DCCP), arena_pa);
        assert_eq!(arena.info_ctx.mfg_len, 14); // 2 + 2*6 ("CorgOS")

        // Before the host connects, writes return 0 without blocking.
        assert_eq!(dbc.write_bytes(&ctrl, b"early"), 0);

        // Debug host plugs in USB3 A-to-A cable and enumerates DbC:
        ctrl.simulate_host_connect(0x1030);
        assert!(dbc.is_connected(&ctrl));

        // Write 80 chunks to force TRB ring wraparound across the Link TRB (63 usable slots flips cycle bit).
        let in_pa = arena_pa + core::mem::offset_of!(DbcDmaArena, in_ring) as u64;
        for i in 0..80 {
            if i == RING_TRBS - 1 {
                let original = arena.in_ring;
                assert_eq!(dbc.write_bytes(&ctrl, b"busy"), 0);
                assert_eq!(arena.in_ring, original);
                for (slot, event) in arena.event_ring[..17].iter_mut().enumerate() {
                    *event = Trb {
                        param: in_pa + (slot * core::mem::size_of::<Trb>()) as u64,
                        status: 1 << 24,
                        control: (TRB_TYPE_TRANSFER_EVENT << 10) | (3 << 16) | TRB_FLAG_CYCLE,
                    };
                }
                assert_eq!(dbc.drain_events(&ctrl, |_| unreachable!()), 17);
            }
            let msg = format!("CorgOS-XPS8970-line-{i}\n");
            assert_eq!(dbc.write_bytes(&ctrl, msg.as_bytes()), msg.len());
        }
        assert_eq!(dbc.tx_submitted, 80);
        assert_eq!(*ctrl.doorbell_in_hits.borrow(), 80);
        assert!(!dbc.in_ring.cycle, "Link TRB must toggle producer cycle bit after 63 TRBs");
        assert_eq!(
            arena.in_ring[RING_TRBS - 1].control & TRB_FLAG_CYCLE,
            TRB_FLAG_CYCLE
        );

        // Post RX buffer and simulate host sending "uname\n" via a Bulk `OUT` Transfer Event.
        dbc.post_rx_buffer(&ctrl, 0, 1024);
        assert_eq!(*ctrl.doorbell_out_hits.borrow(), 1);
        arena.rx_buf[..6].copy_from_slice(b"uname\n");
        arena.event_ring[17] = Trb {
            param: arena_pa,
            status: (1 << 24) | (1024 - 6), // Success, residual = 1018 (6 bytes received)
            control: (TRB_TYPE_TRANSFER_EVENT << 10) | (2 << 16) | TRB_FLAG_CYCLE,
        };
        arena.event_ring[18] = Trb {
            param: in_pa + 17 * core::mem::size_of::<Trb>() as u64,
            status: 1 << 24,
            control: (TRB_TYPE_TRANSFER_EVENT << 10) | (3 << 16) | TRB_FLAG_CYCLE,
        };

        let mut received = Vec::new();
        let evs = dbc.drain_events(&ctrl, |bytes| received.extend_from_slice(bytes));
        assert_eq!(evs, 2);
        assert_eq!(received, b"uname\n");
        assert_eq!(dbc.tx_completed, 18);
        assert_eq!(dbc.rx_bytes, 6);

        // Repeated polling must not replace the in-flight transfer. A short
        // completion uses its requested span, including a nonzero offset.
        dbc.post_rx_buffer(&ctrl, 7, 8);
        dbc.post_rx_buffer(&ctrl, 0, 512);
        assert_eq!(*ctrl.doorbell_out_hits.borrow(), 2);
        arena.rx_buf[7..10].copy_from_slice(b"abc");
        arena.event_ring[19] = Trb {
            status: (13 << 24) | 5,
            ..arena.event_ring[17]
        };
        assert_eq!(dbc.drain_events(&ctrl, |bytes| assert_eq!(bytes, b"abc")), 1);
        assert_eq!(dbc.rx_bytes, 9);
    }
}
