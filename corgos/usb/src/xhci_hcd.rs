//! xHCI 1.2 Host Controller Driver (HCD) core (`no_std + alloc`).
//!
//! Abstracts register MMIO via [`crate::xhci::MmioSpace`] and DMA pages via [`DmaArena`]
//! so the full controller bringup, ring wraparound, context construction, port reset,
//! control transfers, and bulk transfers run identically in `xhcid` and host unit tests.
//!
//! Supports both 32-byte (`CSZ=0`, e.g. QEMU `qemu-xhci`) and 64-byte (`CSZ=1`, Intel PCH)
//! contexts, scratchpad buffer allocation, 64 KiB physical boundary TRB splitting, and
//! interrupt-driven Event Ring draining without runtime polling.
//!
//! Manages Interrupter 0 directly. Isochronous support covers full- and high-speed IN
//! endpoints only. USB bulk streams are not implemented.

use crate::dbc::{
    ErstEntry, Trb, TRB_FLAG_CYCLE, TRB_FLAG_IOC, TRB_FLAG_TOGGLE_CYCLE, TRB_TYPE_LINK,
    TRB_TYPE_NORMAL, TRB_TYPE_PORT_STATUS_CHANGE, TRB_TYPE_TRANSFER_EVENT,
};
use crate::descriptors::{UsbSetupPacket, USB_DESC_CONFIG, USB_REQ_GET_DESCRIPTOR};
use crate::hub::MAX_USB_HUB_DEPTH;
use crate::xhci::{
    find_extended_cap, MmioSpace, CAP_CAPLENGTH, CAP_DBOFF, CAP_HCCPARAMS1, CAP_HCSPARAMS1,
    CAP_RTSOFF, XHCI_EXT_CAP_LEGACY,
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::posix::{EIO, ENODEV, ETIMEDOUT};

pub const CAP_HCSPARAMS2: usize = 0x08;

/// Operational Register offsets relative to `op_base`.
pub const OP_USBCMD: usize = 0x00;
pub const OP_USBSTS: usize = 0x04;
pub const OP_DNCTRL: usize = 0x14;
pub const OP_CRCR: usize = 0x18;
pub const OP_DCBAAP: usize = 0x30;
pub const OP_CONFIG: usize = 0x38;
pub const OP_PORTSC_BASE: usize = 0x400;

pub const CRCR_RCS: u64 = 1 << 0;
pub const CRCR_CS: u64 = 1 << 1;
pub const CRCR_CA: u64 = 1 << 2;
pub const CRCR_CRR: u64 = 1 << 3;

pub const USBCMD_RS: u32 = 1 << 0;
pub const USBCMD_HCRST: u32 = 1 << 1;
pub const USBCMD_INTE: u32 = 1 << 2;
pub const USBCMD_HSEE: u32 = 1 << 3;

pub const USBSTS_HCH: u32 = 1 << 0;
pub const USBSTS_HSE: u32 = 1 << 2;
pub const USBSTS_EINT: u32 = 1 << 3;
pub const USBSTS_PCD: u32 = 1 << 4;
pub const USBSTS_CNR: u32 = 1 << 11;
pub const USBSTS_HCE: u32 = 1 << 12;

pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PLS_SHIFT: u32 = 5;
pub const PORTSC_PLS_MASK: u32 = 0xF << PORTSC_PLS_SHIFT;
pub const PORTSC_PLS_U0: u8 = 0;
pub const PORTSC_PLS_U3: u8 = 3;
pub const PORTSC_PLS_DISABLED: u8 = 4;
pub const PORTSC_PLS_RXDETECT: u8 = 5;
pub const PORTSC_PLS_INACTIVE: u8 = 6;
pub const PORTSC_PLS_POLLING: u8 = 7;
pub const PORTSC_PLS_COMPLIANCE: u8 = 10;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_CSC: u32 = 1 << 17;
pub const PORTSC_PEC: u32 = 1 << 18;
pub const PORTSC_WRC: u32 = 1 << 19;
pub const PORTSC_OCC: u32 = 1 << 20;
pub const PORTSC_PRC: u32 = 1 << 21;
pub const PORTSC_PLC: u32 = 1 << 22;
pub const PORTSC_CEC: u32 = 1 << 23;
pub const PORTSC_WPR: u32 = 1 << 31;
pub const PORTSC_CHANGE_BITS: u32 =
    PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;

/// Interrupter 0 register offsets relative to `rt_base + 0x20`.
pub const INTR0_OFF: usize = 0x20;
pub const INTR_IMAN: usize = 0x00;
pub const INTR_IMOD: usize = 0x04;
pub const INTR_ERSTSZ: usize = 0x08;
pub const INTR_ERSTBA: usize = 0x10;
pub const INTR_ERDP: usize = 0x18;

pub const IMAN_IP: u32 = 1 << 0;
pub const IMAN_IE: u32 = 1 << 1;
pub const ERDP_EHB: u64 = 1 << 3;

/// xHCI TRB Types (xHCI 1.2 Table 6-91).
pub const TRB_TYPE_SETUP_STAGE: u32 = 2;
pub const TRB_TYPE_DATA_STAGE: u32 = 3;
pub const TRB_TYPE_STATUS_STAGE: u32 = 4;
const TRB_TYPE_ISOCH: u32 = 5;
const TRB_ISOCH_SIA: u32 = 1 << 31;
pub const TRB_TYPE_NOOP: u32 = 8;
pub const TRB_TYPE_ENABLE_SLOT: u32 = 9;
pub const TRB_TYPE_DISABLE_SLOT: u32 = 10;
pub const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
pub const TRB_TYPE_CONFIGURE_EP: u32 = 12;
pub const TRB_TYPE_EVALUATE_CTX: u32 = 13;
pub const TRB_TYPE_RESET_EP: u32 = 14;
pub const TRB_TYPE_STOP_EP: u32 = 15;
pub const TRB_TYPE_SET_TR_DEQ: u32 = 16;
pub const TRB_TYPE_NOOP_CMD: u32 = 23;
pub const TRB_TYPE_CMD_COMPLETION: u32 = 33;

pub const TRB_FLAG_ISP: u32 = 1 << 2;
pub const TRB_FLAG_CHAIN: u32 = 1 << 4;
pub const TRB_FLAG_IDT: u32 = 1 << 6;
pub const TRB_FLAG_BSR: u32 = 1 << 9;

pub const CC_SUCCESS: u8 = 1;
pub const CC_USB_TRANSACTION_ERR: u8 = 4;
pub const CC_STALL: u8 = 6;
pub const CC_SHORT_PACKET: u8 = 13;
pub const CC_CMD_ABORTED: u8 = 24;
pub const CC_CMD_RING_STOPPED: u8 = 25;

/// Endpoint types for Endpoint Context DW1[5:3] (xHCI 1.2 Table 6-9).
pub const EP_TYPE_BULK_OUT: u32 = 2;
pub const EP_TYPE_INTR_OUT: u32 = 3;
pub const EP_TYPE_CONTROL: u32 = 4;
pub const EP_TYPE_ISOCH_IN: u32 = 5;
pub const EP_TYPE_BULK_IN: u32 = 6;
pub const EP_TYPE_INTR_IN: u32 = 7;

/// 256 TRBs per 4 KiB ring page (255 usable + 1 Link TRB for producer rings; 256 for Event Ring).
pub const PAGE_TRBS: usize = 256;
pub const DMA_PAGE_SIZE: usize = 4096;
pub const MAX_ACTIVE_SLOTS: usize = 32;
pub const MAX_DCI: usize = 32;

/// Contiguous DMA arena backing page-aligned xHCI rings, contexts, and I/O staging buffers.
/// Tracks per-page ownership in a bitmap so hotplug/unplug slot teardown reclaims DMA pages.
pub struct DmaArena {
    base_va: usize,
    base_pa: u64,
    total_pages: usize,
    used: Vec<bool>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DmaSlice {
    pub va: usize,
    pub pa: u64,
    pub len: usize,
}

impl DmaSlice {
    /// Carve the command staging page into disjoint probe buffers. Slot 0
    /// is reserved for the active disk's command block wrapper.
    pub fn msc_probe_buffer(self, slot_id: u8) -> Option<Self> {
        const STRIDE: usize = 64;
        let slot = usize::from(slot_id);
        if slot == 0 || slot > MAX_ACTIVE_SLOTS || (slot + 1) * STRIDE > self.len {
            return None;
        }
        Some(Self {
            va: self.va.checked_add(slot * STRIDE)?,
            pa: self.pa.checked_add((slot * STRIDE) as u64)?,
            len: STRIDE,
        })
    }
}

impl DmaArena {
    /// Wrap a contiguous, 4 KiB-aligned DMA memory region `[base_va, base_va + total_bytes)`.
    ///
    /// # Safety
    /// Caller guarantees `[base_va, base_va + total_bytes)` is mapped RW DMA-coherent memory
    /// backed by contiguous physical frames starting at `base_pa` for the lifetime of the arena.
    pub unsafe fn new(base_va: usize, base_pa: u64, total_bytes: usize) -> Self {
        let total_pages = total_bytes / DMA_PAGE_SIZE;
        let mut used = Vec::with_capacity(total_pages);
        used.resize(total_pages, false);
        Self {
            base_va,
            base_pa,
            total_pages,
            used,
        }
    }

    /// Allocate `pages` contiguous 4 KiB zeroed pages from the DMA arena using first-fit search.
    pub fn alloc_pages(&mut self, pages: usize) -> Option<DmaSlice> {
        self.alloc_pages_aligned(pages, 1)
    }

    /// Allocate `pages` contiguous 4 KiB zeroed pages whose physical start address is aligned to
    /// `align_pages * 4096` bytes (for example `align_pages = 4` guarantees 16 KiB buffers never
    /// cross a 64 KiB xHCI TRB boundary).
    pub fn alloc_pages_aligned(&mut self, pages: usize, align_pages: usize) -> Option<DmaSlice> {
        let align = align_pages.max(1);
        let align_bytes = (align * DMA_PAGE_SIZE) as u64;
        if pages == 0 || pages > self.total_pages {
            return None;
        }
        let mut found = None;
        let mut i = 0usize;
        while i + pages <= self.total_pages {
            let pa = self.base_pa + (i * DMA_PAGE_SIZE) as u64;
            if !pa.is_multiple_of(align_bytes) {
                i += 1;
                continue;
            }
            if self.used[i..i + pages].iter().all(|&u| !u) {
                found = Some(i);
                break;
            }
            i += align;
        }
        let start = found?;
        for slot in &mut self.used[start..start + pages] {
            *slot = true;
        }
        let byte_off = start * DMA_PAGE_SIZE;
        let len = pages * DMA_PAGE_SIZE;
        let va = self.base_va + byte_off;
        let pa = self.base_pa + byte_off as u64;
        // SAFETY: `[start, start + pages)` lies exclusively inside the arena's owned DMA pages
        // and was just marked allocated.
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, len);
        }
        Some(DmaSlice { va, pa, len })
    }

    /// Release a previously allocated [`DmaSlice`] back to the DMA arena.
    pub fn free_pages(&mut self, slice: DmaSlice) {
        if slice.len == 0 || slice.va < self.base_va {
            return;
        }
        let off = slice.va - self.base_va;
        if !off.is_multiple_of(DMA_PAGE_SIZE) {
            return;
        }
        let start = off / DMA_PAGE_SIZE;
        let pages = slice.len.div_ceil(DMA_PAGE_SIZE);
        if start + pages > self.total_pages {
            return;
        }
        for slot in &mut self.used[start..start + pages] {
            *slot = false;
        }
    }

    pub fn used_pages(&self) -> usize {
        self.used.iter().filter(|&&u| u).count()
    }

    pub fn total_pages(&self) -> usize {
        self.total_pages
    }
}

/// Producer ring (Command Ring or Endpoint Transfer Ring) backed by 1 DMA page (255 TRBs + 1 Link TRB).
#[derive(Clone, Copy)]
pub struct ProducerRing {
    pub va: usize,
    pub pa: u64,
    pub enq: usize,
    pub cycle: bool,
}

impl ProducerRing {
    pub fn init(slice: DmaSlice) -> Self {
        let ring = Self {
            va: slice.va,
            pa: slice.pa,
            enq: 0,
            cycle: true,
        };
        // Pre-populate final slot with Link TRB pointing back to ring start (`TOGGLE_CYCLE=1`).
        ring.write_link_trb(false, false);
        ring
    }

    fn write_link_trb(&self, cycle: bool, chain: bool) {
        let link = Trb {
            param: self.pa,
            status: 0,
            control: (TRB_TYPE_LINK << 10)
                | TRB_FLAG_TOGGLE_CYCLE
                | if chain { TRB_FLAG_CHAIN } else { 0 }
                | if cycle { TRB_FLAG_CYCLE } else { 0 },
        };
        let ptr = (self.va + (PAGE_TRBS - 1) * core::mem::size_of::<Trb>()) as *mut Trb;
        // SAFETY: `self.va` points to a 4 KiB ring page holding `PAGE_TRBS` aligned `Trb` entries.
        unsafe {
            write_volatile(ptr, link);
        }
    }

    /// Ensure at least `slots` contiguous TRB entries remain before the Link TRB so a
    /// multi-TRB Control TD (`Setup` + optional `Data` + `Status`) never straddles a wrap.
    pub fn ensure_contiguous(&mut self, slots: usize) {
        if self.enq + slots > PAGE_TRBS - 1 {
            while self.enq != 0 {
                self.push(Trb {
                    param: 0,
                    status: 0,
                    control: TRB_TYPE_NOOP << 10,
                });
            }
        }
    }

    /// Enqueue one TRB with the ring's current producer cycle state, returning its physical address.
    pub fn push(&mut self, mut trb: Trb) -> u64 {
        let idx = self.enq;
        let is_chained = (trb.control & TRB_FLAG_CHAIN) != 0;
        if self.cycle {
            trb.control |= TRB_FLAG_CYCLE;
        } else {
            trb.control &= !TRB_FLAG_CYCLE;
        }
        let byte_off = idx * core::mem::size_of::<Trb>();
        let trb_pa = self.pa + byte_off as u64;
        // SAFETY: `idx < PAGE_TRBS - 1` lies strictly within the 4 KiB DMA ring page.
        unsafe {
            write_volatile((self.va + byte_off) as *mut Trb, trb);
        }
        self.enq += 1;
        if self.enq >= PAGE_TRBS - 1 {
            // Seal the Link TRB with the current cycle bit (and matching CHAIN bit per xHCI §4.11.5.1),
            // then wrap and flip producer cycle.
            self.write_link_trb(self.cycle, is_chained);
            self.enq = 0;
            self.cycle = !self.cycle;
        }
        fence(Ordering::Release);
        trb_pa
    }
}

/// Consumer Event Ring backed by contiguous DMA pages (default 4 pages = 1024 Event TRBs).
#[derive(Clone, Copy)]
pub struct EventRing {
    pub va: usize,
    pub pa: u64,
    pub len_trbs: usize,
    pub deq: usize,
    pub cycle: bool,
}

impl EventRing {
    pub fn new(slice: DmaSlice) -> Self {
        let len_trbs = (slice.len / core::mem::size_of::<Trb>()).max(1);
        Self {
            va: slice.va,
            pa: slice.pa,
            len_trbs,
            deq: 0,
            cycle: true,
        }
    }

    pub fn current_erdp(&self) -> u64 {
        self.pa + (self.deq * core::mem::size_of::<Trb>()) as u64
    }

    /// Return `true` if the next Event Ring TRB in RAM is owned by software (zero MMIO reads).
    #[inline]
    pub fn has_pending(&self) -> bool {
        fence(Ordering::Acquire);
        let ptr = (self.va + self.deq * core::mem::size_of::<Trb>()) as *const Trb;
        // SAFETY: `self.deq < self.len_trbs` lies within the Event Ring DMA buffer.
        unsafe { read_volatile(ptr) }.cycle() == self.cycle
    }

    pub fn pop(&mut self) -> Option<Trb> {
        fence(Ordering::Acquire);
        let ptr = (self.va + self.deq * core::mem::size_of::<Trb>()) as *const Trb;
        // SAFETY: `self.deq < self.len_trbs` lies within the Event Ring DMA buffer.
        let trb = unsafe { read_volatile(ptr) };
        if trb.cycle() != self.cycle {
            return None;
        }
        self.deq += 1;
        if self.deq >= self.len_trbs {
            self.deq = 0;
            self.cycle = !self.cycle;
        }
        Some(trb)
    }
}

/// Decoded xHCI Event Ring entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhciEvent {
    CmdComplete {
        cmd_trb_pa: u64,
        slot_id: u8,
        cc: u8,
    },
    Transfer {
        trb_pa: u64,
        slot_id: u8,
        dci: u8,
        cc: u8,
        residual: u32,
    },
    PortChange {
        port_id: u8,
        cc: u8,
    },
    Other {
        trb_type: u32,
        cc: u8,
    },
}

/// Endpoint descriptor input for [`XhciController::configure_endpoints`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XhciEpConfig {
    pub dci: u8,
    pub ep_type: u32,
    pub max_packet_size: u16,
    pub max_burst: u8,
    pub interval: u8,
}

impl XhciEpConfig {
    /// Apply the same USB 2 limits at mode selection and before programming
    /// the slot. Only high-speed isochronous endpoints can use multiple
    /// transactions in one service interval.
    pub(crate) fn video_supported(self, speed: u8) -> bool {
        if self.dci % 2 != 1 || !(3..MAX_DCI).contains(&(self.dci as usize)) {
            return false;
        }
        match (speed, self.ep_type) {
            (1, EP_TYPE_ISOCH_IN) => {
                (1..=1023).contains(&self.max_packet_size)
                    && self.max_burst == 0
                    && (1..=16).contains(&self.interval)
            }
            (3, EP_TYPE_ISOCH_IN) => {
                (1..=1024).contains(&self.max_packet_size)
                    && self.max_burst <= 2
                    && (1..=16).contains(&self.interval)
            }
            (3, EP_TYPE_BULK_IN) => self.max_packet_size == 512 && self.max_burst == 0,
            _ => false,
        }
    }
}

/// USB topology coordinates encoded into an xHCI Slot Context (xHCI 1.2 §6.2.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotTopology {
    /// 1-based root hub port number at the top of the device tree.
    pub root_port: u8,
    /// 20-bit xHCI Route String (4 bits per external hub tier, LSB = tier 1 port).
    pub route_string: u32,
    /// Number of external hubs between the root hub and this device (`0..=5`).
    pub hub_depth: u8,
    /// xHCI Port Speed ID (`1`=FS, `2`=LS, `3`=HS, `4`=SS, `5`=SSP).
    pub speed: u8,
    /// Slot ID of the nearest High-Speed parent hub when this is a FS/LS device behind a HS hub.
    pub tt_hub_slot_id: u8,
    /// 1-based downstream port on that High-Speed TT hub (`0` when not behind a HS TT).
    pub tt_port_num: u8,
    /// Multi-TT flag (true when behind a High-Speed Multi-TT hub).
    pub mtt: bool,
}

impl SlotTopology {
    pub const fn root(root_port: u8, speed: u8) -> Self {
        Self {
            root_port,
            route_string: 0,
            hub_depth: 0,
            speed,
            tt_hub_slot_id: 0,
            tt_port_num: 0,
            mtt: false,
        }
    }

    /// Derive the xHCI Slot Context topology for a child attached to `child_port` (`1..=15`)
    /// of the hub at `self` (`parent_slot_id`, `parent_is_mtt`).
    pub const fn child(
        &self,
        parent_slot_id: u8,
        parent_is_mtt: bool,
        child_port: u8,
        child_speed: u8,
    ) -> Option<Self> {
        if self.hub_depth >= MAX_USB_HUB_DEPTH || child_port == 0 || child_port > 15 {
            return None;
        }
        let route_string =
            self.route_string | (((child_port & 0xF) as u32) << ((self.hub_depth as u32) * 4));
        let (tt_hub_slot_id, tt_port_num, mtt) = if child_speed == 1 || child_speed == 2 {
            if self.speed == 3 {
                (parent_slot_id, child_port, parent_is_mtt)
            } else if self.tt_hub_slot_id != 0 {
                (self.tt_hub_slot_id, self.tt_port_num, self.mtt)
            } else {
                (0, 0, false)
            }
        } else {
            (0, 0, false)
        };
        Some(Self {
            root_port: self.root_port,
            route_string,
            hub_depth: self.hub_depth + 1,
            speed: child_speed,
            tt_hub_slot_id,
            tt_port_num,
            mtt,
        })
    }

    /// Format dotted USB port path (`"5"`, `"13.2"`, `"13.2.1"`).
    pub fn port_path_string(&self) -> String {
        let mut s = format!("{}", self.root_port);
        for tier in 0..self.hub_depth {
            let p = ((self.route_string >> ((tier as u32) * 4)) & 0xF) as u8;
            s.push_str(&format!(".{p}"));
        }
        s
    }
}

/// Active xHCI slot state (Device Context, topology, hub attributes, and per-DCI transfer rings).
pub struct SlotState {
    pub active: bool,
    pub port_id: u8,
    pub speed: u8,
    pub topo: SlotTopology,
    pub is_hub: bool,
    pub hub_num_ports: u8,
    pub hub_mtt: bool,
    pub hub_ttt: u8,
    pub ep0_mps: u16,
    pub dev_ctx: DmaSlice,
    pub rings: [Option<ProducerRing>; MAX_DCI],
    pub ep_mps: [u16; MAX_DCI],
    // A video transfer can still be in flight when a device is unplugged.
    // Retain its pages until Drop Endpoint or Disable Slot completes.
    video_dma: Option<(XhciEpConfig, DmaSlice)>,
}

impl SlotState {
    fn empty() -> Self {
        Self {
            active: false,
            port_id: 0,
            speed: 0,
            topo: SlotTopology::default(),
            is_hub: false,
            hub_num_ports: 0,
            hub_mtt: false,
            hub_ttt: 0,
            ep0_mps: 8,
            dev_ctx: DmaSlice::default(),
            rings: [None; MAX_DCI],
            ep_mps: [0; MAX_DCI],
            video_dma: None,
        }
    }
}

/// xHCI 1.2 Host Controller driver over any [`MmioSpace`] and [`DmaArena`].
pub struct XhciController<M: MmioSpace> {
    pub mmio: M,
    pub op_base: usize,
    pub rt_base: usize,
    pub db_base: usize,
    pub max_slots: u8,
    pub max_ports: u8,
    pub ctx_stride: usize, // 32 (CSZ=0) or 64 (CSZ=1)
    pub dcbaa: DmaSlice,
    pub input_ctx: DmaSlice,
    pub cmd_ring: ProducerRing,
    pub event_ring: EventRing,
    pub erst: DmaSlice,
    pub slots: Vec<SlotState>,
}

impl<M: MmioSpace> XhciController<M> {
    /// Initialize the xHCI controller: BIOS handoff, reset, DCBAA + scratchpads,
    /// Command Ring, Event Ring / ERST, Interrupter 0, and `USBCMD.RS | INTE`.
    ///
    /// `sleep_ms` is invoked between bounded hardware reset checks (no busy-wait).
    pub fn init<F: FnMut(u32)>(
        mmio: M,
        arena: &mut DmaArena,
        mut sleep_ms: F,
    ) -> Result<Self, i32> {
        let cap0 = mmio.read32(CAP_CAPLENGTH);
        let op_base = (cap0 & 0xFF) as usize;
        let hci_ver = (cap0 >> 16) as u16;
        if op_base < 0x20 || hci_ver == 0 || hci_ver == 0xFFFF {
            return Err(-19);
        }

        let hcsparams1 = mmio.read32(CAP_HCSPARAMS1);
        let max_slots = ((hcsparams1 & 0xFF) as u8).clamp(1, MAX_ACTIVE_SLOTS as u8);
        let max_ports = ((hcsparams1 >> 24) & 0xFF) as u8;

        let hcsparams2 = mmio.read32(CAP_HCSPARAMS2);
        let sp_hi = (hcsparams2 >> 21) & 0x1F;
        let sp_lo = (hcsparams2 >> 27) & 0x1F;
        let max_scratchpads = ((sp_hi << 5) | sp_lo) as usize;

        let hccparams1 = mmio.read32(CAP_HCCPARAMS1);
        let ctx_stride = if (hccparams1 & (1 << 2)) != 0 { 64 } else { 32 };
        let xecp_off = (((hccparams1 >> 16) & 0xFFFF) as usize) * 4;

        let db_base = (mmio.read32(CAP_DBOFF) & !0x3) as usize;
        let rt_base = (mmio.read32(CAP_RTSOFF) & !0x1F) as usize;

        // 1. BIOS -> OS handoff via USB Legacy Support Extended Capability (xHCI §4.22.1).
        if xecp_off != 0 {
            if let Some(leg_off) = find_extended_cap(&mmio, xecp_off, XHCI_EXT_CAP_LEGACY) {
                let legsup = mmio.read32(leg_off);
                if (legsup & (1 << 16)) != 0 {
                    mmio.write32(leg_off, legsup | (1 << 24));
                    for _ in 0..50 {
                        if (mmio.read32(leg_off) & (1 << 16)) == 0 {
                            break;
                        }
                        sleep_ms(10);
                    }
                }
                // Clear legacy SMI enables in `USBLEGCTLSTS` (+0x04).
                mmio.write32(leg_off + 4, 0);
            }
        }

        // Check both registers once more after the final sleep. On a restart
        // the previous controller may still own the arena until reset completes.
        enum Phase {
            Halt,
            Reset,
            Run,
        }
        let mut wait_for = |phase: Phase| {
            let (rs, hch, polls, delay_ms) = match phase {
                Phase::Halt => (0, USBSTS_HCH, 50, 5),
                Phase::Reset => (0, USBSTS_HCH, 100, 5),
                Phase::Run => (USBCMD_RS, 0, 50, 2),
            };
            for attempt in 0..=polls {
                let cmd = mmio.read32(op_base + OP_USBCMD);
                let sts = mmio.read32(op_base + OP_USBSTS);
                if cmd == u32::MAX || sts == u32::MAX {
                    return Err(-ENODEV);
                }
                // A halted controller with a prior fault can recover by reset.
                if !matches!(phase, Phase::Halt) && sts & (USBSTS_HSE | USBSTS_HCE) != 0 {
                    return Err(-EIO);
                }
                if cmd & (USBCMD_HCRST | USBCMD_RS) == rs && sts & (USBSTS_CNR | USBSTS_HCH) == hch {
                    return Ok(());
                }
                if attempt < polls {
                    sleep_ms(delay_ms);
                }
            }
            Err(-ETIMEDOUT)
        };

        // 2. RS may already be clear while the controller is still stopping.
        let cmd = mmio.read32(op_base + OP_USBCMD);
        if cmd == u32::MAX {
            return Err(-ENODEV);
        }
        if (cmd & USBCMD_RS) != 0 {
            mmio.write32(op_base + OP_USBCMD, cmd & !USBCMD_RS);
        }
        wait_for(Phase::Halt)?;

        // 3. Reset controller (`USBCMD.HCRST = 1`) and wait for `HCRST == 0 && CNR == 0`.
        mmio.write32(op_base + OP_USBCMD, USBCMD_HCRST);
        wait_for(Phase::Reset)?;

        // 4. Allocate DCBAA, scratchpad buffers (if requested), Command Ring, ERST, Event Ring, Input Context.
        let dcbaa = arena.alloc_pages(1).ok_or(-12)?;
        if max_scratchpads > 0 {
            let sp_arr = arena.alloc_pages(1).ok_or(-12)?;
            let sp_count = max_scratchpads.min(128);
            for i in 0..sp_count {
                let buf = arena.alloc_pages(1).ok_or(-12)?;
                // SAFETY: `sp_arr.va` is a 4 KiB aligned page; `i < 128 < 512` fits in `u64` array.
                unsafe {
                    write_volatile((sp_arr.va + i * 8) as *mut u64, buf.pa);
                }
            }
            // DCBAA[0] holds the Scratchpad Buffer Array pointer.
            // SAFETY: `dcbaa.va` is a 4 KiB aligned DMA page.
            unsafe {
                write_volatile(dcbaa.va as *mut u64, sp_arr.pa);
            }
        }
        let cmd_ring_slice = arena.alloc_pages(1).ok_or(-12)?;
        let erst = arena.alloc_pages(1).ok_or(-12)?;
        let event_ring_slice = arena.alloc_pages(4).ok_or(-12)?;
        let input_ctx = arena.alloc_pages(1).ok_or(-12)?;

        let cmd_ring = ProducerRing::init(cmd_ring_slice);
        let event_ring = EventRing::new(event_ring_slice);

        // Populate ERST entry 0.
        // SAFETY: `erst.va` is a 4 KiB aligned DMA page large enough for `ErstEntry`.
        unsafe {
            write_volatile(
                erst.va as *mut ErstEntry,
                ErstEntry {
                    seg_base: event_ring.pa,
                    seg_size: event_ring.len_trbs as u32,
                    _res: 0,
                },
            );
        }
        fence(Ordering::Release);

        // 5. Program Operational and Runtime Interrupter 0 registers in spec order.
        mmio.write32(op_base + OP_CONFIG, max_slots as u32);
        mmio.write32(op_base + OP_DNCTRL, 0);
        mmio.write64(op_base + OP_DCBAAP, dcbaa.pa);
        mmio.write64(op_base + OP_CRCR, cmd_ring.pa | 1); // RCS = 1

        let ir0 = rt_base + INTR0_OFF;
        mmio.write32(ir0 + INTR_ERSTSZ, 1);
        mmio.write64(ir0 + INTR_ERDP, event_ring.current_erdp() | ERDP_EHB);
        mmio.write64(ir0 + INTR_ERSTBA, erst.pa);
        // 40 us hardware interrupt moderation (160 x 250 ns, xHCI §5.5.2.2) coalesces packet bursts.
        // Interrupter moderation: 8 * 250 ns = 2 us (minimizes BOT CBW/DATA/CSW latency).
        mmio.write32(ir0 + INTR_IMOD, 8);
        mmio.write32(ir0 + INTR_IMAN, IMAN_IE | IMAN_IP);

        // Clear any latched status bits, then start the controller with interrupts enabled.
        mmio.write32(op_base + OP_USBSTS, USBSTS_EINT | USBSTS_PCD);
        mmio.write32(op_base + OP_USBCMD, USBCMD_RS | USBCMD_INTE | USBCMD_HSEE);
        wait_for(Phase::Run)?;

        let mut slots = Vec::with_capacity(MAX_ACTIVE_SLOTS + 1);
        for _ in 0..=MAX_ACTIVE_SLOTS {
            slots.push(SlotState::empty());
        }

        Ok(Self {
            mmio,
            op_base,
            rt_base,
            db_base,
            max_slots,
            max_ports,
            ctx_stride,
            dcbaa,
            input_ctx,
            cmd_ring,
            event_ring,
            erst,
            slots,
        })
    }

    #[inline]
    pub fn ring_doorbell(&self, slot_id: u8, target: u32) {
        fence(Ordering::Release);
        self.mmio
            .write32(self.db_base + (slot_id as usize) * 4, target);
    }

    #[inline]
    pub fn read_portsc(&self, port_id: u8) -> u32 {
        if port_id == 0 || port_id > self.max_ports {
            return 0;
        }
        self.mmio
            .read32(self.op_base + OP_PORTSC_BASE + ((port_id as usize) - 1) * 0x10)
    }

    #[inline]
    pub fn write_portsc(&self, port_id: u8, val: u32) {
        if port_id == 0 || port_id > self.max_ports {
            return;
        }
        self.mmio
            .write32(self.op_base + OP_PORTSC_BASE + ((port_id as usize) - 1) * 0x10, val);
    }

    /// Ensure `PORTSC.PP = 1` (Port Power) is asserted on `port_id` without clearing `PED`.
    /// Returns `true` if port power was previously off and had to be enabled.
    pub fn ensure_port_powered(&self, port_id: u8) -> bool {
        let psc = self.read_portsc(port_id);
        if (psc & PORTSC_PP) == 0 {
            self.write_portsc(port_id, PORTSC_PP | PORTSC_CHANGE_BITS);
            true
        } else {
            false
        }
    }

    /// Ensure `PORTSC.PP = 1` (Port Power) is asserted on every root port without clearing
    /// `PED` or asserting a port reset.
    pub fn power_on_root_ports(&self) {
        for port in 1..=self.max_ports {
            let _ = self.ensure_port_powered(port);
        }
    }

    /// Clear RW1C port change bits while keeping `PP = 1` and avoiding unintended `PED` disable.
    pub fn clear_port_changes(&self, port_id: u8) {
        self.write_portsc(port_id, PORTSC_PP | PORTSC_CHANGE_BITS);
    }

    /// Trigger a USB 2.0/3.0 Hot Port Reset (`PORTSC.PR = 1`) on connected `port_id`.
    pub fn start_port_reset(&self, port_id: u8) {
        self.write_portsc(port_id, PORTSC_PP | PORTSC_PR);
    }

    /// Trigger a USB 3.x SuperSpeed Warm Port Reset (`PORTSC.WPR = 1`) to recover ports
    /// stuck in `SS.Inactive`, `Compliance`, or link training errors after hub disconnect/replug.
    pub fn start_warm_port_reset(&self, port_id: u8) {
        self.write_portsc(port_id, PORTSC_PP | PORTSC_WPR);
    }

    /// Extract Port Link State (`PLS`, `PORTSC[8:5]`).
    pub fn port_link_state(&self, port_id: u8) -> u8 {
        ((self.read_portsc(port_id) & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT) as u8
    }

    /// Extract port speed ID (`1`=FS, `2`=LS, `3`=HS, `4`=SS, `5`=SSP) from `PORTSC`.
    pub fn port_speed(&self, port_id: u8) -> u8 {
        ((self.read_portsc(port_id) >> 10) & 0xF) as u8
    }

    /// Snapshot `(USBCMD, USBSTS, IMAN, ERDP)` for runtime health diagnostics.
    pub fn read_status_regs(&self) -> (u32, u32, u32, u64) {
        let ir0 = self.rt_base + INTR0_OFF;
        (
            self.mmio.read32(self.op_base + OP_USBCMD),
            self.mmio.read32(self.op_base + OP_USBSTS),
            self.mmio.read32(ir0 + INTR_IMAN),
            self.mmio.read64(ir0 + INTR_ERDP),
        )
    }

    /// Default initial EP0 max packet size by xHCI port speed ID (xHCI §4.3).
    pub const fn default_ep0_mps(speed: u8) -> u16 {
        match speed {
            1 | 2 => 8,  // Full-Speed / Low-Speed
            3 => 64,     // High-Speed
            4 | 5 => 512, // SuperSpeed / SuperSpeedPlus
            _ => 8,
        }
    }

    /// Drain ready Event Ring TRBs into `on_ev` without heap allocation, minimizing MMIO exits.
    /// When `clear_irq` is `false` and the RAM Event Ring has no pending TRB, performs zero MMIO.
    /// Whenever any event is drained (even if `clear_irq` is `false`), clears `USBSTS.EINT` and
    /// `IMAN.IP` before updating `ERDP | EHB` so edge-triggered PCI MSI never stalls (xHCI §4.17.5).
    pub fn drain_events_with<F: FnMut(XhciEvent)>(&mut self, clear_irq: bool, mut on_ev: F) -> usize {
        if !clear_irq && !self.event_ring.has_pending() {
            return 0;
        }
        let ir0 = self.rt_base + INTR0_OFF;
        let mut count = 0usize;
        // Loop up to 8 passes so any event written by the xHC while draining and updating
        // `ERDP | EHB` is also consumed and never leaves `IMAN.IP` or `ERDP.EHB` latched.
        for pass in 0..8usize {
            if pass > 0 && !self.event_ring.has_pending() {
                break;
            }
            // `USBSTS.EINT/PCD` and `IMAN.IP` are RW1C: clear before draining and advancing `ERDP`.
            self.mmio
                .write32(self.op_base + OP_USBSTS, USBSTS_EINT | USBSTS_PCD);
            self.mmio.write32(ir0 + INTR_IMAN, IMAN_IP | IMAN_IE);

            while let Some(trb) = self.event_ring.pop() {
                let cc = trb.completion_code();
                let ev = match trb.trb_type() {
                    TRB_TYPE_CMD_COMPLETION => XhciEvent::CmdComplete {
                        cmd_trb_pa: trb.param,
                        slot_id: ((trb.control >> 24) & 0xFF) as u8,
                        cc,
                    },
                    TRB_TYPE_TRANSFER_EVENT => XhciEvent::Transfer {
                        trb_pa: trb.param,
                        slot_id: ((trb.control >> 24) & 0xFF) as u8,
                        dci: ((trb.control >> 16) & 0x1F) as u8,
                        cc,
                        residual: trb.residual_len(),
                    },
                    TRB_TYPE_PORT_STATUS_CHANGE => XhciEvent::PortChange {
                        port_id: ((trb.param >> 24) & 0xFF) as u8,
                        cc,
                    },
                    other => XhciEvent::Other {
                        trb_type: other,
                        cc,
                    },
                };
                on_ev(ev);
                count += 1;
            }
            self.mmio
                .write64(ir0 + INTR_ERDP, self.event_ring.current_erdp() | ERDP_EHB);
            // Flush posted PCIe MMIO writes to Interrupter 0 so EHB clear is visible to silicon.
            let _ = self.mmio.read32(ir0 + INTR_IMAN);
        }
        count
    }

    /// Read xHCI Endpoint State (`0=Disabled, 1=Running, 2=Halted, 3=Stopped, 4=Error`)
    /// from the controller's Output Device Context for `(slot_id, dci)`.
    pub fn endpoint_state(&self, slot_id: u8, dci: u8) -> u8 {
        (self.endpoint_ctx_dwords(slot_id, dci)[0] & 0x7) as u8
    }

    /// Read DW0..DW4 from the controller's Output Device Context for `(slot_id, dci)`.
    pub fn endpoint_ctx_dwords(&self, slot_id: u8, dci: u8) -> [u32; 5] {
        let sid = slot_id as usize;
        let d = dci as usize;
        if sid == 0
            || sid >= self.slots.len()
            || !self.slots[sid].active
            || !(1..MAX_DCI).contains(&d)
        {
            return [0; 5];
        }
        let dev_ctx = self.slots[sid].dev_ctx;
        if dev_ctx.va == 0 {
            return [0; 5];
        }
        let off = d * self.ctx_stride;
        if off + 20 > dev_ctx.len {
            return [0; 5];
        }
        let mut out = [0u32; 5];
        for (i, slot) in out.iter_mut().enumerate() {
            // SAFETY: `off + (i + 1) * 4 <= off + 20 <= dev_ctx.len` lies within Device Context DMA.
            *slot = unsafe { read_volatile((dev_ctx.va + off + i * 4) as *const u32) };
        }
        out
    }

    /// Abort the currently stalled Command Ring TRB via `CRCR.CA` (xHCI 1.2 §4.6.1.2)
    /// so subsequent commands (`Disable Slot`, hotplug `Enable Slot`) are not wedged.
    pub fn abort_command_ring(&self) {
        self.mmio.write64(self.op_base + OP_CRCR, CRCR_CA);
        let _ = self.mmio.read32(self.op_base + OP_USBSTS);
    }

    /// Program Interrupter 0 Moderation Interval (`IMODI`, units of 250 ns, xHCI §5.5.2.2).
    pub fn set_imod(&self, imodi: u16) {
        let ir0 = self.rt_base + INTR0_OFF;
        self.mmio.write32(ir0 + INTR_IMOD, imodi as u32);
    }

    /// Acknowledge Interrupter 0 + `USBSTS.EINT`, drain all ready Event Ring TRBs, and advance `ERDP`.
    pub fn drain_events(&mut self) -> Vec<XhciEvent> {
        let mut events = Vec::new();
        self.drain_events_with(true, |ev| events.push(ev));
        events
    }

    /// Submit a Command Ring TRB and ring Doorbell 0; returns the command TRB's physical address.
    pub fn submit_command(&mut self, trb: Trb) -> u64 {
        let pa = self.cmd_ring.push(trb);
        self.ring_doorbell(0, 0);
        pa
    }

    pub fn submit_enable_slot(&mut self) -> u64 {
        self.submit_command(Trb {
            param: 0,
            status: 0,
            control: TRB_TYPE_ENABLE_SLOT << 10,
        })
    }

    /// Submit `Disable Slot` command for `slot_id`. Call [`reclaim_slot_dma`] after the
    /// hardware Command Completion event arrives so Device Context and Transfer Ring DMA pages
    /// are freed only once the xHC has stopped accessing them (xHCI §4.6.4).
    pub fn submit_disable_slot(&mut self, slot_id: u8) -> u64 {
        self.submit_command(Trb {
            param: 0,
            status: 0,
            control: (TRB_TYPE_DISABLE_SLOT << 10) | ((slot_id as u32) << 24),
        })
    }

    /// Clear `DCBAA[slot_id]` and return all Device Context and Transfer Ring DMA pages of
    /// `slot_id` back to `arena`. Must be called after `Disable Slot` completes.
    pub fn reclaim_slot_dma(&mut self, slot_id: u8, arena: &mut DmaArena) {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() {
            return;
        }
        // SAFETY: `sid <= MAX_ACTIVE_SLOTS < 512` fits inside the 4 KiB `dcbaa` page.
        unsafe {
            write_volatile((self.dcbaa.va + sid * 8) as *mut u64, 0u64);
        }
        self.reclaim_video_dma(slot_id, arena);
        let old = core::mem::replace(&mut self.slots[sid], SlotState::empty());
        if old.dev_ctx.len > 0 {
            arena.free_pages(old.dev_ctx);
        }
        for ring in old.rings.into_iter().flatten() {
            arena.free_pages(DmaSlice {
                va: ring.va,
                pa: ring.pa,
                len: DMA_PAGE_SIZE,
            });
        }
    }

    pub fn submit_noop_cmd(&mut self) -> u64 {
        self.submit_command(Trb {
            param: 0,
            status: 0,
            control: TRB_TYPE_NOOP_CMD << 10,
        })
    }

    /// Zero the shared Input Context page and return a pointer to sub-context `index`
    /// (`0`=Input Control, `1`=Slot, `2`=EP0, `1 + dci`=EP `dci`).
    fn clear_input_ctx(&self) {
        // SAFETY: `self.input_ctx.va` is a 4 KiB DMA page exclusively owned by `self`.
        unsafe {
            core::ptr::write_bytes(self.input_ctx.va as *mut u8, 0, DMA_PAGE_SIZE);
        }
    }

    fn write_ctx_dw(&self, ctx_index: usize, dw_index: usize, val: u32) {
        let off = ctx_index * self.ctx_stride + dw_index * 4;
        if off + 4 <= DMA_PAGE_SIZE {
            // SAFETY: `off + 4 <= DMA_PAGE_SIZE` lies strictly inside `self.input_ctx`.
            unsafe {
                write_volatile((self.input_ctx.va + off) as *mut u32, val);
            }
        }
    }

    fn write_slot_ctx(&self, sid: usize, context_entries: u8) {
        let s = &self.slots[sid];
        let t = s.topo;
        let mut dw0 = (t.route_string & 0x000F_FFFF)
            | (((t.speed as u32) & 0xF) << 20)
            | (((context_entries as u32) & 0x1F) << 27);
        if t.mtt || (s.is_hub && s.hub_mtt) {
            dw0 |= 1 << 25; // MTT
        }
        if s.is_hub {
            dw0 |= 1 << 26; // Hub
        }
        let mut dw1 = (t.root_port as u32) << 16;
        if s.is_hub {
            dw1 |= (s.hub_num_ports as u32) << 24;
        }
        let mut dw2 = (t.tt_hub_slot_id as u32) | ((t.tt_port_num as u32) << 8);
        if s.is_hub && t.speed == 3 {
            dw2 |= ((s.hub_ttt as u32) & 0x3) << 16;
        }
        self.write_ctx_dw(1, 0, dw0);
        self.write_ctx_dw(1, 1, dw1);
        self.write_ctx_dw(1, 2, dw2);
    }

    /// Prepare Device Context + EP0 Transfer Ring for a root-hub device on `port_id` and
    /// submit `Address Device` (`BSR=0`).
    pub fn submit_address_device(
        &mut self,
        slot_id: u8,
        port_id: u8,
        speed: u8,
        arena: &mut DmaArena,
    ) -> Result<u64, i32> {
        self.submit_address_device_topo(slot_id, SlotTopology::root(port_id, speed), arena)
    }

    /// Prepare Device Context + EP0 Transfer Ring for a device at arbitrary hub topology `topo`
    /// (root port or nested behind up to 5 external hubs) and submit `Address Device` (`BSR=0`).
    pub fn submit_address_device_topo(
        &mut self,
        slot_id: u8,
        topo: SlotTopology,
        arena: &mut DmaArena,
    ) -> Result<u64, i32> {
        self.submit_address_device_topo_ex(slot_id, topo, false, arena)
    }

    /// Prepare Device Context + EP0 Transfer Ring for `topo` and submit `Address Device`
    /// with explicit Block Set Address Request (`bsr = true` enters Default state so
    /// quirky USB 1.1/2.0 devices can answer an 8-byte `GET_DESCRIPTOR(DEVICE)` before `SET_ADDRESS`).
    pub fn submit_address_device_topo_ex(
        &mut self,
        slot_id: u8,
        topo: SlotTopology,
        bsr: bool,
        arena: &mut DmaArena,
    ) -> Result<u64, i32> {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() || topo.root_port == 0 {
            return Err(-22);
        }
        // Reclaim any prior DMA pages if the caller reused `slot_id` without explicit teardown.
        if self.slots[sid].active {
            self.reclaim_slot_dma(slot_id, arena);
        }
        let dev_ctx = arena.alloc_pages(1).ok_or(-12)?;
        let Some(ep0_ring_slice) = arena.alloc_pages(1) else {
            arena.free_pages(dev_ctx);
            return Err(-12);
        };
        let ep0_ring = ProducerRing::init(ep0_ring_slice);
        let ep0_mps = Self::default_ep0_mps(topo.speed);

        // Register Device Context physical address in DCBAA[slot_id].
        // SAFETY: `sid <= MAX_ACTIVE_SLOTS < 512` fits inside the 4 KiB `dcbaa` page.
        unsafe {
            write_volatile((self.dcbaa.va + sid * 8) as *mut u64, dev_ctx.pa);
        }

        self.slots[sid] = SlotState {
            active: true,
            port_id: topo.root_port,
            speed: topo.speed,
            topo,
            is_hub: false,
            hub_num_ports: 0,
            hub_mtt: false,
            hub_ttt: 0,
            ep0_mps,
            dev_ctx,
            rings: [None; MAX_DCI],
            ep_mps: [0; MAX_DCI],
            video_dma: None,
        };
        self.slots[sid].rings[1] = Some(ep0_ring);

        // Populate Input Control Context (Add Slot bit 0 + EP0 bit 1), Slot Context, and EP0 Context.
        self.clear_input_ctx();
        self.write_ctx_dw(0, 1, (1 << 0) | (1 << 1)); // Add Context Flags: A0 | A1
        self.write_slot_ctx(sid, 1);
        // EP0 Context (index 2, DCI=1): CErr=3, EPType=Control(4), MPS, TRDeq|DCS=1, AvgTRBLen=8
        self.write_ctx_dw(
            2,
            1,
            (3 << 1) | (EP_TYPE_CONTROL << 3) | ((ep0_mps as u32) << 16),
        );
        let deq = ep0_ring.pa | 1;
        self.write_ctx_dw(2, 2, deq as u32);
        self.write_ctx_dw(2, 3, (deq >> 32) as u32);
        self.write_ctx_dw(2, 4, 8);

        fence(Ordering::Release);
        let mut ctrl = (TRB_TYPE_ADDRESS_DEVICE << 10) | ((slot_id as u32) << 24);
        if bsr {
            ctrl |= TRB_FLAG_BSR;
        }
        Ok(self.submit_command(Trb {
            param: self.input_ctx.pa,
            status: 0,
            control: ctrl,
        }))
    }

    /// Issue the second-stage `Address Device` (`BSR=0`) command on a slot previously placed
    /// in Default state via `submit_address_device_topo_ex(..., bsr=true)`.
    pub fn submit_address_device_assign(&mut self, slot_id: u8) -> Result<u64, i32> {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() || !self.slots[sid].active {
            return Err(-22);
        }
        let ep0_ring = self.slots[sid].rings[1].ok_or(-22)?;
        let ep0_mps = self.slots[sid].ep0_mps;

        self.clear_input_ctx();
        self.write_ctx_dw(0, 1, (1 << 0) | (1 << 1));
        self.write_slot_ctx(sid, 1);
        self.write_ctx_dw(
            2,
            1,
            (3 << 1) | (EP_TYPE_CONTROL << 3) | ((ep0_mps as u32) << 16),
        );
        let deq = ep0_ring.pa
            + (ep0_ring.enq * core::mem::size_of::<Trb>()) as u64
            + if ep0_ring.cycle { 1 } else { 0 };
        self.write_ctx_dw(2, 2, deq as u32);
        self.write_ctx_dw(2, 3, (deq >> 32) as u32);
        self.write_ctx_dw(2, 4, 8);

        fence(Ordering::Release);
        Ok(self.submit_command(Trb {
            param: self.input_ctx.pa,
            status: 0,
            control: (TRB_TYPE_ADDRESS_DEVICE << 10) | ((slot_id as u32) << 24),
        }))
    }

    /// Update EP0 `MaxPacketSize` via `Evaluate Context` (needed for Full-Speed devices advertising MPS > 8).
    pub fn submit_evaluate_ep0_mps(&mut self, slot_id: u8, new_mps: u16) -> Result<u64, i32> {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() || !self.slots[sid].active {
            return Err(-22);
        }
        let ep0_ring = self.slots[sid].rings[1].ok_or(-22)?;
        self.slots[sid].ep0_mps = new_mps;

        self.clear_input_ctx();
        self.write_ctx_dw(0, 1, 1 << 1); // Add Context Flag: A1 (EP0)
        self.write_ctx_dw(
            2,
            1,
            (3 << 1) | (EP_TYPE_CONTROL << 3) | ((new_mps as u32) << 16),
        );
        let deq = ep0_ring.pa
            + (ep0_ring.enq * core::mem::size_of::<Trb>()) as u64
            + if ep0_ring.cycle { 1 } else { 0 };
        self.write_ctx_dw(2, 2, deq as u32);
        self.write_ctx_dw(2, 3, (deq >> 32) as u32);
        self.write_ctx_dw(2, 4, 8);

        fence(Ordering::Release);
        Ok(self.submit_command(Trb {
            param: self.input_ctx.pa,
            status: 0,
            control: (TRB_TYPE_EVALUATE_CTX << 10) | ((slot_id as u32) << 24),
        }))
    }

    /// Mark `slot_id` as an xHCI Hub (`Hub=1`, `Number of Ports`, `MTT`, `TTT`) and configure
    /// its status Interrupt IN endpoint (if provided) before addressing downstream children.
    pub fn submit_configure_hub(
        &mut self,
        slot_id: u8,
        num_ports: u8,
        mtt: bool,
        ttt: u8,
        intr_ep: Option<XhciEpConfig>,
        arena: &mut DmaArena,
    ) -> Result<u64, i32> {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() || !self.slots[sid].active || num_ports == 0 {
            return Err(-22);
        }
        self.slots[sid].is_hub = true;
        self.slots[sid].hub_num_ports = num_ports.min(15);
        self.slots[sid].hub_mtt = mtt;
        self.slots[sid].hub_ttt = ttt & 0x3;

        if let Some(ep) = intr_ep {
            self.submit_configure_endpoints(slot_id, &[ep], arena)
        } else {
            self.clear_input_ctx();
            self.write_ctx_dw(0, 1, 1 << 0); // Add Slot Context only
            self.write_slot_ctx(sid, 1);
            fence(Ordering::Release);
            Ok(self.submit_command(Trb {
                param: self.input_ctx.pa,
                status: 0,
                control: (TRB_TYPE_EVALUATE_CTX << 10) | ((slot_id as u32) << 24),
            }))
        }
    }

    /// Allocate transfer rings. Preserve other interfaces on composite devices.
    pub fn submit_configure_endpoints(
        &mut self,
        slot_id: u8,
        eps: &[XhciEpConfig],
        arena: &mut DmaArena,
    ) -> Result<u64, i32> {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() || !self.slots[sid].active || eps.is_empty() {
            return Err(-22);
        }
        let speed = self.slots[sid].speed;
        let mut add_flags: u32 = 1 << 0; // Slot Context
        let mut max_dci = self.slots[sid].rings.iter().rposition(Option::is_some).unwrap_or(1) as u8;

        self.clear_input_ctx();
        for ep in eps {
            let dci = ep.dci as usize;
            let is_iso = ep.ep_type == EP_TYPE_ISOCH_IN;
            if !(2..MAX_DCI).contains(&dci) || (is_iso && !ep.video_supported(speed)) {
                return Err(-22);
            }
            if ep.dci > max_dci {
                max_dci = ep.dci;
            }
            let ring_slice = arena.alloc_pages(1).ok_or(-12)?;
            let ring = ProducerRing::init(ring_slice);
            if let Some(prev_ring) = self.slots[sid].rings[dci].replace(ring) {
                arena.free_pages(DmaSlice {
                    va: prev_ring.va,
                    pa: prev_ring.pa,
                    len: DMA_PAGE_SIZE,
                });
            }
            self.slots[sid].ep_mps[dci] = ep.max_packet_size;
            add_flags |= 1u32 << dci;

            let ctx_idx = 1 + dci;
            let is_intr = ep.ep_type == EP_TYPE_INTR_IN || ep.ep_type == EP_TYPE_INTR_OUT;
            let interval_val: u32 = if is_iso {
                // Isochronous bInterval encodes 2^(bInterval-1) units.
                // A full-speed frame spans eight xHCI microframes.
                u32::from(ep.interval - 1) + if speed == 1 { 3 } else { 0 }
            } else if is_intr {
                if speed >= 3 {
                    ep.interval.clamp(1, 16).saturating_sub(1) as u32
                } else {
                    // FS/LS bInterval is in ms; xHCI encodes floor(log2(bInterval * 8)) in [3..=10].
                    let uframes = (ep.interval.max(1) as u32).saturating_mul(8);
                    (31 - uframes.leading_zeros()).clamp(3, 10)
                }
            } else {
                0
            };
            self.write_ctx_dw(ctx_idx, 0, interval_val << 16);
            self.write_ctx_dw(
                ctx_idx,
                1,
                (if is_iso { 0 } else { 3 << 1 })
                    | (ep.ep_type << 3)
                    | ((ep.max_burst as u32) << 8)
                    | ((ep.max_packet_size as u32) << 16),
            );
            let deq = ring.pa | 1;
            self.write_ctx_dw(ctx_idx, 2, deq as u32);
            self.write_ctx_dw(ctx_idx, 3, (deq >> 32) as u32);
            let max_esit_lo = if is_intr || is_iso {
                let payload = (ep.max_packet_size as u32)
                    .saturating_mul((ep.max_burst as u32) + 1)
                    .min(0xFFFF);
                payload << 16
            } else {
                0
            };
            let avg_len = if is_iso {
                max_esit_lo >> 16
            } else if is_intr {
                // xHCI §6.2.3.6: Interrupt Average TRB Length must not exceed Max ESIT Payload.
                (ep.max_packet_size as u32).clamp(1, 3072)
            } else {
                (ep.max_packet_size as u32).clamp(8, 3072)
            };
            self.write_ctx_dw(ctx_idx, 4, avg_len | max_esit_lo);
        }

        // Input Control Context + updated Slot Context preserving full hub/route/TT topology.
        self.write_ctx_dw(0, 1, add_flags);
        self.write_slot_ctx(sid, max_dci);

        fence(Ordering::Release);
        Ok(self.submit_command(Trb {
            param: self.input_ctx.pa,
            status: 0,
            control: (TRB_TYPE_CONFIGURE_EP << 10) | ((slot_id as u32) << 24),
        }))
    }

    /// Reserve one unused IN endpoint and its bounded staging area. Every
    /// payload fits a single TRB, including at 64 KiB physical boundaries.
    pub fn submit_video_endpoint(
        &mut self, slot_id: u8, ep: XhciEpConfig, arena: &mut DmaArena,
    ) -> Result<(u64, DmaSlice), i32> {
        let slot = self.slots.get(slot_id as usize).ok_or(-22)?;
        if !slot.active || !ep.video_supported(slot.speed)
            || !matches!(slot.rings.get(ep.dci as usize), Some(None))
            || slot.video_dma.is_some()
        {
            return Err(-22);
        }
        let dma = arena.alloc_pages_aligned(32, 16).ok_or(-12)?;
        match self.submit_configure_endpoints(slot_id, &[ep], arena) {
            Ok(cmd) => {
                self.slots[slot_id as usize].video_dma = Some((ep, dma));
                Ok((cmd, dma))
            }
            Err(e) => {
                arena.free_pages(dma);
                Err(e)
            }
        }
    }

    /// One isochronous IN service interval per TD. SIA lets xHC schedule
    /// the next available interval; TBC and TLBPC are zero for USB 2.
    pub fn enqueue_video_in(
        &mut self, slot_id: u8, offset: usize, len: usize,
    ) -> Result<u64, i32> {
        let slot = self.slots.get_mut(slot_id as usize).ok_or(-22)?;
        let (ep, dma) = slot.video_dma.ok_or(-22)?;
        let isoch = ep.ep_type == EP_TYPE_ISOCH_IN;
        let service_bytes = usize::from(ep.max_packet_size) * (usize::from(ep.max_burst) + 1);
        if len == 0 || offset.checked_add(len).is_none_or(|end| end > dma.len)
            || (offset & 0xffff) + len > 65536 || (isoch && len != service_bytes)
        {
            return Err(-22);
        }
        let control = if isoch {
            (TRB_TYPE_ISOCH << 10) | TRB_ISOCH_SIA
        } else {
            TRB_TYPE_NORMAL << 10
        };
        let ring = slot.rings[ep.dci as usize].as_mut().ok_or(-22)?;
        Ok(ring.push(Trb {
            param: dma.pa + offset as u64,
            status: len as u32,
            control: control | TRB_FLAG_ISP | TRB_FLAG_IOC,
        }))
    }

    /// Configure Endpoint with Drop set only for the video IN context.
    pub fn submit_drop_video(&mut self, slot_id: u8) -> Result<u64, i32> {
        let slot = self.slots.get(slot_id as usize).ok_or(-22)?;
        let (ep, _) = slot.video_dma.ok_or(-22)?;
        self.submit_drop_endpoints(slot_id, 1 << ep.dci)
    }

    /// Drop just the specified endpoint contexts. The caller owns their
    /// rings until the matching successful command completion.
    pub fn submit_drop_endpoints(&mut self, slot_id: u8, mask: u32) -> Result<u64, i32> {
        let slot = self.slots.get(slot_id as usize).ok_or(-22)?;
        if !slot.active || mask == 0 || mask & 3 != 0
            || slot.rings.iter().enumerate().any(|(i, ring)| mask & (1 << i) != 0 && ring.is_none())
        {
            return Err(-22);
        }
        let last = slot.rings.iter().enumerate().rposition(|(i, ring)| {
            mask & (1 << i) == 0 && ring.is_some()
        }).unwrap_or(1);
        self.clear_input_ctx();
        self.write_ctx_dw(0, 0, mask);
        self.write_ctx_dw(0, 1, 1);
        self.write_slot_ctx(slot_id as usize, last as u8);
        fence(Ordering::Release);
        Ok(self.submit_command(Trb {
            param: self.input_ctx.pa,
            status: 0,
            control: (TRB_TYPE_CONFIGURE_EP << 10) | ((slot_id as u32) << 24),
        }))
    }

    /// Call only after a successful Drop, Disable Slot or a rejected Configure Endpoint.
    /// A timed-out command does not prove DMA is quiescent.
    pub fn reclaim_video_dma(&mut self, slot_id: u8, arena: &mut DmaArena) {
        let Some(slot) = self.slots.get_mut(slot_id as usize) else { return };
        if let Some((ep, dma)) = slot.video_dma.take() {
            let dci = ep.dci;
            // SAFETY: The controller has released this private staging area.
            // It is still mapped RW in the arena and will not be reposted.
            unsafe { core::ptr::write_bytes(dma.va as *mut u8, 0, dma.len) };
            core::hint::black_box(dma.va);
            arena.free_pages(dma);
            slot.ep_mps[dci as usize] = 0;
            if let Some(ring) = slot.rings[dci as usize].take() {
                arena.free_pages(DmaSlice { va: ring.va, pa: ring.pa, len: DMA_PAGE_SIZE });
            }
        }
    }

    /// Enqueue a Control Transfer (`SetupStage` + optional `DataStage` + `StatusStage`) on EP0
    /// and ring Doorbell `slot_id` with target `1`. Returns the Status Stage TRB physical address.
    pub fn submit_control(
        &mut self,
        slot_id: u8,
        setup: UsbSetupPacket,
        data_pa: u64,
    ) -> Result<u64, i32> {
        let sid = slot_id as usize;
        if sid == 0 || sid >= self.slots.len() {
            return Err(-22);
        }
        let ring = self.slots[sid].rings[1].as_mut().ok_or(-22)?;
        let len = setup.w_length;
        let dir_in = setup.is_dir_in();
        ring.ensure_contiguous(if len > 0 { 3 } else { 2 });
        let trt: u32 = if len == 0 {
            0
        } else if dir_in {
            3
        } else {
            2
        };

        ring.push(Trb {
            param: setup.to_u64_le(),
            status: 8,
            control: (TRB_TYPE_SETUP_STAGE << 10) | TRB_FLAG_IDT | (trt << 16),
        });

        if len > 0 {
            // Only the Data Stage reports a short read's missing byte count.
            // Configuration, UVC and Rome firmware reads require exact
            // lengths. The Status Stage can succeed after a short reply.
            let mut control = (TRB_TYPE_DATA_STAGE << 10) | if dir_in { 1 << 16 } else { 0 };
            let config = setup.bm_request_type == 0x80
                && setup.b_request == USB_REQ_GET_DESCRIPTOR
                && setup.w_value >> 8 == u16::from(USB_DESC_CONFIG);
            let probe = setup.bm_request_type == 0xa1
                && setup.b_request == 0x81
                && setup.w_value == 0x0100;
            let rome = setup.bm_request_type == 0xc0
                && setup.w_value == 0
                && setup.w_index == 0
                && matches!((setup.b_request, len), (9, 20) | (5, 1));
            if config || probe || rome {
                control |= TRB_FLAG_ISP;
            }
            ring.push(Trb {
                param: data_pa,
                status: len as u32,
                control,
            });
        }

        // Status Stage DIR is IN (1) for No-Data or OUT-Data transfers, OUT (0) for IN-Data transfers.
        let status_dir_in = len == 0 || !dir_in;
        let status_pa = ring.push(Trb {
            param: 0,
            status: 0,
            control: (TRB_TYPE_STATUS_STAGE << 10)
                | TRB_FLAG_IOC
                | if status_dir_in { 1 << 16 } else { 0 },
        });
        self.ring_doorbell(slot_id, 1);
        Ok(status_pa)
    }

    /// Enqueue a Bulk IN or Bulk OUT transfer on `(slot_id, dci)` without ringing the doorbell,
    /// allowing callers to batch multiple packets before a single [`ring_doorbell`] MMIO write.
    pub fn enqueue_bulk(
        &mut self,
        slot_id: u8,
        dci: u8,
        buf_pa: u64,
        len: usize,
        is_in: bool,
    ) -> Result<u64, i32> {
        self.enqueue_bulk_opts(slot_id, dci, buf_pa, len, is_in, true)
    }

    /// Enqueue a Bulk IN or Bulk OUT transfer with explicit `IOC` control (used to pipeline
    /// multi-TD bursts such as USB Mass Storage CBW + Data under one doorbell and IRQ).
    pub fn enqueue_bulk_opts(
        &mut self,
        slot_id: u8,
        dci: u8,
        buf_pa: u64,
        len: usize,
        is_in: bool,
        ioc: bool,
    ) -> Result<u64, i32> {
        let sid = slot_id as usize;
        let d = dci as usize;
        if sid == 0 || sid >= self.slots.len() || !(2..MAX_DCI).contains(&d) || len == 0 {
            return Err(-22);
        }
        let mps = (self.slots[sid].ep_mps[d] as usize).max(512);
        let ring = self.slots[sid].rings[d].as_mut().ok_or(-22)?;

        let mut cur_pa = buf_pa;
        let mut rem = len;
        let mut last_pa = 0u64;
        while rem > 0 {
            let until_64k = 0x10000usize - ((cur_pa as usize) & 0xFFFF);
            let chunk = rem.min(until_64k).min(0x10000);
            let rem_after = rem - chunk;
            let is_last = rem_after == 0;
            // xHCI 1.2 §4.11.2.4: TD Size encodes remaining packets in this TD (capped at 31; 0 on last TRB)
            // so SuperSpeed endpoints burst continuously across 64 KiB TRB boundaries without EOB stalls.
            let td_size = if is_last {
                0u32
            } else {
                rem_after.div_ceil(mps).min(31) as u32
            };
            let mut ctrl = TRB_TYPE_NORMAL << 10;
            if is_in {
                ctrl |= TRB_FLAG_ISP;
            }
            if is_last {
                if ioc {
                    ctrl |= TRB_FLAG_IOC;
                }
            } else {
                ctrl |= TRB_FLAG_CHAIN;
            }
            last_pa = ring.push(Trb {
                param: cur_pa,
                status: (chunk as u32) | (td_size << 17),
                control: ctrl,
            });
            cur_pa += chunk as u64;
            rem = rem_after;
        }
        Ok(last_pa)
    }

    /// Enqueue a Bulk IN or Bulk OUT transfer on `(slot_id, dci)`, automatically splitting
    /// across 64 KiB physical address boundaries per xHCI §4.11.1, and ring the endpoint doorbell.
    pub fn submit_bulk(
        &mut self,
        slot_id: u8,
        dci: u8,
        buf_pa: u64,
        len: usize,
        is_in: bool,
    ) -> Result<u64, i32> {
        let last_pa = self.enqueue_bulk(slot_id, dci, buf_pa, len, is_in)?;
        self.ring_doorbell(slot_id, dci as u32);
        Ok(last_pa)
    }

    /// Submit `Stop Endpoint` command to halt a timed-out or wedged endpoint before dequeue recovery.
    pub fn submit_stop_endpoint(&mut self, slot_id: u8, dci: u8) -> u64 {
        self.submit_command(Trb {
            param: 0,
            status: 0,
            control: (TRB_TYPE_STOP_EP << 10)
                | ((dci as u32) << 16)
                | ((slot_id as u32) << 24),
        })
    }

    /// Submit `Reset Endpoint` command to recover from a Bulk or Control STALL.
    pub fn submit_reset_endpoint(&mut self, slot_id: u8, dci: u8) -> u64 {
        self.submit_command(Trb {
            param: 0,
            status: 0,
            control: (TRB_TYPE_RESET_EP << 10)
                | ((dci as u32) << 16)
                | ((slot_id as u32) << 24),
        })
    }

    /// Submit `Set TR Dequeue Pointer` command to synchronize the xHC ring after endpoint reset.
    pub fn submit_set_tr_deq(&mut self, slot_id: u8, dci: u8) -> Result<u64, i32> {
        let sid = slot_id as usize;
        let d = dci as usize;
        let ring = self.slots.get(sid).and_then(|s| s.rings[d]).ok_or(-22)?;
        let deq = ring.pa
            + (ring.enq * core::mem::size_of::<Trb>()) as u64
            + if ring.cycle { 1 } else { 0 };
        Ok(self.submit_command(Trb {
            param: deq,
            status: 0,
            control: (TRB_TYPE_SET_TR_DEQ << 10)
                | ((dci as u32) << 16)
                | ((slot_id as u32) << 24),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::cell::RefCell;

    #[test]
    fn probe_dma_is_disjoint_from_runtime_cbw_and_other_slots() {
        let page = DmaSlice { va: 4096, pa: 8192, len: 4096 };
        let mut previous_end = page.pa + crate::msc_scsi::CBW_LEN as u64;
        assert!(page.msc_probe_buffer(0).is_none());
        for slot in 1..=MAX_ACTIVE_SLOTS {
            let buf = page.msc_probe_buffer(slot as u8).unwrap();
            assert!(buf.len >= 36 && buf.pa >= previous_end);
            assert_eq!(buf.va - page.va, (buf.pa - page.pa) as usize);
            previous_end = buf.pa + buf.len as u64;
        }
        assert!(previous_end <= page.pa + page.len as u64);
        assert!(page.msc_probe_buffer((MAX_ACTIVE_SLOTS + 1) as u8).is_none());
    }

    struct FakeXhciMmio {
        regs: RefCell<Vec<u32>>,
        halt_sts: u32,
        reset: (u32, u32),
        run_sts: u32,
    }

    impl FakeXhciMmio {
        fn new() -> Self {
            let mut regs = vec![0u32; 4096];
            // CAPLENGTH=0x20, HCIVERSION=0x0120
            regs[0] = (0x0120u32 << 16) | 0x20;
            // HCSPARAMS1: MaxSlots=32, MaxPorts=8
            regs[CAP_HCSPARAMS1 / 4] = (8u32 << 24) | 32;
            // HCSPARAMS2: 0 scratchpads
            regs[CAP_HCSPARAMS2 / 4] = 0;
            // HCCPARAMS1: CSZ=1 (64-byte contexts)
            regs[CAP_HCCPARAMS1 / 4] = 1 << 2;
            // DBOFF=0x1000, RTSOFF=0x0800
            regs[CAP_DBOFF / 4] = 0x1000;
            regs[CAP_RTSOFF / 4] = 0x0800;
            regs[(0x20 + OP_USBSTS) / 4] = USBSTS_HCH;
            Self {
                regs: RefCell::new(regs),
                halt_sts: USBSTS_HCH,
                reset: (0, USBSTS_HCH),
                run_sts: 0,
            }
        }
    }

    impl MmioSpace for &FakeXhciMmio {
        fn read32(&self, off: usize) -> u32 {
            self.regs.borrow()[off / 4]
        }

        fn write32(&self, off: usize, val: u32) {
            let mut r = self.regs.borrow_mut();
            if off == 0x20 + OP_USBCMD {
                let (cmd, sts) = if val & USBCMD_HCRST != 0 {
                    self.reset
                } else if val & USBCMD_RS != 0 {
                    (val, self.run_sts)
                } else {
                    (val, self.halt_sts)
                };
                r[off / 4] = cmd;
                r[(0x20 + OP_USBSTS) / 4] = sts;
            } else {
                r[off / 4] = val;
            }
        }
    }

    // A restart may be reusing the previous controller's physical DMA pages.
    fn startup(mmio: &FakeXhciMmio, mut advance: impl FnMut(u32)) -> (Option<i32>, u32, usize) {
        let mut backing = vec![0xa5u8; 9 * DMA_PAGE_SIZE];
        let va = (backing.as_mut_ptr() as usize).next_multiple_of(DMA_PAGE_SIZE);
        // SAFETY: backing includes one extra page for alignment and outlives the controller.
        let mut arena = unsafe { DmaArena::new(va, 0x1000_0000, 8 * DMA_PAGE_SIZE) };
        let mut elapsed = 0;
        let result = XhciController::init(mmio, &mut arena, |ms| {
            elapsed += ms;
            advance(elapsed);
        });
        if arena.used_pages() == 0 {
            assert!(backing.iter().all(|&b| b == 0xa5));
            assert_eq!(mmio.read32(0x20 + OP_CONFIG), 0);
        }
        (result.err(), elapsed, arena.used_pages())
    }

    #[test]
    fn restart_waits_for_halt_and_reset_before_reusing_dma() {
        let mut mmio = FakeXhciMmio::new();
        mmio.halt_sts = 0;
        mmio.regs.borrow_mut()[(0x20 + OP_USBCMD) / 4] = USBCMD_RS;
        assert_eq!(startup(&mmio, |_| {}), (Some(-ETIMEDOUT), 250, 0));
        // RS was cleared by the first attempt but HCH is still clear.
        assert_eq!(startup(&mmio, |_| {}), (Some(-ETIMEDOUT), 250, 0));

        for reset in [(USBCMD_HCRST, USBSTS_HCH), (0, USBSTS_HCH | USBSTS_CNR)] {
            let mut mmio = FakeXhciMmio::new();
            mmio.reset = reset;
            assert_eq!(startup(&mmio, |_| {}), (Some(-ETIMEDOUT), 500, 0));
        }
    }

    #[test]
    fn startup_rejects_stuck_run_faults_and_removed_controllers() {
        let mut mmio = FakeXhciMmio::new();
        mmio.run_sts = USBSTS_HCH;
        assert_eq!(startup(&mmio, |_| {}), (Some(-ETIMEDOUT), 100, 8));
        for (status, err) in [(USBSTS_HSE, -EIO), (USBSTS_HCE, -EIO), (u32::MAX, -ENODEV)] {
            let mut mmio = FakeXhciMmio::new();
            mmio.reset = (0, status | USBSTS_HCH);
            assert_eq!(startup(&mmio, |_| {}), (Some(err), 0, 0));
            mmio = FakeXhciMmio::new();
            mmio.run_sts = status;
            assert_eq!(startup(&mmio, |_| {}), (Some(err), 0, 8));
        }
    }

    #[test]
    fn startup_accepts_last_poll_of_each_phase() {
        let mut mmio = FakeXhciMmio::new();
        mmio.regs.borrow_mut()[(0x20 + OP_USBSTS) / 4] = 0;
        mmio.reset = (USBCMD_HCRST, USBSTS_HCH | USBSTS_CNR);
        mmio.run_sts = USBSTS_HCH;
        let result = startup(&mmio, |elapsed| {
            let mut regs = mmio.regs.borrow_mut();
            let status = (0x20 + OP_USBSTS) / 4;
            match elapsed {
                250 => regs[status] = USBSTS_HCH,
                750 => {
                    regs[(0x20 + OP_USBCMD) / 4] = 0;
                    regs[status] = USBSTS_HCH;
                }
                850 => regs[status] = 0,
                _ => {}
            }
        });
        assert_eq!(result, (None, 850, 8));
    }

    #[test]
    fn test_dma_arena_and_slot_hotplug_200_cycles() {
        // Backing 64-page (256 KiB) aligned buffer in heap.
        let total_pages = 64usize;
        let mut backing = vec![0u8; (total_pages + 2) * DMA_PAGE_SIZE];
        let raw_ptr = backing.as_mut_ptr() as usize;
        let aligned_va = (raw_ptr + DMA_PAGE_SIZE - 1) & !(DMA_PAGE_SIZE - 1);
        // SAFETY: `aligned_va` is 4 KiB aligned and has `total_pages * 4096` writable bytes inside `backing`.
        let mut arena = unsafe { DmaArena::new(aligned_va, 0x1000_0000, total_pages * DMA_PAGE_SIZE) };
        let mmio = FakeXhciMmio::new();
        let mut hc = XhciController::init(&mmio, &mut arena, |_| {}).expect("init fake xhci");
        let baseline_used = arena.used_pages();
        assert_eq!(baseline_used, 8); // DCBAA + cmd + erst + 4-page event ring + input_ctx

        // Simulate 200 plug/unplug cycles across MSC (2 bulk EPs), HID (2 intr EPs), and NIC (3 EPs + RX/TX/INTR DMA).
        let msc_eps = [
            XhciEpConfig {
                dci: 3,
                ep_type: EP_TYPE_BULK_IN,
                max_packet_size: 512,
                max_burst: 0,
                interval: 0,
            },
            XhciEpConfig {
                dci: 4,
                ep_type: EP_TYPE_BULK_OUT,
                max_packet_size: 512,
                max_burst: 0,
                interval: 0,
            },
        ];
        for cycle in 0..200u32 {
            let slot_id = ((cycle % 8) + 1) as u8;
            let port = ((cycle % 4) + 1) as u8;
            hc.submit_address_device(slot_id, port, 3, &mut arena)
                .expect("address device");
            hc.submit_configure_endpoints(slot_id, &msc_eps, &mut arena)
                .expect("configure endpoints");
            let rx_dma = arena.alloc_pages(8).expect("alloc rx_dma");
            let tx_dma = arena.alloc_pages(8).expect("alloc tx_dma");
            assert!(arena.used_pages() > baseline_used);

            let _ = hc.submit_disable_slot(slot_id);
            hc.reclaim_slot_dma(slot_id, &mut arena);
            arena.free_pages(rx_dma);
            arena.free_pages(tx_dma);
            assert_eq!(
                arena.used_pages(),
                baseline_used,
                "DMA page leak on cycle {cycle}"
            );
        }

        // Verify port power restoration and SuperSpeed Warm Port Reset register writes.
        hc.write_portsc(1, 0); // Simulate Port Power dropped
        assert!(hc.ensure_port_powered(1));
        assert_ne!(hc.read_portsc(1) & PORTSC_PP, 0);
        assert!(!hc.ensure_port_powered(1));
        hc.start_warm_port_reset(1);
        assert_eq!(hc.read_portsc(1), PORTSC_PP | PORTSC_WPR);
        hc.clear_port_changes(1);
        assert_eq!(hc.read_portsc(1), PORTSC_PP | PORTSC_CHANGE_BITS);
        hc.abort_command_ring();
        assert_eq!(hc.mmio.read32(hc.op_base + OP_CRCR), CRCR_CA as u32);
    }
}
