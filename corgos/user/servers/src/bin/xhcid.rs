//! Userspace xHCI 1.2 USB Host Controller server (`xhcid`).
//!
//! Drives up to two PCIe xHCI controllers (`0x0C:0x03:0x30`, e.g., Intel PCH xHCI plus
//! Thunderbolt xHCI), enumerates root-hub ports and nested USB 2.0 / SuperSpeed external
//! hubs (up to tier 5) via interrupt-driven Event Ring handling (`SYS_EVENT_WAIT`),
//! serves `/proc/usb` and `/proc/cameras` via `PosixOp::BlkProcInfo`, handles runtime
//! `PortChange` hotplug events, and provides:
//! - USB Mass Storage Bulk-Only Transport + SCSI block storage (`BlkInfo`/`BlkRead`/`BlkWrite`
//!   over `SLOT_SVC_EP` for `/dev/usb0`, `lsblk`, `iostat`, and `dd`)
//! - Up to two concurrent USB Ethernet NICs (CDC-ECM, CDC-NCM, Realtek RTL8152/8153)
//!   bridged to `netd` over `SLOT_NIC0_*` (`usb0`) and `SLOT_NIC1_*` (`usb1`)
//! - Up to three explicitly attached Bluetooth HCI functions per xHCI controller
//!
//! Limitations: manages up to two PCIe xHCI controllers, binds up to eight USB Mass
//! Storage devices and two USB Ethernet NICs, and caps each block IPC at 512 KiB.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

#[path = "xhcid/bluetooth.rs"]
mod bluetooth;
#[path = "xhcid/bt_boot.rs"]
mod bt_boot;
#[path = "xhcid/bt_io.rs"]
mod bt_io;
#[path = "xhcid/cameras.rs"]
mod cameras;
#[path = "xhcid/capture.rs"]
mod capture;
#[path = "xhcid/events.rs"]
mod events;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::input::{InputEvent, INPUT_KEY};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{
    BlkBatchRun, PosixOp, BLK_PROC_CAMERAS, BLK_PROC_DEFAULT, BLK_PROC_MAX_BYTES, EBUSY, EINVAL, EIO, ENODEV,
    ENOSYS, ETIMEDOUT,
};
use corgos_abi::vm::VmPerms;
use corgos_servers::input_ring::{InputShmRing, VtKey, VtKeys};
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES};
use corgos_servers::{
    read_boot_config, signal_daemon_ready, TbtHotplugCfg, CON_INPUT_KEYS, CON_INPUT_REBOOT,
    SLOT_CON_INPUT_NOTIF, SLOT_HW_IRQ, SLOT_HW_IRQ1, SLOT_HW_IRQ2, SLOT_HW_REG, SLOT_HW_REG1,
    SLOT_HW_REG2, SLOT_HW_REG3, SLOT_INPUT_NOTIF, SLOT_INPUT_SHM, SLOT_NIC0_RX_NOTIF,
    SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF, SLOT_NIC1_RX_NOTIF, SLOT_NIC1_SHM, SLOT_NIC1_TX_NOTIF,
    SLOT_SVC_EP,
};
use corgos_usb::descriptors::{
    decode_usb_string_desc, parse_mac_hex_string, usb_class_name, usb_speed_name,
    UsbDeviceDescriptor, UsbSetupPacket,
};
use corgos_usb::hid::{
    classify_usb_hid, decode_hid_mouse_report, decode_hid_report_id_mouse,
    hid_get_report_descriptor, hid_set_idle, hid_set_protocol, hid_set_report, HidKbdState,
    HidKind, HidMouseLayout, UsbHidMatch,
};
use corgos_usb::hub::{
    classify_usb_hub, hub_clear_port_feature, hub_get_descriptor, hub_get_port_status,
    hub_set_depth, hub_set_port_feature, HubPortStatus, UsbHubDescriptor, HUB_PORT_FEAT_BH_RESET,
    HUB_PORT_FEAT_C_BH_RESET, HUB_PORT_FEAT_C_CONNECTION, HUB_PORT_FEAT_C_ENABLE,
    HUB_PORT_FEAT_C_LINK_STATE, HUB_PORT_FEAT_C_RESET, HUB_PORT_FEAT_POWER, HUB_PORT_FEAT_RESET,
    MAX_USB_HUB_DEPTH, PORT_CHANGE_BH_RESET, PORT_CHANGE_CONNECTION, PORT_CHANGE_ENABLE,
    PORT_CHANGE_LINK_STATE, PORT_CHANGE_RESET,
};
use corgos_usb::msc_scsi::{
    classify_usb_msc, MscProbeDeadline, UsbBulkTransport, UsbMscMatch, UsbScsiDisk,
};
use corgos_usb::rtl8152::{
    parse_rtl8152_intr_link, rtl8152_detect_and_init, rtl8152_enable_datapath, Rtl8152ControlIo,
    RtlChip, RTL8152_AGG_BUF_SIZE, RTL8152_TX_BUF_ALIGN,
};
use corgos_usb::usb_net::{
    classify_usb_nic, decode_rx_transfer, encode_tx_frame, parse_cdc_network_connection,
    rtl8152_encode_tx, rtl8152_ocp_read_setup, UsbNicKind, UsbNicMatch, CDC_ECM_FILTER_DEFAULT,
    RTL8152_LINK_STATUS, RTL8152_MCU_TYPE_PLA, RTL8152_PLA_PHYSTATUS, RTL8152_TX_HDR_LEN,
    USB_PROD_QEMU_CDC, USB_PROD_RTL8152, USB_PROD_RTL8153, USB_VENDOR_QEMU_CDC, USB_VENDOR_REALTEK,
};
use corgos_usb::xhci::RawMmio;
use corgos_usb::xhci_hcd::{
    DmaArena, DmaSlice, SlotTopology, XhciController, XhciEpConfig, XhciEvent, CC_CMD_ABORTED,
    CC_CMD_RING_STOPPED, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS, EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT,
    EP_TYPE_INTR_IN, PORTSC_CCS, PORTSC_CSC, PORTSC_PEC, PORTSC_PED, PORTSC_PLS_COMPLIANCE,
    PORTSC_PLS_INACTIVE, PORTSC_PLS_MASK, PORTSC_PLS_POLLING, PORTSC_PLS_SHIFT, PORTSC_PR,
    PORTSC_WRC, USBSTS_HCE, USBSTS_HCH, USBSTS_HSE,
};
use libcorgo::{heap, pci, sys, uprintln};

const DMA_ARENA_PAGES: usize = 768; // 3 MiB contiguous DMA arena per controller
const MAX_BLK_BYTES: usize = 524_288; // 512 KiB (= corgos_fs::MAX_BATCH_BLOCKS * 4096)
const MAX_BLK_PAGES: usize = MAX_BLK_BYTES / 4096;
const MAX_USB_MSC: usize = 8;
const MAX_HOSTS: usize = 2;
const MAX_USB_NICS: usize = 2;
const MAX_ACTIVE_HUBS: usize = 16;
const HUB_INTR_STRIDE: usize = 64;
const MAX_ACTIVE_HIDS: usize = 16;
const HID_INTR_STRIDE: usize = 64;
const NIC_ECM_RX_SLOTS: usize = 64;
const NIC_ECM_TX_SLOTS: usize = 8;
const NIC_ECM_BUF_STRIDE: usize = 2048;
const NIC_RTL_RX_SLOTS: usize = 16; // 16 x 16 KiB = 256 KiB (64 DMA pages, 16 KiB-aligned)
const NIC_RTL_TX_SLOTS: usize = 4; // 4 x 16 KiB = 64 KiB (16 DMA pages, matches Linux r8152)

#[derive(Clone, Copy)]
struct UsbNicChannel {
    ring: NicShmRing,
    rx_notif: CapId,
    tx_notif: CapId,
}

struct UsbNicPool {
    channels: [Option<UsbNicChannel>; MAX_USB_NICS],
    in_use: [bool; MAX_USB_NICS],
}

impl UsbNicPool {
    fn has_free(&self) -> bool {
        (0..MAX_USB_NICS).any(|i| self.channels[i].is_some() && !self.in_use[i])
    }

    fn alloc(&mut self) -> Option<(usize, UsbNicChannel)> {
        for i in 0..MAX_USB_NICS {
            if !self.in_use[i] {
                if let Some(ch) = self.channels[i] {
                    self.in_use[i] = true;
                    return Some((i, ch));
                }
            }
        }
        None
    }

    fn release(&mut self, idx: usize) {
        if idx < MAX_USB_NICS {
            self.in_use[idx] = false;
        }
    }
}

struct UsbNicRuntime {
    channel: usize,
    rx_notif: CapId,
    slot_id: u8,
    port_path: String,
    kind: UsbNicKind,
    rtl_chip: Option<RtlChip>,
    usb_speed: u8,
    mac: [u8; 6],
    need_relink: bool,
    ep_in_dci: u8,
    ep_out_dci: u8,
    ep_out_mps: u16,
    ep_int_dci: u8,
    ep_int_mps: u16,
    intr_dma: Option<DmaSlice>,
    intr_armed: bool,
    intr_errors: u8,
    err_logged: u8,
    link_up: bool,
    ring: NicShmRing,
    rx_slots: usize,
    tx_slots: usize,
    rx_buf_stride: usize,
    tx_buf_stride: usize,
    rx_dma: DmaSlice,
    tx_dma: DmaSlice,
    rx_trb_pa: Vec<u64>,
    tx_trb_pa: Vec<u64>,
    rx_next: usize,
    tx_head: u32,
    tx_tail: u32,
    ncm_seq: u16,
}

struct UsbMscRuntime {
    // BlkInfo looks up the public /dev/usbN slot. Every I/O instead presents this
    // attachment ID, so cached writes cannot follow the slot to a replacement disk.
    media_id: u64,
    host_idx: usize,
    slot_id: u8,
    iface_num: u8,
    port_path: String,
    ep_in_addr: u8,
    ep_out_addr: u8,
    ep_in_dci: u8,
    ep_out_dci: u8,
    sector_count: u64,
    sector_size: u32,
    r_ops: u64,
    w_ops: u64,
    r_sec: u64,
    w_sec: u64,
}

struct ActiveHub {
    slot_id: u8,
    topo: SlotTopology,
    num_ports: u8,
    is_ss: bool,
    is_mtt: bool,
    port_done: [bool; 16],
    intr_dci: Option<u8>,
    intr_mps: u16,
    intr_buf_slot: usize,
    intr_armed: bool,
    intr_errors: u8,
}

struct ActiveHid {
    slot_id: u8,
    port_path: String,
    kind: HidKind,
    mouse_layout: Option<HidMouseLayout>,
    dci: u8,
    mps: u16,
    buf_slot: usize,
    armed: bool,
    errors: u8,
    logged_rx: bool,
    kbd: HidKbdState,
    vt_keys: VtKeys,
}

struct UsbDeviceRecord {
    bus: u8,
    slot_id: u8,
    port_path: String,
    vid: u16,
    pid: u16,
    speed: u8,
    class_name: &'static str,
    label: String,
    camera: Option<capture::Camera>,
    bt_ports: Option<corgos_usb::bt_hci::Ports>,
    bt_id: u64,
    bt_static: u64,
    bt_reattach: bluetooth::Reattach,
}

struct XhciHost {
    bus_num: u8,
    online: bool,
    hc: XhciController<RawMmio>,
    arena: DmaArena,
    irq_cap: CapId,
    irq_notif: CapId,
    use_msi: bool,
    control_pages: events::ControlPages,
    msc_buf: DmaSlice,
    cbw_buf: DmaSlice,
    hub_intr_dma: DmaSlice,
    hub_buf_mask: u32,
    hid_intr_dma: DmaSlice,
    hid_buf_mask: u32,
    input_ring: Option<InputShmRing>,
    has_con_input: bool,
    pending: VecDeque<XhciEvent>,
    ignored_events: u64,
    hotplug_follow_up: bool,
    nics: Vec<UsbNicRuntime>,
    root_port_done: [bool; 32],
    active_hubs: Vec<ActiveHub>,
    active_hids: Vec<ActiveHid>,
    devices: Vec<UsbDeviceRecord>,
    capture: Option<capture::Job>,
    bluetooth: Vec<bluetooth::Link>,
}

impl XhciHost {
    fn drain_irq(&mut self) {
        let mut enqueue = |ev| {
            if let Some((kind, cc, count)) =
                events::queue_event(&mut self.pending, &mut self.ignored_events, ev)
            {
                uprintln!(
                    "[xhcid] Bus {} ignored event type={kind} cc={cc} (total={count})",
                    self.bus_num
                );
            }
        };
        self.hc.drain_events_with(true, &mut enqueue);
        #[cfg(target_arch = "x86_64")]
        let need_ack = !self.use_msi;
        #[cfg(not(target_arch = "x86_64"))]
        let need_ack = {
            let _ = self.use_msi;
            true
        };
        if need_ack {
            let _ = sys::irq_ack(self.irq_cap);
        }
        self.hc.drain_events_with(false, enqueue);
    }

    /// Bounded delay via `SYS_EVENT_WAIT` that continues draining xHCI IRQs and NIC completions.
    fn sleep_and_drain(&mut self, ms: u64) {
        Self::sleep_and_drain_hosts(core::slice::from_mut(self), ms);
    }

    fn sleep_and_drain_hosts(hosts: &mut [Self], ms: u64) {
        if hosts.is_empty() {
            return;
        }
        let mut items = [EventWaitItem::default(); MAX_HOSTS];
        let wi = &mut items[..hosts.len()];
        let deadline = sys::clock_ns().saturating_add(ms * 1_000_000);
        loop {
            for (h, item) in hosts.iter_mut().zip(wi.iter_mut()) {
                h.drain_irq();
                h.service_nic_events();
                h.service_hid_events();
                *item = EventWaitItem {
                    cap: h.irq_notif,
                    kind: 0,
                    user_data: 1,
                    triggered_badge: 0,
                };
            }
            let now = sys::clock_ns();
            if now >= deadline {
                break;
            }
            let rem = (deadline - now).min(20_000_000);
            let _ = sys::event_wait(wi, rem);
        }
    }

    /// Dispatch queued NIC RX/TX completion events while preserving unmatched events.
    /// Batches all RX TRB reposts behind a single xHCI doorbell write per interrupt.
    fn service_nic_events(&mut self) {
        if self.nics.is_empty() {
            return;
        }
        let mut keep = VecDeque::new();
        let mut pushed_rx = [false; MAX_USB_NICS];
        let mut rx_reposted = [false; MAX_USB_NICS];
        while let Some(ev) = self.pending.pop_front() {
            match ev {
                XhciEvent::Transfer {
                    trb_pa,
                    slot_id,
                    dci,
                    cc,
                    residual,
                } => {
                    if let Some(ni) = self.nics.iter().position(|n| n.slot_id == slot_id) {
                        let (got_rx, reposted) =
                            self.handle_nic_transfer(ni, dci, trb_pa, cc, residual);
                        if ni < MAX_USB_NICS {
                            if got_rx {
                                pushed_rx[ni] = true;
                            }
                            if reposted {
                                rx_reposted[ni] = true;
                            }
                        }
                    } else {
                        keep.push_back(ev);
                    }
                }
                other => keep.push_back(other),
            }
        }
        self.pending = keep;
        for ni in 0..self.nics.len().min(MAX_USB_NICS) {
            if rx_reposted[ni] {
                let s_id = self.nics[ni].slot_id;
                let ep_in = self.nics[ni].ep_in_dci;
                self.hc.ring_doorbell(s_id, ep_in as u32);
            }
            if pushed_rx[ni] {
                let _ = sys::notify_signal(self.nics[ni].rx_notif, 1);
            }
        }
        self.flush_nic_tx();
    }

    fn arm_nic_intr(&mut self, nic_idx: usize) {
        let Some((slot_id, dci, mps, pa, va)) = self.nics.get(nic_idx).and_then(|n| {
            if n.ep_int_dci == 0 || n.intr_armed || n.intr_errors >= 8 {
                return None;
            }
            let d = n.intr_dma.as_ref()?;
            Some((n.slot_id, n.ep_int_dci, n.ep_int_mps, d.pa, d.va))
        }) else {
            return;
        };
        let len = (mps as usize).clamp(1, 64);
        // SAFETY: `va` is a 1-page DMA buffer exclusively owned by `self.nics[nic_idx]`.
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, len);
        }
        if self.hc.enqueue_bulk(slot_id, dci, pa, len, true).is_ok() {
            self.hc.ring_doorbell(slot_id, dci as u32);
            if let Some(n) = self.nics.get_mut(nic_idx) {
                n.intr_armed = true;
            }
        }
    }

    /// Re-apply Realtek datapath registers after a link-down -> link-up Interrupt IN event.
    /// Invoked from the top-level event loop (outside `drain_irq` / `wait_control_xfer`).
    fn service_nic_relinks(&mut self) {
        let count = self.nics.len();
        for ni in 0..count {
            let Some((slot_id, chip, usb_speed, rx_stride, mac)) =
                self.nics.get_mut(ni).and_then(|n| {
                    if !n.need_relink {
                        return None;
                    }
                    n.need_relink = false;
                    let c = n.rtl_chip?;
                    Some((n.slot_id, c, n.usb_speed, n.rx_buf_stride, n.mac))
                })
            else {
                continue;
            };
            let mut io = XhciRtlControlIo {
                host: self,
                slot_id,
            };
            if let Err(e) = rtl8152_enable_datapath(&mut io, chip, usb_speed, rx_stride, mac) {
                uprintln!("[xhcid] RTL8152 slot {} relink enable err={}", slot_id, e);
            }
        }
    }

    fn handle_nic_transfer(
        &mut self,
        nic_idx: usize,
        dci: u8,
        trb_pa: u64,
        cc: u8,
        residual: u32,
    ) -> (bool, bool) {
        let Some(nic) = self.nics.get_mut(nic_idx) else {
            return (false, false);
        };
        if nic.ep_int_dci != 0 && dci == nic.ep_int_dci {
            nic.intr_armed = false;
            let mut link_changed = false;
            if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                nic.intr_errors = 0;
                let req_len = (nic.ep_int_mps as usize).clamp(1, 64);
                let got = req_len.saturating_sub(residual as usize);
                if let Some(ref idma) = nic.intr_dma {
                    // SAFETY: `idma.va` maps 4 KiB DMA buffer; `got <= 64`.
                    let bytes = unsafe { core::slice::from_raw_parts(idma.va as *const u8, got) };
                    let link_ev = if nic.kind == UsbNicKind::Rtl8152 {
                        parse_rtl8152_intr_link(bytes)
                    } else {
                        parse_cdc_network_connection(bytes)
                    };
                    if let Some(up) = link_ev {
                        if up != nic.link_up {
                            nic.link_up = up;
                            nic.ring.set_link_up(up);
                            if up && nic.rtl_chip.is_some() {
                                nic.need_relink = true;
                            }
                            link_changed = true;
                            uprintln!(
                                "[xhcid] USB NIC usb{} link {}",
                                nic.channel,
                                if up { "UP" } else { "DOWN (no carrier)" }
                            );
                        }
                    }
                }
            } else {
                nic.intr_errors = nic.intr_errors.saturating_add(1);
                if nic.intr_errors <= 3 {
                    uprintln!(
                        "[xhcid] USB NIC usb{} intr error cc={} (count={})",
                        nic.channel,
                        cc,
                        nic.intr_errors
                    );
                }
            }
            self.arm_nic_intr(nic_idx);
            return (link_changed, false);
        }
        if dci == nic.ep_in_dci {
            let rx_slots = nic.rx_slots;
            let rx_stride = nic.rx_buf_stride;
            let slot = if nic.rx_trb_pa[nic.rx_next] == trb_pa {
                let s = nic.rx_next;
                nic.rx_next = (s + 1) % rx_slots;
                s
            } else {
                let s = nic
                    .rx_trb_pa
                    .iter()
                    .position(|&p| p == trb_pa)
                    .unwrap_or(0);
                nic.rx_next = (s + 1) % rx_slots;
                s
            };
            let mut got_frame = false;
            if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                let len = rx_stride.saturating_sub(residual as usize);
                if len >= 14 {
                    let va = nic.rx_dma.va + slot * rx_stride;
                    // SAFETY: `slot < nic.rx_slots` lies within `nic.rx_dma` and `len <= rx_stride`.
                    let raw = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
                    let kind = nic.kind;
                    let ring = nic.ring;
                    if decode_rx_transfer(kind, raw, |eth| {
                        let _ = ring.push_rx(eth);
                    }) > 0
                    {
                        if !nic.link_up {
                            nic.link_up = true;
                            ring.set_link_up(true);
                            uprintln!("[xhcid] USB NIC usb{} link UP (RX activity)", nic.channel);
                        }
                        got_frame = true;
                    }
                }
            } else if nic.err_logged < 5 {
                nic.err_logged += 1;
                uprintln!(
                    "[xhcid] USB NIC usb{} RX error cc={} residual={}",
                    nic.channel,
                    cc,
                    residual
                );
            }
            let buf_pa = nic.rx_dma.pa + (slot * rx_stride) as u64;
            let s_id = nic.slot_id;
            let ep_in = nic.ep_in_dci;
            let mut reposted = false;
            if let Ok(new_pa) = self.hc.enqueue_bulk(s_id, ep_in, buf_pa, rx_stride, true) {
                if let Some(n) = self.nics.get_mut(nic_idx) {
                    n.rx_trb_pa[slot] = new_pa;
                }
                reposted = true;
            }
            return (got_frame, reposted);
        }
        if dci == nic.ep_out_dci {
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET && nic.err_logged < 5 {
                nic.err_logged += 1;
                uprintln!(
                    "[xhcid] USB NIC usb{} TX error cc={} residual={}",
                    nic.channel,
                    cc,
                    residual
                );
            }
            // Bulk OUT TRBs complete strictly in FIFO order; advance `tx_head` through `trb_pa`.
            let tx_slots = nic.tx_slots;
            let in_flight = nic.tx_tail.wrapping_sub(nic.tx_head).min(tx_slots as u32);
            for off in 0..in_flight {
                let seq_idx = nic.tx_head.wrapping_add(off);
                let slot = (seq_idx as usize) & (tx_slots - 1);
                if nic.tx_trb_pa[slot] == trb_pa {
                    nic.tx_head = seq_idx.wrapping_add(1);
                    break;
                }
            }
        }
        (false, false)
    }

    fn flush_nic_tx(&mut self) {
        let count = self.nics.len();
        for ni in 0..count {
            self.flush_nic_tx_idx(ni);
        }
    }

    fn flush_nic_tx_idx(&mut self, nic_idx: usize) {
        let mut kicked_ep: Option<(u8, u8)> = None;
        let mut drained = 0usize;
        loop {
            let (slot, s_id, ep_out, ep_out_mps, kind, seq, ring, tx_va, tx_pa, tx_stride) = {
                let Some(nic) = self.nics.get_mut(nic_idx) else {
                    break;
                };
                let in_flight = nic.tx_tail.wrapping_sub(nic.tx_head) as usize;
                if in_flight >= nic.tx_slots {
                    break;
                }
                let slot = (nic.tx_tail as usize) & (nic.tx_slots - 1);
                let seq = nic.ncm_seq;
                nic.ncm_seq = nic.ncm_seq.wrapping_add(1);
                (
                    slot,
                    nic.slot_id,
                    nic.ep_out_dci,
                    nic.ep_out_mps as usize,
                    nic.kind,
                    seq,
                    nic.ring,
                    nic.tx_dma.va + slot * nic.tx_buf_stride,
                    nic.tx_dma.pa + (slot * nic.tx_buf_stride) as u64,
                    nic.tx_buf_stride,
                )
            };
            // SAFETY: `slot < nic.tx_slots` is idle and lies inside `nic.tx_dma` (`tx_stride` bytes).
            let dst = unsafe { core::slice::from_raw_parts_mut(tx_va as *mut u8, tx_stride) };
            let wire_len = if kind == UsbNicKind::Rtl8152 {
                // Pack multiple 4-byte-aligned Realtek TX descriptors + frames into one 16 KiB transfer.
                let mut pos = 0usize;
                while let Some(next_len) = ring.peek_tx_len() {
                    let aligned = if pos == 0 {
                        0
                    } else {
                        (pos + RTL8152_TX_BUF_ALIGN - 1) & !(RTL8152_TX_BUF_ALIGN - 1)
                    };
                    if aligned + RTL8152_TX_HDR_LEN + next_len > tx_stride {
                        if pos == 0 {
                            let _ = ring.pop_tx_with(|_| {});
                            drained += 1;
                            continue;
                        }
                        break;
                    }
                    if aligned > pos {
                        dst[pos..aligned].fill(0);
                    }
                    let Some(enc) =
                        ring.pop_tx_with(|frame| rtl8152_encode_tx(frame, &mut dst[aligned..]))
                    else {
                        break;
                    };
                    drained += 1;
                    if let Some(n) = enc {
                        pos = aligned + n;
                    }
                }
                if pos == 0 {
                    break;
                }
                pos
            } else {
                let Some(wire_len_opt) =
                    ring.pop_tx_with(|frame| encode_tx_frame(kind, seq, frame, dst))
                else {
                    break;
                };
                drained += 1;
                let Some(mut wlen) = wire_len_opt else {
                    continue;
                };
                // USB CDC-ECM frames that are an exact multiple of `wMaxPacketSize` require a short
                // packet terminator; append 1 zero pad byte (matching Linux usbnet).
                if kind == UsbNicKind::CdcEcm
                    && ep_out_mps > 0
                    && wlen % ep_out_mps == 0
                    && wlen < tx_stride
                {
                    dst[wlen] = 0;
                    wlen += 1;
                }
                wlen
            };
            if let Ok(trb_pa) = self
                .hc
                .enqueue_bulk_opts(s_id, ep_out, tx_pa, wire_len, false, true)
            {
                if let Some(nic) = self.nics.get_mut(nic_idx) {
                    nic.tx_trb_pa[slot] = trb_pa;
                    nic.tx_tail = nic.tx_tail.wrapping_add(1);
                }
                kicked_ep = Some((s_id, ep_out));
            }
        }
        if let Some((s_id, ep_out)) = kicked_ep {
            self.hc.ring_doorbell(s_id, ep_out as u32);
        }
        if drained > 0 {
            if let Some(nic) = self.nics.get(nic_idx) {
                if nic.ring.take_tx_blocked() {
                    let _ = sys::notify_signal(nic.rx_notif, 1);
                }
            }
        }
    }

    /// Block in `SYS_EVENT_WAIT` until a Command Completion event matching `cmd_pa` arrives.
    /// On timeout, issues `CRCR.CA` (xHCI 1.2 §4.6.1.2) and drains `CC_CMD_RING_STOPPED`
    /// so a hung `Address Device` cannot wedge the Command Ring for subsequent hotplug commands.
    fn wait_cmd(&mut self, cmd_pa: u64, timeout_ms: u64) -> Result<(u8, u8), i32> {
        let deadline = sys::clock_ns().saturating_add(timeout_ms * 1_000_000);
        loop {
            self.drain_irq();
            let mut idx_found = None;
            for (i, ev) in self.pending.iter().enumerate() {
                if let XhciEvent::CmdComplete { cmd_trb_pa, .. } = *ev {
                    if cmd_trb_pa == cmd_pa {
                        idx_found = Some(i);
                        break;
                    }
                }
            }
            if let Some(i) = idx_found {
                if let Some(XhciEvent::CmdComplete { slot_id, cc, .. }) = self.pending.remove(i) {
                    return Ok((slot_id, cc));
                }
            }
            let now = sys::clock_ns();
            if now >= deadline {
                // Abort the stalled command on the Command Ring so subsequent commands proceed.
                self.hc.abort_command_ring();
                let abort_deadline = sys::clock_ns().saturating_add(250_000_000);
                let mut late_res: Option<(u8, u8)> = None;
                let mut ring_stopped = false;
                while sys::clock_ns() < abort_deadline && !ring_stopped {
                    self.drain_irq();
                    let mut keep = VecDeque::with_capacity(self.pending.len());
                    while let Some(ev) = self.pending.pop_front() {
                        if let XhciEvent::CmdComplete {
                            cmd_trb_pa,
                            slot_id,
                            cc,
                        } = ev
                        {
                            if cc == CC_CMD_RING_STOPPED {
                                ring_stopped = true;
                                continue;
                            }
                            if cmd_trb_pa == cmd_pa {
                                if cc != CC_CMD_ABORTED {
                                    late_res = Some((slot_id, cc));
                                }
                                continue;
                            }
                        }
                        keep.push_back(ev);
                    }
                    self.pending = keep;
                    if ring_stopped {
                        break;
                    }
                    let mut wi = [EventWaitItem {
                        cap: self.irq_notif,
                        kind: 0,
                        user_data: 1,
                        triggered_badge: 0,
                    }];
                    let _ = sys::event_wait(&mut wi, 20_000_000);
                }
                if let Some(ok) = late_res {
                    return Ok(ok);
                }
                return Err(-110); // ETIMEDOUT
            }
            let rem = (deadline - now).min(50_000_000);
            let mut wi = [EventWaitItem {
                cap: self.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut wi, rem);
        }
    }

    // A disconnect/reconnect during an outstanding command invalidates the slot,
    // even if the controller is already reporting a device on the same port.
    fn check_slot_port(&self, slot_id: u8) -> Result<(), i32> {
        let slot = self.hc.slots.get(slot_id as usize).ok_or(-ENODEV)?;
        if !slot.active || self.hc.read_portsc(slot.port_id) & (PORTSC_CCS | PORTSC_CSC) != PORTSC_CCS {
            return Err(-ENODEV);
        }
        Ok(())
    }

    /// Block in `SYS_EVENT_WAIT` until a Transfer Event on `(slot_id, dci)` arrives.
    fn wait_xfer(
        &mut self,
        target_slot: u8,
        target_dci: u8,
        timeout_ms: u64,
    ) -> Result<(u8, u32), i32> {
        let deadline = sys::clock_ns().saturating_add(timeout_ms * 1_000_000);
        loop {
            self.drain_irq();
            let mut idx_found = None;
            for (i, ev) in self.pending.iter().enumerate() {
                if let XhciEvent::Transfer { slot_id, dci, .. } = *ev {
                    if slot_id == target_slot && dci == target_dci {
                        idx_found = Some(i);
                        break;
                    }
                }
            }
            if let Some(i) = idx_found {
                if let Some(XhciEvent::Transfer {
                    cc,
                    residual,
                    ..
                }) = self.pending.remove(i)
                {
                    self.service_nic_events();
                    return Ok((cc, residual));
                }
            }
            self.service_nic_events();
            self.check_slot_port(target_slot)?;
            let now = sys::clock_ns();
            if now >= deadline {
                return Err(-110);
            }
            let rem = (deadline - now).min(50_000_000);
            let mut wi = [EventWaitItem {
                cap: self.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut wi, rem);
        }
    }

    /// Wait for this transfer's Status Stage or an error in its Setup or Data Stage.
    fn wait_control_xfer(
        &mut self,
        target_slot: u8,
        status_pa: u64,
        has_data: bool,
        timeout_ms: u64,
    ) -> Result<(u8, u32), i32> {
        let deadline = sys::clock_ns().saturating_add(timeout_ms * 1_000_000);
        let mut completion = events::ControlCompletion::new(status_pa, has_data);
        loop {
            self.drain_irq();
            let matched = completion.take(target_slot, &mut self.pending);
            self.service_nic_events();
            if let Some(res) = matched {
                return Ok(res);
            }
            self.check_slot_port(target_slot)?;
            let now = sys::clock_ns();
            if now >= deadline {
                return Err(-110);
            }
            let rem = (deadline - now).min(50_000_000);
            let mut wi = [EventWaitItem {
                cap: self.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut wi, rem);
        }
    }

    fn alloc_hub_buf_slot(&mut self) -> Option<usize> {
        for bit in 0..MAX_ACTIVE_HUBS {
            if (self.hub_buf_mask & (1u32 << bit)) == 0 {
                self.hub_buf_mask |= 1u32 << bit;
                return Some(bit);
            }
        }
        None
    }

    fn free_hub_buf_slot(&mut self, slot: usize) {
        if slot < MAX_ACTIVE_HUBS {
            self.hub_buf_mask &= !(1u32 << slot);
        }
    }

    fn alloc_hid_buf_slot(&mut self) -> Option<usize> {
        for bit in 0..MAX_ACTIVE_HIDS {
            if (self.hid_buf_mask & (1u32 << bit)) == 0 {
                self.hid_buf_mask |= 1u32 << bit;
                return Some(bit);
            }
        }
        None
    }

    fn free_hid_buf_slot(&mut self, slot: usize) {
        if slot < MAX_ACTIVE_HIDS {
            self.hid_buf_mask &= !(1u32 << slot);
        }
    }

    fn disable_slot(&mut self, slot_id: u8) -> bool {
        if slot_id == 0 {
            return false;
        }
        if self.capture.as_ref().is_some_and(|job| job.slot == slot_id) {
            self.capture = None;
        }
        bluetooth::retire(self, slot_id);
        let pa = self.hc.submit_disable_slot(slot_id);
        if !events::completed(slot_id, self.wait_cmd(pa, 500)) {
            uprintln!("[xhcid] Disable Slot {slot_id} failed, retaining slot DMA");
            return false;
        }
        self.control_pages.disabled(slot_id, &mut self.arena);
        bluetooth::disabled(self, slot_id);
        self.hc.reclaim_slot_dma(slot_id, &mut self.arena);
        // Discard stale completions before slot-ID reuse.
        self.pending.retain(|ev| {
            !matches!(ev, XhciEvent::Transfer { slot_id: s, .. } if *s == slot_id)
        });
        true
    }

    fn recover_ep0(&mut self, slot_id: u8, stop_first: bool, has_data: bool) {
        let cmd_pa = if stop_first {
            self.hc.submit_stop_endpoint(slot_id, 1)
        } else {
            self.hc.submit_reset_endpoint(slot_id, 1)
        };
        let recovered = events::completed(slot_id, self.wait_cmd(cmd_pa, 250))
            && self.hc.submit_set_tr_deq(slot_id, 1)
                .is_ok_and(|pa| events::completed(slot_id, self.wait_cmd(pa, 250)));
        if !recovered {
            self.control_pages.quarantine(slot_id, has_data);
            uprintln!("[xhcid] EP0 recovery failed on slot {slot_id}, quarantined until detach");
        }
    }

    /// SET_INTERFACE has no Data Stage. It can stay in flight without owning
    /// the shared staging page while other USB devices use their own EP0.
    fn submit_camera_alt(&mut self, slot: u8, interface: u8, alt: u8) -> Result<u64, i32> {
        self.control_pages.get(slot, &mut self.arena)?;
        self.hc.submit_control(slot, UsbSetupPacket::set_interface(interface, alt), 0)
    }

    /// Execute one synchronous USB Control transfer on `slot_id`'s EP0.
    fn control_xfer(
        &mut self,
        slot_id: u8,
        setup: UsbSetupPacket,
        buf: &mut [u8],
    ) -> Result<usize, i32> {
        self.control_xfer_timeout(slot_id, setup, buf, 1000)
    }

    fn control_xfer_timeout(
        &mut self,
        slot_id: u8,
        setup: UsbSetupPacket,
        buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<usize, i32> {
        if self.capture.as_ref().is_some_and(|job| job.owns_ep0(slot_id))
            || self.bluetooth.iter().any(|link| link.owns_ep0(slot_id))
        {
            return Err(-EBUSY);
        }
        // submit_control programs the setup packet's wLength into the Data TRB.
        // Clipping only the CPU copy would still let DMA cross the staging page.
        let len = usize::from(setup.w_length);
        let ctrl_buf = self.control_pages.get(slot_id, &mut self.arena)?;
        if len > buf.len() || len > ctrl_buf.len {
            return Err(-EINVAL);
        }
        if !setup.is_dir_in() && len > 0 {
            // SAFETY: `ctrl_buf.va` is a 4 KiB DMA page owned exclusively by `self`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), ctrl_buf.va as *mut u8, len);
            }
        } else if setup.is_dir_in() && len > 0 {
            // Zero the staging page before IN transfers so short packets cannot expose stale bytes.
            // SAFETY: `ctrl_buf.va` is a 4 KiB DMA page owned exclusively by `self`.
            unsafe {
                core::ptr::write_bytes(ctrl_buf.va as *mut u8, 0, len);
            }
        }
        let status_pa = self.hc.submit_control(slot_id, setup, ctrl_buf.pa)?;
        let (cc, residual) = match self.wait_control_xfer(slot_id, status_pa, len != 0, timeout_ms) {
            Ok(v) => v,
            Err(e) => {
                self.recover_ep0(slot_id, true, len != 0);
                return Err(e);
            }
        };
        if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
            self.recover_ep0(slot_id, cc != CC_STALL, len != 0);
            return Err(-EIO);
        }
        let got = len.checked_sub(residual as usize).ok_or(-EIO)?;
        if setup.is_dir_in() && got > 0 {
            // SAFETY: `ctrl_buf.va` holds `got <= 4096` DMA bytes received from EP0.
            unsafe {
                core::ptr::copy_nonoverlapping(ctrl_buf.va as *const u8, buf.as_mut_ptr(), got);
            }
        }
        Ok(got)
    }

    fn read_usb_string(&mut self, slot_id: u8, idx: u8) -> String {
        if idx == 0 {
            return String::new();
        }
        let mut raw = [0u8; 128];
        if let Ok(n) = self.control_xfer(
            slot_id,
            UsbSetupPacket::get_string_desc(idx, 0x0409, raw.len() as u16),
            &mut raw,
        ) {
            let s = decode_usb_string_desc(&raw[..n]);
            if !s.is_empty() {
                return s;
            }
        }
        let mut lang = [0u8; 8];
        if let Ok(ln) = self.control_xfer(
            slot_id,
            UsbSetupPacket::get_string_desc(0, 0, lang.len() as u16),
            &mut lang,
        ) {
            if ln >= 4 {
                let lid = u16::from_le_bytes([lang[2], lang[3]]);
                if lid != 0 && lid != 0x0409 {
                    if let Ok(n) = self.control_xfer(
                        slot_id,
                        UsbSetupPacket::get_string_desc(idx, lid, raw.len() as u16),
                        &mut raw,
                    ) {
                        return decode_usb_string_desc(&raw[..n]);
                    }
                }
            }
        }
        String::new()
    }

    fn get_hub_port_status(&mut self, hub_slot: u8, port: u8) -> Option<HubPortStatus> {
        let mut buf = [0u8; 4];
        let n = self
            .control_xfer(hub_slot, hub_get_port_status(port), &mut buf)
            .ok()?;
        HubPortStatus::from_bytes(&buf[..n])
    }

    fn clear_hub_port_changes(&mut self, hub_slot: u8, port: u8, is_ss: bool, change: u16) {
        let mut empty = [];
        if (change & PORT_CHANGE_CONNECTION) != 0 {
            let _ = self.control_xfer(
                hub_slot,
                hub_clear_port_feature(port, HUB_PORT_FEAT_C_CONNECTION),
                &mut empty,
            );
        }
        if (change & PORT_CHANGE_ENABLE) != 0 {
            let _ = self.control_xfer(
                hub_slot,
                hub_clear_port_feature(port, HUB_PORT_FEAT_C_ENABLE),
                &mut empty,
            );
        }
        if (change & PORT_CHANGE_RESET) != 0 {
            let _ = self.control_xfer(
                hub_slot,
                hub_clear_port_feature(port, HUB_PORT_FEAT_C_RESET),
                &mut empty,
            );
        }
        if is_ss {
            if (change & PORT_CHANGE_BH_RESET) != 0 {
                let _ = self.control_xfer(
                    hub_slot,
                    hub_clear_port_feature(port, HUB_PORT_FEAT_C_BH_RESET),
                    &mut empty,
                );
            }
            if (change & PORT_CHANGE_LINK_STATE) != 0 {
                let _ = self.control_xfer(
                    hub_slot,
                    hub_clear_port_feature(port, HUB_PORT_FEAT_C_LINK_STATE),
                    &mut empty,
                );
            }
        }
    }

    /// Consume any queued `PortChange` events and return `true` if any were seen.
    fn take_port_changes(&mut self) -> bool {
        let before = self.pending.len();
        self.pending.retain(|ev| !matches!(ev, XhciEvent::PortChange { .. }));
        self.pending.len() != before
    }

    /// Arm one Interrupt IN status-change transfer on `active_hubs[hub_idx]` so downstream
    /// hotplug/unplug events wake `xhcid` via hardware IRQ without polling hub ports.
    fn arm_hub_intr(&mut self, hub_idx: usize) {
        let Some((slot_id, dci, mps, buf_slot)) = self.active_hubs.get(hub_idx).and_then(|h| {
            if h.intr_armed || h.intr_errors >= 8 || h.intr_buf_slot >= MAX_ACTIVE_HUBS {
                return None;
            }
            h.intr_dci.map(|d| (h.slot_id, d, h.intr_mps, h.intr_buf_slot))
        }) else {
            return;
        };
        let len = (mps as usize).clamp(1, HUB_INTR_STRIDE);
        let va = self.hub_intr_dma.va + buf_slot * HUB_INTR_STRIDE;
        let pa = self.hub_intr_dma.pa + (buf_slot * HUB_INTR_STRIDE) as u64;
        // SAFETY: `buf_slot < MAX_ACTIVE_HUBS` lies inside the 4 KiB `self.hub_intr_dma` page.
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, HUB_INTR_STRIDE);
        }
        if self.hc.enqueue_bulk(slot_id, dci, pa, len, true).is_ok() {
            self.hc.ring_doorbell(slot_id, dci as u32);
            if let Some(h) = self.active_hubs.get_mut(hub_idx) {
                h.intr_armed = true;
            }
        }
    }

    /// Consume queued Interrupt IN transfer events from external hubs, returning
    /// `(hub_slot_id, port_change_bitmap)` pairs for hubs that reported status changes.
    fn take_hub_changes(&mut self) -> Vec<(u8, u16)> {
        let mut out = Vec::new();
        let mut stalled: Vec<(u8, u8)> = Vec::new();
        let mut keep = VecDeque::with_capacity(self.pending.len());
        while let Some(ev) = self.pending.pop_front() {
            if let XhciEvent::Transfer {
                slot_id, dci, cc, ..
            } = ev
            {
                if let Some(h) = self
                    .active_hubs
                    .iter_mut()
                    .find(|h| h.slot_id == slot_id && h.intr_dci == Some(dci))
                {
                    h.intr_armed = false;
                    if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                        h.intr_errors = 0;
                        let va = self.hub_intr_dma.va + h.intr_buf_slot * HUB_INTR_STRIDE;
                        // SAFETY: `h.intr_buf_slot < MAX_ACTIVE_HUBS` lies inside `self.hub_intr_dma`.
                        let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, 2) };
                        let bitmap = u16::from_le_bytes([bytes[0], bytes[1]]);
                        out.push((slot_id, bitmap));
                    } else {
                        h.intr_errors = h.intr_errors.saturating_add(1);
                        if h.intr_errors <= 4 {
                            uprintln!(
                                "[xhcid] Bus {} hub slot {} dci={} intr error cc={} (count={})",
                                self.bus_num,
                                slot_id,
                                dci,
                                cc,
                                h.intr_errors
                            );
                        }
                        if cc == CC_STALL {
                            stalled.push((slot_id, dci));
                        }
                        // Return `(slot_id, 0)` so callers re-arm the hub interrupt endpoint.
                        out.push((slot_id, 0));
                    }
                    continue;
                }
            }
            keep.push_back(ev);
        }
        self.pending = keep;
        for (slot_id, dci) in stalled {
            let rc_pa = self.hc.submit_reset_endpoint(slot_id, dci);
            let _ = self.wait_cmd(rc_pa, 200);
            if let Ok(dq_pa) = self.hc.submit_set_tr_deq(slot_id, dci) {
                let _ = self.wait_cmd(dq_pa, 200);
            }
        }
        out
    }

    fn arm_hid_intr(&mut self, hid_idx: usize) {
        let Some((slot_id, dci, mps, buf_slot)) = self.active_hids.get(hid_idx).and_then(|h| {
            if h.armed || h.errors >= 8 || h.buf_slot >= MAX_ACTIVE_HIDS {
                return None;
            }
            Some((h.slot_id, h.dci, h.mps, h.buf_slot))
        }) else {
            return;
        };
        let len = (mps as usize).clamp(4, HID_INTR_STRIDE);
        let va = self.hid_intr_dma.va + buf_slot * HID_INTR_STRIDE;
        let pa = self.hid_intr_dma.pa + (buf_slot * HID_INTR_STRIDE) as u64;
        // SAFETY: `buf_slot < MAX_ACTIVE_HIDS` lies inside the 4 KiB `self.hid_intr_dma` page.
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, HID_INTR_STRIDE);
        }
        if self.hc.enqueue_bulk(slot_id, dci, pa, len, true).is_ok() {
            self.hc.ring_doorbell(slot_id, dci as u32);
            if let Some(h) = self.active_hids.get_mut(hid_idx) {
                h.armed = true;
            }
        }
    }

    fn service_hid_events(&mut self) {
        if self.active_hids.is_empty() {
            return;
        }
        let mut keep = VecDeque::with_capacity(self.pending.len());
        let mut rearm = Vec::new();
        let mut stalled: Vec<(u8, u8)> = Vec::new();
        let mut events: Vec<InputEvent> = Vec::new();
        let mut pushed_gfx = false;
        let mut console_badge = 0;
        let epoch = self.input_ring.map_or(0, |r| r.console_lock_epoch());
        let gfx_active = self.input_ring.is_some_and(|r| r.is_gfx_active());

        while let Some(ev) = self.pending.pop_front() {
            if let XhciEvent::Transfer {
                slot_id,
                dci,
                cc,
                residual,
                ..
            } = ev
            {
                if let Some(idx) = self
                    .active_hids
                    .iter()
                    .position(|h| h.slot_id == slot_id && h.dci == dci)
                {
                    let h = &mut self.active_hids[idx];
                    h.armed = false;
                    if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                        h.errors = 0;
                        let req_len = (h.mps as usize).clamp(4, HID_INTR_STRIDE);
                        let got = req_len.saturating_sub(residual as usize).min(HID_INTR_STRIDE);
                        if !h.logged_rx {
                            h.logged_rx = true;
                            uprintln!(
                                "[xhcid] HID slot {} dci={} first report ({} B, cc={})",
                                slot_id,
                                dci,
                                got,
                                cc
                            );
                        }
                        if got > 0 {
                            let va = self.hid_intr_dma.va + h.buf_slot * HID_INTR_STRIDE;
                            // SAFETY: `h.buf_slot < MAX_ACTIVE_HIDS` lies inside `self.hid_intr_dma`.
                            let report =
                                unsafe { core::slice::from_raw_parts(va as *const u8, got) };
                            events.clear();
                            match h.kind {
                                HidKind::Keyboard => h.kbd.feed_report(report, &mut events),
                                HidKind::Mouse | HidKind::ReportIdMouse => {
                                    if let Some(layout) = h.mouse_layout {
                                        layout.decode(report, &mut events);
                                    } else if h.kind == HidKind::Mouse {
                                        decode_hid_mouse_report(report, &mut events);
                                    } else {
                                        decode_hid_report_id_mouse(report, &mut events);
                                    }
                                }
                            }
                            for &ie in &events {
                                if self.has_con_input && ie.is_ctrl_alt_delete() {
                                    console_badge |= CON_INPUT_REBOOT;
                                    continue;
                                }
                                let Some(ring) = self.input_ring else { continue };
                                // Only a shortcut press may cross from graphics into
                                // the console queue. seriald handles the switch itself.
                                let switch = self.has_con_input && match h.vt_keys.usb(ie) {
                                    VtKey::Switch(_) => true,
                                    VtKey::Consume => continue,
                                    VtKey::Forward => false,
                                };
                                if gfx_active && !switch {
                                    if ring.console_lock_epoch() == epoch {
                                        pushed_gfx |= ring.push(ie);
                                    }
                                } else if self.has_con_input && ie.kind == INPUT_KEY
                                    && ie.is_pressed() && ring.push_console(ie, epoch)
                                {
                                    console_badge |= CON_INPUT_KEYS;
                                }
                            }
                        }
                    } else {
                        h.errors = h.errors.saturating_add(1);
                        if h.errors <= 3 {
                            uprintln!(
                                "[xhcid] HID slot {} dci={} transfer error cc={} (count={})",
                                slot_id,
                                dci,
                                cc,
                                h.errors
                            );
                        }
                        if cc == CC_STALL {
                            stalled.push((slot_id, dci));
                        }
                    }
                    rearm.push(idx);
                    continue;
                }
            }
            keep.push_back(ev);
        }
        self.pending = keep;
        for (slot_id, dci) in stalled {
            // Clear halted interrupt endpoint before re-arming.
            let rc_pa = self.hc.submit_reset_endpoint(slot_id, dci);
            let _ = self.wait_cmd(rc_pa, 200);
            if let Ok(dq_pa) = self.hc.submit_set_tr_deq(slot_id, dci) {
                let _ = self.wait_cmd(dq_pa, 200);
            }
        }
        for idx in rearm {
            self.arm_hid_intr(idx);
        }
        if pushed_gfx {
            let _ = sys::notify_signal(SLOT_INPUT_NOTIF, 1);
        }
        if console_badge != 0 {
            let _ = sys::notify_signal(SLOT_CON_INPUT_NOTIF, console_badge);
        }
    }

    fn purge_port_prefix(
        &mut self,
        prefix: &str,
        msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
        nic_pool: &mut UsbNicPool,
    ) {
        let matches_prefix = |p: &str| {
            p == prefix
                || (p.len() > prefix.len()
                    && p.starts_with(prefix)
                    && p.as_bytes()[prefix.len()] == b'.')
        };
        let mut dead_slots: Vec<(usize, u8)> = Vec::new();
        self.devices.retain(|d| {
            if matches_prefix(&d.port_path) {
                dead_slots.push((d.port_path.len(), d.slot_id));
                false
            } else {
                true
            }
        });
        let mut freed_hub_slots = Vec::new();
        self.active_hubs.retain(|h| {
            if matches_prefix(&h.topo.port_path_string()) {
                freed_hub_slots.push((h.slot_id, h.intr_buf_slot));
                false
            } else {
                true
            }
        });
        let mut freed_hid_slots = Vec::new();
        self.active_hids.retain(|h| {
            if matches_prefix(&h.port_path) {
                freed_hid_slots.push((h.slot_id, h.buf_slot));
                false
            } else {
                true
            }
        });
        let my_host_idx = self.bus_num.saturating_sub(1) as usize;
        for (idx, slot) in msc_devs.iter_mut().enumerate() {
            if let Some(ref m) = slot {
                if m.host_idx == my_host_idx && matches_prefix(&m.port_path) {
                    uprintln!(
                        "[xhcid] USB Mass Storage /dev/usb{} removed (bus={} port={} slot={})",
                        idx,
                        self.bus_num,
                        m.port_path,
                        m.slot_id
                    );
                    *slot = None;
                }
            }
        }
        let mut dead_nics = Vec::new();
        let mut keep_nics = Vec::new();
        for n in self.nics.drain(..) {
            if matches_prefix(&n.port_path) {
                dead_nics.push(n);
            } else {
                keep_nics.push(n);
            }
        }
        self.nics = keep_nics;
        for n in &dead_nics {
            n.ring.set_link_up(false);
            let _ = sys::notify_signal(n.rx_notif, 1);
            nic_pool.release(n.channel);
            if !dead_slots.iter().any(|&(_, s)| s == n.slot_id) {
                dead_slots.push((n.port_path.len(), n.slot_id));
            }
        }
        // Per xHCI 1.2 §4.6.4, disable downstream child slots before their parent hub slot.
        events::disable_slots(&mut dead_slots, |slot| self.disable_slot(slot));
        let slot_count = dead_slots.len();
        let disabled = |slot| dead_slots.iter().any(|&(_, s)| s == slot);
        for (slot, b) in freed_hub_slots {
            if disabled(slot) {
                self.free_hub_buf_slot(b);
            }
        }
        for (slot, b) in freed_hid_slots {
            if disabled(slot) {
                self.free_hid_buf_slot(b);
            }
        }
        // External DMA buffers are owned by the same slot as the transfer rings.
        let removed_nic = !dead_nics.is_empty();
        for n in dead_nics.into_iter().filter(|n| disabled(n.slot_id)) {
            self.arena.free_pages(n.rx_dma);
            self.arena.free_pages(n.tx_dma);
            if let Some(idma) = n.intr_dma {
                self.arena.free_pages(idma);
            }
        }
        if removed_nic && self.nics.is_empty() {
            // Restore low-latency 2 us moderation when no USB NIC remains on this controller.
            self.hc.set_imod(8);
        }
        if slot_count > 0 {
            uprintln!(
                "[xhcid] Bus {} port {}: disconnected (reclaimed {} slot(s), dma_pages={}/{})",
                self.bus_num,
                prefix,
                slot_count,
                self.arena.used_pages(),
                self.arena.total_pages()
            );
        }
    }

    /// Tear down all devices attached to this controller without touching controller MMIO,
    /// used when a Thunderbolt PCIe xHCI controller enters RTD3 D3cold (`USBSTS == 0xffffffff`).
    fn force_offline_teardown(
        &mut self,
        msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
        nic_pool: &mut UsbNicPool,
    ) {
        self.online = false;
        self.capture = None;
        self.bluetooth.clear();
        self.root_port_done = [false; 32];
        self.pending.clear();
        self.devices.clear();
        self.active_hubs.clear();
        self.hub_buf_mask = 0;
        self.active_hids.clear();
        self.hid_buf_mask = 0;
        let my_host_idx = self.bus_num.saturating_sub(1) as usize;
        for (idx, slot) in msc_devs.iter_mut().enumerate() {
            if let Some(ref m) = slot {
                if m.host_idx == my_host_idx {
                    uprintln!(
                        "[xhcid] USB Mass Storage /dev/usb{} removed (bus={} D3cold)",
                        idx,
                        self.bus_num
                    );
                    *slot = None;
                }
            }
        }
        for n in self.nics.drain(..) {
            n.ring.set_link_up(false);
            let _ = sys::notify_signal(n.rx_notif, 1);
            nic_pool.release(n.channel);
        }
    }
}

/// Synchronous bulk transport adapter for [`UsbScsiDisk`] backed by [`XhciHost`].
struct XhciMscTransport<'a> {
    host: &'a mut XhciHost,
    probe_deadline: Option<MscProbeDeadline>,
    slot_id: u8,
    iface_num: u8,
    ep_in_addr: u8,
    ep_out_addr: u8,
    ep_in_dci: u8,
    ep_out_dci: u8,
}

impl XhciMscTransport<'_> {
    fn timeout_ms(&self, limit: u64) -> Result<u64, i32> {
        match self.probe_deadline {
            Some(end) => end.timeout_ms(sys::clock_ns(), limit),
            None => Ok(limit),
        }
    }

    fn transfer_params(&self, len: usize) -> Result<(DmaSlice, u64), i32> {
        self.host.check_slot_port(self.slot_id)?;
        if self.probe_deadline.is_none() {
            return Ok((self.host.msc_buf, 3000));
        }
        // A late completion from a timed-out probe must not DMA into another
        // slot's command, status or disk data. Reserve the first cache line
        // for runtime CBWs and one line per slot for the <=36 byte probes.
        let probe = self.host.cbw_buf.msc_probe_buffer(self.slot_id).ok_or(-EINVAL)?;
        if len > probe.len {
            return Err(-EINVAL);
        }
        Ok((probe, self.timeout_ms(1000)?))
    }
}

impl UsbBulkTransport for XhciMscTransport<'_> {
    fn bulk_out(&mut self, data: &[u8]) -> Result<usize, i32> {
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(MAX_BLK_BYTES);
            let (buf, timeout) = self.transfer_params(chunk)?;
            // SAFETY: transfer_params selected an exclusive DMA range of at least chunk bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(off),
                    buf.va as *mut u8,
                    chunk,
                );
            }
            let _ = self.host.hc.submit_bulk(
                self.slot_id,
                self.ep_out_dci,
                buf.pa,
                chunk,
                false,
            )?;
            let (cc, residual) = self.host.wait_xfer(self.slot_id, self.ep_out_dci, timeout)?;
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(-EIO);
            }
            off += chunk.saturating_sub(residual as usize);
            if residual > 0 {
                break;
            }
        }
        Ok(off)
    }

    fn bulk_in(&mut self, dst: &mut [u8]) -> Result<usize, i32> {
        let mut off = 0usize;
        while off < dst.len() {
            let chunk = (dst.len() - off).min(MAX_BLK_BYTES);
            let (buf, timeout) = self.transfer_params(chunk)?;
            let _ = self.host.hc.submit_bulk(
                self.slot_id,
                self.ep_in_dci,
                buf.pa,
                chunk,
                true,
            )?;
            let (cc, residual) = self.host.wait_xfer(self.slot_id, self.ep_in_dci, timeout)?;
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(-EIO);
            }
            let got = chunk.saturating_sub(residual as usize);
            if got > 0 {
                // SAFETY: this completed DMA range contains got <= chunk bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf.va as *const u8,
                        dst.as_mut_ptr().add(off),
                        got,
                    );
                }
            }
            off += got;
            if residual > 0 {
                break;
            }
        }
        Ok(off)
    }

    fn clear_halt(&mut self, is_in: bool) -> Result<(), i32> {
        self.host.check_slot_port(self.slot_id)?;
        let (dci, addr) = if is_in {
            (self.ep_in_dci, self.ep_in_addr)
        } else {
            (self.ep_out_dci, self.ep_out_addr)
        };
        let timeout = self.timeout_ms(500)?;
        let r_pa = self.host.hc.submit_reset_endpoint(self.slot_id, dci);
        self.host.wait_cmd(r_pa, timeout)?;
        let timeout = self.timeout_ms(500)?;
        if let Ok(d_pa) = self.host.hc.submit_set_tr_deq(self.slot_id, dci) {
            self.host.wait_cmd(d_pa, timeout)?;
        }
        let timeout = self.timeout_ms(1000)?;
        let mut empty = [];
        self.host.control_xfer_timeout(
            self.slot_id,
            UsbSetupPacket::clear_endpoint_halt(addr),
            &mut empty,
            timeout,
        )?;
        Ok(())
    }

    fn bot_reset(&mut self) -> Result<(), i32> {
        self.host.check_slot_port(self.slot_id)?;
        let timeout = self.timeout_ms(1000)?;
        let mut empty = [];
        self.host.control_xfer_timeout(
            self.slot_id,
            UsbSetupPacket::msc_bulk_only_reset(self.iface_num),
            &mut empty,
            timeout,
        )?;
        self.delay_ms(25);
        self.clear_halt(true)?;
        self.clear_halt(false)
    }

    fn delay_ms(&mut self, ms: u64) {
        if let Ok(delay) = self.timeout_ms(ms) {
            self.host.sleep_and_drain(delay);
        }
    }

    fn write_cbw_and_data(&mut self, cbw: &[u8; 31], src: &[u8]) -> Result<usize, i32> {
        self.host.check_slot_port(self.slot_id)?;
        if src.len() > MAX_BLK_BYTES {
            return Err(-EINVAL);
        }
        // SAFETY: The command and payload occupy distinct, exclusively owned DMA buffers.
        unsafe {
            core::ptr::copy_nonoverlapping(cbw.as_ptr(), self.host.cbw_buf.va as *mut u8, 31);
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.host.msc_buf.va as *mut u8, src.len());
        }
        self.host.hc.enqueue_bulk_opts(
            self.slot_id, self.ep_out_dci, self.host.cbw_buf.pa, 31, false, false,
        )?;
        self.host.hc.submit_bulk(
            self.slot_id, self.ep_out_dci, self.host.msc_buf.pa, src.len(), false,
        )?;
        match self.host.wait_xfer(self.slot_id, self.ep_out_dci, 3000)? {
            (CC_SUCCESS, 0) => Ok(src.len()),
            _ => Err(-EIO),
        }
    }
}

fn bind_usb_msc(
    host: &mut XhciHost,
    host_idx: usize,
    usb_idx: usize,
    slot_id: u8,
    port_path: String,
    m: UsbMscMatch,
) -> Option<UsbMscRuntime> {
    // Include endpoint setup, SCSI commands and any spin-up retries in a
    // single per-device budget before publishing the xHCI service.
    let started = sys::clock_ns();
    let deadline = MscProbeDeadline::new(started);
    let mut empty = [];
    // Explicitly select the BOT alternate setting (e.g., alt 0 on dual BOT/UAS bridges
    // such as Realtek RTL9210 `0bda:9210`) so data toggles and protocol state start reset.
    let mut max_lun = [0u8; 1];
    for (setup, buf) in [
        (UsbSetupPacket::set_interface(m.iface_num, m.alt_setting), empty.as_mut_slice()),
        (UsbSetupPacket::msc_get_max_lun(m.iface_num), max_lun.as_mut_slice()),
    ] {
        // A single-LUN device may legitimately stall GET_MAX_LUN. A timed
        // out or disconnected pipe, however, must not be used again.
        let timeout = deadline.timeout_ms(sys::clock_ns(), 1000).ok()?;
        if let Err(e) = host.control_xfer_timeout(slot_id, setup, buf, timeout) {
            if e == -ETIMEDOUT || e == -ENODEV {
                uprintln!("[xhcid] Bus {} port {port_path} slot {slot_id}: MSC control failed (err={e})", host.bus_num);
                return None;
            }
        }
    }

    let eps = [
        XhciEpConfig {
            dci: m.ep_in_dci,
            ep_type: EP_TYPE_BULK_IN,
            max_packet_size: m.ep_in_mps,
            max_burst: m.ep_in_burst,
            interval: 0,
        },
        XhciEpConfig {
            dci: m.ep_out_dci,
            ep_type: EP_TYPE_BULK_OUT,
            max_packet_size: m.ep_out_mps,
            max_burst: m.ep_out_burst,
            interval: 0,
        },
    ];
    let timeout = deadline.timeout_ms(sys::clock_ns(), 1000).ok()?;
    let cfg_pa = match host
        .hc
        .submit_configure_endpoints(slot_id, &eps, &mut host.arena)
    {
        Ok(pa) => pa,
        Err(e) => {
            uprintln!(
                "[xhcid] Bus {} port {} slot {}: MSC submit_configure_endpoints err={}",
                host.bus_num,
                port_path,
                slot_id,
                e
            );
            return None;
        }
    };
    match host.wait_cmd(cfg_pa, timeout) {
        Ok((_, CC_SUCCESS)) => {}
        Ok((_, cc)) => {
            uprintln!(
                "[xhcid] Bus {} port {} slot {}: MSC Configure Endpoint failed (cc={}, in={:#x}/mps={}/b={}, out={:#x}/mps={}/b={})",
                host.bus_num,
                port_path,
                slot_id,
                cc,
                m.ep_in_addr,
                m.ep_in_mps,
                m.ep_in_burst,
                m.ep_out_addr,
                m.ep_out_mps,
                m.ep_out_burst
            );
            return None;
        }
        Err(e) => {
            uprintln!(
                "[xhcid] Bus {} port {} slot {}: MSC Configure Endpoint timeout/err={}",
                host.bus_num,
                port_path,
                slot_id,
                e
            );
            return None;
        }
    }

    let bus_num = host.bus_num;
    let transport = XhciMscTransport {
        host,
        probe_deadline: Some(deadline),
        slot_id,
        iface_num: m.iface_num,
        ep_in_addr: m.ep_in_addr,
        ep_out_addr: m.ep_out_addr,
        ep_in_dci: m.ep_in_dci,
        ep_out_dci: m.ep_out_dci,
    };
    let mut disk = UsbScsiDisk::new(transport);
    if let Err(e) = disk.init().and_then(|_| disk.transport_mut().host.check_slot_port(slot_id)) {
        uprintln!(
            "[xhcid] Bus {} port {} slot {}: USB Mass Storage SCSI init failed (err={}, elapsed_ms={}, iface={} alt={} in={:#x}/{} out={:#x}/{})",
            bus_num,
            port_path,
            slot_id,
            e,
            sys::clock_ns().saturating_sub(started) / 1_000_000,
            m.iface_num,
            m.alt_setting,
            m.ep_in_addr,
            m.ep_in_mps,
            m.ep_out_addr,
            m.ep_out_mps
        );
        return None;
    }
    if !(512..=MAX_BLK_BYTES as u32).contains(&disk.sector_size) || !disk.sector_size.is_power_of_two() {
        uprintln!("[xhcid] Unsupported USB sector size {}", disk.sector_size);
        return None;
    }
    if disk.sector_count == 0 {
        uprintln!(
            "[xhcid] Bus {} port {} slot {}: USB Mass Storage reported 0 sectors (no media)",
            bus_num,
            port_path,
            slot_id
        );
        return None;
    }
    uprintln!(
        "[xhcid] USB Mass Storage SCSI ready (/dev/usb{}): bus={} port={} slot={} '{}' '{}' ({} sectors x {} B = {} MiB)",
        usb_idx,
        bus_num,
        port_path,
        slot_id,
        disk.vendor,
        disk.product,
        disk.sector_count,
        disk.sector_size,
        (disk.sector_count * disk.sector_size as u64) >> 20
    );
    Some(UsbMscRuntime {
        // Monotonic across daemon restarts. Slot reuse requires a fresh enumeration.
        media_id: (sys::clock_ns().max(1) << 3) | usb_idx as u64,
        host_idx,
        slot_id,
        iface_num: m.iface_num,
        port_path,
        ep_in_addr: m.ep_in_addr,
        ep_out_addr: m.ep_out_addr,
        ep_in_dci: m.ep_in_dci,
        ep_out_dci: m.ep_out_dci,
        sector_count: disk.sector_count,
        sector_size: disk.sector_size,
        r_ops: 0,
        w_ops: 0,
        r_sec: 0,
        w_sec: 0,
    })
}

/// Synchronous EP0 OCP adapter for [`corgos_usb::rtl8152`] backed by [`XhciHost`].
struct XhciRtlControlIo<'a> {
    host: &'a mut XhciHost,
    slot_id: u8,
}

impl Rtl8152ControlIo for XhciRtlControlIo<'_> {
    fn control_xfer(&mut self, setup: UsbSetupPacket, buf: &mut [u8]) -> Result<usize, i32> {
        self.host.control_xfer(self.slot_id, setup, buf)
    }

    fn delay_ms(&mut self, ms: u64) {
        self.host.sleep_and_drain(ms);
    }
}

fn bind_usb_nic(
    host: &mut XhciHost,
    slot_id: u8,
    root_port: u8,
    usb_speed: u8,
    port_path: String,
    m: UsbNicMatch,
    nic_pool: &mut UsbNicPool,
) -> Option<()> {
    if !nic_pool.has_free() {
        return None;
    }
    if m.data_alt != 0 {
        let mut empty = [];
        let _ = host.control_xfer(
            slot_id,
            UsbSetupPacket::set_interface(m.data_iface, 0),
            &mut empty,
        );
        if let Err(e) = host.control_xfer(
            slot_id,
            UsbSetupPacket::set_interface(m.data_iface, m.data_alt),
            &mut empty,
        ) {
            uprintln!(
                "[xhcid] USB NIC slot {} SET_INTERFACE({},{}) err={}",
                slot_id,
                m.data_iface,
                m.data_alt,
                e
            );
        }
    }
    let mut eps = Vec::with_capacity(3);
    eps.push(XhciEpConfig {
        dci: m.ep_in_dci,
        ep_type: EP_TYPE_BULK_IN,
        max_packet_size: m.ep_in_mps,
        max_burst: m.ep_in_burst,
        interval: 0,
    });
    eps.push(XhciEpConfig {
        dci: m.ep_out_dci,
        ep_type: EP_TYPE_BULK_OUT,
        max_packet_size: m.ep_out_mps,
        max_burst: m.ep_out_burst,
        interval: 0,
    });
    if m.ep_int_dci != 0 {
        eps.push(XhciEpConfig {
            dci: m.ep_int_dci,
            ep_type: EP_TYPE_INTR_IN,
            max_packet_size: m.ep_int_mps.max(1),
            max_burst: 0,
            interval: m.ep_int_interval.max(1),
        });
    }
    let cfg_pa = host
        .hc
        .submit_configure_endpoints(slot_id, &eps, &mut host.arena)
        .ok()?;
    let (_, cc) = host.wait_cmd(cfg_pa, 1000).ok()?;
    if cc != CC_SUCCESS {
        return None;
    }

    let (rx_slots, tx_slots, rx_stride, tx_stride, dma_align_pages) = match m.kind {
        UsbNicKind::Rtl8152 => (
            NIC_RTL_RX_SLOTS,
            NIC_RTL_TX_SLOTS,
            RTL8152_AGG_BUF_SIZE,
            RTL8152_AGG_BUF_SIZE,
            4usize, // 16 KiB physical alignment guarantees 1 TRB per 16 KiB buffer (no 64 KiB splits)
        ),
        UsbNicKind::CdcEcm | UsbNicKind::CdcNcm => (
            NIC_ECM_RX_SLOTS,
            NIC_ECM_TX_SLOTS,
            NIC_ECM_BUF_STRIDE,
            NIC_ECM_BUF_STRIDE,
            1usize,
        ),
    };

    let mut rtl_chip = None;
    let (mac, mut initial_link) = match m.kind {
        UsbNicKind::CdcEcm | UsbNicKind::CdcNcm => {
            let mut empty = [];
            if let Err(e) = host.control_xfer(
                slot_id,
                UsbSetupPacket::cdc_set_packet_filter(m.ctrl_iface, CDC_ECM_FILTER_DEFAULT),
                &mut empty,
            ) {
                uprintln!(
                    "[xhcid] USB NIC slot {} SET_ETHERNET_PACKET_FILTER err={}",
                    slot_id,
                    e
                );
            }
            let mac_str = host.read_usb_string(slot_id, m.mac_str_index);
            let mac = parse_mac_hex_string(&mac_str)
                .unwrap_or([0x02, 0xC0, 0x55, host.bus_num, slot_id, root_port]);
            let link = if m.vid == USB_VENDOR_REALTEK
                && matches!(m.pid, USB_PROD_RTL8152 | USB_PROD_RTL8153)
            {
                let mut phy = [0u8; 4];
                host.control_xfer(
                    slot_id,
                    rtl8152_ocp_read_setup(RTL8152_MCU_TYPE_PLA, RTL8152_PLA_PHYSTATUS, 4),
                    &mut phy,
                )
                .is_ok_and(|_| (phy[0] & RTL8152_LINK_STATUS) != 0)
            } else {
                // QEMU virtual CDC-ECM gadget (`0525:a4a2`) has no physical cable; real adapters start
                // DOWN until CDC `NETWORK_CONNECTION(1)` or RX traffic confirms link carrier.
                m.vid == USB_VENDOR_QEMU_CDC && m.pid == USB_PROD_QEMU_CDC
            };
            (mac, link)
        }
        UsbNicKind::Rtl8152 => {
            let mut io = XhciRtlControlIo { host, slot_id };
            match rtl8152_detect_and_init(&mut io, usb_speed, rx_stride) {
                Ok(info) => {
                    rtl_chip = Some(info.chip);
                    uprintln!(
                        "[xhcid] USB NIC slot {} {} ({:#06x}) initialized (PHYSTATUS={:#06x})",
                        slot_id,
                        info.chip.name(),
                        info.chip.ver(),
                        info.phy_status
                    );
                    (info.mac, info.link_up)
                }
                Err(e) => {
                    uprintln!(
                        "[xhcid] USB NIC slot {} RTL8152 hardware init failed (err={})",
                        slot_id,
                        e
                    );
                    return None;
                }
            }
        }
    };

    let rx_pages = (rx_slots * rx_stride).div_ceil(4096);
    let tx_pages = (tx_slots * tx_stride).div_ceil(4096);
    let rx_dma = host.arena.alloc_pages_aligned(rx_pages, dma_align_pages)?;
    let Some(tx_dma) = host.arena.alloc_pages_aligned(tx_pages, dma_align_pages) else {
        host.arena.free_pages(rx_dma);
        return None;
    };
    let intr_dma = if m.ep_int_dci != 0 {
        host.arena.alloc_pages(1)
    } else {
        None
    };

    let mut rx_trb_pa = vec![0u64; rx_slots];
    for (slot, trb_slot) in rx_trb_pa.iter_mut().enumerate() {
        let pa = rx_dma.pa + (slot * rx_stride) as u64;
        let Ok(tpa) = host
            .hc
            .enqueue_bulk(slot_id, m.ep_in_dci, pa, rx_stride, true)
        else {
            host.arena.free_pages(rx_dma);
            host.arena.free_pages(tx_dma);
            if let Some(idma) = intr_dma {
                host.arena.free_pages(idma);
            }
            return None;
        };
        *trb_slot = tpa;
    }
    let Some((channel, ch_cfg)) = nic_pool.alloc() else {
        host.arena.free_pages(rx_dma);
        host.arena.free_pages(tx_dma);
        if let Some(idma) = intr_dma {
            host.arena.free_pages(idma);
        }
        return None;
    };
    // Only publish the DMA buffers once no allocation failure can release them.
    host.hc.ring_doorbell(slot_id, m.ep_in_dci as u32);
    let nic_ring = ch_cfg.ring;
    let rx_notif = ch_cfg.rx_notif;
    nic_ring.publish_mac(mac);
    nic_ring.set_link_up(initial_link);
    let nic_idx = host.nics.len();
    host.nics.push(UsbNicRuntime {
        channel,
        rx_notif,
        slot_id,
        port_path,
        kind: m.kind,
        rtl_chip,
        usb_speed,
        mac,
        need_relink: false,
        ep_in_dci: m.ep_in_dci,
        ep_out_dci: m.ep_out_dci,
        ep_out_mps: m.ep_out_mps,
        ep_int_dci: m.ep_int_dci,
        ep_int_mps: m.ep_int_mps,
        intr_dma,
        intr_armed: false,
        intr_errors: 0,
        err_logged: 0,
        link_up: initial_link,
        ring: nic_ring,
        rx_slots,
        tx_slots,
        rx_buf_stride: rx_stride,
        tx_buf_stride: tx_stride,
        rx_dma,
        tx_dma,
        rx_trb_pa,
        tx_trb_pa: vec![0u64; tx_slots],
        rx_next: 0,
        tx_head: 0,
        tx_tail: 0,
        ncm_seq: 0,
    });
    // Native RTL8152/8153 performs 16 KiB hardware RX/TX aggregation so 2 us IMOD keeps latency low;
    // unaggregated CDC-ECM benefits from 10 us IMOD (40 x 250 ns) to coalesce per-frame IRQs.
    if m.kind != UsbNicKind::Rtl8152 {
        host.hc.set_imod(40);
    }
    if m.ep_int_dci != 0 {
        host.arm_nic_intr(nic_idx);
        host.sleep_and_drain(25);
        host.service_nic_relinks();
        initial_link = host.nics.get(nic_idx).is_some_and(|n| n.link_up);
    }
    if initial_link {
        let _ = sys::notify_signal(rx_notif, 1);
    }

    uprintln!(
        "[xhcid] USB NIC usb{} ({}) ready: bus={} slot={} MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}",
        channel,
        m.kind.name(),
        host.bus_num,
        slot_id,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        if initial_link { "UP" } else { "DOWN (no carrier)" }
    );
    Some(())
}

/// Enumerate one USB device at `topo` (root port or downstream hub port), binding
/// external USB 2.0/3.2 hubs recursively (up to tier 5), Mass Storage SCSI, or USB NICs.
/// Returns `true` if `Address Device` and `GET_DESCRIPTOR(DEVICE)` succeeded.
fn enumerate_device_tree(
    host: &mut XhciHost,
    host_idx: usize,
    topo: SlotTopology,
    use_old_scheme: bool,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) -> bool {
    let en_pa = host.hc.submit_enable_slot();
    let Ok((slot_id, CC_SUCCESS)) = host.wait_cmd(en_pa, 1000) else {
        return false;
    };
    if slot_id == 0 {
        return false;
    }

    let mut dev_raw = [0u8; 18];
    let old_scheme = use_old_scheme && (topo.speed == 1 || topo.speed == 2);
    if old_scheme {
        // Linux "old scheme" fallback for USB 1.1/2.0 devices that require an 8-byte
        // `GET_DESCRIPTOR(DEVICE)` in Default state (`BSR=1`) before `SET_ADDRESS` (`BSR=0`).
        let Ok(bsr_pa) = host
            .hc
            .submit_address_device_topo_ex(slot_id, topo, true, &mut host.arena)
        else {
            host.disable_slot(slot_id);
            return false;
        };
        if !matches!(host.wait_cmd(bsr_pa, 2500), Ok((_, CC_SUCCESS))) {
            host.disable_slot(slot_id);
            return false;
        }
        host.sleep_and_drain(15);
        if host
            .control_xfer(slot_id, UsbSetupPacket::get_device_desc(8), &mut dev_raw[..8])
            .is_ok()
            && topo.speed == 1
            && dev_raw[7] > 8
        {
            if let Ok(ev_pa) = host.hc.submit_evaluate_ep0_mps(slot_id, dev_raw[7] as u16) {
                let _ = host.wait_cmd(ev_pa, 500);
            }
        }
        let Ok(addr_pa) = host.hc.submit_address_device_assign(slot_id) else {
            host.disable_slot(slot_id);
            return false;
        };
        match host.wait_cmd(addr_pa, 2500) {
            Ok((_, CC_SUCCESS)) => {}
            Ok((_, cc)) => {
                uprintln!(
                    "[xhcid] Bus {} port {}: Address Device (old-scheme) failed (slot={}, speed={}, route={:#x}, cc={})",
                    host.bus_num,
                    topo.port_path_string(),
                    slot_id,
                    topo.speed,
                    topo.route_string,
                    cc
                );
                host.disable_slot(slot_id);
                return false;
            }
            Err(e) => {
                uprintln!(
                    "[xhcid] Bus {} port {}: Address Device (old-scheme) timeout/err={} (slot={})",
                    host.bus_num,
                    topo.port_path_string(),
                    e,
                    slot_id
                );
                host.disable_slot(slot_id);
                return false;
            }
        }
    } else {
        let Ok(addr_pa) = host
            .hc
            .submit_address_device_topo(slot_id, topo, &mut host.arena)
        else {
            host.disable_slot(slot_id);
            return false;
        };
        match host.wait_cmd(addr_pa, 2500) {
            Ok((_, CC_SUCCESS)) => {}
            Ok((_, cc)) => {
                uprintln!(
                    "[xhcid] Bus {} port {}: Address Device failed (slot={}, speed={}, route={:#x}, cc={})",
                    host.bus_num,
                    topo.port_path_string(),
                    slot_id,
                    topo.speed,
                    topo.route_string,
                    cc
                );
                host.disable_slot(slot_id);
                return false;
            }
            Err(e) => {
                uprintln!(
                    "[xhcid] Bus {} port {}: Address Device timeout/err={} (slot={})",
                    host.bus_num,
                    topo.port_path_string(),
                    e,
                    slot_id
                );
                host.disable_slot(slot_id);
                return false;
            }
        }
    }
    // USB 2.0 §9.2.6.3 SetAddress recovery delay before first descriptor read.
    host.sleep_and_drain(15);

    if !old_scheme && topo.speed == 1 {
        // Full-Speed devices may advertise EP0 MPS 8/16/32/64; probe first 8 bytes before full read.
        if host
            .control_xfer(slot_id, UsbSetupPacket::get_device_desc(8), &mut dev_raw[..8])
            .is_err()
        {
            host.sleep_and_drain(20);
            if host
                .control_xfer(slot_id, UsbSetupPacket::get_device_desc(8), &mut dev_raw[..8])
                .is_err()
            {
                host.disable_slot(slot_id);
                return false;
            }
        }
        if dev_raw[7] > 8 {
            if let Ok(ev_pa) = host.hc.submit_evaluate_ep0_mps(slot_id, dev_raw[7] as u16) {
                let _ = host.wait_cmd(ev_pa, 500);
            }
        }
    }
    if host
        .control_xfer(slot_id, UsbSetupPacket::get_device_desc(18), &mut dev_raw)
        .is_err()
    {
        host.sleep_and_drain(25);
        if host
            .control_xfer(slot_id, UsbSetupPacket::get_device_desc(18), &mut dev_raw)
            .is_err()
        {
            uprintln!(
                "[xhcid] Bus {} port {}: GET_DESCRIPTOR(DEVICE) failed (slot={})",
                host.bus_num,
                topo.port_path_string(),
                slot_id
            );
            host.disable_slot(slot_id);
            return false;
        }
    }
    let Some(dev_desc) = UsbDeviceDescriptor::from_bytes(&dev_raw) else {
        host.disable_slot(slot_id);
        return false;
    };

    let num_cfgs = dev_desc.b_num_configurations.clamp(1, 4);
    let mut all_cfgs = Vec::new();
    for cfg_idx in 0..num_cfgs {
        if let Some(config) = cameras::read_config(|buf| {
            host.control_xfer(
                slot_id,
                UsbSetupPacket::get_config_desc(cfg_idx, buf.len() as u16),
                buf,
            )
        }) {
            all_cfgs.push(config);
        }
    }
    // Preserve the original configuration preference. A camera on a composite
    // device must not switch it away from its hub, storage or NIC configuration.
    let selected = all_cfgs.into_iter().min_by_key(|(c, _)| {
        if classify_usb_hub(&dev_desc, c).is_some() || classify_usb_msc(c).is_some() {
            return 0;
        }
        match classify_usb_nic(&dev_desc, c).map(|m| m.kind) {
            Some(UsbNicKind::Rtl8152) => 0,
            Some(_) => 1,
            None => 2,
        }
    });
    let (parsed_cfg, raw_config) = selected.unzip();

    let vendor_str = host.read_usb_string(slot_id, dev_desc.i_manufacturer);
    let prod_str = host.read_usb_string(slot_id, dev_desc.i_product);
    let (cls, sub, proto) = if let Some(ref c) = parsed_cfg {
        c.interfaces.first().map_or(
            (
                dev_desc.b_device_class,
                dev_desc.b_device_sub_class,
                dev_desc.b_device_protocol,
            ),
            |i| (i.class, i.subclass, i.protocol),
        )
    } else {
        (
            dev_desc.b_device_class,
            dev_desc.b_device_sub_class,
            dev_desc.b_device_protocol,
        )
    };
    let label = match (vendor_str.is_empty(), prod_str.is_empty()) {
        (false, false) => format!("{vendor_str} {prod_str}"),
        (false, true) => vendor_str,
        (true, false) => prod_str,
        (true, true) => String::from("USB Device"),
    };
    let vid = dev_desc.id_vendor;
    let pid = dev_desc.id_product;
    let port_path = topo.port_path_string();
    let class_name = usb_class_name(cls, sub, proto);

    // Cache only descriptor-derived capabilities, never the device's string
    // descriptors. Reading /proc/cameras does no USB transfers or streaming.
    let camera = raw_config
        .as_deref()
        .and_then(corgos_usb::uvc::parse_config)
        .map(|config| capture::Camera {
            report: config.report_at_speed(host.bus_num, slot_id, vid, pid, topo.speed),
            config,
            enabled: false,
            failures: 0,
            slow_start_logged: false,
        });
    host.devices.push(UsbDeviceRecord {
        bus: host.bus_num,
        slot_id,
        port_path: port_path.clone(),
        vid,
        pid,
        speed: topo.speed,
        class_name,
        label: label.clone(),
        camera,
        bt_ports: None,
        bt_id: 0,
        bt_static: 0,
        bt_reattach: bluetooth::Reattach::Fresh,
    });
    uprintln!(
        "[xhcid] Bus {} port {} slot {}: ID {:04x}:{:04x} [{}] {} ({})",
        host.bus_num,
        port_path,
        slot_id,
        vid,
        pid,
        usb_speed_name(topo.speed),
        label,
        class_name
    );

    let Some(cfg) = parsed_cfg else {
        return true;
    };
    let mut empty = [];
    if let Err(e) = host.control_xfer(
        slot_id,
        UsbSetupPacket::set_configuration(cfg.config_value),
        &mut empty,
    ) {
        uprintln!(
            "[xhcid] Bus {} port {} slot {}: SET_CONFIGURATION({}) failed (err={e})",
            host.bus_num,
            port_path,
            slot_id,
            cfg.config_value
        );
    } else if let Some(device) = host.devices.last_mut() {
        let available = cfg.config_value != 0 && classify_usb_hub(&dev_desc, &cfg).is_none()
            && classify_usb_msc(&cfg).is_none() && classify_usb_nic(&dev_desc, &cfg).is_none();
        if let Some(camera) = device.camera.as_mut() {
            camera.enabled = available;
        } else if available {
            // Passive inventory only. Never switch configurations or alternates.
            device.bt_ports = raw_config.as_deref().and_then(|raw|
                corgos_usb::bt_hci::classify(&dev_desc, raw, topo.speed));
        }
    }

    if let Some(hub_match) = classify_usb_hub(&dev_desc, &cfg) {
        if topo.hub_depth < MAX_USB_HUB_DEPTH {
            configure_and_scan_hub(
                host,
                host_idx,
                slot_id,
                topo,
                hub_match,
                msc_devs,
                nic_pool,
            );
        }
        return true;
    }

    if let Some(msc_match) = classify_usb_msc(&cfg) {
        if let Some(usb_idx) = msc_devs.iter().position(|s| s.is_none()) {
            if let Some(rt) =
                bind_usb_msc(host, host_idx, usb_idx, slot_id, port_path.clone(), msc_match)
            {
                msc_devs[usb_idx] = Some(rt);
            }
        }
    }
    if nic_pool.has_free() {
        if let Some(nic_match) = classify_usb_nic(&dev_desc, &cfg) {
            let _ = bind_usb_nic(
                host,
                slot_id,
                topo.root_port,
                topo.speed,
                port_path.clone(),
                nic_match,
                nic_pool,
            );
        }
    }
    let hid_matches = classify_usb_hid(&cfg);
    if !hid_matches.is_empty() {
        bind_usb_hids(host, slot_id, &port_path, &hid_matches);
    }
    true
}

fn bind_usb_hids(host: &mut XhciHost, slot_id: u8, port_path: &str, matches: &[UsbHidMatch]) {
    let mut eps = Vec::new();
    let mut bound_meta: Vec<(UsbHidMatch, usize, usize, String, Option<HidMouseLayout>, bool)> =
        Vec::new();
    for &m in matches {
        let mut empty = [];
        // Match Linux `usbhid_parse` (`drivers/hid/usbhid/hid-core.c`):
        // 1. `SET_IDLE(0)` (stall errors are ignored and recovered on EP0).
        let idle_ok = host
            .control_xfer(slot_id, hid_set_idle(m.iface_num, 0), &mut empty)
            .is_ok();
        // 2. Read the HID Report Descriptor (`0x22`) when advertised by the HID class descriptor.
        // Composite USB 1.1 keyboard/touchpad controllers (e.g. GPD MicroPC `6080:8061`) gate
        // Interrupt IN reporting until their report descriptors are retrieved, and high-DPI
        // mice need descriptor parsing so 12/16-bit X/Y bytes are never misdecoded as wheel ticks.
        let mut got_rdesc = 0usize;
        let mut rdesc_buf = Vec::new();
        if m.report_desc_len > 0 {
            let req_len = m.report_desc_len.min(1024);
            rdesc_buf.resize(req_len as usize, 0);
            match host.control_xfer(
                slot_id,
                hid_get_report_descriptor(m.iface_num, req_len),
                &mut rdesc_buf,
            ) {
                Ok(n) => got_rdesc = n,
                Err(_) => {
                    host.sleep_and_drain(10);
                    if let Ok(n) = host.control_xfer(
                        slot_id,
                        hid_get_report_descriptor(m.iface_num, req_len),
                        &mut rdesc_buf,
                    ) {
                        got_rdesc = n;
                    }
                }
            }
        }
        let parsed_mouse =
            if matches!(m.kind, HidKind::Mouse | HidKind::ReportIdMouse) && got_rdesc > 0 {
                HidMouseLayout::parse_report_desc(&rdesc_buf[..got_rdesc])
            } else {
                None
            };
        // Skip non-boot composite interfaces whose report descriptor has no pointer/mouse axes
        // (e.g. consumer-control/multimedia key interfaces on gaming keyboards).
        if m.kind == HidKind::ReportIdMouse && got_rdesc > 0 && parsed_mouse.is_none() {
            continue;
        }
        // Per USB 2.0 §9.4.7 and Linux `usbhid`, `SET_CONFIGURATION` already places every HID
        // interface in Report Protocol; sending `SET_PROTOCOL` to Sino Wealth 8051 keyboard
        // MCUs (such as GPD MicroPC `6080:8061` iface 0) suppresses Interrupt IN reports.
        // Only issue `SET_PROTOCOL(0)` when a Boot Mouse has no parseable report descriptor.
        let mouse_layout = match m.kind {
            HidKind::Keyboard => None,
            HidKind::Mouse => {
                if let Some(layout) = parsed_mouse {
                    Some(layout)
                } else {
                    if m.is_boot_subclass {
                        let _ = host.control_xfer(
                            slot_id,
                            hid_set_protocol(m.iface_num, true),
                            &mut empty,
                        );
                    }
                    Some(HidMouseLayout::boot_mouse_3b())
                }
            }
            HidKind::ReportIdMouse => parsed_mouse,
        };
        let Some(bslot) = host.alloc_hid_buf_slot() else {
            break;
        };
        let mut rdesc_hex = String::new();
        for &b in rdesc_buf.iter().take(got_rdesc.min(16)) {
            rdesc_hex.push_str(&format!("{b:02x}"));
        }
        eps.push(XhciEpConfig {
            dci: m.ep_in_dci,
            ep_type: EP_TYPE_INTR_IN,
            max_packet_size: m.ep_in_mps,
            max_burst: 0,
            interval: m.ep_in_interval,
        });
        bound_meta.push((m, bslot, got_rdesc, rdesc_hex, mouse_layout, idle_ok));
    }
    if eps.is_empty() {
        return;
    }
    let Ok(cfg_pa) = host
        .hc
        .submit_configure_endpoints(slot_id, &eps, &mut host.arena)
    else {
        for &(_, b, _, _, _, _) in &bound_meta {
            host.free_hid_buf_slot(b);
        }
        return;
    };
    if !matches!(host.wait_cmd(cfg_pa, 1000), Ok((_, CC_SUCCESS))) {
        uprintln!(
            "[xhcid] Bus {} port {} slot {}: HID Configure Endpoint failed",
            host.bus_num,
            port_path,
            slot_id
        );
        for &(_, b, _, _, _, _) in &bound_meta {
            host.free_hid_buf_slot(b);
        }
        return;
    }
    for (m, buf_slot, rdesc_len, rdesc_hex, mouse_layout, idle_ok) in bound_meta {
        let mut led_ok = false;
        if m.kind == HidKind::Keyboard {
            // Initialize keyboard LEDs `[0x00]` before arming Interrupt IN.
            let mut led = [0u8; 1];
            led_ok = host
                .control_xfer(slot_id, hid_set_report(m.iface_num, 2, 0, 1), &mut led)
                .is_ok();
        }
        let idx = host.active_hids.len();
        host.active_hids.push(ActiveHid {
            slot_id,
            port_path: String::from(port_path),
            kind: m.kind,
            mouse_layout,
            dci: m.ep_in_dci,
            mps: m.ep_in_mps,
            buf_slot,
            armed: false,
            errors: 0,
            logged_rx: false,
            kbd: HidKbdState::new(),
            vt_keys: VtKeys::default(),
        });
        host.arm_hid_intr(idx);
        let ep_st = host.hc.endpoint_state(slot_id, m.ep_in_dci);
        let kind_str = match m.kind {
            HidKind::Keyboard => "Keyboard",
            HidKind::Mouse | HidKind::ReportIdMouse => "Mouse",
        };
        if let Some(ml) = mouse_layout {
            uprintln!(
                "[xhcid] Bus {} port {} slot {}: USB HID {} bound (iface={}, ep={:#x}, dci={}, rdesc={}B [{}], ep_st={}, rid={:?}, xy={}b@{}b/{}b@{}b, whl={:?})",
                host.bus_num,
                port_path,
                slot_id,
                kind_str,
                m.iface_num,
                m.ep_in_addr,
                m.ep_in_dci,
                rdesc_len,
                rdesc_hex,
                ep_st,
                ml.report_id,
                ml.x.bit_size,
                ml.x.bit_offset,
                ml.y.bit_size,
                ml.y.bit_offset,
                ml.wheel.map(|w| (w.bit_offset, w.bit_size))
            );
        } else {
            uprintln!(
                "[xhcid] Bus {} port {} slot {}: USB HID {} bound (iface={}, ep={:#x}, dci={}, rdesc={}B [{}], ep_st={}, idle_ok={}, led_ok={})",
                host.bus_num,
                port_path,
                slot_id,
                kind_str,
                m.iface_num,
                m.ep_in_addr,
                m.ep_in_dci,
                rdesc_len,
                rdesc_hex,
                ep_st,
                idle_ok,
                led_ok
            );
        }
    }
}

fn configure_and_scan_hub(
    host: &mut XhciHost,
    host_idx: usize,
    slot_id: u8,
    topo: SlotTopology,
    hub_match: corgos_usb::hub::UsbHubMatch,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) {
    if hub_match.alt_setting != 0 {
        let mut empty = [];
        let _ = host.control_xfer(
            slot_id,
            UsbSetupPacket::set_interface(hub_match.iface_num, hub_match.alt_setting),
            &mut empty,
        );
    }

    let is_ss = topo.speed >= 4;
    let req_len = if is_ss { 12 } else { 9 };
    let mut hub_raw = [0u8; 32];
    let hub_desc = match host.control_xfer(slot_id, hub_get_descriptor(is_ss, req_len), &mut hub_raw)
    {
        Ok(n) => UsbHubDescriptor::parse(&hub_raw[..n], is_ss),
        Err(_) => None,
    }
    .or_else(|| {
        if is_ss {
            host.control_xfer(slot_id, hub_get_descriptor(false, 9), &mut hub_raw)
                .ok()
                .and_then(|n| UsbHubDescriptor::parse(&hub_raw[..n], false))
        } else {
            None
        }
    });
    let Some(desc) = hub_desc else {
        uprintln!(
            "[xhcid] Bus {} slot {}: failed to read USB hub descriptor (is_ss={})",
            host.bus_num,
            slot_id,
            is_ss
        );
        return;
    };

    if is_ss {
        let mut empty = [];
        let _ = host.control_xfer(slot_id, hub_set_depth(topo.hub_depth as u16), &mut empty);
    }

    let intr_ep = hub_match.intr_ep_dci.map(|dci| XhciEpConfig {
        dci,
        ep_type: EP_TYPE_INTR_IN,
        max_packet_size: hub_match.intr_ep_mps,
        max_burst: hub_match.intr_ep_burst,
        interval: hub_match.intr_ep_interval,
    });
    match host.hc.submit_configure_hub(
        slot_id,
        desc.num_ports,
        hub_match.is_mtt,
        desc.ttt,
        intr_ep,
        &mut host.arena,
    ) {
        Ok(cfg_pa) => match host.wait_cmd(cfg_pa, 1000) {
            Ok((_, CC_SUCCESS)) => {}
            Ok((_, cc)) => {
                uprintln!(
                    "[xhcid] Bus {} port {} slot {}: Configure Hub failed (cc={}, ports={}, ss={})",
                    host.bus_num,
                    topo.port_path_string(),
                    slot_id,
                    cc,
                    desc.num_ports,
                    desc.is_superspeed
                );
                return;
            }
            Err(e) => {
                uprintln!(
                    "[xhcid] Bus {} port {} slot {}: Configure Hub timeout/err={}",
                    host.bus_num,
                    topo.port_path_string(),
                    slot_id,
                    e
                );
                return;
            }
        },
        Err(e) => {
            uprintln!(
                "[xhcid] Bus {} port {} slot {}: submit_configure_hub err={}",
                host.bus_num,
                topo.port_path_string(),
                slot_id,
                e
            );
            return;
        }
    }

    let mut empty = [];
    for p in 1..=desc.num_ports {
        let _ = host.control_xfer(
            slot_id,
            hub_set_port_feature(p, HUB_PORT_FEAT_POWER),
            &mut empty,
        );
    }
    let settle_ms = (desc.power_on_ms as u64).clamp(150, 400) + 150;
    host.sleep_and_drain(settle_ms);

    let hub_idx = host.active_hubs.len();
    let intr_buf_slot = host.alloc_hub_buf_slot().unwrap_or(MAX_ACTIVE_HUBS);
    host.active_hubs.push(ActiveHub {
        slot_id,
        topo,
        num_ports: desc.num_ports,
        is_ss: desc.is_superspeed,
        is_mtt: hub_match.is_mtt,
        port_done: [false; 16],
        intr_dci: hub_match.intr_ep_dci,
        intr_mps: hub_match.intr_ep_mps,
        intr_buf_slot,
        intr_armed: false,
        intr_errors: 0,
    });
    scan_hub_ports(host, host_idx, hub_idx, 0xFFFF, msc_devs, nic_pool);
    host.arm_hub_intr(hub_idx);
}

fn scan_hub_ports(
    host: &mut XhciHost,
    host_idx: usize,
    hub_idx: usize,
    port_mask: u16,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) {
    let (hub_slot, hub_topo, num_ports, is_ss, is_mtt) = {
        let Some(h) = host.active_hubs.get(hub_idx) else {
            return;
        };
        (h.slot_id, h.topo, h.num_ports, h.is_ss, h.is_mtt)
    };

    for p in 1..=num_ports {
        if port_mask != 0xFFFF && (port_mask & (1u16 << (p as u32).min(15))) == 0 {
            continue;
        }
        let Some(mut st0) = host.get_hub_port_status(hub_slot, p) else {
            continue;
        };
        if is_ss && st0.ss_link_training() {
            let train_deadline = sys::clock_ns().saturating_add(250_000_000);
            while sys::clock_ns() < train_deadline && st0.ss_link_training() {
                host.sleep_and_drain(20);
                if let Some(st_next) = host.get_hub_port_status(hub_slot, p) {
                    st0 = st_next;
                } else {
                    break;
                }
            }
        }
        let ss_recover = is_ss && st0.ss_needs_warm_reset();
        let mut already = host
            .active_hubs
            .get(hub_idx)
            .is_some_and(|h| h.port_done[p as usize]);

        if !st0.connected() && !ss_recover {
            if already {
                if let Some(h) = host.active_hubs.get_mut(hub_idx) {
                    h.port_done[p as usize] = false;
                }
                let child_prefix = format!("{}.{p}", hub_topo.port_path_string());
                host.purge_port_prefix(&child_prefix, msc_devs, nic_pool);
            }
            if st0.change != 0 {
                host.clear_hub_port_changes(hub_slot, p, is_ss, st0.change);
            }
            continue;
        }
        // Handle fast disconnect+reconnect bounce on the same downstream hub port.
        if already && (st0.change & PORT_CHANGE_CONNECTION) != 0 {
            if let Some(h) = host.active_hubs.get_mut(hub_idx) {
                h.port_done[p as usize] = false;
            }
            let child_prefix = format!("{}.{p}", hub_topo.port_path_string());
            host.purge_port_prefix(&child_prefix, msc_devs, nic_pool);
            already = false;
        }
        if already {
            if st0.change != 0 {
                host.clear_hub_port_changes(hub_slot, p, is_ss, st0.change);
            }
            continue;
        }

        if st0.change != 0 {
            host.clear_hub_port_changes(hub_slot, p, is_ss, st0.change);
        }

        // USB 2.0 §7.1.7.3 attach debounce (`T_ATTDB >= 100 ms`) on runtime downstream hotplug.
        if port_mask != 0xFFFF {
            host.sleep_and_drain(100);
            if let Some(st_db) = host.get_hub_port_status(hub_slot, p) {
                if !st_db.connected() && !(is_ss && st_db.ss_needs_warm_reset()) {
                    if st_db.change != 0 {
                        host.clear_hub_port_changes(hub_slot, p, is_ss, st_db.change);
                    }
                    continue;
                }
                if st_db.change != 0 {
                    host.clear_hub_port_changes(hub_slot, p, is_ss, st_db.change);
                }
            }
        }

        // Mark port attempted so a stubborn/companion port cannot loop resets on future events.
        if let Some(h) = host.active_hubs.get_mut(hub_idx) {
            h.port_done[p as usize] = true;
        }

        // Retry downstream port reset + Address Device up to 2 attempts (attempt 2 uses
        // the USB 1.1/2.0 old-scheme `BSR=1 -> GET_DESCRIPTOR(8) -> BSR=0` sequence).
        for attempt in 0..2u8 {
            let need_reset = attempt > 0 || !is_ss || !st0.enabled() || ss_recover;
            if need_reset {
                let mut empty = [];
                let feat = if is_ss {
                    HUB_PORT_FEAT_BH_RESET
                } else {
                    HUB_PORT_FEAT_RESET
                };
                if host
                    .control_xfer(hub_slot, hub_set_port_feature(p, feat), &mut empty)
                    .is_err()
                {
                    break;
                }
                // Match Linux HUB_RESET_TIMEOUT (800 ms) so SuperSpeed devices (e.g. RTL8153)
                // complete warm-reset MCU re-init and U0 link training before enumeration.
                let timeout_ns = if is_ss { 800_000_000 } else { 300_000_000 };
                let deadline = sys::clock_ns().saturating_add(timeout_ns);
                while sys::clock_ns() < deadline {
                    host.sleep_and_drain(15);
                    if let Some(st) = host.get_hub_port_status(hub_slot, p) {
                        let done = !st.in_reset()
                            && (!is_ss || !st.ss_link_training())
                            && (st.enabled()
                                || st.reset_changed()
                                || (is_ss && (st.change & PORT_CHANGE_BH_RESET) != 0));
                        if done {
                            if st.change != 0 {
                                host.clear_hub_port_changes(hub_slot, p, is_ss, st.change);
                            }
                            break;
                        }
                    }
                }
                host.sleep_and_drain(30);
            }

            let Some(st_after) = host.get_hub_port_status(hub_slot, p) else {
                break;
            };
            if !st_after.connected() || !st_after.enabled() {
                if attempt == 1 {
                    uprintln!(
                        "[xhcid] Bus {} port {}.{}: downstream port not enabled (status={:#06x}, change={:#06x})",
                        host.bus_num,
                        hub_topo.port_path_string(),
                        p,
                        st_after.status,
                        st_after.change
                    );
                }
                continue;
            }
            let child_speed = st_after.child_speed_id(hub_topo.speed);
            let Some(child_topo) = hub_topo.child(hub_slot, is_mtt, p, child_speed) else {
                break;
            };
            if enumerate_device_tree(
                host,
                host_idx,
                child_topo,
                attempt > 0,
                msc_devs,
                nic_pool,
            ) {
                break;
            }
            host.sleep_and_drain(50);
        }
    }
}

fn scan_host_ports(
    host: &mut XhciHost,
    host_idx: usize,
    is_hotplug: bool,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) {
    let max_ports = host.hc.max_ports.min(31);
    let mut powered_any = false;
    for port in 1..=max_ports {
        if host.hc.ensure_port_powered(port) {
            powered_any = true;
            uprintln!("[xhcid] Bus {} port {}: restored PORTSC.PP", host.bus_num, port);
        }
    }
    if powered_any {
        host.sleep_and_drain(120);
    }

    let mut connected_ports: Vec<(u8, u8)> = Vec::new();

    for port in 1..=max_ports {
        let psc = host.hc.read_portsc(port);
        let pls = ((psc & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT) as u8;
        let ss_stuck = (psc & PORTSC_CCS) != 0
            && (pls == PORTSC_PLS_INACTIVE || pls == PORTSC_PLS_COMPLIANCE);
        if (psc & PORTSC_CCS) == 0 {
            if host.root_port_done[port as usize] {
                uprintln!(
                    "[xhcid] Bus {} port {}: hotplug disconnect (psc={:#010x})",
                    host.bus_num,
                    port,
                    psc
                );
                host.root_port_done[port as usize] = false;
                let prefix = format!("{port}");
                host.purge_port_prefix(&prefix, msc_devs, nic_pool);
            }
            host.hc.clear_port_changes(port);
            continue;
        }
        // Handle disconnect+reconnect bounce or port disable/warm-reset on an already-bound root port.
        let port_changed = (psc & (PORTSC_CSC | PORTSC_PEC | PORTSC_WRC)) != 0
            || (psc & PORTSC_PED) == 0
            || ss_stuck;
        if host.root_port_done[port as usize] && port_changed {
            uprintln!(
                "[xhcid] Bus {} port {}: hotplug port bounce/reset (psc={:#010x})",
                host.bus_num,
                port,
                psc
            );
            host.root_port_done[port as usize] = false;
            let prefix = format!("{port}");
            host.purge_port_prefix(&prefix, msc_devs, nic_pool);
        }
        if !host.root_port_done[port as usize] {
            if is_hotplug {
                uprintln!(
                    "[xhcid] Bus {} port {}: hotplug connect detected (psc={:#010x})",
                    host.bus_num,
                    port,
                    psc
                );
            }
            let speed_hint = host.hc.port_speed(port);
            connected_ports.push((port, speed_hint));
        } else if (psc & (PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_PR)) != 0 {
            host.hc.clear_port_changes(port);
        }
    }

    // Prefer SuperSpeed root ports (`speed >= 4`) first so dual-speed USB 3.0 flash drives bind at 5G.
    connected_ports.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    for (port, _) in connected_ports {
        // Per USB 2.0 §7.1.7.3 (`T_ATTDB = 100 ms`), debounce newly hotplugged root ports
        // before resetting so connector contact bounce and device MCU POR finish before `SET_ADDRESS`.
        if is_hotplug {
            let mut stable_ms = 0u32;
            let mut elapsed_ms = 0u32;
            let mut still_present = true;
            while stable_ms < 100 && elapsed_ms < 400 {
                host.sleep_and_drain(20);
                elapsed_ms += 20;
                let cur = host.hc.read_portsc(port);
                if (cur & PORTSC_CCS) == 0 {
                    still_present = false;
                    break;
                }
                if (cur & PORTSC_CSC) != 0 {
                    host.hc.clear_port_changes(port);
                    stable_ms = 0;
                } else {
                    stable_ms += 20;
                }
            }
            if !still_present {
                host.hc.clear_port_changes(port);
                continue;
            }
        }

        let mut enumerated = false;
        for attempt in 0..3u8 {
            let psc = host.hc.read_portsc(port);
            let pls = ((psc & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT) as u8;
            let ss_stuck = (psc & PORTSC_CCS) != 0
                && (pls == PORTSC_PLS_INACTIVE || pls == PORTSC_PLS_COMPLIANCE);
            if (psc & PORTSC_CCS) == 0 {
                host.hc.clear_port_changes(port);
                break;
            }
            let speed_hint = host.hc.port_speed(port);
            let is_ss = speed_hint >= 4 || ss_stuck;
            let did_reset = attempt > 0 || (psc & PORTSC_PED) == 0 || ss_stuck;
            if did_reset {
                if ss_stuck {
                    host.hc.start_warm_port_reset(port);
                } else {
                    host.hc.start_port_reset(port);
                }
                let wait_ns = if is_ss { 450_000_000 } else { 250_000_000 };
                let deadline = sys::clock_ns().saturating_add(wait_ns);
                while sys::clock_ns() < deadline {
                    let cur = host.hc.read_portsc(port);
                    let cur_pls = ((cur & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT) as u8;
                    if !ss_stuck && (cur & PORTSC_CCS) == 0 {
                        break;
                    }
                    if (cur & PORTSC_PR) == 0
                        && (cur & PORTSC_PED) != 0
                        && cur_pls != PORTSC_PLS_POLLING
                    {
                        break;
                    }
                    let mut wi = [EventWaitItem {
                        cap: host.irq_notif,
                        kind: 0,
                        user_data: 1,
                        triggered_badge: 0,
                    }];
                    let _ = sys::event_wait(&mut wi, 15_000_000);
                    host.drain_irq();
                }
                host.sleep_and_drain(30);

                // If a SuperSpeed root port failed Hot Reset, fall back to a Warm Port Reset.
                let psc_mid = host.hc.read_portsc(port);
                if !ss_stuck && is_ss && (psc_mid & PORTSC_CCS) != 0 && (psc_mid & PORTSC_PED) == 0
                {
                    host.hc.start_warm_port_reset(port);
                    let w_deadline = sys::clock_ns().saturating_add(450_000_000);
                    while sys::clock_ns() < w_deadline {
                        let cur = host.hc.read_portsc(port);
                        if (cur & PORTSC_PR) == 0 && (cur & PORTSC_PED) != 0 {
                            break;
                        }
                        let mut wi = [EventWaitItem {
                            cap: host.irq_notif,
                            kind: 0,
                            user_data: 1,
                            triggered_badge: 0,
                        }];
                        let _ = sys::event_wait(&mut wi, 15_000_000);
                        host.drain_irq();
                    }
                    host.sleep_and_drain(30);
                }
            }
            host.hc.clear_port_changes(port);
            let psc_after = host.hc.read_portsc(port);
            if (psc_after & PORTSC_CCS) == 0 || (psc_after & PORTSC_PED) == 0 {
                if attempt == 2 && (psc_after & PORTSC_CCS) != 0 {
                    uprintln!(
                        "[xhcid] Bus {} port {}: reset did not enable port (psc={:#010x})",
                        host.bus_num,
                        port,
                        psc_after
                    );
                }
                host.sleep_and_drain(50);
                continue;
            }
            let speed = host.hc.port_speed(port);
            if enumerate_device_tree(
                host,
                host_idx,
                SlotTopology::root(port, speed),
                attempt == 2,
                msc_devs,
                nic_pool,
            ) {
                enumerated = true;
                break;
            }
            host.sleep_and_drain(60);
        }

        if enumerated && (host.hc.read_portsc(port) & PORTSC_CCS) != 0 {
            host.root_port_done[port as usize] = true;
        } else {
            host.root_port_done[port as usize] = false;
            let prefix = format!("{port}");
            host.purge_port_prefix(&prefix, msc_devs, nic_pool);
            host.hc.clear_port_changes(port);
        }
    }
}

/// Enumeration can consume IRQ notifications while waiting for a control transfer.
/// Check both hub and root-port completions before sleeping again.
fn service_host_events(
    h: &mut XhciHost,
    hi: usize,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) {
    h.hotplug_follow_up = events::service_batch(|| {
        h.drain_irq();
        h.service_nic_events();
        h.service_nic_relinks();
        h.service_hid_events();
        let changed = h.take_port_changes();
        if changed {
            scan_host_ports(h, hi, true, msc_devs, nic_pool);
        }
        let hubs = h.take_hub_changes();
        if !changed && hubs.is_empty() {
            return false;
        }
        for (slot, bitmap) in hubs {
            if let Some(idx) = h.active_hubs.iter().position(|hub| hub.slot_id == slot) {
                if bitmap & !1 != 0 {
                    scan_hub_ports(h, hi, idx, bitmap, msc_devs, nic_pool);
                }
                if let Some(idx) = h.active_hubs.iter().position(|hub| hub.slot_id == slot) {
                    h.arm_hub_intr(idx);
                }
            }
        }
        true
    });
}

/// Drain pending xHCI events and process only root-port or external-hub status changes
/// signaled by hardware interrupts (zero unconditional USB bus control transfers).
fn service_usb_hotplug(
    hosts: &mut Vec<XhciHost>,
    tbt_hp: &mut Option<TbtHotplugRuntime>,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) {
    let mut need_tbt_sync = false;
    for (hi, h) in hosts.iter_mut().enumerate() {
        if !h.online {
            continue;
        }
        let (_, usbsts, _, _) = h.hc.read_status_regs();
        if usbsts == 0xFFFF_FFFF
            && tbt_hp
                .as_ref()
                .is_some_and(|hp| hp.bus2_host_idx == Some(hi))
        {
            need_tbt_sync = true;
            continue;
        }
        if (usbsts & (USBSTS_HCH | USBSTS_HSE | USBSTS_HCE)) != 0 {
            uprintln!(
                "[xhcid] Bus {}: controller fault/halt detected (USBSTS={:#010x})",
                h.bus_num,
                usbsts
            );
        }
        service_host_events(h, hi, msc_devs, nic_pool);
    }
    if need_tbt_sync {
        if let Some(hp) = tbt_hp.as_mut() {
            service_tbt_hotplug(hp, hosts, msc_devs, nic_pool);
        }
    }
}

fn format_proc_usb(hosts: &[XhciHost]) -> String {
    let mut out = String::new();
    for h in hosts {
        if !h.online {
            continue;
        }
        for d in &h.devices {
            out.push_str(&format!(
                "{} {} {:04x}:{:04x} {} {} {} [port {}]\n",
                d.bus,
                d.slot_id,
                d.vid,
                d.pid,
                usb_speed_name(d.speed),
                d.class_name,
                d.label,
                d.port_path
            ));
        }
    }
    out
}

/// Persistent mapped BAR0, DMA arena, and IRQ notification resources for one xHCI controller.
/// Preserved across Thunderbolt RTD3 D3cold sleep/wake transitions so re-initialization
/// allocates zero new kernel capabilities or virtual address ranges.
#[derive(Clone, Copy)]
struct ControllerResources {
    bar_va: u64,
    bar_size: usize,
    dma_va: u64,
    dma_pa: u64,
    irq_num: u32,
    use_msi: bool,
    irq_cap: CapId,
    irq_notif: CapId,
}

#[allow(clippy::too_many_arguments)]
fn map_controller_resources(
    bus_num: u8,
    bar_phys: u64,
    bar_size: u64,
    irq_num: u32,
    use_msi: bool,
    reg_cap: CapId,
    irq_cap: CapId,
    target_cpu: u32,
) -> Option<ControllerResources> {
    if bar_phys == 0 {
        return None;
    }
    let eff_size = bar_size.max(65536) as usize;
    let bar_pages = eff_size.div_ceil(4096) as u64;
    let bar_va = heap::reserve_va_range(bar_pages * 4096);
    if sys::mmio_map(CAP_SELF_ASPACE, reg_cap, bar_va, bar_pages).is_err() {
        uprintln!("[xhcid] Bus {bus_num}: failed to map BAR0={bar_phys:#x}");
        return None;
    }

    let (dma_cap, dma_pa) = sys::dma_alloc(DMA_ARENA_PAGES).ok()?;
    let dma_va = heap::reserve_va_range((DMA_ARENA_PAGES * 4096) as u64);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        dma_cap,
        dma_va,
        VmPerms::READ | VmPerms::WRITE,
        DMA_ARENA_PAGES as u64,
    )
    .is_err()
    {
        return None;
    }

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).ok()?;
    if sys::irq_bind(irq_cap, irq_notif, 1, target_cpu).is_err() {
        uprintln!("[xhcid] Bus {bus_num}: irq_bind failed (irq={irq_num})");
        return None;
    }

    Some(ControllerResources {
        bar_va,
        bar_size: eff_size,
        dma_va,
        dma_pa,
        irq_num,
        use_msi,
        irq_cap,
        irq_notif,
    })
}

fn init_host_from_resources(
    bus_num: u8,
    res: &ControllerResources,
    target_cpu: u32,
    input_ring: Option<InputShmRing>,
    has_con_input: bool,
) -> Option<XhciHost> {
    // SAFETY: `res.dma_va` maps `DMA_ARENA_PAGES` contiguous DMA pages backed by `res.dma_pa`.
    let mut arena = unsafe { DmaArena::new(res.dma_va as usize, res.dma_pa, DMA_ARENA_PAGES * 4096) };
    // SAFETY: `res.bar_va..res.bar_va + res.bar_size` maps Device MMIO for this controller.
    let mmio = unsafe { RawMmio::new(res.bar_va as usize, res.bar_size) };

    let hc = match XhciController::init(mmio, &mut arena, |ms| {
        sys::thread_sleep_ns((ms as u64) * 1_000_000);
    }) {
        Ok(c) => c,
        Err(e) => {
            uprintln!("[xhcid] Bus {bus_num}: xHCI init failed (err={e})");
            return None;
        }
    };

    let msc_buf = arena.alloc_pages(MAX_BLK_PAGES)?;
    let cbw_buf = arena.alloc_pages(1)?;
    let hub_intr_dma = arena.alloc_pages(1)?;
    let hid_intr_dma = arena.alloc_pages(1)?;

    uprintln!(
        "[xhcid] xHCI 1.2 bus {} online on CPU {} (irq={}, ports={}, slots={}, ctx={}B)",
        bus_num,
        target_cpu,
        res.irq_num,
        hc.max_ports,
        hc.max_slots,
        hc.ctx_stride
    );

    let mut host = XhciHost {
        bus_num,
        online: true,
        hc,
        arena,
        irq_cap: res.irq_cap,
        irq_notif: res.irq_notif,
        use_msi: res.use_msi,
        control_pages: events::ControlPages::default(),
        msc_buf,
        cbw_buf,
        hub_intr_dma,
        hub_buf_mask: 0,
        hid_intr_dma,
        hid_buf_mask: 0,
        input_ring,
        has_con_input,
        pending: VecDeque::new(),
        ignored_events: 0,
        hotplug_follow_up: false,
        nics: Vec::new(),
        root_port_done: [false; 32],
        active_hubs: Vec::new(),
        active_hids: Vec::new(),
        devices: Vec::new(),
        capture: None,
        bluetooth: Vec::new(),
    };

    // Verify two consecutive hardware MSI/IRQ edges before powering on root ports so
    // initial port-status-change interrupts cannot race the No-Op self-test.
    host.drain_irq();
    let run_noop_irq_probe = |h: &mut XhciHost| -> (bool, bool) {
        let noop_pa = h.hc.submit_noop_cmd();
        let mut wi = [EventWaitItem {
            cap: h.irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        let woke = sys::event_wait(&mut wi, 200_000_000).is_ok() && wi[0].triggered_badge != 0;
        let ok = matches!(h.wait_cmd(noop_pa, 500), Ok((_, CC_SUCCESS)));
        (woke, ok)
    };
    let (woke1, ok1) = run_noop_irq_probe(&mut host);
    let (woke2, ok2) = run_noop_irq_probe(&mut host);
    if !woke1 || !ok1 || !woke2 || !ok2 {
        let (usbcmd, usbsts, iman, _erdp) = host.hc.read_status_regs();
        uprintln!(
            "[xhcid] Bus {bus_num}: MSI check noop1=({woke1}/{ok1}) noop2=({woke2}/{ok2}) USBCMD={usbcmd:#x} USBSTS={usbsts:#x} IMAN={iman:#x}"
        );
    }
    host.hc.power_on_root_ports();
    Some(host)
}

/// Runtime state for a PCIe Native Hot-Plug Thunderbolt Root Port carrying Bus 2 xHCI.
struct TbtHotplugRuntime {
    cfg: TbtHotplugCfg,
    rp_cfg_va: u64,
    sub_ecam_va: u64,
    hp_irq_notif: CapId,
    retry_at: Option<u64>,
    deadline: u64,
    os_up_pending: bool,
    bus2_res: ControllerResources,
    bus2_host_idx: Option<usize>,
    target_cpu: u32,
    input_ring: Option<InputShmRing>,
    has_con_input: bool,
}

fn init_tbt_hotplug(
    cfg: TbtHotplugCfg,
    bus2_res: ControllerResources,
    bus2_host_idx: Option<usize>,
    target_cpu: u32,
    input_ring: Option<InputShmRing>,
    has_con_input: bool,
) -> Option<TbtHotplugRuntime> {
    if cfg.enabled == 0 || cfg.ecam_bus_count < 4 {
        return None;
    }
    let rp_cfg_va = heap::reserve_va_range(4096);
    if sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG2, rp_cfg_va, 1).is_err() {
        return None;
    }
    let sub_pages = (cfg.ecam_bus_count as u64) * 256;
    let sub_ecam_va = heap::reserve_va_range(sub_pages * 4096);
    if sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG3, sub_ecam_va, sub_pages).is_err() {
        return None;
    }
    let hp_irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).ok()?;
    if sys::irq_bind(SLOT_HW_IRQ2, hp_irq_notif, 1, target_cpu).is_err() {
        return None;
    }
    uprintln!(
        "[xhcid] PCIe Native Hotplug bound on 00:{:02x}.{} (hp_irq={}, buses {:02x}..{:02x}, bus2_online={})",
        (cfg.rp_bdf >> 3) & 0x1F,
        cfg.rp_bdf & 0x7,
        cfg.hp_irq_num,
        cfg.sec_bus,
        cfg.sec_bus.saturating_add(cfg.ecam_bus_count - 1),
        bus2_host_idx.is_some()
    );
    Some(TbtHotplugRuntime {
        cfg,
        rp_cfg_va,
        sub_ecam_va,
        hp_irq_notif,
        retry_at: bus2_host_idx.is_none().then_some(0),
        deadline: 0,
        os_up_pending: false,
        bus2_res,
        bus2_host_idx,
        target_cpu,
        input_ring,
        has_con_input,
    })
}

fn service_tbt_hotplug(
    hp: &mut TbtHotplugRuntime,
    hosts: &mut Vec<XhciHost>,
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    nic_pool: &mut UsbNicPool,
) {
    // SAFETY: `hp.rp_cfg_va` maps the 4 KiB PCIe ECAM page of the Hot-Plug Root Port.
    let (dllla, pds, lnksta, sltsta) = unsafe {
        pci::ack_pcie_hotplug_status(hp.rp_cfg_va, hp.cfg.rp_pcie_cap, hp.cfg.rp_vendor_id)
    };
    if let Some(h) = hp.bus2_host_idx.and_then(|idx| hosts.get_mut(idx)) {
        if h.online {
            if dllla && h.hc.read_status_regs().1 != u32::MAX {
                return;
            }
            h.force_offline_teardown(msc_devs, nic_pool);
            uprintln!("[xhcid] PCIe hotplug: Bus {} xHCI offline (D3cold)", h.bus_num);
        }
    }
    // Alpine Ridge can take several seconds to wake, including transient link loss.
    // Schedule one ECAM pass per timer tick so other USB hosts and IPC keep running.
    let now = sys::clock_ns();
    if hp.deadline == 0 {
        if !dllla && !pds {
            hp.retry_at = None;
            return;
        }
        hp.deadline = now.saturating_add(8_000_000_000);
    }
    let expired = now >= hp.deadline;
    if hp.os_up_pending {
        // SAFETY: The mailbox request was issued on this same secondary ECAM mapping.
        hp.os_up_pending = unsafe { pci::poll_tbt_os_up(hp.sub_ecam_va, expired) }.is_none();
    }
    if expired {
        hp.retry_at = None;
        hp.deadline = 0;
        if dllla {
            uprintln!("[xhcid] PCIe hotplug: no xHCI endpoint found under bus {:02x}", hp.cfg.sec_bus);
        }
        return;
    }
    hp.retry_at = Some(now.saturating_add(100_000_000));
    if !dllla || hp.os_up_pending {
        return;
    }
    // SAFETY: The mapped Root Port page and subordinate ECAM windows are kept for this host.
    let found = unsafe {
        if pci::wake_device_d0(hp.rp_cfg_va, 0, 0).0 {
            return;
        }
        pci::enable_bridge_routing(hp.rp_cfg_va, 0, 0);
        if pci::start_tbt_os_up(hp.sub_ecam_va) {
            hp.os_up_pending = true;
            return;
        }
        pci::bringup_tbt_xhci_under_root_port(
            hp.sub_ecam_va,
            hp.cfg.sec_bus,
            hp.cfg.ecam_bus_count,
            hp.cfg.mem_base,
            hp.cfg.xhci_lapic_id,
            (0x20 + hp.bus2_res.irq_num) as u8,
        )
    };
    let Some(xd) = found else {
        return;
    };

    // Re-acknowledge SltSta RW1C bits latched during Alpine Ridge's internal link re-train
    // so subsequent unplug/replug transitions always generate fresh PCIe Hotplug MSIs.
    // SAFETY: `hp.rp_cfg_va` maps the 4 KiB PCIe ECAM page of the Hot-Plug Root Port.
    let (post_dllla, _, post_lnk, post_slt) = unsafe {
        pci::ack_pcie_hotplug_status(hp.rp_cfg_va, hp.cfg.rp_pcie_cap, hp.cfg.rp_vendor_id)
    };
    if !post_dllla {
        uprintln!(
            "[xhcid] PCIe hotplug link dropped during bringup (lnk={:#x} slt={:#x})",
            post_lnk,
            post_slt
        );
        return;
    }

    let bus_num = hp.bus2_host_idx.map_or((hosts.len() + 1) as u8, |i| (i + 1) as u8);
    hp.deadline = 0;
    hp.retry_at = None;
    let Some(mut new_host) = init_host_from_resources(
        bus_num,
        &hp.bus2_res,
        hp.target_cpu,
        hp.input_ring,
        hp.has_con_input,
    ) else {
        return;
    };
    new_host.sleep_and_drain(250);
    let host_idx = if let Some(idx) = hp.bus2_host_idx {
        hosts[idx] = new_host;
        idx
    } else {
        let idx = hosts.len();
        hosts.push(new_host);
        hp.bus2_host_idx = Some(idx);
        idx
    };
    let h = &mut hosts[host_idx];
    h.take_port_changes();
    scan_host_ports(h, host_idx, false, msc_devs, nic_pool);
    service_host_events(h, host_idx, msc_devs, nic_pool);
    let (cmd, sts, iman, _erdp) = h.hc.read_status_regs();
    let mut psum = String::new();
    for p in 1..=h.hc.max_ports.min(31) {
        let v = h.hc.read_portsc(p);
        psum.push_str(&format!(" p{p}={v:#x}"));
    }
    uprintln!(
        "[xhcid] PCIe hotplug link up (lnk={:#x} slt={:#x}): Bus {} xHCI ({:04x}:{:04x} @ {:02x}:{:02x}.{}) restored (USBCMD={cmd:#x} USBSTS={sts:#x} IMAN={iman:#x} ports:[{}])",
        lnksta,
        sltsta,
        h.bus_num,
        xd.vendor_id,
        xd.device_id,
        xd.bus,
        xd.dev,
        xd.func,
        psum.trim()
    );
    // Acknowledge any SltSta change bit latched during enumeration; if the link dropped
    // while enumerating (fast unplug), tear down immediately so Bus 2 does not stay stale.
    // SAFETY: `hp.rp_cfg_va` maps the 4 KiB PCIe ECAM page of the Hot-Plug Root Port.
    let (end_dllla, _, end_lnk, end_slt) = unsafe {
        pci::ack_pcie_hotplug_status(hp.rp_cfg_va, hp.cfg.rp_pcie_cap, hp.cfg.rp_vendor_id)
    };
    if !end_dllla || sts == 0xFFFF_FFFF {
        h.force_offline_teardown(msc_devs, nic_pool);
        uprintln!(
            "[xhcid] PCIe hotplug link dropped during scan (lnk={:#x} slt={:#x}): Bus {} xHCI offline (D3cold)",
            end_lnk,
            end_slt,
            h.bus_num
        );
    }
}

fn disk_by_id(
    disks: &mut [Option<UsbMscRuntime>],
    media_id: u64,
) -> Result<&mut UsbMscRuntime, i32> {
    disks.iter_mut().flatten().find(|m| m.media_id == media_id).ok_or(-ENODEV)
}

impl UsbMscRuntime {
    fn disk<'a>(&self, host: &'a mut XhciHost) -> UsbScsiDisk<XhciMscTransport<'a>> {
        let mut disk = UsbScsiDisk::new(XhciMscTransport {
            host,
            probe_deadline: None,
            slot_id: self.slot_id,
            iface_num: self.iface_num,
            ep_in_addr: self.ep_in_addr,
            ep_out_addr: self.ep_out_addr,
            ep_in_dci: self.ep_in_dci,
            ep_out_dci: self.ep_out_dci,
        });
        disk.sector_count = self.sector_count;
        disk.sector_size = self.sector_size;
        disk
    }
}

fn handle_blk_ipc(
    msg: IpcMsg,
    hosts: &mut [XhciHost],
    msc_devs: &mut [Option<UsbMscRuntime>; MAX_USB_MSC],
    scratch_va: u64,
) -> IpcMsg {
    let mut reply = IpcMsg::default();
    let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
    let res: Result<(), i32> = (|| {
        match msg.tag {
            x if x == PosixOp::CameraCapture as u64 => {
                capture::request(hosts, &msg, &mut reply, scratch_va)
            }
            x if x == PosixOp::BlkProcInfo as u64 => {
                if shm_cap == 0 {
                    return Err(-EINVAL);
                }
                let text = match msg.words[0] {
                    BLK_PROC_DEFAULT => format_proc_usb(hosts),
                    BLK_PROC_CAMERAS => cameras::snapshot(
                        hosts.iter().filter(|h| h.online).flat_map(|h| {
                            h.devices.iter().filter_map(|d| d.camera.as_ref().map(|c| c.report.as_str()))
                        }),
                    ),
                    _ => return Err(-EINVAL),
                };
                let bytes = text.as_bytes();
                let n = bytes.len();
                if n > BLK_PROC_MAX_BYTES {
                    return Err(-EIO);
                }
                if n > 0 {
                    let pages = n.div_ceil(4096).clamp(1, MAX_BLK_PAGES) as u64;
                    sys::vm_map(
                        CAP_SELF_ASPACE,
                        shm_cap,
                        scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        pages,
                    )
                    .map_err(|_| -EIO)?;
                    // SAFETY: `scratch_va` maps `shm_cap` RW for `pages * 4096 >= n`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), scratch_va as *mut u8, n);
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                }
                reply.words[0] = n as u64;
                Ok(())
            }
            x if x == PosixOp::BlkInfo as u64 => {
                let dev_idx = msg.words[0] as usize;
                if let Some(m) = msc_devs.get(dev_idx).and_then(|s| s.as_ref()) {
                    reply.tag = m.media_id;
                    reply.words[0] = m.sector_count;
                    // backend=3 (usb-scsi), bit 40 = writable
                    reply.words[1] = (m.sector_size as u64) | (3u64 << 32) | (1u64 << 40);
                    reply.words[2] = m.r_ops;
                    reply.words[3] = m.w_ops;
                    reply.words[4] = m.r_sec;
                    reply.words[5] = m.w_sec;
                } else {
                    reply.words[0] = 0;
                }
                Ok(())
            }
            x if x == PosixOp::BlkRead as u64 || x == PosixOp::BlkWrite as u64 => {
                let m = disk_by_id(msc_devs, msg.words[2])?;
                let Some(host) = hosts.get_mut(m.host_idx).filter(|h| h.online) else {
                    return Err(-ENODEV);
                };
                let is_write = x == PosixOp::BlkWrite as u64;
                let sector = msg.words[0];
                let count = msg.words[1] as usize;
                let bytes = count.saturating_mul(m.sector_size as usize);
                if count == 0 || count > u16::MAX as usize || bytes > MAX_BLK_BYTES || shm_cap == 0 {
                    return Err(-EINVAL);
                }
                let pages = bytes.div_ceil(4096).clamp(1, MAX_BLK_PAGES) as u64;
                let perms = if is_write {
                    VmPerms::READ
                } else {
                    VmPerms::READ | VmPerms::WRITE
                };
                sys::vm_map(CAP_SELF_ASPACE, shm_cap, scratch_va, perms, pages).map_err(|_| -EIO)?;

                let mut disk = m.disk(host);
                let io_res = if is_write {
                    // SAFETY: `scratch_va` maps `shm_cap` readable for `pages * 4096 >= bytes`.
                    let src = unsafe { core::slice::from_raw_parts(scratch_va as *const u8, bytes) };
                    disk.write_sectors(sector, count as u16, src)
                } else {
                    // SAFETY: `scratch_va` maps `shm_cap` RW for `pages * 4096 >= bytes`.
                    let dst =
                        unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, bytes) };
                    disk.read_sectors(sector, count as u16, dst)
                };
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                let xfer_bytes = io_res?;

                if is_write {
                    m.w_ops += 1;
                    m.w_sec += count as u64;
                } else {
                    m.r_ops += 1;
                    m.r_sec += count as u64;
                }
                reply.words[0] = xfer_bytes as u64;
                Ok(())
            }
            x if x == PosixOp::BlkWriteBatch as u64 => {
                let run_cnt = msg.words[0] as usize;
                let data_bytes = msg.words[1] as usize;
                let m = disk_by_id(msc_devs, msg.words[2])?;
                let Some(host) = hosts.get_mut(m.host_idx).filter(|h| h.online) else {
                    return Err(-ENODEV);
                };
                if !(1..=16).contains(&run_cnt) || !(1..=MAX_BLK_BYTES).contains(&data_bytes) || shm_cap == 0 {
                    return Err(-EINVAL);
                }
                let data_pages = data_bytes.div_ceil(4096).clamp(1, MAX_BLK_PAGES) as u64;
                let total_pages = 1 + data_pages;
                sys::vm_map(CAP_SELF_ASPACE, shm_cap, scratch_va, VmPerms::READ, total_pages)
                    .map_err(|_| -EIO)?;
                let mut runs = [BlkBatchRun::default(); 16];
                // SAFETY: page 0 of `scratch_va` holds `run_cnt <= 16` `BlkBatchRun` headers.
                unsafe {
                    let hdr_ptr = scratch_va as *const BlkBatchRun;
                    for (i, slot) in runs.iter_mut().enumerate().take(run_cnt) {
                        *slot = core::ptr::read_unaligned(hdr_ptr.add(i));
                    }
                }
                // SAFETY: page zero contains the descriptors, followed by
                // data_pages mapped readable pages covering data_bytes.
                let payload = unsafe {
                    core::slice::from_raw_parts((scratch_va + 4096) as *const u8, data_bytes)
                };
                let result = m.disk(host).write_runs(&runs[..run_cnt], payload);
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, total_pages);
                result?;
                m.w_ops += run_cnt as u64;
                m.w_sec += data_bytes as u64 / u64::from(m.sector_size);
                reply.words[0] = data_bytes as u64;
                Ok(())
            }
            x if x == PosixOp::BlkFlush as u64 => {
                let m = disk_by_id(msc_devs, msg.words[0])?;
                let host = hosts.get_mut(m.host_idx).filter(|h| h.online).ok_or(-ENODEV)?;
                m.disk(host).sync_cache()?;
                reply.words[0] = 0;
                Ok(())
            }
            _ => Err(-ENOSYS),
        }
    })();

    for &cap in msg.caps.iter().take(msg.cap_count as usize) {
        let _ = sys::cap_delete(cap);
    }
    if let Err(e) = res {
        reply.words[0] = (e as i64) as u64;
    }
    reply
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let has_bt = cfg.hw_present & corgos_abi::bt_usb::PRESENT != 0;
    let mut bt_generation = 0;

    if cfg.hw_present == 0 || cfg.bar_phys == 0 {
        signal_daemon_ready();
        loop {
            let mut wi = [SLOT_SVC_EP, corgos_abi::bt_usb::SLOT].map(|cap| EventWaitItem {
                cap,
                kind: 1,
                ..EventWaitItem::default()
            });
            let _ = sys::event_wait(&mut wi[..1 + usize::from(has_bt)], 0);
            if has_bt && wi[1].triggered_badge != 0 {
                // An empty inventory and ENODEV need no scratch mapping.
                bluetooth::dispatch(&mut [], 0, &mut bt_generation);
            }
            if let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) {
                for &cap in msg.caps.iter().take(msg.cap_count as usize) {
                    let _ = sys::cap_delete(cap);
                }
                let mut rep = IpcMsg::default();
                rep.words[0] = if msg.tag == PosixOp::BlkInfo as u64
                    || msg.tag == PosixOp::BlkProcInfo as u64
                {
                    0
                } else {
                    (-ENODEV as i64) as u64
                };
                let _ = sys::ipc_reply(reply_cap, &rep);
            }
        }
    }

    let map_nic_chan = |present: bool, shm: CapId, rx_n: CapId, tx_n: CapId| -> Option<UsbNicChannel> {
        if !present {
            return None;
        }
        let va = heap::reserve_va_range((NIC_RING_PAGES * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            shm,
            va,
            VmPerms::READ | VmPerms::WRITE,
            NIC_RING_PAGES as u64,
        )
        .is_ok()
        {
            // SAFETY: `va` maps `NIC_RING_PAGES` RW shared pages initialized by `init`.
            let ring = unsafe { NicShmRing::from_mapped(va) };
            Some(UsbNicChannel {
                ring,
                rx_notif: rx_n,
                tx_notif: tx_n,
            })
        } else {
            None
        }
    };
    let mut nic_pool = UsbNicPool {
        channels: [
            map_nic_chan(
                (cfg.hw_present & 2) != 0,
                SLOT_NIC0_SHM,
                SLOT_NIC0_RX_NOTIF,
                SLOT_NIC0_TX_NOTIF,
            ),
            map_nic_chan(
                (cfg.hw_present & 32) != 0,
                SLOT_NIC1_SHM,
                SLOT_NIC1_RX_NOTIF,
                SLOT_NIC1_TX_NOTIF,
            ),
        ],
        in_use: [false; MAX_USB_NICS],
    };

    let input_ring_opt = if (cfg.hw_present & 8) != 0 {
        let va = heap::reserve_va_range(4096);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            SLOT_INPUT_SHM,
            va,
            VmPerms::READ | VmPerms::WRITE,
            1,
        )
        .is_ok()
        {
            // SAFETY: `va` maps the 4 KiB RW `InputShmRing` page initialized by `init`.
            Some(unsafe { InputShmRing::from_mapped(va) })
        } else {
            None
        }
    } else {
        None
    };

    let has_con_input = (cfg.hw_present & 16) != 0;
    let mut hosts: Vec<XhciHost> = Vec::new();
    if let Some(res0) = map_controller_resources(
        1,
        cfg.bar_phys,
        cfg.bar_size,
        cfg.irq_num,
        cfg.use_msix != 0,
        SLOT_HW_REG,
        SLOT_HW_IRQ,
        cfg.target_cpu,
    ) {
        if let Some(h0) = init_host_from_resources(
            1,
            &res0,
            cfg.target_cpu,
            input_ring_opt,
            has_con_input,
        ) {
            hosts.push(h0);
        }
    }
    let mut bus2_host_idx: Option<usize> = None;
    let bus2_res_opt = if ((cfg.hw_present & 4) != 0 || cfg.tbt_hp.enabled != 0) && cfg.bar1_phys != 0
    {
        let bus = (hosts.len() + 1) as u8;
        map_controller_resources(
            bus,
            cfg.bar1_phys,
            cfg.bar1_size,
            cfg.irq1_num,
            cfg.use_msix1 != 0,
            SLOT_HW_REG1,
            SLOT_HW_IRQ1,
            cfg.target_cpu,
        )
    } else {
        None
    };
    if (cfg.hw_present & 4) != 0 {
        if let Some(res1) = bus2_res_opt {
            let bus = (hosts.len() + 1) as u8;
            if let Some(h1) = init_host_from_resources(
                bus,
                &res1,
                cfg.target_cpu,
                input_ring_opt,
                has_con_input,
            ) {
                bus2_host_idx = Some(hosts.len());
                hosts.push(h1);
            }
        }
    }
    let mut tbt_hp = if cfg.tbt_hp.enabled != 0 {
        bus2_res_opt.and_then(|res1| {
            init_tbt_hotplug(
                cfg.tbt_hp,
                res1,
                bus2_host_idx,
                cfg.target_cpu,
                input_ring_opt,
                has_con_input,
            )
        })
    } else {
        None
    };

    // Even with no initialized hosts the service endpoint must answer BlkInfo
    // and return ENODEV for I/O. vfsd probes it synchronously during startup.
    // Real xHCI silicon (e.g. Intel PCH) requires ~250 ms after HCRST + port power-on
    // before root ports debounce and assert PORTSC.CCS. All controllers
    // have powered their ports, so one settling interval covers both.
    XhciHost::sleep_and_drain_hosts(&mut hosts, 250);

    let mut msc_devs: [Option<UsbMscRuntime>; MAX_USB_MSC] = Default::default();
    for (hi, h) in hosts.iter_mut().enumerate() {
        h.take_port_changes();
        scan_host_ports(h, hi, false, &mut msc_devs, &mut nic_pool);
        service_host_events(h, hi, &mut msc_devs, &mut nic_pool);
        let (cmd, sts, iman, _erdp) = h.hc.read_status_regs();
        let mut psum = String::new();
        for p in 1..=h.hc.max_ports.min(31) {
            let v = h.hc.read_portsc(p);
            if (v & PORTSC_CCS) != 0 || (v & 0x200) == 0 || ((v >> 5) & 0xF) != 5 {
                psum.push_str(&format!(" p{p}={v:#x}"));
            }
        }
        uprintln!(
            "[xhcid] Bus {} ready: USBCMD={cmd:#x} USBSTS={sts:#x} IMAN={iman:#x} ports:[{}]",
            h.bus_num,
            psum.trim()
        );
    }

    let scratch_va = heap::reserve_va_range(((MAX_BLK_PAGES + 1) * 4096) as u64);
    signal_daemon_ready();

    loop {
        let mut wait_items = [EventWaitItem::default(); 8];
        let mut wait_count = 0usize;
        wait_items[wait_count] = EventWaitItem {
            cap: SLOT_SVC_EP,
            kind: 1,
            user_data: 0,
            triggered_badge: 0,
        };
        wait_count += 1;

        let bt_slot = wait_count;
        if has_bt {
            wait_items[bt_slot] = EventWaitItem {
                cap: corgos_abi::bt_usb::SLOT,
                kind: 1,
                ..EventWaitItem::default()
            };
            wait_count += 1;
        }
        let mut irq_slots = [usize::MAX; MAX_HOSTS];
        for (hi, h) in hosts.iter().enumerate().take(MAX_HOSTS) {
            if !h.online {
                continue;
            }
            irq_slots[hi] = wait_count;
            wait_items[wait_count] = EventWaitItem {
                cap: h.irq_notif,
                kind: 0,
                user_data: (hi + 1) as u64,
                triggered_badge: 0,
            };
            wait_count += 1;
        }
        let mut hp_slot = usize::MAX;
        if let Some(ref hp) = tbt_hp {
            hp_slot = wait_count;
            wait_items[wait_count] = EventWaitItem {
                cap: hp.hp_irq_notif,
                kind: 0,
                user_data: 5,
                triggered_badge: 0,
            };
            wait_count += 1;
        }
        let mut nic_tx_slots = [usize::MAX; MAX_USB_NICS];
        for ch in 0..MAX_USB_NICS {
            if nic_pool.in_use[ch] {
                if let Some(cfg_ch) = nic_pool.channels[ch] {
                    nic_tx_slots[ch] = wait_count;
                    wait_items[wait_count] = EventWaitItem {
                        cap: cfg_ch.tx_notif,
                        kind: 0,
                        user_data: (9 + ch) as u64,
                        triggered_badge: 0,
                    };
                    wait_count += 1;
                }
            }
        }

        let camera_in = capture::advance(&mut hosts);
        let retry_at = tbt_hp.as_ref().and_then(|hp| hp.retry_at);
        let bt_in = bluetooth::advance(&mut hosts);
        let follow_up = hosts.iter().any(|h| h.online && h.hotplug_follow_up);
        let retry_in = retry_at.map(|at| at.saturating_sub(sys::clock_ns()));
        let timeout = events::wait_timeout(camera_in.into_iter().chain(retry_in).chain(bt_in).min(), follow_up);
        let _ = sys::event_wait(&mut wait_items[..wait_count], timeout);

        if (hp_slot < wait_count && wait_items[hp_slot].triggered_badge != 0)
            || retry_at.is_some_and(|at| sys::clock_ns() >= at)
        {
            if let Some(hp) = tbt_hp.as_mut() {
                service_tbt_hotplug(hp, &mut hosts, &mut msc_devs, &mut nic_pool);
            }
        }
        if follow_up || irq_slots.iter().any(|&i| i < wait_count && wait_items[i].triggered_badge != 0) {
            service_usb_hotplug(&mut hosts, &mut tbt_hp, &mut msc_devs, &mut nic_pool);
        }
        for &tx_idx in &nic_tx_slots {
            if tx_idx < wait_count && wait_items[tx_idx].triggered_badge != 0 {
                for h in hosts.iter_mut() {
                    if h.online && !h.nics.is_empty() {
                        h.flush_nic_tx();
                    }
                }
                break;
            }
        }
        // One Bluetooth request per pass, even if the input endpoint stays busy.
        if has_bt && wait_items[bt_slot].triggered_badge != 0
            && bluetooth::dispatch(&mut hosts, scratch_va, &mut bt_generation) {
            service_usb_hotplug(&mut hosts, &mut tbt_hp, &mut msc_devs, &mut nic_pool);
        }
        if wait_items[0].triggered_badge != 0 {
            let batch = (wait_items[0].triggered_badge as usize).clamp(1, 8);
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                let reply = handle_blk_ipc(msg, &mut hosts, &mut msc_devs, scratch_va);
                let _ = sys::ipc_reply(reply_cap, &reply);
                // Synchronous transfers can consume IRQ notifications while waiting.
                // Pure info requests only read the already-maintained device inventory.
                if msg.tag != PosixOp::BlkInfo as u64 && msg.tag != PosixOp::BlkProcInfo as u64 {
                    service_usb_hotplug(&mut hosts, &mut tbt_hp, &mut msc_devs, &mut nic_pool);
                }
            }
        }
    }
}
