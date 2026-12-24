//! Demand-loaded userspace xHCI 1.2 USB Host Controller server (`xhcid`).
//!
//! Drives PCIe xHCI controllers (`0x0C:0x03:0x30`), enumerates root-hub devices via
//! interrupt-driven Event Ring handling (`SYS_EVENT_WAIT`), publishes `/proc/usb` to `vfsd`,
//! and provides:
//! - USB Mass Storage Bulk-Only Transport + SCSI block storage (`BlkInfo`/`BlkRead`/`BlkWrite`
//!   over `SLOT_SVC_EP` for `/dev/usb0`, `lsblk`, `iostat`, and `dd`)
//! - USB Ethernet NICs (CDC-ECM, CDC-NCM, Realtek RTL8152/8153) bridged to `netd` over
//!   `SLOT_NIC0_SHM` / `SLOT_NIC0_RX_NOTIF` / `SLOT_NIC0_TX_NOTIF`
//!
//! Limitations: enumerates root-hub devices present at boot (no external USB hub cascading
//! or runtime hotplug re-enumeration), binds the first discovered USB Mass Storage device
//! and first USB Ethernet NIC, and caps each block IPC at 64 KiB (128 sectors).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, EINVAL, EIO, ENODEV, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES};
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_NIC0_RX_NOTIF,
    SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF, SLOT_SVC_EP, SLOT_VFS_EP,
};
use corgos_usb::descriptors::{
    decode_usb_string_desc, parse_config_descriptor, parse_mac_hex_string, usb_class_name,
    usb_speed_name, ParsedConfig, UsbDeviceDescriptor, UsbSetupPacket,
};
use corgos_usb::msc_scsi::{classify_usb_msc, UsbBulkTransport, UsbMscMatch, UsbScsiDisk};
use corgos_usb::usb_net::{
    classify_usb_nic, decode_rx_transfer, encode_tx_frame, rtl8152_ocp_read_setup, UsbNicKind,
    UsbNicMatch, CDC_ECM_FILTER_DEFAULT, RTL8152_MCU_TYPE_PLA, RTL8152_PLA_IDR,
};
use corgos_usb::xhci::RawMmio;
use corgos_usb::xhci_hcd::{
    DmaArena, DmaSlice, XhciController, XhciEpConfig, XhciEvent, CC_SHORT_PACKET, CC_STALL,
    CC_SUCCESS, EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT, PORTSC_CCS, PORTSC_PED, PORTSC_PR,
};
use libcorgo::{heap, sys, uprintln};

const DMA_ARENA_PAGES: usize = 256; // 1 MiB contiguous DMA arena
const MAX_BLK_BYTES: usize = 65536;
const MAX_BLK_PAGES: usize = MAX_BLK_BYTES / 4096;
const NIC_RX_SLOTS: usize = 32;
const NIC_TX_SLOTS: usize = 32;
const NIC_BUF_STRIDE: usize = 2048;

struct UsbNicRuntime {
    slot_id: u8,
    kind: UsbNicKind,
    ep_in_dci: u8,
    ep_out_dci: u8,
    ring: NicShmRing,
    rx_dma: DmaSlice,
    tx_dma: DmaSlice,
    rx_trb_pa: [u64; NIC_RX_SLOTS],
    tx_trb_pa: [u64; NIC_TX_SLOTS],
    tx_busy: [bool; NIC_TX_SLOTS],
    ncm_seq: u16,
}

struct UsbMscRuntime {
    slot_id: u8,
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

struct XhciRuntime {
    hc: XhciController<RawMmio>,
    irq_notif: CapId,
    ctrl_buf: DmaSlice,
    msc_buf: DmaSlice,
    pending: VecDeque<XhciEvent>,
    nic: Option<UsbNicRuntime>,
}

impl XhciRuntime {
    fn drain_irq(&mut self) {
        let pending = &mut self.pending;
        self.hc.drain_events_with(true, |ev| pending.push_back(ev));
        let _ = sys::irq_ack(SLOT_HW_IRQ);
        let pending = &mut self.pending;
        self.hc.drain_events_with(false, |ev| pending.push_back(ev));
    }

    /// Dispatch any queued NIC RX/TX completion events while preserving unmatched events.
    /// Batches all RX TRB reposts behind a single xHCI doorbell write per interrupt.
    fn service_nic_events(&mut self) {
        let Some((nic_slot, ep_in_dci)) = self.nic.as_ref().map(|n| (n.slot_id, n.ep_in_dci))
        else {
            return;
        };
        let mut keep = VecDeque::new();
        let mut pushed_rx = false;
        let mut rx_reposted = false;
        while let Some(ev) = self.pending.pop_front() {
            match ev {
                XhciEvent::Transfer {
                    trb_pa,
                    slot_id,
                    dci,
                    cc,
                    residual,
                } if slot_id == nic_slot => {
                    let (got_rx, reposted) = self.handle_nic_transfer(dci, trb_pa, cc, residual);
                    if got_rx {
                        pushed_rx = true;
                    }
                    if reposted {
                        rx_reposted = true;
                    }
                }
                other => keep.push_back(other),
            }
        }
        self.pending = keep;
        if rx_reposted {
            self.hc.ring_doorbell(nic_slot, ep_in_dci as u32);
        }
        if pushed_rx {
            let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
        }
        self.flush_nic_tx();
    }

    fn handle_nic_transfer(&mut self, dci: u8, trb_pa: u64, cc: u8, residual: u32) -> (bool, bool) {
        let Some(nic) = self.nic.as_mut() else {
            return (false, false);
        };
        if dci == nic.ep_in_dci {
            let slot = nic
                .rx_trb_pa
                .iter()
                .position(|&p| p == trb_pa)
                .unwrap_or(0);
            let mut got_frame = false;
            if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                let len = NIC_BUF_STRIDE.saturating_sub(residual as usize);
                if len >= 14 {
                    let va = nic.rx_dma.va + slot * NIC_BUF_STRIDE;
                    // SAFETY: `slot < NIC_RX_SLOTS` lies within `nic.rx_dma` and `len <= NIC_BUF_STRIDE`.
                    let raw = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
                    let kind = nic.kind;
                    let ring = nic.ring;
                    if decode_rx_transfer(kind, raw, |eth| {
                        let _ = ring.push_rx(eth);
                    }) > 0
                    {
                        got_frame = true;
                    }
                }
            }
            let buf_pa = nic.rx_dma.pa + (slot * NIC_BUF_STRIDE) as u64;
            let s_id = nic.slot_id;
            let ep_in = nic.ep_in_dci;
            let mut reposted = false;
            if let Ok(new_pa) = self.hc.enqueue_bulk(s_id, ep_in, buf_pa, NIC_BUF_STRIDE, true) {
                if let Some(n) = self.nic.as_mut() {
                    n.rx_trb_pa[slot] = new_pa;
                }
                reposted = true;
            }
            return (got_frame, reposted);
        }
        if dci == nic.ep_out_dci {
            if let Some(slot) = nic.tx_trb_pa.iter().position(|&p| p == trb_pa) {
                nic.tx_busy[slot] = false;
                nic.tx_trb_pa[slot] = 0;
            }
        }
        (false, false)
    }

    fn flush_nic_tx(&mut self) {
        let mut kicked_ep: Option<(u8, u8)> = None;
        loop {
            let (slot, s_id, ep_out, kind, seq, ring, tx_va, tx_pa) = {
                let Some(nic) = self.nic.as_mut() else {
                    break;
                };
                let Some(slot) = nic.tx_busy.iter().position(|&b| !b) else {
                    break;
                };
                let seq = nic.ncm_seq;
                nic.ncm_seq = nic.ncm_seq.wrapping_add(1);
                (
                    slot,
                    nic.slot_id,
                    nic.ep_out_dci,
                    nic.kind,
                    seq,
                    nic.ring,
                    nic.tx_dma.va + slot * NIC_BUF_STRIDE,
                    nic.tx_dma.pa + (slot * NIC_BUF_STRIDE) as u64,
                )
            };
            // SAFETY: `slot < NIC_TX_SLOTS` is idle and lies inside `nic.tx_dma` (`NIC_BUF_STRIDE` bytes).
            let dst = unsafe { core::slice::from_raw_parts_mut(tx_va as *mut u8, NIC_BUF_STRIDE) };
            let Some(wire_len_opt) = ring.pop_tx_with(|frame| encode_tx_frame(kind, seq, frame, dst))
            else {
                break;
            };
            let Some(wire_len) = wire_len_opt else {
                continue;
            };
            if let Ok(trb_pa) = self.hc.enqueue_bulk(s_id, ep_out, tx_pa, wire_len, false) {
                if let Some(nic) = self.nic.as_mut() {
                    nic.tx_busy[slot] = true;
                    nic.tx_trb_pa[slot] = trb_pa;
                }
                kicked_ep = Some((s_id, ep_out));
            }
        }
        if let Some((s_id, ep_out)) = kicked_ep {
            self.hc.ring_doorbell(s_id, ep_out as u32);
        }
    }

    /// Block in `SYS_EVENT_WAIT` until a Command Completion event matching `cmd_pa` arrives.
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

    /// Block in `SYS_EVENT_WAIT` until a Transfer Event on `(slot_id, dci)` arrives,
    /// dispatching any concurrent NIC events without dropping them.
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
                if let Some(XhciEvent::Transfer { cc, residual, .. }) = self.pending.remove(i) {
                    self.service_nic_events();
                    return Ok((cc, residual));
                }
            }
            self.service_nic_events();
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

    /// Execute one synchronous USB Control transfer on `slot_id`'s EP0.
    fn control_xfer(&mut self, slot_id: u8, setup: UsbSetupPacket, buf: &mut [u8]) -> Result<usize, i32> {
        let len = (setup.w_length as usize).min(buf.len()).min(4096);
        if !setup.is_dir_in() && len > 0 {
            // SAFETY: `self.ctrl_buf.va` is a 4 KiB DMA page owned exclusively by `self`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), self.ctrl_buf.va as *mut u8, len);
            }
        }
        let _ = self.hc.submit_control(slot_id, setup, self.ctrl_buf.pa)?;
        let (cc, residual) = self.wait_xfer(slot_id, 1, 1000)?;
        if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
            if cc == CC_STALL {
                let r_pa = self.hc.submit_reset_endpoint(slot_id, 1);
                let _ = self.wait_cmd(r_pa, 500);
                if let Ok(d_pa) = self.hc.submit_set_tr_deq(slot_id, 1) {
                    let _ = self.wait_cmd(d_pa, 500);
                }
            }
            return Err(-EIO);
        }
        let got = len.saturating_sub(residual as usize);
        if setup.is_dir_in() && got > 0 {
            // SAFETY: `self.ctrl_buf.va` holds `got <= 4096` DMA bytes received from EP0.
            unsafe {
                core::ptr::copy_nonoverlapping(self.ctrl_buf.va as *const u8, buf.as_mut_ptr(), got);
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
            return decode_usb_string_desc(&raw[..n]);
        }
        String::new()
    }
}

/// Synchronous bulk transport adapter for [`UsbScsiDisk`] backed by [`XhciRuntime`].
struct XhciMscTransport<'a> {
    rt: &'a mut XhciRuntime,
    slot_id: u8,
    ep_in_addr: u8,
    ep_out_addr: u8,
    ep_in_dci: u8,
    ep_out_dci: u8,
}

impl UsbBulkTransport for XhciMscTransport<'_> {
    fn bulk_out(&mut self, data: &[u8]) -> Result<usize, i32> {
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(MAX_BLK_BYTES);
            // SAFETY: `self.rt.msc_buf.va` is a 64 KiB DMA buffer exclusively owned by `self.rt`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(off),
                    self.rt.msc_buf.va as *mut u8,
                    chunk,
                );
            }
            let _ = self
                .rt
                .hc
                .submit_bulk(self.slot_id, self.ep_out_dci, self.rt.msc_buf.pa, chunk, false)?;
            let (cc, residual) = self.rt.wait_xfer(self.slot_id, self.ep_out_dci, 3000)?;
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
            let _ = self
                .rt
                .hc
                .submit_bulk(self.slot_id, self.ep_in_dci, self.rt.msc_buf.pa, chunk, true)?;
            let (cc, residual) = self.rt.wait_xfer(self.slot_id, self.ep_in_dci, 3000)?;
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(-EIO);
            }
            let got = chunk.saturating_sub(residual as usize);
            if got > 0 {
                // SAFETY: `self.rt.msc_buf.va` contains `got <= MAX_BLK_BYTES` DMA bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.rt.msc_buf.va as *const u8,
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
        let (dci, addr) = if is_in {
            (self.ep_in_dci, self.ep_in_addr)
        } else {
            (self.ep_out_dci, self.ep_out_addr)
        };
        let r_pa = self.rt.hc.submit_reset_endpoint(self.slot_id, dci);
        let _ = self.rt.wait_cmd(r_pa, 500);
        if let Ok(d_pa) = self.rt.hc.submit_set_tr_deq(self.slot_id, dci) {
            let _ = self.rt.wait_cmd(d_pa, 500);
        }
        let mut empty = [];
        let _ = self
            .rt
            .control_xfer(self.slot_id, UsbSetupPacket::clear_endpoint_halt(addr), &mut empty);
        Ok(())
    }
}

fn publish_proc_usb(payload: &[u8]) {
    let key = b"usb";
    let Ok((kcap, _)) = sys::frame_alloc(1) else {
        return;
    };
    let kva = heap::reserve_va_range(4096);
    if sys::vm_map(CAP_SELF_ASPACE, kcap, kva, VmPerms::READ | VmPerms::WRITE, 1).is_ok() {
        // SAFETY: `kva` maps 4 KiB RW exclusively in `xhcid` (`key.len() == 3`).
        unsafe {
            core::ptr::copy_nonoverlapping(key.as_ptr(), kva as *mut u8, key.len());
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, kva, 1);
    }

    let dlen = payload.len().min(65536);
    let dpages = dlen.div_ceil(4096).clamp(1, 16);
    let Ok((dcap, _)) = sys::frame_alloc(dpages) else {
        let _ = sys::cap_delete(kcap);
        return;
    };
    let dva = heap::reserve_va_range((dpages * 4096) as u64);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        dcap,
        dva,
        VmPerms::READ | VmPerms::WRITE,
        dpages as u64,
    )
    .is_ok()
    {
        if dlen > 0 {
            // SAFETY: `dva` maps `dpages * 4096 >= dlen` bytes RW exclusively in `xhcid`.
            unsafe {
                core::ptr::copy_nonoverlapping(payload.as_ptr(), dva as *mut u8, dlen);
            }
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, dva, dpages as u64);
    }

    let mut msg = IpcMsg {
        tag: PosixOp::ProcPublish as u64,
        ..IpcMsg::default()
    };
    msg.words[0] = key.len() as u64;
    msg.words[1] = dlen as u64;
    msg.caps[0] = kcap;
    msg.caps[1] = dcap;
    msg.cap_count = 2;
    let _ = sys::ipc_call(SLOT_VFS_EP, &msg);
    let _ = sys::cap_delete(kcap);
    let _ = sys::cap_delete(dcap);
}

fn bind_usb_msc(
    rt: &mut XhciRuntime,
    arena: &mut DmaArena,
    slot_id: u8,
    m: UsbMscMatch,
) -> Option<UsbMscRuntime> {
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
    let cfg_pa = rt.hc.submit_configure_endpoints(slot_id, &eps, arena).ok()?;
    let (_, cc) = rt.wait_cmd(cfg_pa, 1000).ok()?;
    if cc != CC_SUCCESS {
        return None;
    }

    let transport = XhciMscTransport {
        rt,
        slot_id,
        ep_in_addr: m.ep_in_addr,
        ep_out_addr: m.ep_out_addr,
        ep_in_dci: m.ep_in_dci,
        ep_out_dci: m.ep_out_dci,
    };
    let mut disk = UsbScsiDisk::new(transport);
    if disk.init().is_err() || disk.sector_count == 0 {
        return None;
    }
    uprintln!(
        "[xhcid] USB Mass Storage SCSI ready: slot={} '{}' '{}' ({} sectors x {} B = {} MiB)",
        slot_id,
        disk.vendor,
        disk.product,
        disk.sector_count,
        disk.sector_size,
        (disk.sector_count * disk.sector_size as u64) >> 20
    );
    Some(UsbMscRuntime {
        slot_id,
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

fn bind_usb_nic(
    rt: &mut XhciRuntime,
    arena: &mut DmaArena,
    slot_id: u8,
    port_id: u8,
    m: UsbNicMatch,
    nic_ring: NicShmRing,
) -> Option<()> {
    if m.data_alt != 0 {
        let mut empty = [];
        let _ = rt.control_xfer(
            slot_id,
            UsbSetupPacket::set_interface(m.data_iface, m.data_alt),
            &mut empty,
        );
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
    let cfg_pa = rt.hc.submit_configure_endpoints(slot_id, &eps, arena).ok()?;
    let (_, cc) = rt.wait_cmd(cfg_pa, 1000).ok()?;
    if cc != CC_SUCCESS {
        return None;
    }

    let mac = match m.kind {
        UsbNicKind::CdcEcm | UsbNicKind::CdcNcm => {
            let mut empty = [];
            let _ = rt.control_xfer(
                slot_id,
                UsbSetupPacket::cdc_set_packet_filter(m.ctrl_iface, CDC_ECM_FILTER_DEFAULT),
                &mut empty,
            );
            let mac_str = rt.read_usb_string(slot_id, m.mac_str_index);
            parse_mac_hex_string(&mac_str)
                .unwrap_or([0x02, 0xC0, 0x55, 0x00, slot_id, port_id])
        }
        UsbNicKind::Rtl8152 => {
            let mut mac_buf = [0u8; 6];
            if rt
                .control_xfer(
                    slot_id,
                    rtl8152_ocp_read_setup(RTL8152_MCU_TYPE_PLA, RTL8152_PLA_IDR, 6),
                    &mut mac_buf,
                )
                .is_ok()
                && mac_buf.iter().any(|&b| b != 0)
            {
                mac_buf
            } else {
                [0x02, 0xC0, 0x81, 0x52, slot_id, port_id]
            }
        }
    };

    let rx_pages = (NIC_RX_SLOTS * NIC_BUF_STRIDE).div_ceil(4096);
    let tx_pages = (NIC_TX_SLOTS * NIC_BUF_STRIDE).div_ceil(4096);
    let rx_dma = arena.alloc_pages(rx_pages)?;
    let tx_dma = arena.alloc_pages(tx_pages)?;

    let mut rx_trb_pa = [0u64; NIC_RX_SLOTS];
    for (slot, trb_slot) in rx_trb_pa.iter_mut().enumerate() {
        let pa = rx_dma.pa + (slot * NIC_BUF_STRIDE) as u64;
        *trb_slot = rt
            .hc
            .enqueue_bulk(slot_id, m.ep_in_dci, pa, NIC_BUF_STRIDE, true)
            .ok()?;
    }
    rt.hc.ring_doorbell(slot_id, m.ep_in_dci as u32);

    nic_ring.publish_mac(mac);
    nic_ring.set_link_up(true);
    let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);

    uprintln!(
        "[xhcid] USB NIC ({}) ready: slot={} MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m.kind.name(),
        slot_id,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    rt.nic = Some(UsbNicRuntime {
        slot_id,
        kind: m.kind,
        ep_in_dci: m.ep_in_dci,
        ep_out_dci: m.ep_out_dci,
        ring: nic_ring,
        rx_dma,
        tx_dma,
        rx_trb_pa,
        tx_trb_pa: [0; NIC_TX_SLOTS],
        tx_busy: [false; NIC_TX_SLOTS],
        ncm_seq: 0,
    });
    Some(())
}

fn enumerate_root_ports(
    rt: &mut XhciRuntime,
    arena: &mut DmaArena,
    nic_ring_opt: Option<NicShmRing>,
) -> (Option<UsbMscRuntime>, String) {
    let mut msc_dev: Option<UsbMscRuntime> = None;
    let mut proc_table = String::new();
    let max_ports = rt.hc.max_ports;

    for port in 1..=max_ports {
        let psc = rt.hc.read_portsc(port);
        if (psc & PORTSC_CCS) == 0 {
            continue;
        }
        if (psc & PORTSC_PED) == 0 {
            rt.hc.start_port_reset(port);
            let deadline = sys::clock_ns().saturating_add(150_000_000);
            while sys::clock_ns() < deadline {
                let cur = rt.hc.read_portsc(port);
                if (cur & PORTSC_PR) == 0 && (cur & PORTSC_PED) != 0 {
                    break;
                }
                let mut wi = [EventWaitItem {
                    cap: rt.irq_notif,
                    kind: 0,
                    user_data: 1,
                    triggered_badge: 0,
                }];
                let _ = sys::event_wait(&mut wi, 15_000_000);
                rt.drain_irq();
            }
        }
        rt.hc.clear_port_changes(port);
        let psc_after = rt.hc.read_portsc(port);
        if (psc_after & PORTSC_PED) == 0 {
            continue;
        }
        let speed = rt.hc.port_speed(port);

        let en_pa = rt.hc.submit_enable_slot();
        let Ok((slot_id, CC_SUCCESS)) = rt.wait_cmd(en_pa, 500) else {
            continue;
        };
        if slot_id == 0 {
            continue;
        }
        let Ok(addr_pa) = rt.hc.submit_address_device(slot_id, port, speed, arena) else {
            continue;
        };
        let Ok((_, CC_SUCCESS)) = rt.wait_cmd(addr_pa, 1000) else {
            continue;
        };

        // Read initial 8 bytes of Device Descriptor to verify EP0 MPS on Full-Speed devices.
        let mut dev_raw = [0u8; 18];
        if rt
            .control_xfer(slot_id, UsbSetupPacket::get_device_desc(8), &mut dev_raw[..8])
            .is_err()
        {
            continue;
        }
        if speed == 1 && dev_raw[7] > 8 {
            if let Ok(ev_pa) = rt.hc.submit_evaluate_ep0_mps(slot_id, dev_raw[7] as u16) {
                let _ = rt.wait_cmd(ev_pa, 500);
            }
        }
        if rt
            .control_xfer(slot_id, UsbSetupPacket::get_device_desc(18), &mut dev_raw)
            .is_err()
        {
            continue;
        }
        let Some(dev_desc) = UsbDeviceDescriptor::from_bytes(&dev_raw) else {
            continue;
        };

        // Inspect all device configurations (`0..b_num_configurations`) so multi-configuration
        // USB NICs (such as QEMU `0525:a4a2` RNDIS+CDC-ECM and RTL8153 Vendor+CDC-ECM) select
        // a supported Mass Storage or CDC-ECM/NCM/RTL8152 configuration.
        let num_cfgs = dev_desc.b_num_configurations.clamp(1, 4);
        let mut all_cfgs: alloc::vec::Vec<ParsedConfig> = alloc::vec::Vec::new();
        for cfg_idx in 0..num_cfgs {
            let mut cfg_hdr = [0u8; 9];
            if rt
                .control_xfer(
                    slot_id,
                    UsbSetupPacket::get_config_desc(cfg_idx, 9),
                    &mut cfg_hdr,
                )
                .is_ok()
            {
                let total_len = u16::from_le_bytes([cfg_hdr[2], cfg_hdr[3]]).clamp(9, 1024);
                let mut cfg_full = vec![0u8; total_len as usize];
                if rt
                    .control_xfer(
                        slot_id,
                        UsbSetupPacket::get_config_desc(cfg_idx, total_len),
                        &mut cfg_full,
                    )
                    .is_ok()
                {
                    if let Some(parsed) = parse_config_descriptor(&cfg_full) {
                        all_cfgs.push(parsed);
                    }
                }
            }
        }
        let parsed_cfg: Option<ParsedConfig> = all_cfgs
            .iter()
            .find(|c| classify_usb_msc(c).is_some() || classify_usb_nic(&dev_desc, c).is_some())
            .cloned()
            .or_else(|| all_cfgs.into_iter().next());

        let vendor_str = rt.read_usb_string(slot_id, dev_desc.i_manufacturer);
        let prod_str = rt.read_usb_string(slot_id, dev_desc.i_product);
        let (cls, sub, proto) = if let Some(ref c) = parsed_cfg {
            c.interfaces
                .first()
                .map_or((dev_desc.b_device_class, dev_desc.b_device_sub_class, dev_desc.b_device_protocol), |i| {
                    (i.class, i.subclass, i.protocol)
                })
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
        proc_table.push_str(&format!(
            "1 {} {:04x}:{:04x} {} {} {}\n",
            slot_id,
            vid,
            pid,
            usb_speed_name(speed),
            usb_class_name(cls, sub, proto),
            label
        ));
        uprintln!(
            "[xhcid] Port {} slot {}: ID {:04x}:{:04x} [{}] {} ({})",
            port,
            slot_id,
            vid,
            pid,
            usb_speed_name(speed),
            label,
            usb_class_name(cls, sub, proto)
        );

        if let Some(cfg) = parsed_cfg {
            let mut empty = [];
            let _ = rt.control_xfer(
                slot_id,
                UsbSetupPacket::set_configuration(cfg.config_value),
                &mut empty,
            );
            if msc_dev.is_none() {
                if let Some(msc_match) = classify_usb_msc(&cfg) {
                    msc_dev = bind_usb_msc(rt, arena, slot_id, msc_match);
                }
            }
            if rt.nic.is_none() {
                if let Some(ring) = nic_ring_opt {
                    if let Some(nic_match) = classify_usb_nic(&dev_desc, &cfg) {
                        let _ = bind_usb_nic(rt, arena, slot_id, port, nic_match, ring);
                    }
                }
            }
        }
    }

    (msc_dev, proc_table)
}

fn handle_blk_ipc(
    msg: IpcMsg,
    rt: &mut XhciRuntime,
    msc: &mut Option<UsbMscRuntime>,
    scratch_va: u64,
) -> IpcMsg {
    let mut reply = IpcMsg::default();
    let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
    let res: Result<(), i32> = (|| {
        match msg.tag {
            x if x == PosixOp::BlkInfo as u64 => {
                if let Some(m) = msc.as_ref() {
                    reply.words[0] = m.sector_count;
                    reply.words[1] = (m.sector_size as u64) | (3u64 << 32); // backend=3: usb-scsi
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
                let Some(m) = msc.as_mut() else {
                    return Err(-ENODEV);
                };
                let is_write = x == PosixOp::BlkWrite as u64;
                let sector = msg.words[0];
                let count = (msg.words[1] as usize)
                    .clamp(1, MAX_BLK_BYTES / (m.sector_size as usize).max(512));
                let bytes = count * (m.sector_size as usize);
                if bytes > MAX_BLK_BYTES || shm_cap == 0 {
                    return Err(-EINVAL);
                }
                let pages = bytes.div_ceil(4096).clamp(1, MAX_BLK_PAGES) as u64;
                let perms = if is_write {
                    VmPerms::READ
                } else {
                    VmPerms::READ | VmPerms::WRITE
                };
                sys::vm_map(CAP_SELF_ASPACE, shm_cap, scratch_va, perms, pages).map_err(|_| -EIO)?;

                let (slot_id, ep_in_addr, ep_out_addr, ep_in_dci, ep_out_dci, sec_cnt, sec_sz) = (
                    m.slot_id,
                    m.ep_in_addr,
                    m.ep_out_addr,
                    m.ep_in_dci,
                    m.ep_out_dci,
                    m.sector_count,
                    m.sector_size,
                );
                let mut disk = UsbScsiDisk::new(XhciMscTransport {
                    rt,
                    slot_id,
                    ep_in_addr,
                    ep_out_addr,
                    ep_in_dci,
                    ep_out_dci,
                });
                disk.sector_count = sec_cnt;
                disk.sector_size = sec_sz;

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
            _ => Err(-ENOSYS),
        }
    })();

    if shm_cap != 0 {
        let _ = sys::cap_delete(shm_cap);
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

    if cfg.hw_present == 0 || cfg.bar_phys == 0 {
        signal_daemon_ready();
        loop {
            let mut wi = [EventWaitItem {
                cap: SLOT_SVC_EP,
                kind: 1,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut wi, 0);
            if let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) {
                if msg.cap_count > 0 {
                    let _ = sys::cap_delete(msg.caps[0]);
                }
                let mut rep = IpcMsg::default();
                rep.words[0] = if msg.tag == PosixOp::BlkInfo as u64 {
                    0
                } else {
                    (-ENODEV as i64) as u64
                };
                let _ = sys::ipc_reply(reply_cap, &rep);
            }
        }
    }

    let bar_size = cfg.bar_size.max(65536) as usize;
    let bar_pages = bar_size.div_ceil(4096) as u64;
    let bar_va = heap::reserve_va_range(bar_pages * 4096);
    sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar_va, bar_pages)
        .expect("xhcid: map xHCI BAR0");

    let (dma_cap, dma_pa) = sys::dma_alloc(DMA_ARENA_PAGES).expect("xhcid: dma_alloc");
    let dma_va = heap::reserve_va_range((DMA_ARENA_PAGES * 4096) as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        dma_cap,
        dma_va,
        VmPerms::READ | VmPerms::WRITE,
        DMA_ARENA_PAGES as u64,
    )
    .expect("xhcid: map DMA arena");
    // SAFETY: `dma_va` maps `DMA_ARENA_PAGES` contiguous DMA pages backed by `dma_pa`.
    let mut arena = unsafe { DmaArena::new(dma_va as usize, dma_pa, DMA_ARENA_PAGES * 4096) };
    // SAFETY: `bar_va..bar_va + bar_size` was just mapped as Device MMIO from `SLOT_HW_REG`.
    let mmio = unsafe { RawMmio::new(bar_va as usize, bar_size) };

    let hc = match XhciController::init(mmio, &mut arena, |ms| {
        sys::thread_sleep_ns((ms as u64) * 1_000_000);
    }) {
        Ok(c) => c,
        Err(e) => {
            uprintln!("[xhcid] xHCI init failed (err={e})");
            signal_daemon_ready();
            loop {
                sys::thread_sleep_ns(1_000_000_000);
            }
        }
    };

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("xhcid irq notif");
    sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("xhcid irq_bind");

    let ctrl_buf = arena.alloc_pages(1).expect("xhcid ctrl buf");
    let msc_buf = arena.alloc_pages(MAX_BLK_PAGES).expect("xhcid msc buf");

    let nic_ring_opt = if (cfg.hw_present & 2) != 0 {
        let va = heap::reserve_va_range((NIC_RING_PAGES * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            SLOT_NIC0_SHM,
            va,
            VmPerms::READ | VmPerms::WRITE,
            NIC_RING_PAGES as u64,
        )
        .is_ok()
        {
            // SAFETY: `va` maps `NIC_RING_PAGES` RW shared pages initialized by `init`.
            Some(unsafe { NicShmRing::from_mapped(va) })
        } else {
            None
        }
    } else {
        None
    };

    uprintln!(
        "[xhcid] Event-driven xHCI 1.2 online on CPU {} (irq={}, ports={}, slots={}, ctx={}B)",
        cfg.target_cpu,
        cfg.irq_num,
        hc.max_ports,
        hc.max_slots,
        hc.ctx_stride
    );

    let mut rt = XhciRuntime {
        hc,
        irq_notif,
        ctrl_buf,
        msc_buf,
        pending: VecDeque::new(),
        nic: None,
    };

    // Quick No-Op command check to verify interrupt delivery before port enumeration.
    let noop_pa = rt.hc.submit_noop_cmd();
    if let Err(e) = rt.wait_cmd(noop_pa, 500) {
        uprintln!("[xhcid] Warning: No-Op command IRQ check failed (err={e})");
    }

    let (mut msc_dev, proc_table) = enumerate_root_ports(&mut rt, &mut arena, nic_ring_opt);

    let scratch_va = heap::reserve_va_range(MAX_BLK_BYTES as u64);

    let mut wait_items = [EventWaitItem::default(); 3];
    let mut wait_count = 2usize;
    wait_items[0] = EventWaitItem {
        cap: irq_notif,
        kind: 0,
        user_data: 1,
        triggered_badge: 0,
    };
    wait_items[1] = EventWaitItem {
        cap: SLOT_SVC_EP,
        kind: 1,
        user_data: 2,
        triggered_badge: 0,
    };
    if rt.nic.is_some() {
        wait_items[2] = EventWaitItem {
            cap: SLOT_NIC0_TX_NOTIF,
            kind: 0,
            user_data: 3,
            triggered_badge: 0,
        };
        wait_count = 3;
    }

    // Publish `/proc/usb` once `xhcid` is already serving `SLOT_SVC_EP` and becomes briefly idle,
    // avoiding any circular IPC wait when `vfsd` mounts a USB flash root filesystem from `xhcid`.
    let mut usb_published = false;
    signal_daemon_ready();

    loop {
        for wi in wait_items.iter_mut().take(wait_count) {
            wi.triggered_badge = 0;
        }
        let timeout_ns = if usb_published { 0 } else { 150_000_000 };
        let wait_res = sys::event_wait(&mut wait_items[..wait_count], timeout_ns);
        if wait_res.is_err() {
            if !usb_published {
                publish_proc_usb(proc_table.as_bytes());
                usb_published = true;
            }
            continue;
        }
        if wait_items[0].triggered_badge != 0 {
            rt.drain_irq();
            rt.service_nic_events();
        }
        if wait_count > 2 && wait_items[2].triggered_badge != 0 {
            rt.flush_nic_tx();
        }
        if wait_items[1].triggered_badge != 0 {
            let batch = (wait_items[1].triggered_badge as usize).clamp(1, 8);
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                let reply = handle_blk_ipc(msg, &mut rt, &mut msc_dev, scratch_va);
                let _ = sys::ipc_reply(reply_cap, &reply);
            }
        }
    }
}
