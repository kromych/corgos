//! One explicitly leased USB Bluetooth controller. xhcid retains all
//! transfer rings and a private page with disjoint buffers for the four pipes.

use super::{
    bt_io::{Output, Pipes},
    events, sys, XhciHost,
};
use core::ptr::{copy_nonoverlapping, write_bytes};
use corgos_abi::{
    bt_usb::{self as wire, ATTACH, DETACH, MAX_ACL, MAX_COMMAND, MAX_FRAGMENT, RECV},
    cap::CAP_SELF_ASPACE,
    ipc::IpcMsg,
    posix::{EBUSY, EIO, ENODEV, ENOMEM},
    vm::VmPerms,
};
use corgos_usb::{
    bt_hci::Ports,
    xhci_hcd::{DmaSlice, XhciEvent, DMA_PAGE_SIZE},
};

const ACL_TX: usize = 2 * MAX_FRAGMENT;
const CMD_TX: usize = ACL_TX + MAX_ACL;
const _: () = assert!(CMD_TX + MAX_COMMAND <= DMA_PAGE_SIZE);

pub(super) struct Link {
    pipes: Pipes,
    dma: DmaSlice,
}

impl Link {
    pub fn owns_ep0(&self, slot: u8) -> bool {
        self.pipes.slot == slot && self.pipes.commanding()
    }

    fn release(self, host: &mut XhciHost) {
        // SAFETY: The controller has acknowledged Drop Endpoint or Disable Slot.
        // No EP0 transfer remains on this page. The page is still mapped RW.
        unsafe { write_bytes(self.dma.va as *mut u8, 0, DMA_PAGE_SIZE) };
        core::hint::black_box(self.dma.va);
        host.arena.free_pages(self.dma);
    }
}

// Unplug invalidates the lease before issuing Disable Slot. Even if the slot
// cannot be disabled, its outstanding DMA must remain allocated.
pub(super) fn retire(host: &mut XhciHost, slot: u8) {
    if let Some(link) = host.bluetooth.as_mut().filter(|l| l.pipes.slot == slot) {
        link.pipes.retire();
    }
}

pub(super) fn disabled(host: &mut XhciHost, slot: u8) {
    if host
        .bluetooth
        .as_ref()
        .is_some_and(|l| l.pipes.slot == slot)
    {
        if let Some(link) = host.bluetooth.take() {
            link.release(host);
        }
    }
}

fn free_rings(host: &mut XhciHost, slot: u8, ports: Ports) {
    let state = &mut host.hc.slots[slot as usize];
    for ep in ports.endpoints() {
        let idx = ep.dci as usize;
        if let Some(ring) = state.rings[idx].take() {
            host.arena.free_pages(DmaSlice {
                va: ring.va,
                pa: ring.pa,
                len: DMA_PAGE_SIZE,
            });
        }
        state.ep_mps[idx] = 0;
    }
}

fn detach(host: &mut XhciHost) -> Result<(), i32> {
    let link = host.bluetooth.as_mut().ok_or(-ENODEV)?;
    let slot = link.pipes.slot;
    let ports = link.pipes.ports;
    link.pipes.retire();
    // A failed or outstanding control command owns the same page as the
    // data pipes. Retain everything until unplug if ownership is uncertain.
    if link.pipes.commanding() {
        return Err(-EBUSY);
    }
    let mask = ports.mask();
    let cmd = host.hc.submit_drop_endpoints(slot, mask)?;
    host.hotplug_follow_up = true;
    if !events::completed(slot, host.wait_cmd(cmd, 100)) {
        return Err(-EIO);
    }
    host.pending.retain(|ev| {
        !matches!(*ev, XhciEvent::Transfer {slot_id, dci, ..}
        if slot_id == slot && dci < 32 && mask & (1 << dci) != 0)
    });
    free_rings(host, slot, ports);
    disabled(host, slot);
    Ok(())
}

fn arm(host: &mut XhciHost) -> Result<(), i32> {
    let link = host.bluetooth.as_mut().ok_or(-ENODEV)?;
    let slot = link.pipes.slot;
    let dma = link.dma;
    link.pipes.arm(|index, ep| {
        let off = index * MAX_FRAGMENT;
        let len = usize::from(ep.max_packet_size);
        // SAFETY: A validated IN endpoint owns an idle MAX_FRAGMENT region
        // (index 0 or 1). It is cleared before, and never during, DMA.
        unsafe {
            write_bytes((dma.va + off) as *mut u8, 0, len);
        }
        host.hc
            .submit_bulk(slot, ep.dci, dma.pa + off as u64, len, true)
    })
}

fn configure(host: &mut XhciHost, slot: u8, ports: Ports, generation: u64) -> Result<(), i32> {
    host.check_slot_port(slot)?;
    // Never replace a ring or revive an endpoint quarantined during enumeration.
    host.control_pages.get(slot, &mut host.arena)?;
    let eps = ports.endpoints();
    if eps
        .iter()
        .any(|ep| host.hc.slots[slot as usize].rings[ep.dci as usize].is_some())
    {
        return Err(-EBUSY);
    }
    let page = host.arena.alloc_pages(1).ok_or(-ENOMEM)?;
    let cmd = match host
        .hc
        .submit_configure_endpoints(slot, &eps, &mut host.arena)
    {
        Ok(cmd) => cmd,
        Err(err) => {
            // No command reached the controller on this path.
            free_rings(host, slot, ports);
            host.arena.free_pages(page);
            return Err(err);
        }
    };
    host.bluetooth = Some(Link {
        pipes: Pipes::new(slot, ports, generation, sys::clock_ns()),
        dma: page,
    });
    if !events::completed(slot, host.wait_cmd(cmd, 100)) || host.check_slot_port(slot).is_err() {
        retire(host, slot);
        return Err(-EIO);
    }
    if let Err(err) = arm(host) {
        let _ = detach(host);
        return Err(err);
    }
    Ok(())
}

fn attach(hosts: &mut [XhciHost], vid: u16, pid: u16, serial: &mut u64) -> Result<IpcMsg, i32> {
    let mut device = None;
    for (index, h) in hosts.iter().enumerate().filter(|(_, h)| h.online) {
        if h.bluetooth.is_some() {
            return Err(-EBUSY);
        }
        for d in h.devices.iter().filter(|d| d.vid == vid && d.pid == pid) {
            if device.replace((index, d.slot_id, d.bt_ports)).is_some() {
                return Err(-EBUSY);
            }
        }
    }
    let (index, slot, Some(ports)) = device.ok_or(-ENODEV)? else {
        return Err(-ENODEV);
    };
    let host = &mut hosts[index];
    *serial = serial.checked_add(1).ok_or(-EIO)?.max(sys::clock_ns());
    configure(host, slot, ports, *serial)?;
    Ok(IpcMsg {
        words: [
            0,
            *serial,
            vid.into(),
            pid.into(),
            host.bus_num.into(),
            slot.into(),
        ],
        ..IpcMsg::default()
    })
}

fn exchange(host: &mut XhciHost, msg: &IpcMsg, va: u64, reply: &mut IpcMsg) -> Result<(), i32> {
    let link = host.bluetooth.as_mut().ok_or(-ENODEV)?;
    if msg.tag == RECV {
        let (kind, index, len) = link.pipes.recv()?;
        let src = link.dma.va + index * MAX_FRAGMENT;
        // SAFETY: recv returns a completed IN of len <= MAX_FRAGMENT at
        // index 0 or 1. The destination is mapped RW for a whole page.
        unsafe { copy_nonoverlapping(src as *const u8, va as *mut u8, len) };
        reply.words[2] = kind;
        reply.words[3] = len as u64;
        return arm(host);
    }
    let len = msg.words[1] as usize;
    let mut local = [0u8; MAX_ACL];
    // SAFETY: validate checked len <= MAX_ACL and the source mapping is
    // readable for one page. Inspect and send the same immutable snapshot.
    unsafe { copy_nonoverlapping(va as *const u8, local.as_mut_ptr(), len) };
    let slot = link.pipes.slot;
    let dma = link.dma;
    link.pipes
        .send(msg.tag, &local[..len], sys::clock_ns(), |out| {
            let off = match out {
                Output::Command(_) => CMD_TX,
                Output::Acl(_) => ACL_TX,
            };
            // SAFETY: send matched the packet's own declared length and checked
            // that this output pipe is idle. Both regions fit in the page.
            unsafe { copy_nonoverlapping(local.as_ptr(), (dma.va + off) as *mut u8, len) };
            let pa = dma.pa + off as u64;
            match out {
                Output::Command(setup) => host.hc.submit_control(slot, setup, pa),
                Output::Acl(dci) => host.hc.submit_bulk(slot, dci, pa, len, false),
            }
        })
}

fn request(hosts: &mut [XhciHost], msg: &IpcMsg, va: u64, serial: &mut u64) -> Result<IpcMsg, i32> {
    wire::validate(msg)?;
    if msg.tag == ATTACH {
        return attach(hosts, msg.words[1] as u16, msg.words[2] as u16, serial);
    }
    let host = hosts
        .iter_mut()
        .find(|h| h.online && h.bluetooth.as_ref().is_some_and(|l| l.pipes.active()))
        .ok_or(-ENODEV)?;
    let generation = msg.words[0];
    let link = host.bluetooth.as_mut().ok_or(-ENODEV)?;
    link.pipes.claim(generation, sys::clock_ns())?;
    let slot = link.pipes.slot;
    host.check_slot_port(slot)?;
    let mut reply = IpcMsg::default();
    reply.words[1] = generation;
    if msg.tag == DETACH {
        // A normal close may race the USB Status Stage. Let the caller
        // retry without retiring a still-healthy lease.
        if host
            .bluetooth
            .as_ref()
            .is_some_and(|link| link.owns_ep0(slot))
        {
            return Err(-EBUSY);
        }
        detach(host)?;
    } else {
        let mut perms = VmPerms::READ;
        if msg.tag == RECV {
            perms |= VmPerms::WRITE;
        }
        sys::vm_map(CAP_SELF_ASPACE, msg.caps[0], va, perms, 1).map_err(|_| -EIO)?;
        let result = exchange(host, msg, va, &mut reply);
        sys::vm_unmap(CAP_SELF_ASPACE, va, 1).map_err(|_| -EIO)?;
        result?;
    }
    Ok(reply)
}

pub(super) fn dispatch(hosts: &mut [XhciHost], va: u64, serial: &mut u64) {
    let Ok((msg, cap)) = sys::ipc_try_recv(wire::SLOT) else {
        return;
    };
    let reply = request(hosts, &msg, va, serial).unwrap_or_else(|e| {
        let mut r = IpcMsg::default();
        r.words[0] = e as i64 as u64;
        r
    });
    for &c in msg.caps.iter().take(msg.cap_count as usize) {
        let _ = sys::cap_delete(c);
    }
    let _ = sys::ipc_reply(cap, &reply);
}

/// Nonblocking in steady state. xhcid sleeps on the shared IRQ/IPC set
/// until a transfer completes or the nearest lease/write deadline expires.
pub(super) fn advance(hosts: &mut [XhciHost]) -> Option<u64> {
    for host in hosts.iter_mut().filter(|h| h.online) {
        let Some(link) = host.bluetooth.as_mut().filter(|l| l.pipes.active()) else {
            continue;
        };
        let now = sys::clock_ns();
        let expired = link.pipes.deadline() <= now;
        let ok = link.pipes.collect(&mut host.pending).is_ok();
        let left = link.pipes.deadline().saturating_sub(now);
        if ok && !expired && arm(host).is_ok() {
            return Some(left);
        }
        let _ = detach(host);
    }
    None
}
