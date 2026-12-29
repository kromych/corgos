//! Each explicitly leased USB Bluetooth controller owns three transfer
//! rings and a private DMA page with disjoint buffers for its four pipes.

use super::{
    bt_boot::Boot,
    bt_io::{self, Output, Pipes, STOPPED},
    events, sys, XhciHost,
};
use alloc::boxed::Box;
use core::ptr::{copy_nonoverlapping, write_bytes};
use corgos_abi::{
    bt_usb::{self as wire, ATTACH, DETACH, MAX_ACL, MAX_COMMAND, MAX_FRAGMENT, RECV},
    cap::CAP_SELF_ASPACE,
    ipc::IpcMsg,
    posix::{EBUSY, EEXIST, EIO, ENODEV, ENOMEM},
    vm::VmPerms,
};
use corgos_usb::{
    bt_hci::Ports,
    descriptors::UsbSetupPacket,
    xhci_hcd::{DmaSlice, XhciEvent, DMA_PAGE_SIZE},
};

// Per xHCI host, including quarantined slots. Keep only the Vec on the
// stack and allocate all link metadata before submitting any command.
const MAX_LEASES: usize = 3;
const ACL_TX: usize = 2 * MAX_FRAGMENT;
pub(super) const CMD_TX: usize = ACL_TX + MAX_ACL;
const _: () = assert!(CMD_TX + MAX_COMMAND <= DMA_PAGE_SIZE);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Reattach {
    Fresh,
    ClearToggles,
    Parked,
}

pub(super) struct Link {
    pipes: Pipes,
    dma: DmaSlice,
    boot: Option<Box<Boot>>,
    // Next HCI endpoint to synchronize, until the final USB Status Stage.
    clear_next: Option<usize>,
}

impl Link {
    pub fn owns_ep0(&self, slot: u8) -> bool {
        self.pipes.slot == slot && self.pipes.commanding()
    }

    fn release(self, host: &mut XhciHost) {
        // SAFETY: The controller has acknowledged Drop, Disable Slot or
        // Stop + Set TR Dequeue past all TDs. EP0 no longer owns the page.
        unsafe { write_bytes(self.dma.va as *mut u8, 0, DMA_PAGE_SIZE) };
        core::hint::black_box(self.dma.va);
        host.arena.free_pages(self.dma);
    }
}

// Unplug invalidates the lease before issuing Disable Slot. Even if the slot
// cannot be disabled, its outstanding DMA must remain allocated.
pub(super) fn retire(host: &mut XhciHost, slot: u8) {
    for d in host.devices.iter_mut().filter(|d| d.slot_id == slot) {
        d.bt_ports = None;
        d.bt_id = 0;
    }
    if let Some(link) = host.bluetooth.iter_mut().find(|l| l.pipes.slot == slot) {
        link.pipes.retire();
    }
}

pub(super) fn disabled(host: &mut XhciHost, slot: u8) {
    if let Some(i) = host.bluetooth.iter().position(|l| l.pipes.slot == slot) {
        host.bluetooth.swap_remove(i).release(host);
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

fn stopped_ring(host: &XhciHost, slot: u8, dci: u8, empty: bool) -> bool {
    bt_io::stopped_ring(
        host.hc.slots[slot as usize].rings[dci as usize],
        host.hc.endpoint_ctx_dwords(slot, dci),
        empty,
    )
}

// xHCI 1.2 §4.6.6 requires each dropped endpoint to be Stopped or idle.
// An IN transfer waiting for data is still active. Stop even empty Running
// rings (§4.6.9) and share the old Drop timeout across the entire teardown.
fn stop(host: &mut XhciHost, slot: u8, ports: Ports, mut park: bool) -> Result<Reattach, i32> {
    const RUNNING: u8 = 1;
    const HALTED: u8 = 2;
    const CC_CONTEXT_STATE_ERROR: u8 = 19;
    let deadline = sys::clock_ns().saturating_add(100_000_000);
    let remaining = || {
        let ns = deadline.saturating_sub(sys::clock_ns());
        (ns != 0).then_some(ns.div_ceil(1_000_000)).ok_or(-EIO)
    };
    for ep in ports.endpoints() {
        let dci = ep.dci;
        let mut state = host.hc.endpoint_state(slot, dci);
        if state == RUNNING {
            let ms = remaining()?;
            let cmd = host.hc.submit_stop_endpoint(slot, dci);
            let result = host.wait_cmd(cmd, ms);
            state = host.hc.endpoint_state(slot, dci);
            // The device can stall between sampling Running and Stop.
            let raced = result == Ok((slot, CC_CONTEXT_STATE_ERROR)) && state == HALTED;
            if !raced && (!events::completed(slot, result) || state != STOPPED) {
                return Err(-EIO);
            }
        }
        if state == HALTED {
            park = false;
            // Reset Endpoint transitions Halted to Stopped. Reattach clears
            // the device halt and toggle before it can post any HCI traffic.
            let ms = remaining()?;
            let cmd = host.hc.submit_reset_endpoint(slot, dci);
            if !events::completed(slot, host.wait_cmd(cmd, ms)) {
                return Err(-EIO);
            }
        }
        if !stopped_ring(host, slot, dci, false) {
            return Err(-EIO);
        }
    }
    if park {
        // xHCI §4.6.10 discards cached transfer state while preserving
        // the USB toggle. Retain just the three rings until Disable Slot.
        for ep in ports.endpoints() {
            let ms = remaining()?;
            let cmd = host.hc.submit_set_tr_deq(slot, ep.dci)?;
            if !events::completed(slot, host.wait_cmd(cmd, ms))
                || !stopped_ring(host, slot, ep.dci, true)
            {
                return Err(-EIO);
            }
        }
        return Ok(Reattach::Parked);
    }
    let ms = remaining()?;
    let cmd = host.hc.submit_drop_endpoints(slot, ports.mask())?;
    if !events::completed(slot, host.wait_cmd(cmd, ms))
        || ports
            .endpoints()
            .iter()
            .any(|ep| host.hc.endpoint_state(slot, ep.dci) != 0)
    {
        return Err(-EIO);
    }
    Ok(Reattach::ClearToggles)
}

fn purge_transfers(host: &mut XhciHost, slot: u8, mask: u32) {
    // Include forced Stopped events queued by wait_cmd, even on idle rings.
    host.pending.retain(|ev| {
        !matches!(*ev, XhciEvent::Transfer {slot_id, dci, ..}
        if slot_id == slot && dci < 32 && mask & (1 << dci) != 0)
    });
}

fn detach(host: &mut XhciHost, index: usize, normal_close: bool) -> Result<(), i32> {
    let link = &mut host.bluetooth[index];
    let slot = link.pipes.slot;
    let ports = link.pipes.ports;
    link.pipes.retire();
    // A failed or outstanding control command owns the same page as the
    // data pipes. Retain everything until unplug if ownership is uncertain.
    if link.pipes.commanding() {
        return Err(-EBUSY);
    }
    // The dedicated Barrot loses every other probe after CLEAR_FEATURE.
    // Keep its synchronized toggles only across healthy, explicit closes.
    let park = normal_close
        && ports.whole_device()
        && !link.pipes.transmitting()
        && link.boot.as_ref().is_none_or(|b| b.succeeded())
        && host
            .devices
            .iter()
            .any(|d| d.slot_id == slot && (d.vid, d.pid) == (0x33fa, 0x0010));
    host.hotplug_follow_up = true;
    let mode = stop(host, slot, ports, park)?;
    purge_transfers(host, slot, ports.mask());
    if mode != Reattach::Parked {
        free_rings(host, slot, ports);
    }
    host.bluetooth.swap_remove(index).release(host);
    if let Some(device) = host.devices.iter_mut().find(|d| d.slot_id == slot) {
        device.bt_reattach = mode;
    }
    Ok(())
}

fn arm(host: &mut XhciHost, index: usize) -> Result<(), i32> {
    let link = &mut host.bluetooth[index];
    let slot = link.pipes.slot;
    if link.boot.as_ref().is_some_and(|boot| !boot.needs_input()) {
        return Ok(());
    }
    // Drop + Configure starts fresh host contexts at DATA0. The device is
    // still configured and remembers its old toggles. USB 2.0 §9.4.5 resets
    // each toggle with ClearFeature(ENDPOINT_HALT), even without a stall.
    // Serialize these no-data requests on EP0 before posting any HCI TDs.
    if let Some(next) = link.clear_next {
        if link.pipes.commanding() {
            return Ok(());
        }
        if let Some(ep) = link.pipes.ports.endpoints().get(next) {
            let addr = (ep.dci >> 1) | ((ep.dci & 1) << 7);
            let setup = UsbSetupPacket::clear_endpoint_halt(addr);
            link.pipes
                .submit(Output::Command(setup), sys::clock_ns(), |_| {
                    host.hc.submit_control(slot, setup, 0)
                })?;
            link.clear_next = Some(next + 1);
            return Ok(());
        }
        link.clear_next = None;
    }
    let dma = link.dma;
    link.pipes.arm(|index, ep, len| {
        if len == 0 || len > MAX_FRAGMENT {
            return Err(-EIO);
        }
        let off = index * MAX_FRAGMENT;
        // SAFETY: A validated IN endpoint owns an idle MAX_FRAGMENT region
        // (index 0 or 1). It is cleared before, and never during, DMA.
        unsafe {
            write_bytes((dma.va + off) as *mut u8, 0, len);
        }
        host.hc
            .submit_bulk(slot, ep.dci, dma.pa + off as u64, len, true)
    })
}

fn configure(
    host: &mut XhciHost,
    slot: u8,
    ports: Ports,
    generation: u64,
    boot: Option<Box<Boot>>,
) -> Result<(), i32> {
    host.check_slot_port(slot)?;
    let index = host.bluetooth.len();
    if index >= MAX_LEASES || host.bluetooth.iter().any(|l| l.pipes.slot == slot) {
        return Err(-EBUSY);
    }
    host.bluetooth.try_reserve_exact(1).map_err(|_| -ENOMEM)?;
    // Never replace a ring or revive an endpoint quarantined during enumeration.
    host.control_pages.get(slot, &mut host.arena)?;
    let eps = ports.endpoints();
    let mode = host
        .devices
        .iter()
        .find(|d| d.slot_id == slot)
        .ok_or(-ENODEV)?
        .bt_reattach;
    if mode == Reattach::Parked {
        if !eps.iter().all(|ep| stopped_ring(host, slot, ep.dci, true)) {
            retire(host, slot);
            return Err(-EIO);
        }
        purge_transfers(host, slot, ports.mask());
    } else if eps
        .iter()
        .any(|ep| host.hc.slots[slot as usize].rings[ep.dci as usize].is_some())
    {
        return Err(-EBUSY);
    }
    let page = host.arena.alloc_pages(1).ok_or(-ENOMEM)?;
    let configured = if mode == Reattach::Parked {
        true
    } else {
        match host
            .hc
            .submit_configure_endpoints(slot, &eps, &mut host.arena)
        {
            Ok(cmd) => events::completed(slot, host.wait_cmd(cmd, 100)),
            Err(err) => {
                // No command reached the controller on this path.
                free_rings(host, slot, ports);
                host.arena.free_pages(page);
                return Err(err);
            }
        }
    };
    host.bluetooth.push(Link {
        pipes: Pipes::new(slot, ports, generation, sys::clock_ns()),
        dma: page,
        boot,
        // The initial SET_CONFIGURATION already established DATA0.
        clear_next: (mode == Reattach::ClearToggles).then_some(0),
    });
    if host.check_slot_port(slot).is_err() {
        retire(host, slot);
        return Err(-ENODEV);
    }
    if !configured {
        host.bluetooth[index].pipes.retire();
        return Err(-EIO);
    }
    if let Err(err) = arm(host, index) {
        let _ = detach(host, index, false);
        return Err(err);
    }
    Ok(())
}

fn next_id(serial: &mut u64) -> Result<u64, i32> {
    *serial = serial.checked_add(1).ok_or(-EIO)?.max(sys::clock_ns());
    Ok(*serial)
}

// Only a successful SET_CONFIGURATION and classification populates bt_ports.
// Listing and selection must use the same inventory, regardless of VID/PID.
// A fresh record starts with ID zero even when a replacement reuses the slot.
fn visit(
    hosts: &mut [XhciHost],
    serial: &mut u64,
    mut found: impl FnMut(usize, wire::Controller, Ports, u64) -> Result<(), i32>,
) -> Result<(), i32> {
    for (index, host) in hosts.iter_mut().enumerate().filter(|(_, h)| h.online) {
        for i in 0..host.devices.len() {
            let d = &host.devices[i];
            let Some(ports) = d.bt_ports else { continue };
            if d.vid == 0 || d.pid == 0 || host.check_slot_port(d.slot_id).is_err() {
                continue;
            }
            let d = &mut host.devices[i];
            if d.bt_id == 0 {
                if wire::needs_static(d.vid, d.pid) {
                    // Keep the same LE identity across probes, lease changes
                    // and daemon restarts for this physical enumeration.
                    let mut bytes = [0; 8];
                    sys::random_bytes(&mut bytes[..6]);
                    bytes[5] |= 0xc0;
                    let addr = u64::from_le_bytes(bytes);
                    if !wire::valid_static(addr) {
                        return Err(-EIO);
                    }
                    d.bt_static = addr;
                }
                d.bt_id = next_id(serial)?;
            }
            let topo = host.hc.slots[d.slot_id as usize].topo;
            let row = wire::Controller {
                id: d.bt_id,
                vid: d.vid,
                pid: d.pid,
                bus: host.bus_num,
                slot: d.slot_id,
                port: topo.root_port,
                route: topo.route_string,
            };
            found(index, row, ports, d.bt_static)?;
        }
    }
    Ok(())
}

fn inventory(
    hosts: &mut [XhciHost],
    msg: &IpcMsg,
    va: u64,
    serial: &mut u64,
) -> Result<IpcMsg, i32> {
    let mut rows = [0; wire::RECORD_BYTES * wire::MAX_CONTROLLERS];
    let mut count = 0;
    let mut truncated = false;
    visit(hosts, serial, |_, row, _, _| {
        if count == wire::MAX_CONTROLLERS {
            truncated = true;
        } else {
            let start = count * wire::RECORD_BYTES;
            rows[start..start + wire::RECORD_BYTES].copy_from_slice(&row.encode());
            count += 1;
        }
        Ok(())
    })?;
    if count != 0 {
        sys::vm_map(
            CAP_SELF_ASPACE,
            msg.caps[0],
            va,
            VmPerms::READ | VmPerms::WRITE,
            1,
        )
        .map_err(|_| -EIO)?;
        // SAFETY: The fixed initialized array fits in one page. The caller
        // granted a writable frame mapped at our private scratch address.
        unsafe { copy_nonoverlapping(rows.as_ptr(), va as *mut u8, count * wire::RECORD_BYTES) };
        sys::vm_unmap(CAP_SELF_ASPACE, va, 1).map_err(|_| -EIO)?;
    }
    Ok(IpcMsg {
        words: [0, count as u64, u64::from(truncated), 0, 0, 0],
        ..IpcMsg::default()
    })
}

fn attach(hosts: &mut [XhciHost], msg: &IpcMsg, serial: &mut u64) -> Result<IpcMsg, i32> {
    let [_, vid, pid, id, _, _] = msg.words;
    let mut selected = None;
    visit(hosts, serial, |index, row, ports, addr| {
        if row.vid as u64 == vid && row.pid as u64 == pid && (id == 0 || row.id == id) {
            if selected.is_some() {
                return Err(-EEXIST);
            }
            selected = Some((index, row, ports, addr));
        }
        Ok(())
    })?;
    let (index, row, ports, addr) = selected.ok_or(-ENODEV)?;
    let generation = next_id(serial)?;
    let boot = if msg.tag == ATTACH {
        None
    } else {
        Some(Box::new(Boot::new(
            row,
            ports,
            msg.tag == wire::INITIALIZE,
            sys::clock_ns(),
        )?))
    };
    configure(&mut hosts[index], row.slot, ports, generation, boot)?;
    Ok(IpcMsg {
        words: [0, generation, vid, pid, row.id, addr],
        ..IpcMsg::default()
    })
}

// All output data has been validated or generated internally. Validate the
// DMA boundaries again here, immediately before granting controller access.
fn submit(
    host_hc: &mut corgos_usb::xhci_hcd::XhciController<impl corgos_usb::xhci::MmioSpace>,
    slot: u8,
    dma: DmaSlice,
    out: Output,
    data: &[u8],
) -> Result<u64, i32> {
    let len = data.len();
    let off = match out {
        Output::Command(setup) if len <= MAX_COMMAND && len == usize::from(setup.w_length) => {
            CMD_TX
        }
        Output::Acl(_) if len <= MAX_ACL => ACL_TX,
        _ => return Err(-EIO),
    };
    // SAFETY: Pipes::submit grants exclusive access to the idle output
    // region. Control IN starts with a zero-filled private buffer.
    unsafe { copy_nonoverlapping(data.as_ptr(), (dma.va + off) as *mut u8, len) };
    let pa = dma.pa + off as u64;
    match out {
        Output::Command(setup) => host_hc.submit_control(slot, setup, pa),
        Output::Acl(dci) => host_hc.submit_bulk(slot, dci, pa, len, false),
    }
}

fn exchange(
    host: &mut XhciHost,
    index: usize,
    msg: &IpcMsg,
    va: u64,
    reply: &mut IpcMsg,
) -> Result<(), i32> {
    let link = &mut host.bluetooth[index];
    if msg.tag == wire::BOOT_STATUS {
        let boot = link.boot.as_ref().ok_or(-ENODEV)?;
        let (code, report) = boot.report(sys::clock_ns());
        if report.is_empty() || report.len() > wire::MAX_REPORT {
            return Err(-EIO);
        }
        // SAFETY: The bounded report fits the caller's mapped RW page.
        unsafe { copy_nonoverlapping(report.as_ptr(), va as *mut u8, report.len()) };
        reply.words[2] = code;
        reply.words[3] = report.len() as u64;
        if code == wire::COMPLETE && boot.programming() {
            link.boot = None;
        }
        return Ok(());
    }
    if link.boot.is_some() {
        return Err(-EBUSY);
    }
    if msg.tag == RECV {
        let (kind, input, len) = link.pipes.recv()?;
        let src = link.dma.va + input * MAX_FRAGMENT;
        // SAFETY: recv returns a completed IN of len <= MAX_FRAGMENT at
        // index 0 or 1. The destination is mapped RW for a whole page.
        unsafe { copy_nonoverlapping(src as *const u8, va as *mut u8, len) };
        reply.words[2] = kind;
        reply.words[3] = len as u64;
        return arm(host, index);
    }
    if link.clear_next.is_some() {
        return Err(-EBUSY);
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
            submit(&mut host.hc, slot, dma, out, &local[..len])
        })
}

fn request(hosts: &mut [XhciHost], msg: &IpcMsg, va: u64, serial: &mut u64) -> Result<IpcMsg, i32> {
    wire::validate(msg)?;
    if msg.tag == wire::CONTROLLERS {
        return inventory(hosts, msg, va, serial);
    }
    if matches!(msg.tag, ATTACH | wire::PROBE | wire::INITIALIZE) {
        return attach(hosts, msg, serial);
    }
    let generation = msg.words[0];
    let (host, index) = hosts
        .iter_mut()
        .filter(|h| h.online)
        .find_map(|host| {
            let index = host
                .bluetooth
                .iter()
                .position(|l| l.pipes.owns(generation))?;
            Some((host, index))
        })
        .ok_or(-ENODEV)?;
    let link = &mut host.bluetooth[index];
    link.pipes.claim(generation, sys::clock_ns())?;
    let slot = link.pipes.slot;
    if host.check_slot_port(slot).is_err() {
        retire(host, slot);
        host.hotplug_follow_up = true;
        return Err(-ENODEV);
    }
    let mut reply = IpcMsg::default();
    reply.words[1] = generation;
    if msg.tag == DETACH {
        // A normal close may race the USB Status Stage. Let the caller
        // retry without retiring a still-healthy lease.
        if host.bluetooth[index].owns_ep0(slot)
            || (host.bluetooth[index].boot.is_some() && host.bluetooth[index].pipes.transmitting())
        {
            return Err(-EBUSY);
        }
        detach(host, index, true)?;
    } else {
        let mut perms = VmPerms::READ;
        if matches!(msg.tag, RECV | wire::BOOT_STATUS) {
            perms |= VmPerms::WRITE;
        }
        sys::vm_map(CAP_SELF_ASPACE, msg.caps[0], va, perms, 1).map_err(|_| -EIO)?;
        let result = exchange(host, index, msg, va, &mut reply);
        sys::vm_unmap(CAP_SELF_ASPACE, va, 1).map_err(|_| -EIO)?;
        result?;
    }
    Ok(reply)
}

/// Return whether servicing the request could have consumed a USB interrupt.
pub(super) fn dispatch(hosts: &mut [XhciHost], va: u64, serial: &mut u64) -> bool {
    let Ok((msg, cap)) = sys::ipc_try_recv(wire::SLOT) else {
        return false;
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
    msg.tag != wire::CONTROLLERS
}

/// Nonblocking in steady state. xhcid sleeps on the shared IRQ/IPC set
/// until a transfer completes or the nearest lease/write deadline expires.
pub(super) fn advance(hosts: &mut [XhciHost]) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    for host in hosts.iter_mut().filter(|h| h.online) {
        // detach can swap_remove the current lease. Walk backwards so the
        // moved entry has already been serviced, even after several drops.
        for index in (0..host.bluetooth.len()).rev() {
            let pipes = &host.bluetooth[index].pipes;
            if !pipes.active() {
                continue;
            }
            let slot = pipes.slot;
            if host.check_slot_port(slot).is_err() {
                retire(host, slot);
                host.hotplug_follow_up = true;
                continue;
            }
            let link = &mut host.bluetooth[index];
            let pipes = &mut link.pipes;
            let now = sys::clock_ns();
            let expired = pipes.deadline() <= now;
            let ok = pipes.collect(&mut host.pending).is_ok();
            let mut boot_due = u64::MAX;
            let clearing = link.clear_next.is_some();
            if ok && !expired && !clearing {
                if let Some(boot) = link.boot.as_mut() {
                    let dma = link.dma;
                    boot_due = boot.advance(
                        sys::clock_ns(),
                        pipes,
                        |off, len| {
                            assert!(
                                matches!(off, 0 | MAX_FRAGMENT | CMD_TX)
                                    && len <= MAX_FRAGMENT
                                    && off + len <= DMA_PAGE_SIZE
                            );
                            // SAFETY: Boot reads only a completed IN staging buffer
                            // or an EP0 read after the successful Status Stage.
                            unsafe { core::slice::from_raw_parts((dma.va + off) as *const u8, len) }
                                .to_vec()
                        },
                        |out, data| submit(&mut host.hc, slot, dma, out, data),
                    );
                }
            }
            if ok && !expired && arm(host, index).is_ok() {
                let link = &host.bluetooth[index];
                if clearing && link.clear_next.is_none() && link.boot.is_some() {
                    // The last clear just completed. No further interrupt is
                    // required to start the first firmware command.
                    boot_due = now;
                }
                let deadline = link.pipes.deadline().min(boot_due);
                earliest = Some(earliest.map_or(deadline, |t| t.min(deadline)));
            } else {
                let _ = detach(host, index, false);
            }
        }
    }
    earliest.map(|at| at.saturating_sub(sys::clock_ns()).max(1))
}
