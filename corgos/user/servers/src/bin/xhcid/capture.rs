//! Single, demand-driven camera job. The caller polls instead of holding up
//! the POSIX and VFS servers. No client mappings are held while streaming.

use super::{sys, uprintln, DmaSlice, XhciEvent, XhciHost, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS};
use alloc::{collections::VecDeque, string::String};
use corgos_abi::cap::CAP_SELF_ASPACE;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{
    CameraLease, BLK_PROC_MAX_BYTES, CAMERA_MJPEG, CAMERA_MJPEG_STREAM, CAMERA_YUY2, EAGAIN, EBUSY,
    EINVAL, EIO, ENODEV, EOPNOTSUPP, ETIMEDOUT,
};
use corgos_abi::vm::VmPerms;
use corgos_usb::descriptors::UsbSetupPacket;
use corgos_usb::uvc::{
    capture::{Frame, Proposal, Stream},
    VideoConfig,
};

const CAPTURE_NS: u64 = 3_000_000_000;
const RETAIN_NS: u64 = 1_000_000_000;
const CONTROL_MS: u64 = 100;
// A sensor restart can take longer than an ordinary probe/commit. Use
// the host's normal one-second control budget without blocking xhcid.
const ACTIVATE_NS: u64 = 1_000_000_000;
const POLL_NS: u64 = 20_000_000;

pub(super) struct Camera {
    pub config: VideoConfig,
    pub report: String,
    pub enabled: bool,
    pub failures: u32,
    pub slow_start_logged: bool,
}

// Kept outside Stage so diagnostics never print a TRB address.
struct Activation {
    status_pa: u64,
    submitted: u64,
}

#[derive(Debug, Clone, Copy)]
enum Stage {
    Probe,
    Inspect,
    Commit(Stream),
    Configure(Stream),
    Activate,
    Receive,
    Done(Result<(), i32>),
}

pub(super) struct Job {
    pub slot: u8,
    selector: (u8, u8),
    token: u64,
    deadline: u64,
    abort: bool,
    stage: Stage,
    proposal: Proposal,
    params: [u8; 48],
    queue: Option<Queue>,
    activation: Option<Activation>,
    frame: Frame,
    live: Option<Live>,
}

struct Live {
    lease: CameraLease,
    latest: Frame,
}

struct Queue {
    stream: Stream,
    dma: DmaSlice,
    posted: VecDeque<(u64, usize)>,
}

impl Queue {
    fn post(&mut self, h: &mut XhciHost, slot: u8, offset: usize) -> Result<(), i32> {
        let pa = h.hc.enqueue_video_in(slot, offset, self.stream.bytes)?;
        self.posted.push_back((pa, offset));
        Ok(())
    }

    fn start(&mut self, h: &mut XhciHost, slot: u8, live: bool) -> Result<(), i32> {
        // Powers of two stay inside 64 KiB DMA boundaries. Use up to
        // 128 of 255 ring entries to tolerate scheduler jitter at 8 kHz.
        let minimum = if live { 1024 } else { 4096 };
        let stride = self.stream.bytes.max(minimum).next_power_of_two();
        for offset in (0..self.dma.len).step_by(stride) {
            self.post(h, slot, offset)?;
        }
        h.hc.ring_doorbell(slot, u32::from(self.stream.endpoint.dci));
        Ok(())
    }

    /// At most one queue's worth of completions per pass. Reject out-of-order
    /// or stale events before touching a DMA buffer; never repost a live TRB.
    fn receive(
        &mut self,
        h: &mut XhciHost,
        slot: u8,
        frame: &mut Frame,
        live: &mut Option<Live>,
    ) -> Result<bool, i32> {
        let dci = self.stream.endpoint.dci;
        let mut posted = false;
        for _ in 0..self.posted.len() {
            let Some(i) = h.pending.iter().position(|ev| {
                matches!(ev,
                    XhciEvent::Transfer { slot_id: s, dci: d, .. } if *s == slot && *d == dci
                )
            }) else {
                break;
            };
            let Some(XhciEvent::Transfer {
                trb_pa,
                cc,
                residual,
                ..
            }) = h.pending.remove(i)
            else {
                return Err(-EIO);
            };
            let (expected, offset) = self.posted.pop_front().ok_or(-EIO)?;
            if trb_pa != expected || !matches!(cc, CC_SUCCESS | CC_SHORT_PACKET) {
                return Err(-EIO);
            }
            let len = self
                .stream
                .bytes
                .checked_sub(residual as usize)
                .ok_or(-EIO)?;
            if offset + len > self.dma.len {
                return Err(-EIO);
            }
            // SAFETY: The matching completed TD owns [offset, offset + len)
            // in this mapped DMA slice until post() below. Frame copies the data.
            let packet =
                unsafe { core::slice::from_raw_parts((self.dma.va + offset) as *const u8, len) };
            if let Some(stream) = live {
                // Repost even at EOF. Leaving the queue idle here would force
                // a sensor restart and could starve the isochronous ring.
                frame.stream_payload(packet, &mut stream.latest)?;
            } else if frame.payload(packet)? {
                return Ok(true);
            }
            self.post(h, slot, offset)?;
            posted = true;
        }
        if posted {
            h.hc.ring_doorbell(slot, u32::from(dci));
        }
        Ok(false)
    }

    fn stop(self, h: &mut XhciHost, slot: u8, interface: u8) -> Result<(), i32> {
        let dci = self.stream.endpoint.dci;
        let stop_ok = if h.hc.endpoint_state(slot, dci) == 1 {
            let cmd = h.hc.submit_stop_endpoint(slot, dci);
            matches!(h.wait_cmd(cmd, CONTROL_MS), Ok((s, CC_SUCCESS)) if s == slot)
        } else {
            true
        };
        // USB video isochronous streams return to the zero-bandwidth alt.
        // UVC bulk streams stop by clearing the endpoint halt/data toggle.
        let idle = if self.stream.alt != 0 {
            UsbSetupPacket::set_interface(interface, 0)
        } else {
            UsbSetupPacket::clear_endpoint_halt(0x80 | (dci >> 1))
        };
        let stopped = h
            .check_slot_port(slot)
            .and_then(|_| h.control_xfer_timeout(slot, idle, &mut [], CONTROL_MS));
        let cmd = h.hc.submit_drop_video(slot)?;
        let dropped = h.wait_cmd(cmd, CONTROL_MS);
        let state = h.hc.endpoint_state(slot, dci);
        if !matches!(dropped, Ok((s, CC_SUCCESS)) if s == slot) || state != 0 {
            // Never reuse pages if the controller may still be fetching them.
            uprintln!("[xhcid] Camera {}:{slot} endpoint {dci} drop={dropped:?} state={state}, retaining DMA until detach", h.bus_num);
            return Err(-EIO);
        }
        h.pending.retain(|ev| {
            !matches!(ev,
                XhciEvent::Transfer { slot_id: s, dci: d, .. } if *s == slot && *d == dci
            )
        });
        h.hc.reclaim_video_dma(slot, &mut h.arena);
        stopped?;
        if !stop_ok {
            return Err(-EIO);
        }
        Ok(())
    }
}

impl Job {
    pub(super) fn owns_ep0(&self, slot: u8) -> bool {
        self.slot == slot && self.activation.is_some()
    }

    /// Poll only the submitted zero-data TD. Each call checks the event
    /// ring before considering timeout, even if another waiter took the IRQ.
    /// On cancellation either consume status or stop and retire that TD
    /// before SET_INTERFACE(0) can use the same control endpoint.
    fn poll_activation(&mut self, h: &mut XhciHost, active: Activation) -> Result<bool, i32> {
        let res = h.wait_control_xfer(self.slot, active.status_pa, false, 0);
        let now = sys::clock_ns();
        let elapsed = now.saturating_sub(active.submitted);
        let allowed = if self.abort || now >= self.deadline || elapsed >= ACTIVATE_NS {
            Err(-ETIMEDOUT)
        } else {
            h.check_slot_port(self.slot)
        };
        match res {
            Ok((CC_SUCCESS, 0)) => {
                allowed?;
                let queue = self.queue.as_mut().ok_or(-EIO)?;
                if elapsed >= CONTROL_MS * 1_000_000 {
                    if let Some(cam) = h
                        .devices
                        .iter_mut()
                        .find(|dev| dev.slot_id == self.slot)
                        .and_then(|dev| dev.camera.as_mut())
                        .filter(|cam| !cam.slow_start_logged)
                    {
                        cam.slow_start_logged = true;
                        uprintln!(
                            "[xhcid] Camera {}:{} SET_INTERFACE({}, {}) completed in {}ms",
                            h.bus_num,
                            self.slot,
                            self.proposal.interface,
                            queue.stream.alt,
                            elapsed / 1_000_000
                        );
                    }
                }
                queue.start(h, self.slot, self.live.is_some())?;
                self.stage = Stage::Receive;
            }
            Err(e) if e == -ETIMEDOUT && allowed.is_ok() => {
                self.activation = Some(active);
            }
            _ => {
                h.recover_ep0(self.slot, !matches!(res, Ok((CC_STALL, _))), false);
                allowed?;
                return Err(res.err().unwrap_or(-EIO));
            }
        }
        Ok(false)
    }

    fn control(&mut self, h: &mut XhciHost, setup: UsbSetupPacket) -> Result<(), i32> {
        let n = h.control_xfer_timeout(self.slot, setup, &mut self.params, CONTROL_MS)?;
        if n != usize::from(setup.w_length) {
            return Err(-EIO);
        }
        Ok(())
    }

    fn step(&mut self, h: &mut XhciHost) -> Result<bool, i32> {
        if let Some(active) = self.activation.take() {
            return self.poll_activation(h, active);
        }
        if self.abort || sys::clock_ns() >= self.deadline {
            return Err(-ETIMEDOUT);
        }
        h.check_slot_port(self.slot)?;
        self.stage = match self.stage {
            Stage::Probe => {
                self.control(h, self.proposal.set_probe())?;
                Stage::Inspect
            }
            Stage::Inspect => {
                let get = self.proposal.get_probe();
                self.control(h, get)?;
                let camera = h
                    .devices
                    .iter()
                    .find(|d| d.slot_id == self.slot)
                    .and_then(|d| d.camera.as_ref())
                    .ok_or(-ENODEV)?;
                let reply = &self.params[..usize::from(get.w_length)];
                let stream = camera.config.negotiated(self.proposal, reply)?;
                if h.hc.slots[self.slot as usize].rings[stream.endpoint.dci as usize].is_some() {
                    return Err(-EBUSY);
                }
                Stage::Commit(stream)
            }
            Stage::Commit(stream) => {
                self.control(h, self.proposal.commit())?;
                Stage::Configure(stream)
            }
            Stage::Configure(stream) => {
                let (cmd, dma) =
                    h.hc.submit_video_endpoint(self.slot, stream.endpoint, &mut h.arena)?;
                let (s, cc) = h.wait_cmd(cmd, CONTROL_MS)?;
                if s != self.slot {
                    return Err(-EIO);
                }
                if cc != CC_SUCCESS {
                    h.hc.reclaim_video_dma(self.slot, &mut h.arena);
                    return Err(-EIO);
                }
                self.queue = Some(Queue {
                    stream,
                    dma,
                    posted: VecDeque::new(),
                });
                Stage::Activate
            }
            Stage::Activate => {
                let queue = self.queue.as_mut().ok_or(-EIO)?;
                if queue.stream.alt != 0 {
                    let submitted = sys::clock_ns();
                    let status_pa =
                        h.submit_camera_alt(self.slot, self.proposal.interface, queue.stream.alt)?;
                    self.activation = Some(Activation {
                        status_pa,
                        submitted,
                    });
                    Stage::Activate
                } else {
                    queue.start(h, self.slot, self.live.is_some())?;
                    Stage::Receive
                }
            }
            Stage::Receive => {
                return self.queue.as_mut().ok_or(-EIO)?.receive(
                    h,
                    self.slot,
                    &mut self.frame,
                    &mut self.live,
                );
            }
            Stage::Done(_) => return Err(-EINVAL),
        };
        Ok(false)
    }

    fn deliver(&self, msg: &IpcMsg, reply: &mut IpcMsg, scratch_va: u64) -> Result<(), i32> {
        let bytes = self
            .live
            .as_ref()
            .map_or(&self.frame, |live| &live.latest)
            .bytes();
        let pages = (BLK_PROC_MAX_BYTES / 4096) as u64;
        sys::vm_map(
            CAP_SELF_ASPACE,
            msg.caps[0],
            scratch_va,
            VmPerms::READ | VmPerms::WRITE,
            pages,
        )
        .map_err(|_| -EIO)?;
        // SAFETY: The received frame cap maps a fresh 256 KiB window. The
        // bounded frame is stored in xhcid's separate heap, never a DMA alias.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), scratch_va as *mut u8, bytes.len());
        }
        sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages).map_err(|_| -EIO)?;
        reply.words[0] = bytes.len() as u64;
        reply.words[1] = u64::from(self.proposal.width);
        reply.words[2] = u64::from(self.proposal.height);
        Ok(())
    }
}

/// Run one control operation or one bounded set of completed transfers.
/// The host loop still services IPC, hotplug, keyboard and NIC traffic between steps.
pub(super) fn advance(hosts: &mut [XhciHost]) -> Option<u64> {
    let h = hosts.iter_mut().find(|h| h.capture.is_some())?;
    let mut job = h.capture.take()?;
    let now = sys::clock_ns();
    if !h.online {
        return None;
    }
    if !matches!(job.stage, Stage::Done(_)) {
        let receiving = matches!(job.stage, Stage::Receive);
        // Observe EP0 before a failed activation resets the endpoint.
        let activation = job.activation.as_ref().map(|a| {
            (
                now.saturating_sub(a.submitted) / 1_000_000,
                h.hc.endpoint_state(job.slot, 1),
            )
        });
        let result = job.step(h);
        if !matches!(result, Ok(false)) {
            let stream = job.queue.as_ref().map(|q| q.stream);
            let (elapsed, ep0) =
                activation.unwrap_or_else(|| (0, h.hc.endpoint_state(job.slot, 1)));
            let cleanup = job.queue.take().map_or(Ok(()), |queue| {
                queue.stop(h, job.slot, job.proposal.interface)
            });
            let outcome = result.map(|_| ()).and(cleanup);
            if let Err(err) = outcome {
                job.frame = Frame::default();
                if let Some(cam) = h
                    .devices
                    .iter_mut()
                    .find(|d| d.slot_id == job.slot)
                    .and_then(|d| d.camera.as_mut())
                    .filter(|_| !job.abort)
                {
                    cam.failures = cam.failures.saturating_add(1);
                    if cam.failures.is_power_of_two() {
                        uprintln!(
                            "[xhcid] Camera {}:{} {:?} failed (err={err}, total={}, if={} alt={} payload={} activate_ms={elapsed} expired={} ep0={ep0} cleanup_err={})",
                            h.bus_num,
                            job.slot,
                            job.stage,
                            cam.failures,
                            job.proposal.interface,
                            stream.map_or(0, |s| s.alt),
                            stream.map_or(0, |s| s.bytes),
                            now >= job.deadline,
                            cleanup.err().unwrap_or(0),
                        );
                    }
                }
            }
            job.live = None;
            job.stage = Stage::Done(outcome);
            job.deadline = job.deadline.min(sys::clock_ns()).saturating_add(RETAIN_NS);
        }
        // Polling EP0 drains other events too. Request a follow-up only
        // when there is work, not a 1ms hotplug loop throughout startup.
        if job.activation.is_some() {
            h.hotplug_follow_up |= !h.pending.is_empty();
        } else if !receiving || !matches!(job.stage, Stage::Receive) {
            h.hotplug_follow_up = true;
        }
    }
    if job.abort {
        return None;
    }
    let wait = match (job.stage, &job.activation) {
        (Stage::Done(_), _) => job.deadline.checked_sub(sys::clock_ns())?.max(1),
        (Stage::Activate, Some(active)) => {
            let end = active.submitted.saturating_add(ACTIVATE_NS);
            end.min(job.deadline)
                .saturating_sub(sys::clock_ns())
                .clamp(1, POLL_NS)
        }
        (Stage::Receive, _) => job.deadline.saturating_sub(sys::clock_ns()).max(1),
        _ => 1,
    };
    h.capture = Some(job);
    Some(wait)
}

/// The USB service capability is only delegated to VFS. The random token
/// identifies the exact job even when a slot is detached and reused.
pub(super) fn request(
    hosts: &mut [XhciHost],
    msg: &IpcMsg,
    reply: &mut IpcMsg,
    scratch_va: u64,
) -> Result<(), i32> {
    let selector = (
        u8::try_from(msg.words[0]).map_err(|_| -EINVAL)?,
        u8::try_from(msg.words[1]).map_err(|_| -EINVAL)?,
    );
    let token = msg.words[2];
    let cancel = msg.words[3];
    let format = msg.words[5];
    if (selector.0 == 0) != (selector.1 == 0)
        || !matches!(format, CAMERA_MJPEG | CAMERA_MJPEG_STREAM | CAMERA_YUY2)
        || cancel > 1
        || (cancel != 0 && token == 0)
        || msg.cap_count != 1
        || msg.caps[0] == 0
    {
        return Err(-EINVAL);
    }
    let now = sys::clock_ns();
    if token == 0 {
        if now >= msg.words[4] {
            return Err(-ETIMEDOUT);
        }
        if hosts.iter().any(|h| h.capture.is_some()) {
            return Err(-EBUSY);
        }
        let mut found = None;
        for (i, h) in hosts.iter().enumerate().filter(|(_, h)| h.online) {
            for dev in &h.devices {
                if let Some(cam) = &dev.camera {
                    if selector == (0, 0) || selector == (h.bus_num, dev.slot_id) {
                        if found.is_some() {
                            return Err(-EINVAL);
                        }
                        found = Some((i, dev, cam));
                    }
                }
            }
        }
        let (i, dev, cam) = found.ok_or(-ENODEV)?;
        let slot = dev.slot_id;
        hosts[i].check_slot_port(slot)?;
        if !cam.enabled {
            return Err(-EOPNOTSUPP);
        }
        let proposal = cam.config.propose(dev.speed, format)?;
        let token = sys::random_word().max(1);
        let live = (format == CAMERA_MJPEG_STREAM).then(|| Live {
            lease: CameraLease::new(now),
            latest: Frame::default(),
        });
        hosts[i].capture = Some(Job {
            slot,
            selector,
            token,
            deadline: live
                .as_ref()
                .map_or(now.saturating_add(CAPTURE_NS), |s| s.lease.deadline()),
            live,
            abort: false,
            proposal,
            params: proposal.probe(),
            stage: Stage::Probe,
            activation: None,
            frame: proposal.new_frame(),
            queue: None,
        });
        reply.words[1] = token;
        return Err(-EAGAIN);
    }
    let h = hosts
        .iter_mut()
        .find(|h| {
            h.online
                && h.capture.as_ref().is_some_and(|job| {
                    job.token == token
                        && job.selector == selector
                        && job.proposal.pixel_format() == format
                })
        })
        .ok_or(-ENODEV)?;
    let job = h.capture.as_mut().ok_or(-ENODEV)?;
    if cancel != 0 {
        job.abort = true;
        return Ok(());
    }
    if job.abort || now >= job.deadline {
        return Err(-ETIMEDOUT);
    }
    if let Stage::Done(result) = job.stage {
        let job = h.capture.take().ok_or(-ENODEV)?;
        result?;
        h.check_slot_port(job.slot)?;
        return job.deliver(msg, reply, scratch_va);
    }
    if let Some(live) = job.live.as_mut() {
        if now >= msg.words[4] {
            return Err(-ETIMEDOUT);
        }
        job.deadline = live.lease.renew(now)?;
        if !live.latest.bytes().is_empty() {
            let slot = job.slot;
            h.check_slot_port(slot)?;
            let job = h.capture.as_mut().ok_or(-ENODEV)?;
            let result = job.deliver(msg, reply, scratch_va);
            job.live.as_mut().ok_or(-ENODEV)?.latest.clear();
            job.abort = result.is_err();
            return result;
        }
    }
    reply.words[1] = token;
    Err(-EAGAIN)
}
