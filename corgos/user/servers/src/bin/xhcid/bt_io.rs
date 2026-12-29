//! One outstanding transfer per USB pipe. A completed IN holds its own
//! staging buffer until read. No queue allocation or input eviction.

use super::events::ControlCompletion;
use alloc::collections::VecDeque;
use corgos_abi::{
    bt_usb::{ACL, EVENT, IDLE_NS, MAX_ACL, SEND_ACL, SEND_COMMAND},
    posix::{EAGAIN, EBUSY, EINVAL, EIO, ENODEV, ETIMEDOUT},
};
use corgos_usb::{
    bt_hci::{valid_acl, Ports},
    descriptors::UsbSetupPacket,
    xhci_hcd::{ProducerRing, XhciEpConfig, XhciEvent, CC_SHORT_PACKET, CC_SUCCESS, DMA_PAGE_SIZE},
};

const TX_NS: u64 = 1_000_000_000;
pub(super) const STOPPED: u8 = 3;

/// A stopped transfer ring still owns queued TDs until Set TR Dequeue
/// moves the hardware consumer to the empty producer position and cycle.
pub(super) fn stopped_ring(ring: Option<ProducerRing>, context: [u32; 5], empty: bool) -> bool {
    let Some(ring) = ring else { return false };
    let [flags, _, lo, hi, _] = context;
    let deq = (u64::from(hi) << 32) | u64::from(lo);
    if flags & 7 != u32::from(STOPPED) {
        return false;
    }
    if empty {
        deq == ring.pa + (ring.enq * 16) as u64 + u64::from(ring.cycle)
    } else {
        (ring.pa..ring.pa + DMA_PAGE_SIZE as u64).contains(&deq)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Output {
    Command(UsbSetupPacket),
    Acl(u8),
}

#[derive(Clone, Copy)]
enum Input {
    Idle,
    Pending(u64, u32),
    Ready(usize),
}

pub(super) struct Pipes {
    pub slot: u8,
    pub ports: Ports,
    generation: u64,
    idle: u64,
    command: Option<(ControlCompletion, u64)>,
    acl: Option<(u64, u64)>,
    input: [Input; 2],
    next: usize,
}

impl Pipes {
    pub fn new(slot: u8, ports: Ports, generation: u64, now: u64) -> Self {
        Self {
            slot,
            ports,
            generation,
            idle: now.saturating_add(IDLE_NS),
            command: None,
            acl: None,
            input: [Input::Idle; 2],
            next: 0,
        }
    }

    pub fn active(&self) -> bool {
        self.generation != 0
    }
    pub fn owns(&self, generation: u64) -> bool {
        self.active() && self.generation == generation
    }
    pub fn retire(&mut self) {
        self.generation = 0;
    }
    pub fn commanding(&self) -> bool {
        self.command.is_some()
    }

    pub fn deadline(&self) -> u64 {
        self.idle
            .min(self.acl.map_or(u64::MAX, |(_, t)| t))
            .min(self.command.as_ref().map_or(u64::MAX, |(_, t)| *t))
    }

    pub fn claim(&mut self, generation: u64, now: u64) -> Result<(), i32> {
        if !self.owns(generation) {
            return Err(-ENODEV);
        }
        if self.deadline() <= now {
            return Err(-ETIMEDOUT);
        }
        self.idle = now.saturating_add(IDLE_NS);
        Ok(())
    }

    pub fn arm(
        &mut self,
        mut submit: impl FnMut(usize, XhciEpConfig, usize) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        for (idx, ep) in [self.ports.event, self.ports.acl_in]
            .into_iter()
            .enumerate()
        {
            if matches!(self.input[idx], Input::Idle) {
                // Core Vol 4, Part B §2.1.1: one HCI packet can span many
                // USB transactions in one transfer. Match Linux btusb's
                // HCI_MAX_FRAME_SIZE for ACL IN, including the four-byte header.
                let len = if idx == 0 {
                    usize::from(ep.max_packet_size.max(257))
                } else {
                    MAX_ACL
                };
                let pa = submit(idx, ep, len)?;
                self.input[idx] = Input::Pending(pa, len as u32);
            }
        }
        Ok(())
    }

    pub fn send(
        &mut self,
        op: u64,
        data: &[u8],
        now: u64,
        submit: impl FnOnce(Output) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        let out = match op {
            SEND_COMMAND => Output::Command(self.ports.command(data).ok_or(-EINVAL)?),
            SEND_ACL if valid_acl(data) => Output::Acl(self.ports.acl_out.dci),
            _ => return Err(-EINVAL),
        };
        self.submit(out, now, submit)
    }

    pub fn transmitting(&self) -> bool {
        self.command.is_some() || self.acl.is_some()
    }

    pub fn readable(&self) -> bool {
        self.input.iter().any(|i| matches!(i, Input::Ready(_)))
    }

    pub fn submit(
        &mut self,
        out: Output,
        now: u64,
        submit: impl FnOnce(Output) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        let deadline = now.saturating_add(TX_NS);
        match out {
            Output::Command(setup) if self.command.is_none() => {
                let completion = ControlCompletion::new(submit(out)?, setup.w_length != 0);
                self.command = Some((completion, deadline));
            }
            Output::Acl(_) if self.acl.is_none() => {
                self.acl = Some((submit(out)?, deadline));
            }
            _ => return Err(-EBUSY),
        }
        Ok(())
    }

    /// Consume only completions for our slot and endpoints. The expected
    /// TRB address distinguishes an old completion from the current transfer.
    pub fn collect(&mut self, pending: &mut VecDeque<XhciEvent>) -> Result<(), i32> {
        if let Some((ctrl, _)) = self.command.as_mut() {
            if let Some((cc, residual)) = ctrl.take(self.slot, pending) {
                if cc != CC_SUCCESS || residual != 0 {
                    return Err(-EIO);
                }
                self.command = None;
            }
        }
        let mut result = Ok(());
        pending.retain(|event| {
            let XhciEvent::Transfer {
                trb_pa,
                slot_id,
                dci,
                cc,
                residual,
            } = *event
            else {
                return true;
            };
            if slot_id != self.slot {
                return true;
            }
            if dci == self.ports.acl_out.dci {
                if self.acl.is_some_and(|(pa, _)| pa == trb_pa) {
                    if cc != CC_SUCCESS || residual != 0 {
                        result = Err(-EIO);
                    }
                    self.acl = None;
                }
                return false;
            }
            for (idx, ep) in [self.ports.event, self.ports.acl_in]
                .into_iter()
                .enumerate()
            {
                if dci != ep.dci {
                    continue;
                }
                if let Input::Pending(pa, size) = self.input[idx] {
                    if pa != trb_pa {
                        return false;
                    }
                    if !matches!(cc, CC_SUCCESS | CC_SHORT_PACKET) || residual > size {
                        result = Err(-EIO);
                    } else if residual == size {
                        self.input[idx] = Input::Idle;
                    } else {
                        self.input[idx] = Input::Ready((size - residual) as usize);
                    }
                }
                return false;
            }
            true
        });
        result
    }

    /// On a fresh tie, deliver a possible connection event before its ACL
    /// data. An ACL already deferred once takes priority over the next event.
    pub fn recv(&mut self) -> Result<(u64, usize, usize), i32> {
        for idx in [self.next, 1 - self.next] {
            if let Input::Ready(len) = self.input[idx] {
                self.input[idx] = Input::Idle;
                self.next = usize::from(matches!(self.input[1], Input::Ready(_)));
                return Ok(([EVENT, ACL][idx], idx, len));
            }
        }
        Err(-EAGAIN)
    }
}
