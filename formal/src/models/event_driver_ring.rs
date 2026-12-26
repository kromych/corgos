//! Concurrent model: interrupt-driven device driver ring (VirtIO / `SQ`-`CQ`) and
//! microkernel IRQ mask / notify / `SYS_IRQ_ACK` protocol.
//!
//! Models concurrent interactions between:
//! - Hardware device (completes descriptors into the used ring and asserts IRQ)
//! - Kernel ISR (masks IRQ line at IOAPIC/GIC and signals driver Notification badge)
//! - Userspace driver thread (drains used ring, calls `SYS_IRQ_ACK`, re-drains before `SYS_NOTIFY_WAIT`)
//!
//! Checks over all reachable model interleavings (2 submitted requests):
//! - `NoMissedInterrupt`: Every hardware completion is harvested without polling.
//! - `RingBoundsSafety`: Descriptor counts are conserved across all ring stages.
//! - `DeadlockFreedom`: All submitted I/O requests complete without deadlock.

use crate::model_checker::FormalModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DriverPc {
    Submit,
    WaitNotify,
    DrainUsed,
    AckIrq,
    RedrainAfterAck,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DriverRingState {
    pub pc: DriverPc,
    pub total_to_submit: u8,
    pub submitted_hw: u8,     // Pending in hardware avail ring
    pub used_ring_ready: u8,  // Completed by hardware, not yet harvested by driver
    pub harvested: u8,        // Harvested by driver
    pub irq_line_asserted: bool,
    pub irq_masked: bool,
    pub notif_badge: bool,
}

pub struct EventDriverRingModel;

impl FormalModel for EventDriverRingModel {
    type State = DriverRingState;

    fn name(&self) -> &'static str {
        "EventDriverRing(ZeroPollingNoMissedIrq)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![DriverRingState {
            pc: DriverPc::Submit,
            total_to_submit: 2,
            submitted_hw: 0,
            used_ring_ready: 0,
            harvested: 0,
            irq_line_asserted: false,
            irq_masked: false,
            notif_badge: false,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Hardware device asynchronously completes one in-flight request into Used Ring + asserts IRQ.
        if s.submitted_hw > 0 {
            let mut n = s.clone();
            n.submitted_hw -= 1;
            n.used_ring_ready += 1;
            n.irq_line_asserted = true;
            out.push(("hw:complete_and_assert_irq", n));
        }

        // Kernel ISR fires whenever IRQ line is asserted and unmasked at IOAPIC/GIC.
        if s.irq_line_asserted && !s.irq_masked {
            let mut n = s.clone();
            n.irq_masked = true;
            n.irq_line_asserted = false; // Edge or acked at device during drain; modeled via masked latch
            n.notif_badge = true;
            out.push(("kernel_isr:mask_and_notify", n));
        }

        // Userspace driver transitions (wait on notification, no busy-polling):
        match s.pc {
            DriverPc::Submit => {
                let mut n = s.clone();
                // Submit all pending requests to VirtIO avail ring & ring doorbell once.
                n.submitted_hw += n.total_to_submit;
                n.total_to_submit = 0;
                n.pc = DriverPc::WaitNotify;
                out.push(("driver:submit_doorbell", n));
            }
            DriverPc::WaitNotify => {
                if s.notif_badge {
                    let mut n = s.clone();
                    n.notif_badge = false;
                    n.pc = DriverPc::DrainUsed;
                    out.push(("driver:wake_on_notify", n));
                }
            }
            DriverPc::DrainUsed => {
                let mut n = s.clone();
                n.harvested += n.used_ring_ready;
                n.used_ring_ready = 0;
                n.pc = DriverPc::AckIrq;
                out.push(("driver:drain_used_ring", n));
            }
            DriverPc::AckIrq => {
                // SYS_IRQ_ACK unmasks hardware IRQ at IOAPIC/GIC.
                let mut n = s.clone();
                n.irq_masked = false;
                n.pc = DriverPc::RedrainAfterAck;
                out.push(("driver:sys_irq_ack_unmask", n));
            }
            DriverPc::RedrainAfterAck => {
                // Re-check used ring after unmasking IRQ so an entry completed while masked
                // is not stranded before blocking on `SYS_NOTIFY_WAIT`.
                let mut n = s.clone();
                if n.used_ring_ready > 0 {
                    n.harvested += n.used_ring_ready;
                    n.used_ring_ready = 0;
                }
                if n.harvested == 2 {
                    n.pc = DriverPc::Done;
                    out.push(("driver:all_completed", n));
                } else {
                    n.pc = DriverPc::WaitNotify;
                    out.push(("driver:sleep_wait_notify", n));
                }
            }
            DriverPc::Done => {}
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        let total = s.total_to_submit + s.submitted_hw + s.used_ring_ready + s.harvested;
        if total != 2 {
            return Err(format!("Descriptor conservation violated: total={total} != 2"));
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.pc == DriverPc::Done && s.harvested == 2 && s.submitted_hw == 0 && s.used_ring_ready == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;

    #[test]
    fn formal_model_event_driver_ring_no_missed_irq() {
        let stats = check_progress(&EventDriverRingModel, 50_000)
            .expect("EventDriverRing formal model check failed");
        assert!(stats.states_explored >= 15);
    }
}
