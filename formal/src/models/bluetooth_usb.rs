//! Two USB radios on one host, two leases each, one EP0 command and one
//! interrupt transfer per lease. The first lease can fail at any stage.
//! The replacement must receive its own event before release. Progress
//! assumes that a matching Disable Slot can eventually succeed. Slot 1
//! models the dedicated Barrot. Only a healthy close can park its rings.
//! Slot 2 always drops them. A stopped endpoint can still reference old
//! buffers when restarted, so parking also needs verified dequeue pointers.
//! We model command outcomes and context readbacks, not USB packet toggles,
//! physical timing or controller cache behavior.

use crate::model_checker::{check_progress, FormalModel};
use corgos_abi::{
    bt_usb::{EVENT, IDLE_NS, SEND_COMMAND},
    posix::{EAGAIN, ENODEV, ETIMEDOUT},
};
use corgos_usb::{
    bt_hci::{classify, Ports},
    descriptors::UsbDeviceDescriptor,
    xhci_hcd::{ProducerRing, XhciEvent, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS},
};
use std::collections::VecDeque;

#[allow(dead_code)]
#[path = "../../../corgos/user/servers/src/bin/xhcid/bt_io.rs"]
mod bt_io;
#[allow(dead_code)]
#[path = "../../../corgos/user/servers/src/bin/xhcid/events.rs"]
mod events;
use bt_io::Pipes;

const MAX_STATES: usize = 8192;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum Phase {
    #[default]
    Free,
    Command,
    CloseBusy,
    Open,
    Stopping {
        park: bool,
    },
    Repositioning,
    Parked,
    InvalidPark,
    Dropping,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum Input {
    #[default]
    Posted,
    Ready,
    Read,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct Radio {
    round: u8,
    phase: Phase,
    input: Input,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct State {
    radio: [Radio; 2],
    // Independent ownership records. Only the model knows which lease
    // generated a queued completion. Hardware reports slot, DCI and TRB.
    dma: [u8; 2],
    queued: [u8; 2],
    // DCI masks. Stop fences execution, Set TR Dequeue fences reuse.
    running: [u32; 2],
    stale: [u32; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Policy {
    Normal,
    StalledSibling,
    FreeOnTimeout,
    SkipPurge,
    NeverDisable,
    DropRunning,
    IgnoreCycle,
}

struct Usb {
    ports: Ports,
    policy: Policy,
}

fn transfer(slot_id: u8, dci: u8, trb_pa: u64, residual: u32) -> XhciEvent {
    XhciEvent::Transfer {
        slot_id,
        dci,
        trb_pa,
        cc: if residual == 0 {
            CC_SUCCESS
        } else {
            CC_SHORT_PACKET
        },
        residual,
    }
}

impl Usb {
    fn new(policy: Policy) -> Self {
        let dev = UsbDeviceDescriptor {
            b_device_class: 0xe0,
            b_device_sub_class: 1,
            b_device_protocol: 1,
            b_max_packet_size0: 64,
            ..Default::default()
        };
        #[rustfmt::skip]
        let raw = [
            9, 2, 39, 0, 1, 1, 0, 0x80, 50,
            9, 4, 0, 0, 3, 0xe0, 1, 1, 0,
            7, 5, 0x81, 3, 16, 0, 1,
            7, 5, 0x82, 2, 64, 0, 0,
            7, 5, 0x02, 2, 64, 0, 0,
        ];
        Self {
            ports: classify(&dev, &raw, 1).unwrap(),
            policy,
        }
    }

    // Reconstruct the real pipes at this abstract state, then service one
    // batch. Include a late TRB and a sibling on the same endpoint numbers.
    fn service(&self, state: &State, i: usize, status: bool) -> Pipes {
        let radio = state.radio[i];
        let slot = i as u8 + 1;
        let generation = (radio.round as u64 - 1) * 2 + u64::from(slot);
        let mut pipes = Pipes::new(slot, self.ports, generation, 0);
        let mut size = 0;
        pipes
            .arm(|index, _, len| {
                if index == 0 {
                    size = len as u32;
                }
                Ok(0x1000 + index as u64 * 0x1000)
            })
            .unwrap();
        let command = matches!(radio.phase, Phase::Command | Phase::CloseBusy);
        if command {
            pipes
                .send(SEND_COMMAND, &[3, 12, 0], 0, |_| Ok(0x3020))
                .unwrap();
        }
        assert_eq!(pipes.claim(generation, 1), Ok(()));
        for other in 0..=4 {
            if other != generation {
                assert_eq!(pipes.claim(other, 2), Err(-ENODEV));
            }
        }
        let deadline = if command { 1_000_000_000 } else { 1 + IDLE_NS };
        assert_eq!(pipes.deadline(), deadline);
        assert_eq!(pipes.claim(generation, deadline), Err(-ETIMEDOUT));

        let mut pending = VecDeque::from([transfer(slot, 3, 0x0ff0, size - 1)]);
        let sibling = transfer(3 - slot, 3, 0x1000, size - 2);
        if state.queued[1 - i] != 0 {
            pending.push_back(sibling);
        }
        if command {
            pending.push_back(transfer(slot, 1, 0x2f00, 0));
            if status {
                pending.push_back(transfer(slot, 1, 0x3020, 0));
            }
        }
        let ready = radio.input == Input::Ready || state.queued[i] != 0;
        if ready {
            pending.push_back(transfer(slot, 3, 0x1000, size - 6));
        }
        pipes.collect(&mut pending).unwrap();
        assert_eq!(pipes.commanding(), command && !status);
        assert_eq!(pipes.readable(), ready);
        if state.queued[1 - i] != 0 {
            assert_eq!(pending.pop_front(), Some(sibling));
        }
        assert!(pending.is_empty());
        pipes
    }

    // One checked command per endpoint, in the driver's endpoint order.
    // A Halted endpoint requires Reset and forces the ordinary Drop path.
    fn stop_or_park(&self, s: &State, i: usize, out: &mut Vec<(&'static str, State)>) {
        use Phase::*;
        let slot = i as u8 + 1;
        let phase = s.radio[i].phase;
        let park = phase == Repositioning;
        let mask = if park { s.stale[i] } else { s.running[i] };
        let ep = self
            .ports
            .endpoints()
            .into_iter()
            .find(|ep| mask & (1 << ep.dci) != 0)
            .unwrap();
        let bit = 1 << ep.dci;
        let ring = ProducerRing {
            va: 0,
            pa: 0x1_0000_0000 + u64::from(ep.dci) * 4096,
            enq: 1,
            cycle: s.radio[i].round == 1,
        };
        let cursor = ring.pa + 16 + u64::from(ring.cycle);
        let context = |state, deq: u64| [state, 0, deq as u32, (deq >> 32) as u32, 0];
        let stopped = context(3, if park { cursor } else { ring.pa });
        let wrong_cycle = context(3, cursor ^ 1);
        let success = Ok((slot, CC_SUCCESS));
        for (result, ctx, valid) in [
            (success, stopped, true),
            (success, wrong_cycle, !park),
            (success, context(3, cursor ^ 16), !park),
            (success, context(1, cursor), false),
            (success, context(3, ring.pa + 4096), false),
            (Ok((3 - slot, CC_SUCCESS)), stopped, true),
            (Err(-ETIMEDOUT), stopped, true),
        ] {
            let mut n = *s;
            let checked = bt_io::stopped_ring(Some(ring), ctx, park);
            assert_eq!(checked, valid);
            let skip_cycle =
                self.policy == Policy::IgnoreCycle && park && ctx == wrong_cycle && mask == bit;
            if !events::completed(slot, result) || !(checked || skip_cycle) {
                n.radio[i].phase = Quarantined;
                // Once the controller's state is uncertain, conservatively
                // treat every ring as live until confirmed Disable Slot.
                n.running[i] = self.ports.mask();
                n.stale[i] = self.ports.mask();
                out.push(("stop or dequeue failed, retain DMA until disable", n));
            } else if park {
                if ctx == stopped {
                    n.stale[i] &= !bit;
                }
                if mask == bit {
                    n.radio[i].phase = Parked;
                    n.dma[i] = 0;
                    if self.policy != Policy::SkipPurge {
                        n.queued[i] = 0;
                    }
                }
                out.push(("verify stopped producer pointer and cycle", n));
            } else {
                n.running[i] &= !bit;
                if n.running[i] == 0 {
                    n.radio[i].phase = if matches!(phase, Stopping { park: true }) {
                        Repositioning
                    } else {
                        Dropping
                    };
                }
                out.push(("verify endpoint stopped in owned ring", n));
                if matches!(phase, Stopping { park: true }) {
                    n.radio[i].phase = if n.running[i] == 0 {
                        Dropping
                    } else {
                        Stopping { park: false }
                    };
                    out.push(("halted endpoint reset precludes parking", n));
                }
            }
        }
    }
}

impl FormalModel for Usb {
    type State = State;

    fn name(&self) -> &'static str {
        "Bluetooth USB leases"
    }

    fn initial_states(&self) -> Vec<State> {
        let mut s = State::default();
        if self.policy == Policy::StalledSibling {
            // The first controller never acknowledges Disable Slot. Its
            // outstanding completion and DMA stay pinned throughout.
            s.radio[0].round = 1;
            s.radio[0].phase = Phase::Quarantined;
            s.dma[0] = 1;
            s.queued[0] = 1;
            s.running[0] = self.ports.mask();
            s.stale[0] = self.ports.mask();
        }
        vec![s]
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Phase::*;
        let mut out = Vec::new();
        for (i, &radio) in s.radio.iter().enumerate() {
            if i == 0 && self.policy == Policy::StalledSibling {
                continue;
            }
            let slot = i as u8 + 1;
            if matches!(radio.phase, Free | Parked) {
                if radio.round < 2 {
                    let mut n = *s;
                    if radio.phase == Parked {
                        // Failed revalidation retires the device. There is
                        // no live link, but Disable Slot still owns the rings.
                        n.radio[i].phase = InvalidPark;
                        out.push(("parked context changed before reuse", n));
                    }
                    n.dma[i] = radio.round + 1;
                    n.running[i] = self.ports.mask();
                    n.stale[i] = self.ports.mask();
                    n.radio[i] = Radio {
                        round: n.dma[i],
                        phase: Command,
                        input: Input::Posted,
                    };
                    out.push(("lease slot and post transfers", n));
                }
                if radio.phase == Free {
                    continue;
                }
            }
            if radio.input == Input::Posted
                && s.queued[i] == 0
                && s.running[i] & (1 << self.ports.event.dci) != 0
            {
                let mut n = *s;
                n.queued[i] = radio.round;
                out.push(("interrupt before DMA fence", n));
            }
            if matches!(radio.phase, Stopping { .. } | Repositioning) {
                self.stop_or_park(s, i, &mut out);
                continue;
            }
            if matches!(radio.phase, Dropping | Quarantined | Parked | InvalidPark) {
                for result in [
                    Ok((slot, CC_SUCCESS)),
                    Ok((3 - slot, CC_SUCCESS)),
                    Ok((slot, CC_STALL)),
                    Err(-ETIMEDOUT),
                ] {
                    if self.policy == Policy::NeverDisable
                        && radio.phase == Quarantined
                        && result == Ok((slot, CC_SUCCESS))
                    {
                        continue;
                    }
                    let mut n = *s;
                    if events::completed(slot, result) {
                        assert_eq!(result, Ok((slot, CC_SUCCESS)));
                        n.radio[i].phase = Free;
                        n.dma[i] = 0;
                        n.running[i] = 0;
                        n.stale[i] = 0;
                        if self.policy != Policy::SkipPurge {
                            n.queued[i] = 0;
                        }
                    } else {
                        n.radio[i].phase = if matches!(radio.phase, Parked | InvalidPark) {
                            InvalidPark
                        } else {
                            Quarantined
                        };
                        if self.policy == Policy::FreeOnTimeout && result.is_err() {
                            n.dma[i] = 0;
                        }
                    }
                    out.push(("drop endpoints or disable slot", n));
                }
                continue;
            }

            let mut pipes = self.service(s, i, false);
            let mut batch = *s;
            if s.queued[i] != 0 {
                batch.queued[i] = 0;
                batch.radio[i].input = Input::Ready;
                out.push(("collect interrupt", batch));
            }
            if pipes.commanding() {
                self.service(s, i, true);
                batch.radio[i].phase = Open;
                out.push(("EP0 status and pending interrupts", batch));
            }
            if radio.input == Input::Ready {
                let mut n = *s;
                assert_eq!(pipes.recv(), Ok((EVENT, 0, 6)));
                assert_eq!(pipes.recv(), Err(-EAGAIN));
                n.radio[i].input = Input::Read;
                out.push(("deliver once", n));
            }
            if radio.round == 1 || radio.input == Input::Read {
                let mut n = *s;
                if pipes.commanding() {
                    n.radio[i].phase = CloseBusy;
                    out.push(("client retries close after EP0", n));
                } else {
                    n.radio[i].phase = if self.policy == Policy::DropRunning {
                        Dropping
                    } else {
                        Stopping { park: i == 0 }
                    };
                    out.push(("detach", n));
                }
                pipes.retire();
                for generation in 1..=4 {
                    assert_eq!(pipes.claim(generation, 0), Err(-ENODEV));
                }
                if radio.round == 1 {
                    let mut n = *s;
                    n.radio[i].phase = if pipes.commanding() {
                        Quarantined
                    } else {
                        Stopping { park: false }
                    };
                    out.push(("expire lease", n));
                    n.radio[i].phase = Quarantined;
                    out.push(("unplug before disable", n));
                }
            }
        }
        out
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        if self.policy == Policy::StalledSibling && (s.dma[0], s.queued[0]) != (1, 1) {
            return Err("sibling lost its DMA or completion".into());
        }
        for (i, radio) in s.radio.iter().enumerate() {
            use Phase::*;
            let released = matches!(radio.phase, Free | Parked | InvalidPark);
            if released != (s.dma[i] == 0) || (s.dma[i] != 0 && s.dma[i] != radio.round) {
                return Err("DMA released before matching park, drop or disable".into());
            }
            if (released || matches!(radio.phase, Dropping | Repositioning)) && s.running[i] != 0 {
                return Err("running endpoint at drop or park".into());
            }
            if released && s.stale[i] != 0 {
                return Err("old TRB reachable after transfer buffer release".into());
            }
            if s.queued[i] != 0 && (s.queued[i] != s.dma[i] || radio.input != Input::Posted) {
                return Err("stale completion survived ring release".into());
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        s.radio[usize::from(self.policy == Policy::StalledSibling)..]
            .iter()
            .all(|r| r.round == 2 && r.input == Input::Read && r.phase == Phase::Free)
    }
}

#[test]
fn both_radios_can_recover_and_drain() {
    for policy in [Policy::Normal, Policy::StalledSibling] {
        let stats = check_progress(&Usb::new(policy), MAX_STATES).unwrap();
        println!("{policy:?}: {stats:?}");
    }
}

#[test]
fn omitted_release_rules_have_counterexamples() {
    for (policy, message) in [
        (Policy::FreeOnTimeout, "DMA released"),
        (Policy::SkipPurge, "stale completion"),
        (Policy::NeverDisable, "No path to a valid terminal"),
        (Policy::DropRunning, "running endpoint"),
        (Policy::IgnoreCycle, "old TRB reachable"),
    ] {
        let error = check_progress(&Usb::new(policy), MAX_STATES).unwrap_err();
        assert!(error.contains(message), "{error}");
    }
}
