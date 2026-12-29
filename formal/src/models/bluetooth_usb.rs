//! Two USB radios on one host, two leases each, one EP0 command and one
//! interrupt transfer per lease. The first lease can fail at any stage.
//! The replacement must receive its own event before release. Progress
//! assumes that a matching Disable Slot can eventually succeed. As in xhcid,
//! a successful drop/disable fences DMA, but queued completions still need
//! purging before the same slot and transfer ring address can be reused.

use crate::model_checker::{check_progress, FormalModel};
use corgos_abi::{
    bt_usb::{EVENT, IDLE_NS, SEND_COMMAND},
    posix::{EAGAIN, ENODEV, ETIMEDOUT},
};
use corgos_usb::{
    bt_hci::{classify, Ports},
    descriptors::UsbDeviceDescriptor,
    xhci_hcd::{XhciEvent, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS},
};
use std::collections::VecDeque;

#[allow(dead_code)]
#[path = "../../../corgos/user/servers/src/bin/xhcid/bt_io.rs"]
mod bt_io;
#[allow(dead_code)]
#[path = "../../../corgos/user/servers/src/bin/xhcid/events.rs"]
mod events;
use bt_io::Pipes;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum Phase {
    #[default]
    Free,
    Command,
    CloseBusy,
    Open,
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Policy {
    Normal,
    StalledSibling,
    FreeOnTimeout,
    SkipPurge,
    NeverDisable,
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
            if radio.phase == Free {
                if radio.round < 2 {
                    let mut n = *s;
                    n.dma[i] = radio.round + 1;
                    n.radio[i] = Radio {
                        round: n.dma[i],
                        phase: Command,
                        input: Input::Posted,
                    };
                    out.push(("lease slot and post transfers", n));
                }
                continue;
            }
            if radio.input == Input::Posted && s.queued[i] == 0 {
                let mut n = *s;
                n.queued[i] = radio.round;
                out.push(("interrupt before DMA fence", n));
            }
            if matches!(radio.phase, Dropping | Quarantined) {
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
                        if self.policy != Policy::SkipPurge {
                            n.queued[i] = 0;
                        }
                    } else {
                        n.radio[i].phase = Quarantined;
                        if self.policy == Policy::FreeOnTimeout && result.is_err() {
                            n.dma[i] = 0;
                        }
                    }
                    out.push(("drop endpoints or disable quarantined slot", n));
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
                    n.radio[i].phase = Dropping;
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
                        Dropping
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
            if (radio.phase != Phase::Free) != (s.dma[i] != 0)
                || (s.dma[i] != 0 && s.dma[i] != radio.round)
            {
                return Err("DMA released before matching drop or disable".into());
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
        let stats = check_progress(&Usb::new(policy), 4096).unwrap();
        println!("{policy:?}: {stats:?}");
    }
}

#[test]
fn omitted_release_rules_have_counterexamples() {
    for (policy, message) in [
        (Policy::FreeOnTimeout, "DMA released"),
        (Policy::SkipPurge, "stale completion"),
        (Policy::NeverDisable, "No path to a valid terminal"),
    ] {
        let error = check_progress(&Usb::new(policy), 4096).unwrap_err();
        assert!(error.contains(message), "{error}");
    }
}
