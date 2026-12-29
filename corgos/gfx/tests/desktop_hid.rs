//! Host replay of the private radio endpoint. No controller, credentials
//! or capability syscalls are involved.
extern crate alloc;

#[path = "../../user/servers/src/desktop_hid.rs"]
pub mod desktop_hid;

use corgos_abi::{
    input::*,
    ipc::IpcMsg,
    posix::{EBUSY, EINVAL, EPERM},
};
use corgos_gfx::{
    blit::{DisplayGeometry, PixelOrder, Rotation},
    wayland::{Compositor, MAX_SEAT_EVENTS},
};
use desktop_hid::*;

const A: InputEvent = InputEvent::key(b'a' as u16, b'a', 0, true);
const B: InputEvent = InputEvent::key(b'b' as u16, b'b', 0, true);
const DRAG: InputEvent = InputEvent::mouse_move(3, 4, MOUSE_BTN_LEFT);

struct Fixture {
    seat: Seat,
    screen: Screen,
    comp: Compositor,
    wired: [bool; KEY_KP_ENTER as usize + 1],
}

impl Fixture {
    fn new() -> Self {
        let geom = DisplayGeometry::new(160, 120, 160, Rotation::Deg0, PixelOrder::Bgrx);
        Self {
            seat: Seat::default(),
            screen: Screen {
                now: 42,
                vt: 1,
                epoch: 2,
                client: false,
                active: false,
            },
            comp: Compositor::new(geom, false),
            wired: [false; KEY_KP_ENTER as usize + 1],
        }
    }

    fn call(&mut self, badge: u64, tag: u64, args: &[u64]) -> Result<u64, i32> {
        let mut msg = IpcMsg {
            badge,
            tag,
            ..IpcMsg::default()
        };
        msg.words[..args.len()].copy_from_slice(args);
        self.seat
            .handle(&msg, self.screen, &mut self.comp, &self.wired)
    }

    fn bind(&mut self) -> u64 {
        let grant = self.call(CONSOLE, AUTHORIZE, &[10, 1, 2]).unwrap();
        assert_ne!(grant, 0);
        assert_eq!(self.call(RADIO, BIND, &[2]), Ok(grant));
        grant
    }

    fn enter(&mut self, session: u64) {
        self.seat.enter(session);
        self.screen.client = true;
        self.screen.active = true;
    }

    fn report(&mut self, grant: u64, events: &[InputEvent]) -> Result<u64, i32> {
        let mut args = vec![grant];
        args.extend(events.iter().map(|ev| ev.to_u64s().0));
        self.call(RADIO, EVENTS, &args)
    }

    fn physical(&mut self, mut ev: InputEvent) {
        if ev.kind == INPUT_KEY {
            self.wired[ev.code as usize] = ev.is_pressed();
        }
        self.seat.wired(&mut ev);
        self.comp.push_input(ev);
    }

    fn pop(&mut self) -> Option<InputEvent> {
        self.seat.pop(&mut self.comp)
    }

    fn expire(&mut self) -> bool {
        self.seat.expire(self.screen, &mut self.comp, &self.wired)
    }
}

#[test]
fn only_a_console_can_authorize_one_selected_radio_once() {
    let mut f = Fixture::new();
    for badge in [0, RADIO, 3] {
        assert_eq!(f.call(badge, AUTHORIZE, &[10, 1, 2]), Err(-EPERM));
    }
    for args in [[0, 1, 2], [10, 0, 2], [10, 1, 3]] {
        assert_eq!(f.call(CONSOLE, AUTHORIZE, &args), Err(-EPERM));
    }
    assert_eq!(f.call(RADIO, BIND, &[2]), Err(-EPERM));
    f.screen.epoch = 3;
    assert_eq!(f.call(CONSOLE, AUTHORIZE, &[10, 1, 2]), Err(-EPERM));
    f.screen.epoch = 4;
    f.screen.client = true;
    assert_eq!(f.call(CONSOLE, AUTHORIZE, &[10, 1, 2]), Err(-EPERM));
    f.screen.client = false;
    let grant = f.call(CONSOLE, AUTHORIZE, &[10, 1, 2]).unwrap();
    assert_eq!(f.call(RADIO, BIND, &[1]), Err(-EPERM));
    assert_eq!(f.call(CONSOLE, BIND, &[2]), Err(-EPERM));
    assert_eq!(f.call(RADIO, BIND, &[2]), Ok(grant));
    assert_eq!(f.call(RADIO, BIND, &[2]), Err(-EPERM));
    assert_eq!(f.call(CONSOLE, AUTHORIZE, &[10, 1, 1]), Err(-EBUSY));
    assert_eq!(
        f.call(CONSOLE, EVENTS, &[grant, A.to_u64s().0]),
        Err(-EPERM)
    );
    assert_eq!(f.report(grant + 1, &[A]), Err(-EPERM));
    assert_eq!(f.call(RADIO, PING, &[grant]), Ok(0));
    assert_eq!(f.call(CONSOLE, ABORT, &[grant]), Ok(0));
    assert_eq!(f.report(grant, &[A]), Err(-EPERM));
}

#[test]
fn no_text_input_or_consent_across_login_vt_and_display_boundaries() {
    for transition in 0..5 {
        let mut f = Fixture::new();
        let grant = f.bind();
        assert_eq!(f.report(grant, &[A, DRAG]), Ok(0));
        assert_eq!(f.pop(), None);
        match transition {
            0 => f.enter(11),
            1 => {
                f.call(CONSOLE, LOGOUT, &[10]).unwrap();
            }
            2 => f.screen.vt = 0,
            3 => f.screen.epoch += 2, // Missed both a lock and an unlock.
            _ => {
                f.enter(10);
                f.seat.end_client();
            }
        }
        assert_eq!(f.report(grant, &[B]), Err(-EPERM));
        assert_eq!(f.pop(), None);
        assert_eq!(f.comp.cursor_buttons, 0);
    }
}

#[test]
fn disconnect_lock_or_lost_heartbeat_flushes_stale_presses_and_releases_once() {
    for transition in 0..4 {
        let mut f = Fixture::new();
        let grant = f.bind();
        f.enter(10);
        f.report(grant, &[A, DRAG, B]).unwrap();
        assert_eq!(f.pop(), Some(A));
        let mouse = f.pop().unwrap();
        assert_eq!(
            (mouse.kind, mouse.flags, mouse._pad),
            (INPUT_MOUSE_MOVE, 1, 0)
        );
        assert_eq!(f.comp.cursor_buttons, 1);
        match transition {
            0 => {
                f.call(RADIO, CLOSE, &[grant]).unwrap();
            }
            1 => {
                f.screen.epoch += 1;
                assert!(f.expire());
            }
            2 => {
                let wait = f.seat.wait_ns(f.screen.now, 0);
                assert!(wait > PING_NS);
                assert_eq!(f.seat.wait_ns(f.screen.now, 1), 1);
                f.screen.now += wait;
                assert!(f.expire());
                assert_eq!(f.seat.wait_ns(f.screen.now, 0), 0);
            }
            _ => {
                f.call(CONSOLE, LOGOUT, &[10]).unwrap();
            }
        }
        assert_eq!(f.comp.cursor_buttons, 0);
        assert_eq!(f.call(RADIO, CLOSE, &[grant]), Err(-EPERM));
        assert_eq!(f.pop(), Some(InputEvent::key(A.code, 0, 0, false)));
        let mouse = f.pop().unwrap();
        assert_eq!((mouse.kind, mouse.flags), (INPUT_MOUSE_MOVE, 0));
        assert_eq!(f.pop(), None);
    }
}

#[test]
fn queue_pressure_releases_controls_without_evicting_local_events() {
    let mut f = Fixture::new();
    let grant = f.bind();
    f.enter(10);
    f.report(grant, &[A, DRAG]).unwrap();
    f.pop().unwrap();
    f.pop().unwrap();
    for _ in 0..MAX_SEAT_EVENTS {
        f.physical(B);
    }
    assert_eq!(f.report(grant, &[DRAG]), Err(-EBUSY));
    assert_eq!(f.call(RADIO, PING, &[grant]), Err(-EPERM));
    assert_eq!(f.comp.seat_events.len(), MAX_SEAT_EVENTS);
    assert_eq!(f.pop(), Some(InputEvent::key(A.code, 0, 0, false)));
    assert_eq!(f.pop().unwrap().flags, 0);
    for _ in 0..MAX_SEAT_EVENTS {
        assert_eq!(f.pop(), Some(B));
    }
    assert_eq!(f.pop(), None);
}

#[test]
fn wired_keys_and_buttons_survive_radio_teardown() {
    let mut f = Fixture::new();
    let grant = f.bind();
    f.enter(10);
    f.physical(A);
    f.physical(InputEvent::mouse_move(1, 0, MOUSE_BTN_RIGHT));
    assert_eq!(f.pop(), Some(A));
    assert_eq!(f.pop().unwrap().flags, MOUSE_BTN_RIGHT);
    f.report(grant, &[A, DRAG]).unwrap();
    assert_eq!(f.pop().unwrap().flags, MOUSE_BTN_LEFT | MOUSE_BTN_RIGHT);
    f.call(RADIO, CLOSE, &[grant]).unwrap();
    assert_eq!(f.comp.cursor_buttons, MOUSE_BTN_RIGHT);
    assert_eq!(f.pop().unwrap().flags, MOUSE_BTN_RIGHT);
    assert_eq!(f.pop(), None);
}

#[test]
fn a_queued_physical_press_survives_revocation_of_overlapping_radio_buttons() {
    let mut f = Fixture::new();
    let grant = f.bind();
    f.enter(10);
    f.report(grant, &[A, DRAG]).unwrap();
    assert_eq!(f.seat.wired_buttons(), 0);
    f.physical(A);
    f.physical(DRAG);
    assert_eq!(f.seat.wired_buttons(), MOUSE_BTN_LEFT);
    f.call(RADIO, CLOSE, &[grant]).unwrap();
    assert_eq!(f.pop(), Some(A));
    let mouse = f.pop().unwrap();
    assert_eq!((mouse.flags, mouse._pad), (MOUSE_BTN_LEFT, 0));
    assert_eq!(f.pop(), None);
}

#[test]
fn a_wireless_motion_cannot_coalesce_with_a_local_button_press() {
    let mut f = Fixture::new();
    let grant = f.bind();
    f.enter(10);
    f.report(grant, &[DRAG]).unwrap();
    f.physical(DRAG);
    f.call(RADIO, CLOSE, &[grant]).unwrap();
    let mouse = f.pop().unwrap();
    assert_eq!((mouse.flags, mouse._pad), (MOUSE_BTN_LEFT, 0));
    assert_eq!(f.pop(), None);
}

#[test]
fn nonce_survives_rebinding_in_the_same_clock_tick() {
    let mut f = Fixture::new();
    let before = f.bind();
    f.call(RADIO, CLOSE, &[before]).unwrap();
    let after = f.bind();
    assert_ne!(before, after);
    assert_eq!(f.call(RADIO, CLOSE, &[before]), Err(-EPERM));
    assert_eq!(f.call(RADIO, PING, &[after]), Ok(0));
}

#[test]
fn heartbeats_renew_the_lease_and_non_hid_commands_never_reach_the_seat() {
    let mut f = Fixture::new();
    let grant = f.bind();
    f.enter(10);
    for _ in 0..32 {
        f.screen.now += PING_NS;
        assert_eq!(f.call(RADIO, PING, &[grant]), Ok(0));
        assert!(!f.expire());
    }
    assert_eq!(
        f.report(grant, &[A, InputEvent::audio_changed(100, false)]),
        Err(-EINVAL)
    );
    assert_eq!(f.pop(), None);
    assert_eq!(f.report(grant, &[A]), Err(-EPERM));
}
