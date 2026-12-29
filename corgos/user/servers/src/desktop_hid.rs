//! Private, synchronous desktop HID endpoint. A Bluetooth service never maps
//! the console ring. The compositor independently enforces the login, VT,
//! lock epoch and short lease, including if the producer disappears.
use alloc::collections::VecDeque;
use corgos_abi::{
    bt_control::MAX_RADIOS,
    cap::CapId,
    input::*,
    ipc::IpcMsg,
    posix::{EBUSY, EINVAL, EPERM},
};
use corgos_gfx::wayland::{Compositor, MAX_SEAT_EVENTS};

pub const SLOT: CapId = 54;
// Sender badges installed by init. Neither sender can mint the other's badge.
pub const CONSOLE: u64 = 1;
pub const RADIO: u64 = 2;
pub const AUTHORIZE: u64 = 1;
pub const LOGOUT: u64 = 2;
pub const ABORT: u64 = 3;
pub const BIND: u64 = 4;
pub const EVENTS: u64 = 5;
pub const PING: u64 = 6;
pub const CLOSE: u64 = 7;
pub const IPC_NS: u64 = 100_000_000;
pub const PING_NS: u64 = 250_000_000;
const LEASE_NS: u64 = 2_000_000_000;
const KEYS: usize = KEY_KP_ENTER as usize + 1;
// Private seat-queue provenance, cleared before any Wayland reply.
const WIRELESS: u32 = 1 << 31;
const WIRED_MOUSE: u32 = 1 << 30;

#[derive(Clone, Copy)]
pub struct Screen {
    pub now: u64,
    pub vt: usize,
    pub epoch: u32,
    pub client: bool,
    pub active: bool,
}

struct Grant {
    id: u64,
    session: u64,
    radio: u64,
    vt: usize,
    epoch: u32,
    deadline: u64,
    bound: bool,
}

pub struct Seat {
    grant: Option<Grant>,
    last_grant: u64,
    held: [bool; KEYS],
    // Only synthesize releases for presses actually delivered to a client.
    delivered: [bool; KEYS],
    buttons: u8,
    wired_buttons: u8,
    delivered_buttons: u8,
    releases: VecDeque<InputEvent>,
}

impl Default for Seat {
    fn default() -> Self {
        Self {
            grant: None,
            last_grant: 0,
            held: [false; KEYS],
            delivered: [false; KEYS],
            buttons: 0,
            wired_buttons: 0,
            delivered_buttons: 0,
            releases: VecDeque::new(),
        }
    }
}

impl Seat {
    /// Preserve an existing hotplug deadline. Zero denotes no deadline.
    pub fn wait_ns(&self, now: u64, other: u64) -> u64 {
        let Some(grant) = &self.grant else {
            return other;
        };
        let due = grant.deadline.saturating_sub(now).max(1);
        if other == 0 {
            due
        } else {
            due.min(other)
        }
    }

    /// Called on the trusted display-enter request, before accepting input.
    pub fn enter(&mut self, session: u64) {
        if self
            .grant
            .as_ref()
            .is_some_and(|g| g.session != session || !g.bound)
        {
            self.end_client();
        }
    }

    /// Never carry consent, buffered presses, or releases to another client.
    pub fn end_client(&mut self) {
        *self = Self {
            last_grant: self.last_grant,
            ..Self::default()
        };
    }

    pub fn lock_changed(&mut self) -> bool {
        self.wired_buttons = 0;
        self.delivered_buttons = 0;
        !self.releases.is_empty()
    }

    /// Called on every wake, before handling IPC and on the lease deadline.
    pub fn expire(&mut self, screen: Screen, comp: &mut Compositor, wired: &[bool; KEYS]) -> bool {
        if self.grant.as_ref().is_some_and(|g| {
            g.deadline <= screen.now || g.vt != screen.vt || g.epoch != screen.epoch
        }) {
            self.revoke(comp, wired);
            return true;
        }
        false
    }

    pub fn handle(
        &mut self,
        msg: &IpcMsg,
        screen: Screen,
        comp: &mut Compositor,
        wired: &[bool; KEYS],
    ) -> Result<u64, i32> {
        self.expire(screen, comp, wired);
        if msg.cap_count != 0 {
            return Err(-EINVAL);
        }
        let [id, vt, radio, a, b, c] = msg.words;
        if msg.badge == CONSOLE {
            match msg.tag {
                AUTHORIZE
                    if id > 0
                        && vt == screen.vt as u64
                        && radio < MAX_RADIOS as u64
                        && [a, b, c] == [0; 3]
                        && !screen.client
                        && !screen.active
                        && screen.epoch & 1 == 0 =>
                {
                    if self.grant.is_some() {
                        return Err(-EBUSY);
                    }
                    // An identifier for stale messages, not an authorization secret.
                    let nonce = screen
                        .now
                        .max(self.last_grant.checked_add(1).ok_or(-EBUSY)?);
                    self.last_grant = nonce;
                    self.grant = Some(Grant {
                        id: nonce,
                        session: id,
                        radio,
                        vt: screen.vt,
                        epoch: screen.epoch,
                        deadline: screen.now.saturating_add(LEASE_NS),
                        bound: false,
                    });
                    return Ok(nonce);
                }
                LOGOUT | ABORT if msg.words[1..] == [0; 5] => {
                    if self
                        .grant
                        .as_ref()
                        .is_some_and(|g| id == if msg.tag == LOGOUT { g.session } else { g.id })
                    {
                        self.revoke(comp, wired);
                    }
                    return Ok(0);
                }
                _ => return Err(-EPERM),
            }
        }
        if msg.badge != RADIO || screen.epoch & 1 != 0 {
            return Err(-EPERM);
        }
        let grant = self.grant.as_mut().ok_or(-EPERM)?;
        if msg.tag == BIND && !grant.bound && grant.radio == id && msg.words[1..] == [0; 5] {
            grant.bound = true;
            return Ok(grant.id);
        }
        if !grant.bound || grant.id != id {
            return Err(-EPERM);
        }
        grant.deadline = screen.now.saturating_add(LEASE_NS);
        let result = match msg.tag {
            CLOSE if msg.words[1..] == [0; 5] => {
                self.revoke(comp, wired);
                return Ok(0);
            }
            PING if msg.words[1..] == [0; 5] => Ok(()),
            EVENTS if vt != 0 => self.batch(&msg.words[1..], screen, comp, wired),
            _ => Err(-EINVAL),
        };
        if result.is_err() {
            self.revoke(comp, wired);
        }
        result.map(|_| 0)
    }

    fn batch(
        &mut self,
        words: &[u64],
        screen: Screen,
        comp: &mut Compositor,
        wired: &[bool; KEYS],
    ) -> Result<(), i32> {
        // Text-mode reports are discarded, never replayed into a new desktop.
        if !screen.active || !screen.client {
            return Ok(());
        }
        // Wireless traffic may not evict an older local event. Revocation has
        // an independent release queue, so it needs no free compositor slots.
        if comp.seat_events.len() + words.len() > MAX_SEAT_EVENTS {
            return Err(-EBUSY);
        }
        let mut end = false;
        for &word in words {
            if word == 0 {
                end = true;
                continue;
            }
            if end {
                return Err(-EINVAL);
            }
            let mut ev = InputEvent::from_u64s(word, screen.now / 1_000_000);
            ev._pad = WIRELESS;
            match ev.kind {
                INPUT_KEY
                    if ev.code != 0
                        && ev.code <= KEY_KP_ENTER
                        && ev.flags & !31 == 0
                        && (0..=127).contains(&ev.dx)
                        && ev.dy == 0 =>
                {
                    let i = ev.code as usize;
                    if wired[i] || self.held[i] == ev.is_pressed() {
                        continue;
                    }
                    self.held[i] = ev.is_pressed();
                }
                INPUT_MOUSE_MOVE | INPUT_MOUSE_SCROLL if ev.code == 0 && ev.flags <= 7 => {
                    if ev.kind == INPUT_MOUSE_MOVE {
                        self.buttons = ev.flags;
                        ev._pad |= u32::from(ev.flags);
                    }
                    ev.flags |= self.wired_buttons;
                }
                _ => return Err(-EINVAL),
            }
            // Directly to the graphical seat, never through VT, global hotkey,
            // idle-lock activity or console credential handling.
            comp.push_input(ev);
        }
        Ok(())
    }

    /// Merge physical buttons without allowing one device to release another's.
    pub fn wired_buttons(&self) -> u8 {
        self.wired_buttons
    }

    pub fn wired(&mut self, ev: &mut InputEvent) {
        // A real keyboard takes precedence on a colliding usage. Suppressing
        // its break while a wireless make is pending can leave a stuck key.
        if ev.kind == INPUT_KEY && ev.is_pressed() && (ev.code as usize) < KEYS {
            self.held[ev.code as usize] = false;
        }
        if ev.kind == INPUT_MOUSE_MOVE || ev.kind == INPUT_MOUSE_SCROLL {
            if ev.kind == INPUT_MOUSE_MOVE {
                self.wired_buttons = ev.flags;
            }
            if self.buttons != 0 {
                ev._pad = WIRED_MOUSE | u32::from(ev.flags);
                ev.flags |= self.buttons;
            }
        }
    }

    pub fn pop(&mut self, comp: &mut Compositor) -> Option<InputEvent> {
        if let Some(release) = self.releases.pop_front() {
            return Some(release);
        }
        let mut ev = comp.pop_seat_event()?;
        if ev.kind == INPUT_KEY && (ev.code as usize) < KEYS {
            self.delivered[ev.code as usize] = ev._pad == WIRELESS && ev.is_pressed();
        } else if ev.kind == INPUT_MOUSE_MOVE {
            self.delivered_buttons = if ev._pad & WIRELESS != 0 {
                ev._pad as u8
            } else if ev._pad & WIRED_MOUSE != 0 {
                ev.flags & !(ev._pad as u8)
            } else {
                0
            };
        }
        ev._pad = 0;
        Some(ev)
    }

    fn revoke(&mut self, comp: &mut Compositor, wired: &[bool; KEYS]) {
        self.grant = None;
        comp.seat_events.retain_mut(|ev| {
            if ev._pad & WIRED_MOUSE != 0 {
                ev.flags = ev._pad as u8;
                ev._pad = 0;
            }
            ev._pad & WIRELESS == 0
        });
        // A new grant is only possible in text mode. At most one release
        // per key plus a button update can be pending for this client.
        for (code, &down) in self.delivered.iter().enumerate() {
            if down && !wired[code] {
                self.releases
                    .push_back(InputEvent::key(code as u16, 0, 0, false));
            }
        }
        if self.delivered_buttons & !self.wired_buttons != 0 {
            self.releases.push_back(InputEvent::mouse_move(
                comp.cursor_x as i16,
                comp.cursor_y as i16,
                self.wired_buttons,
            ));
        }
        comp.cursor_buttons = self.wired_buttons;
        self.held.fill(false);
        self.delivered.fill(false);
        self.buttons = 0;
        self.delivered_buttons = 0;
    }
}
