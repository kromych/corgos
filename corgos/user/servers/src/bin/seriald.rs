//! Userspace console and serial TTY driver (`seriald`).
//!
//! Supports three interrupt-driven hardware backends selected via `ServerBootConfig`:
//! - VirtIO 1.0 Modern Console (`virtio-serial-pci` / `virtconsole`) using DMA buffers
//!   on `receiveq` (VQ 0) and `transmitq` (VQ 1).
//! - x86_64 fallback: 16550A UART via `SYS_IOPORT_IN`/`SYS_IOPORT_OUT` and IOAPIC IRQ.
//! - AArch64 fallback: PrimeCell PL011 UART via mapped MMIO and GICv3 SPI.
//!
//! Sleeps in `SYS_EVENT_WAIT([irq_notif, svc_ep])` between hardware interrupts and IPC
//! requests (`SerialRead`, `SerialWrite`, `SerialSetMode`, `Poll`), implementing basic
//! canonical line editing, CR-to-LF translation, and echo in `TtyState`.
//!
//! Limitations: RX and TX ring buffers are fixed at 8 KiB and 64 KiB (excess bytes are
//! dropped when full), and line discipline supports canonical line editing plus `Ctrl-C`
//! (`SIGINT`) foreground termination rather than full `SIGTSTP`/`termios` job control.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

#[path = "seriald/lock.rs"]
mod lock;
#[path = "seriald/microphone.rs"]
mod microphone;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use corgos_abi::boot::{
    SERIAL_GOP_FB, SERIAL_PL011_MMIO, SERIAL_UART16550_IO, SERIAL_VIRTIO_CONSOLE,
};
use corgos_abi::cap::{CapId, CapKind, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::input::{
    InputEvent, Ps2MouseDecoder, INPUT_KEY, KEY_BS, KEY_CAPSLOCK, KEY_DELETE, KEY_DOWN, KEY_END,
    KEY_ENTER, KEY_ESC, KEY_F1, KEY_F10, KEY_F11, KEY_F12, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6,
    KEY_F7, KEY_F8, KEY_F9, KEY_HOME, KEY_INSERT, KEY_KP_0, KEY_KP_1, KEY_KP_2, KEY_KP_3, KEY_KP_4,
    KEY_KP_5, KEY_KP_6, KEY_KP_7, KEY_KP_8, KEY_KP_9, KEY_KP_ADD, KEY_KP_DECIMAL, KEY_KP_DIVIDE,
    KEY_KP_ENTER, KEY_KP_MULTIPLY, KEY_KP_SUBTRACT, KEY_LALT, KEY_LCTRL, KEY_LEFT, KEY_LSHIFT,
    KEY_LSUPER, KEY_MENU, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_MOD_SUPER, KEY_NUMLOCK,
    KEY_PAUSE, KEY_PGDN, KEY_PGUP, KEY_PRINTSCREEN, KEY_RALT, KEY_RCTRL, KEY_RIGHT, KEY_RSHIFT,
    KEY_RSUPER, KEY_SCROLLLOCK, KEY_TAB, KEY_UP,
};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::PosixOp;
use corgos_abi::vm::VmPerms;
use corgos_audio::protocol::{AUDIO_OP_ADJUST_VOLUME, AUDIO_OP_TOGGLE_MUTE};
use corgos_elf_posix::console_lock::IdleWatch;
use corgos_servers::input_ring::{InputShmRing, VtKey, VtKeys};
use corgos_servers::{
    emergency_sync_and_reboot, read_boot_config, signal_daemon_ready, ServerBootConfig,
    AUDIO_HOTKEY_TIMEOUT_NS, CON_INPUT_KEYS, CON_INPUT_REBOOT, NUM_VTS,
    SLOT_AUDIO_EP, SLOT_AUX_IRQ, SLOT_CON_INPUT_NOTIF, SLOT_HW_IRQ, SLOT_HW_IRQ1, SLOT_HW_REG,
    SLOT_HW_REG1, SLOT_INPUT_NOTIF, SLOT_INPUT_SHM, SLOT_SVC_EP, SLOT_WAKE_NOTIF,
    WAKE_SIGINT_SEC_BIT, WAKE_SIGINT_VT_BASE_BIT, WAKE_SIGTSTP_SEC_BIT, WAKE_SIGTSTP_VT_BASE_BIT,
    WAKE_VT_BASE_BIT,
};
use libcorgo::virtio::{self, VirtQueue};
use libcorgo::{heap, sys, uprintln};

const UART_RX_BUF_CAP: usize = 8192;
const UART_TX_BUF_CAP: usize = 65536;
const VT_REPLAY_CAP: usize = 4096;
const VCON_SLOTS: usize = 16;
const VCON_STRIDE: usize = 1024;

struct PendingRead {
    reply_cap: CapId,
    max_len: usize,
    shm_cap: CapId,
}

struct VirtioConsoleHw {
    rx_vq: VirtQueue,
    tx_vq: VirtQueue,
    isr_va: u64,
    use_msix: bool,
    rx_va: u64,
    rx_pa: u64,
    tx_va: u64,
    tx_pa: u64,
    rx_slot_by_head: [usize; 256],
    tx_slot_by_head: [usize; 256],
    tx_in_flight: [bool; VCON_SLOTS],
}

impl VirtioConsoleHw {
    fn init(cfg: &ServerBootConfig, irq_notif: CapId) -> Self {
        let bar_pages = cfg.bar_size.max(65536).div_ceil(4096);
        let bar_va = heap::reserve_va_range(bar_pages * 4096);
        sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar_va, bar_pages)
            .expect("seriald: map VirtIO-Console BAR");

        let rx_pages = (VCON_SLOTS * VCON_STRIDE).div_ceil(4096);
        let tx_pages = (VCON_SLOTS * VCON_STRIDE).div_ceil(4096);
        let (rx_cap, rx_pa) = sys::dma_alloc(rx_pages).expect("seriald: rx dma");
        let rx_va = heap::reserve_va_range((rx_pages * 4096) as u64);
        sys::vm_map(CAP_SELF_ASPACE, rx_cap, rx_va, VmPerms::READ | VmPerms::WRITE, rx_pages as u64)
            .expect("seriald: map rx dma");
        let (tx_cap, tx_pa) = sys::dma_alloc(tx_pages).expect("seriald: tx dma");
        let tx_va = heap::reserve_va_range((tx_pages * 4096) as u64);
        sys::vm_map(CAP_SELF_ASPACE, tx_cap, tx_va, VmPerms::READ | VmPerms::WRITE, tx_pages as u64)
            .expect("seriald: map tx dma");

        let common_va = bar_va + cfg.common_off as u64;
        let notify_va = bar_va + cfg.notify_off as u64;
        let isr_va = bar_va + cfg.isr_off as u64;
        let mut rx_slot_by_head = [0usize; 256];

        // SAFETY: `bar_va..bar_va + bar_pages * 4096` maps the VirtIO-Console PCI BAR exclusively owned by `seriald`.
        let (rx_vq, tx_vq) = unsafe {
            assert!(
                virtio::init_modern_device(common_va, 0),
                "seriald: VirtIO-Console FEATURES_OK failed"
            );
            let msix_vec = if cfg.use_msix != 0 { 0 } else { 0xFFFF };
            let mut rx_vq = VirtQueue::setup(common_va, notify_va, cfg.notify_mult, 0, msix_vec)
                .expect("seriald: VirtIO-Console receiveq (VQ 0) failed");
            let tx_vq = VirtQueue::setup(common_va, notify_va, cfg.notify_mult, 1, msix_vec)
                .expect("seriald: VirtIO-Console transmitq (VQ 1) failed");
            sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu)
                .expect("seriald: virtio-console irq_bind");
            virtio::set_driver_ok(common_va);
            for slot in 0..VCON_SLOTS {
                let pa = rx_pa + (slot * VCON_STRIDE) as u64;
                if let Some(head) = rx_vq.submit_chain(&[(pa, VCON_STRIDE as u32, true)]) {
                    rx_slot_by_head[(head as usize) % 256] = slot;
                }
            }
            (rx_vq, tx_vq)
        };

        Self {
            rx_vq,
            tx_vq,
            isr_va,
            use_msix: cfg.use_msix != 0,
            rx_va,
            rx_pa,
            tx_va,
            tx_pa,
            rx_slot_by_head,
            tx_slot_by_head: [0; 256],
            tx_in_flight: [false; VCON_SLOTS],
        }
    }

    fn reclaim_tx(&mut self) {
        while let Some((head, _)) = self.tx_vq.pop_used() {
            let slot = self.tx_slot_by_head[(head as usize) % 256];
            if slot < VCON_SLOTS {
                self.tx_in_flight[slot] = false;
            }
            self.tx_vq.free_chain(head);
        }
    }

    fn drain_rx(&mut self, out: &mut VecDeque<u8>) -> bool {
        if !self.use_msix {
            // SAFETY: `self.isr_va` lies inside the mapped VirtIO-Console MMIO BAR.
            let _isr = unsafe { virtio::mmio_r8(self.isr_va, 0) };
        }
        self.reclaim_tx();
        let mut got_any = false;
        while let Some((head, used_len)) = self.rx_vq.pop_used() {
            let slot = self.rx_slot_by_head[(head as usize) % 256];
            self.rx_vq.free_chain(head);
            let n = (used_len as usize).min(VCON_STRIDE);
            if n > 0 && slot < VCON_SLOTS {
                let va = (self.rx_va + (slot * VCON_STRIDE) as u64) as *const u8;
                // SAFETY: `slot < VCON_SLOTS` lies within `self.rx_va` and `n <= VCON_STRIDE`.
                let slice = unsafe { core::slice::from_raw_parts(va, n) };
                for &b in slice {
                    if out.len() < UART_RX_BUF_CAP {
                        out.push_back(b);
                    }
                }
                got_any = true;
            }
            let pa = self.rx_pa + (slot * VCON_STRIDE) as u64;
            if let Some(new_head) = self.rx_vq.submit_chain(&[(pa, VCON_STRIDE as u32, true)]) {
                self.rx_slot_by_head[(new_head as usize) % 256] = slot;
            }
        }
        got_any
    }

    fn pump_tx(&mut self, tx_q: &mut VecDeque<u8>) {
        self.reclaim_tx();
        while !tx_q.is_empty() {
            let Some(slot) = self.tx_in_flight.iter().position(|&busy| !busy) else {
                break; // All 16 TX DMA buffers in flight; completion IRQ will drain the rest.
            };
            let chunk = tx_q.len().min(VCON_STRIDE);
            let va = (self.tx_va + (slot * VCON_STRIDE) as u64) as *mut u8;
            let pa = self.tx_pa + (slot * VCON_STRIDE) as u64;
            // SAFETY: `slot < VCON_SLOTS` is not in flight and lies within `self.tx_va` (`chunk <= VCON_STRIDE`).
            let dst = unsafe { core::slice::from_raw_parts_mut(va, chunk) };
            for b in dst.iter_mut() {
                *b = tx_q.pop_front().unwrap_or(0);
            }
            if let Some(head) = self.tx_vq.submit_chain(&[(pa, chunk as u32, false)]) {
                self.tx_in_flight[slot] = true;
                self.tx_slot_by_head[(head as usize) % 256] = slot;
            } else {
                break;
            }
        }
    }
}

enum Ps2Event {
    None,
    Bytes(usize),
    ScaleFb(u64),
    AudioVol(i32),
    AudioMute,
    CtrlAltDel,
}

struct Ps2KbdState {
    vt_keys: VtKeys,
    lshift: bool,
    rshift: bool,
    lctrl: bool,
    rctrl: bool,
    lalt: bool,
    ralt: bool,
    lsuper: bool,
    rsuper: bool,
    caps: bool,
    extended: bool,
    e1_rem: u8,
}

impl Ps2KbdState {
    fn new() -> Self {
        Self {
            vt_keys: VtKeys::default(),
            lshift: false,
            rshift: false,
            lctrl: false,
            rctrl: false,
            lalt: false,
            ralt: false,
            lsuper: false,
            rsuper: false,
            caps: false,
            extended: false,
            e1_rem: 0,
        }
    }

    #[inline]
    fn shift(&self) -> bool {
        self.lshift || self.rshift
    }

    #[inline]
    fn ctrl(&self) -> bool {
        self.lctrl || self.rctrl
    }

    #[inline]
    fn alt(&self) -> bool {
        self.lalt || self.ralt
    }

    #[inline]
    fn super_key(&self) -> bool {
        self.lsuper || self.rsuper
    }

    /// Intercept unprefixed Set-1 digits before choosing the text or graphics decoder.
    fn vt_key(&mut self, sc: u8) -> VtKey {
        let code = sc & 0x7f;
        if self.extended || self.e1_rem != 0 || !(0x02..=0x0a).contains(&code) {
            return VtKey::Forward;
        }
        self.vt_keys.digit((code - 2) as usize, sc & 0x80 == 0, self.alt() && !self.ctrl())
    }

    /// Decode a Set-1 PS/2 scancode byte into bytes,
    /// an audio control action (`Alt+-`, `Alt++`, `Alt+=`), or `Ps2Event::None`.
    fn decode(&mut self, sc: u8, out: &mut [u8; 4]) -> Ps2Event {
        if self.e1_rem > 0 {
            self.e1_rem -= 1;
            return Ps2Event::None;
        }
        if sc == 0xE1 {
            self.e1_rem = 2;
            return Ps2Event::None;
        }
        if sc == 0xE0 {
            self.extended = true;
            return Ps2Event::None;
        }
        let ext = self.extended;
        self.extended = false;
        let released = (sc & 0x80) != 0;
        let code = sc & 0x7F;
        match code {
            0x2A if !ext => {
                self.lshift = !released;
                return Ps2Event::None;
            }
            0x36 if !ext => {
                self.rshift = !released;
                return Ps2Event::None;
            }
            0x1D => {
                if ext {
                    self.rctrl = !released;
                } else {
                    self.lctrl = !released;
                }
                return Ps2Event::None;
            }
            0x38 => {
                if ext {
                    self.ralt = !released;
                } else {
                    self.lalt = !released;
                }
                return Ps2Event::None;
            }
            0x5B if ext => {
                self.lsuper = !released;
                return Ps2Event::None;
            }
            0x5C if ext => {
                self.rsuper = !released;
                return Ps2Event::None;
            }
            0x3A if !ext && !released => {
                self.caps = !self.caps;
                return Ps2Event::None;
            }
            _ => {}
        }
        if released {
            return Ps2Event::None;
        }
        if self.alt() && !self.ctrl() && !ext {
            // Global audio controls: `Alt+-` vol down, `Alt++` (Shift+= or KP+) vol up, `Alt+=` mute.
            match code {
                0x0C | 0x4A => return Ps2Event::AudioVol(-5),
                0x4E => return Ps2Event::AudioVol(5),
                0x0D => {
                    return if self.shift() {
                        Ps2Event::AudioVol(5)
                    } else {
                        Ps2Event::AudioMute
                    };
                }
                _ => {}
            }
        }
        // `Ctrl++` / `Ctrl+=` zoom console font in (up to 4x), `Ctrl+-` zoom out (down to 1x),
        // `Ctrl+0` reset to resolution default.
        if self.ctrl() && !self.alt() && !ext {
            match code {
                0x0D | 0x4E => return Ps2Event::ScaleFb(10), // '=' / '+' or keypad '+'
                0x0C | 0x4A => return Ps2Event::ScaleFb(11), // '-' or keypad '-'
                0x0B => return Ps2Event::ScaleFb(0),         // '0' reset to auto
                _ => {}
            }
        }
        if ext {
            if code == 0x53 && self.ctrl() && self.alt() {
                return Ps2Event::CtrlAltDel;
            }
            let seq: &[u8] = match code {
                0x48 => b"\x1b[A",  // Up
                0x50 => b"\x1b[B",  // Down
                0x4D => b"\x1b[C",  // Right
                0x4B => b"\x1b[D",  // Left
                0x47 => b"\x1b[H",  // Home
                0x4F => b"\x1b[F",  // End
                0x49 => b"\x1b[5~", // PgUp
                0x51 => b"\x1b[6~", // PgDn
                0x52 => b"\x1b[2~", // Insert
                0x53 => b"\x1b[3~", // Delete
                0x1C => b"\n",      // Keypad Enter
                0x35 => b"/",       // Keypad Slash
                _ => return Ps2Event::None,
            };
            out[..seq.len()].copy_from_slice(seq);
            return Ps2Event::Bytes(seq.len());
        }
        // Keypad numeric/operator keys in text console mode.
        match code {
            0x47..=0x53 => {
                out[0] = b"789-456+1230."[(code - 0x47) as usize];
                return Ps2Event::Bytes(1);
            }
            0x56 => {
                out[0] = if self.shift() { b'|' } else { b'\\' };
                return Ps2Event::Bytes(1);
            }
            _ => {}
        }
        const LOWER: &[u8; 58] = b"\0\x1b1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
        const UPPER: &[u8; 58] = b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";
        if (code as usize) >= LOWER.len() {
            return Ps2Event::None;
        }
        let base = LOWER[code as usize];
        if base == 0 {
            return Ps2Event::None;
        }
        if self.ctrl() && base.is_ascii_lowercase() {
            out[0] = base - b'a' + 1;
            return Ps2Event::Bytes(1);
        }
        let is_alpha = base.is_ascii_lowercase();
        let use_upper = if is_alpha {
            self.shift() ^ self.caps
        } else {
            self.shift()
        };
        out[0] = if use_upper { UPPER[code as usize] } else { base };
        Ps2Event::Bytes(1)
    }

    #[inline]
    fn mod_flags(&self) -> u8 {
        let mut m = 0u8;
        if self.shift() {
            m |= KEY_MOD_SHIFT;
        }
        if self.ctrl() {
            m |= KEY_MOD_CTRL;
        }
        if self.alt() {
            m |= KEY_MOD_ALT;
        }
        if self.super_key() {
            m |= KEY_MOD_SUPER;
        }
        m
    }

    /// Decode a Set-1 PS/2 scancode byte into a structured `InputEvent` for `gfxd`,
    /// emitting standalone modifier transitions, all F1..F12, Pause, Insert, and Numpad keys.
    fn decode_input(&mut self, sc: u8) -> Option<InputEvent> {
        if self.e1_rem > 0 {
            self.e1_rem -= 1;
            if self.e1_rem == 0 {
                let pressed = (sc & 0x80) == 0;
                if (sc & 0x7F) == 0x45 {
                    return Some(InputEvent::key(KEY_PAUSE, 0, self.mod_flags(), pressed));
                }
            }
            return None;
        }
        if sc == 0xE1 {
            self.e1_rem = 2;
            return None;
        }
        if sc == 0xE0 {
            self.extended = true;
            return None;
        }
        let ext = self.extended;
        self.extended = false;
        let released = (sc & 0x80) != 0;
        let pressed = !released;
        let code = sc & 0x7F;
        match code {
            0x2A if !ext => {
                if self.lshift == pressed {
                    return None;
                }
                self.lshift = pressed;
                return Some(InputEvent::key(KEY_LSHIFT, 0, self.mod_flags(), pressed));
            }
            0x36 if !ext => {
                if self.rshift == pressed {
                    return None;
                }
                self.rshift = pressed;
                return Some(InputEvent::key(KEY_RSHIFT, 0, self.mod_flags(), pressed));
            }
            0x1D => {
                if ext {
                    if self.rctrl == pressed {
                        return None;
                    }
                    self.rctrl = pressed;
                    return Some(InputEvent::key(KEY_RCTRL, 0, self.mod_flags(), pressed));
                } else {
                    if self.lctrl == pressed {
                        return None;
                    }
                    self.lctrl = pressed;
                    return Some(InputEvent::key(KEY_LCTRL, 0, self.mod_flags(), pressed));
                }
            }
            0x38 => {
                if ext {
                    if self.ralt == pressed {
                        return None;
                    }
                    self.ralt = pressed;
                    return Some(InputEvent::key(KEY_RALT, 0, self.mod_flags(), pressed));
                } else {
                    if self.lalt == pressed {
                        return None;
                    }
                    self.lalt = pressed;
                    return Some(InputEvent::key(KEY_LALT, 0, self.mod_flags(), pressed));
                }
            }
            0x5B if ext => {
                if self.lsuper == pressed {
                    return None;
                }
                self.lsuper = pressed;
                return Some(InputEvent::key(KEY_LSUPER, 0, self.mod_flags(), pressed));
            }
            0x5C if ext => {
                if self.rsuper == pressed {
                    return None;
                }
                self.rsuper = pressed;
                return Some(InputEvent::key(KEY_RSUPER, 0, self.mod_flags(), pressed));
            }
            0x3A if !ext => {
                if pressed {
                    self.caps = !self.caps;
                }
                return Some(InputEvent::key(KEY_CAPSLOCK, 0, self.mod_flags(), pressed));
            }
            _ => {}
        }
        let mods = self.mod_flags();
        if ext {
            let key = match code {
                0x48 => KEY_UP,
                0x50 => KEY_DOWN,
                0x4B => KEY_LEFT,
                0x4D => KEY_RIGHT,
                0x47 => KEY_HOME,
                0x4F => KEY_END,
                0x49 => KEY_PGUP,
                0x51 => KEY_PGDN,
                0x52 => KEY_INSERT,
                0x53 => KEY_DELETE,
                0x37 => KEY_PRINTSCREEN,
                0x5D => KEY_MENU,
                0x1C => return Some(InputEvent::key(KEY_KP_ENTER, b'\n', mods, pressed)),
                0x35 => return Some(InputEvent::key(KEY_KP_DIVIDE, b'/', mods, pressed)),
                _ => return None,
            };
            return Some(InputEvent::key(key, 0, mods, pressed));
        }
        match code {
            0x3B => return Some(InputEvent::key(KEY_F1, 0, mods, pressed)),
            0x3C => return Some(InputEvent::key(KEY_F2, 0, mods, pressed)),
            0x3D => return Some(InputEvent::key(KEY_F3, 0, mods, pressed)),
            0x3E => return Some(InputEvent::key(KEY_F4, 0, mods, pressed)),
            0x3F => return Some(InputEvent::key(KEY_F5, 0, mods, pressed)),
            0x40 => return Some(InputEvent::key(KEY_F6, 0, mods, pressed)),
            0x41 => return Some(InputEvent::key(KEY_F7, 0, mods, pressed)),
            0x42 => return Some(InputEvent::key(KEY_F8, 0, mods, pressed)),
            0x43 => return Some(InputEvent::key(KEY_F9, 0, mods, pressed)),
            0x44 => return Some(InputEvent::key(KEY_F10, 0, mods, pressed)),
            0x45 => return Some(InputEvent::key(KEY_NUMLOCK, 0, mods, pressed)),
            0x46 => return Some(InputEvent::key(KEY_SCROLLLOCK, 0, mods, pressed)),
            0x57 => return Some(InputEvent::key(KEY_F11, 0, mods, pressed)),
            0x58 => return Some(InputEvent::key(KEY_F12, 0, mods, pressed)),
            0x37 => return Some(InputEvent::key(KEY_KP_MULTIPLY, b'*', mods, pressed)),
            0x47 => return Some(InputEvent::key(KEY_KP_7, b'7', mods, pressed)),
            0x48 => return Some(InputEvent::key(KEY_KP_8, b'8', mods, pressed)),
            0x49 => return Some(InputEvent::key(KEY_KP_9, b'9', mods, pressed)),
            0x4A => return Some(InputEvent::key(KEY_KP_SUBTRACT, b'-', mods, pressed)),
            0x4B => return Some(InputEvent::key(KEY_KP_4, b'4', mods, pressed)),
            0x4C => return Some(InputEvent::key(KEY_KP_5, b'5', mods, pressed)),
            0x4D => return Some(InputEvent::key(KEY_KP_6, b'6', mods, pressed)),
            0x4E => return Some(InputEvent::key(KEY_KP_ADD, b'+', mods, pressed)),
            0x4F => return Some(InputEvent::key(KEY_KP_1, b'1', mods, pressed)),
            0x50 => return Some(InputEvent::key(KEY_KP_2, b'2', mods, pressed)),
            0x51 => return Some(InputEvent::key(KEY_KP_3, b'3', mods, pressed)),
            0x52 => return Some(InputEvent::key(KEY_KP_0, b'0', mods, pressed)),
            0x53 => return Some(InputEvent::key(KEY_KP_DECIMAL, b'.', mods, pressed)),
            0x56 => {
                let ch = if self.shift() { b'|' } else { b'\\' };
                return Some(InputEvent::key(ch as u16, ch, mods, pressed));
            }
            _ => {}
        }
        const LOWER: &[u8; 58] = b"\0\x1b1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
        const UPPER: &[u8; 58] = b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";
        if (code as usize) >= LOWER.len() {
            return None;
        }
        let base = LOWER[code as usize];
        if base == 0 {
            return None;
        }
        let key_code = match base {
            0x1B => KEY_ESC,
            0x08 => KEY_BS,
            b'\t' => KEY_TAB,
            b'\n' => KEY_ENTER,
            _ => {
                let is_alpha = base.is_ascii_lowercase();
                let use_upper = if is_alpha {
                    self.shift() ^ self.caps
                } else {
                    self.shift()
                };
                let ch = if use_upper { UPPER[code as usize] } else { base };
                return Some(InputEvent::key(ch as u16, ch, mods, pressed));
            }
        };
        Some(InputEvent::key(key_code, base, mods, pressed))
    }
}

fn i8042_wait_input_clear_slot(io_slot: CapId) -> bool {
    for _ in 0..4096 {
        if (sys::ioport_in(io_slot, 4, 1) & 0x02) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn i8042_wait_output_full_slot(io_slot: CapId) -> bool {
    for _ in 0..4096 {
        if (sys::ioport_in(io_slot, 4, 1) & 0x01) != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn i8042_wait_input_clear() -> bool {
    i8042_wait_input_clear_slot(SLOT_HW_REG)
}

fn i8042_wait_output_full() -> bool {
    i8042_wait_output_full_slot(SLOT_HW_REG)
}

/// Probe and initialize the i8042 PS/2 keyboard channel (`0x60`/`0x64`, IRQ 1):
/// flush stale bytes, enable port 1 (`0xAE`), set `KBDINT | XLATE` and clear `KBDDIS`,
/// and send `0xF4` (Enable Keyboard Scanning). Returns `false` if no i8042 responds.
fn init_i8042_keyboard(io_slot: CapId) -> bool {
    if (sys::ioport_in(io_slot, 4, 1) as u8) == 0xFF {
        return false;
    }
    for _ in 0..32 {
        if (sys::ioport_in(io_slot, 4, 1) & 0x01) == 0 {
            break;
        }
        let _ = sys::ioport_in(io_slot, 0, 1);
    }
    if !i8042_wait_input_clear_slot(io_slot) {
        return false;
    }
    sys::ioport_out(io_slot, 4, 1, 0xAE); // Enable first PS/2 port
    if !i8042_wait_input_clear_slot(io_slot) {
        return false;
    }
    sys::ioport_out(io_slot, 4, 1, 0x20); // Read Controller Configuration Byte
    if i8042_wait_output_full_slot(io_slot) {
        let mut cfg_byte = sys::ioport_in(io_slot, 0, 1) as u8;
        // Enable IRQ 1 (bit 0) and Set 2->1 translation (bit 6); clear KBD clock disable (bit 4).
        cfg_byte = (cfg_byte | 0x41) & !0x10;
        if i8042_wait_input_clear_slot(io_slot) {
            sys::ioport_out(io_slot, 4, 1, 0x60);
            if i8042_wait_input_clear_slot(io_slot) {
                sys::ioport_out(io_slot, 0, 1, cfg_byte as u32);
            }
        }
    }
    if i8042_wait_input_clear_slot(io_slot) {
        sys::ioport_out(io_slot, 0, 1, 0xF4); // Enable keyboard scanning
        if i8042_wait_output_full_slot(io_slot) {
            let _ = sys::ioport_in(io_slot, 0, 1); // Drain ACK (0xFA)
        }
    }
    true
}

/// Enable i8042 PS/2 AUX mouse channel (IRQ 12) and turn on standard 3-byte packet reporting.
fn init_ps2_aux_mouse() -> bool {
    if !i8042_wait_input_clear() {
        return false;
    }
    // Enable AUX device.
    sys::ioport_out(SLOT_HW_REG, 4, 1, 0xA8);
    if !i8042_wait_input_clear() {
        return false;
    }
    // Read i8042 controller configuration byte.
    sys::ioport_out(SLOT_HW_REG, 4, 1, 0x20);
    if !i8042_wait_output_full() {
        return false;
    }
    let mut cfg_byte = sys::ioport_in(SLOT_HW_REG, 0, 1) as u8;
    // Enable IRQ1 (bit 0) + IRQ12 (bit 1), clear AUX clock disable (bit 5).
    cfg_byte = (cfg_byte | 0x03) & !0x20;
    if !i8042_wait_input_clear() {
        return false;
    }
    sys::ioport_out(SLOT_HW_REG, 4, 1, 0x60);
    if !i8042_wait_input_clear() {
        return false;
    }
    sys::ioport_out(SLOT_HW_REG, 0, 1, cfg_byte as u32);

    // Send 0xF4 (Enable Data Reporting) to AUX mouse via 0xD4 prefix.
    if !i8042_wait_input_clear() {
        return false;
    }
    sys::ioport_out(SLOT_HW_REG, 4, 1, 0xD4);
    if !i8042_wait_input_clear() {
        return false;
    }
    sys::ioport_out(SLOT_HW_REG, 0, 1, 0xF4);
    // Drain optional 0xFA ACK byte.
    if i8042_wait_output_full() {
        let _ = sys::ioport_in(SLOT_HW_REG, 0, 1);
    }
    true
}

struct SerialHw {
    kind: u32,
    mmio_va: u64,
    vcon: Option<VirtioConsoleHw>,
    ps2: Ps2KbdState,
    ps2_mouse: Ps2MouseDecoder,
    aux_irq_enabled: bool,
    sideband_ps2_irq: bool,
    has_vfs: bool,
    has_audio: bool,
    has_con_input: bool,
    input_ring: Option<InputShmRing>,
}

impl SerialHw {
    fn init(cfg: &ServerBootConfig, irq_notif: CapId) -> Self {
        let mut mmio_va = 0u64;
        let mut vcon = None;
        let hw_present = (cfg.hw_present & 1) != 0;
        if cfg.serial_kind == SERIAL_VIRTIO_CONSOLE && hw_present {
            vcon = Some(VirtioConsoleHw::init(cfg, irq_notif));
        } else if cfg.serial_kind == SERIAL_PL011_MMIO && hw_present {
            mmio_va = heap::reserve_va_range(4096);
            sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, mmio_va, 1)
                .expect("seriald: failed to map PL011 MMIO");
            // SAFETY: `mmio_va` was just mapped to the 4 KiB PL011 Device MMIO register page via `SLOT_HW_REG`.
            unsafe {
                // Enable PL011 UART + RX/TX + FIFO, clear pending IRQs, and unmask `RXIM` (4) | `RTIM` (6).
                write_volatile((mmio_va + 0x44) as *mut u32, 0x7FF); // `UARTICR`
                write_volatile((mmio_va + 0x2C) as *mut u32, 0x70);  // `LCR_H`: 8N1 + FIFO
                write_volatile((mmio_va + 0x30) as *mut u32, 0x301); // `CR`: `RXE | TXE | UARTEN`
                write_volatile((mmio_va + 0x34) as *mut u32, 0x00);  // `IFLS`: 1/8 FIFO trigger
                write_volatile((mmio_va + 0x38) as *mut u32, (1 << 4) | (1 << 6)); // `IMSC`: `RXIM | RTIM`
            }
            sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("seriald irq_bind");
        } else if cfg.serial_kind == SERIAL_UART16550_IO && hw_present {
            // Configure 16550A for interrupt-driven RX (`ERBFI`, bit 0) and set `OUT2` (bit 3) to gate IRQ routing.
            sys::ioport_out(SLOT_HW_REG, 1, 1, 0x00); // IER = 0
            sys::ioport_out(SLOT_HW_REG, 3, 1, 0x80); // DLAB = 1
            sys::ioport_out(SLOT_HW_REG, 0, 1, 0x01); // 115200 baud lo
            sys::ioport_out(SLOT_HW_REG, 1, 1, 0x00); // hi
            sys::ioport_out(SLOT_HW_REG, 3, 1, 0x03); // 8N1
            sys::ioport_out(SLOT_HW_REG, 2, 1, 0x07); // FCR: enable + clear FIFOs, 1-byte trigger
            sys::ioport_out(SLOT_HW_REG, 4, 1, 0x0B); // MCR: DTR | RTS | OUT2 (IRQ enable)
            sys::ioport_out(SLOT_HW_REG, 1, 1, 0x01); // IER: ERBFI (RX IRQ on, TX IRQ on-demand)
            sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("seriald irq_bind");
        } else if cfg.serial_kind == SERIAL_GOP_FB && hw_present {
            let _ = init_i8042_keyboard(SLOT_HW_REG);
            let _ = sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu);
        }
        let mut sideband_ps2_irq = false;
        if cfg.serial_kind == SERIAL_UART16550_IO
            && (cfg.hw_present & 128) != 0
            && init_i8042_keyboard(SLOT_HW_REG1)
            && sys::irq_bind(SLOT_HW_IRQ1, irq_notif, 4, cfg.target_cpu).is_ok()
        {
            sideband_ps2_irq = true;
        }
        let input_ring = if (cfg.hw_present & 4) != 0 {
            let va = heap::reserve_va_range(4096);
            if sys::vm_map(
                CAP_SELF_ASPACE,
                SLOT_INPUT_SHM,
                va,
                VmPerms::READ | VmPerms::WRITE,
                1,
            )
            .is_ok()
            {
                // SAFETY: `va` maps the 4 KiB RW `InputShmRing` page initialized by `init`.
                Some(unsafe { InputShmRing::from_mapped(va) })
            } else {
                None
            }
        } else {
            None
        };
        let mut aux_irq_enabled = false;
        if cfg.serial_kind == SERIAL_GOP_FB
            && hw_present
            && (cfg.hw_present & 8) != 0
            && init_ps2_aux_mouse()
            && sys::irq_bind(SLOT_AUX_IRQ, irq_notif, 2, cfg.target_cpu).is_ok()
        {
            aux_irq_enabled = true;
        }
        Self {
            kind: cfg.serial_kind,
            mmio_va,
            vcon,
            ps2: Ps2KbdState::new(),
            ps2_mouse: Ps2MouseDecoder::new(),
            aux_irq_enabled,
            sideband_ps2_irq,
            has_vfs: (cfg.hw_present & 32) != 0,
            has_audio: (cfg.hw_present & 64) != 0,
            has_con_input: (cfg.hw_present & 16) != 0,
            input_ring,
        }
    }

    fn adjust_audio(&self, delta: i32) {
        if !self.has_audio {
            return;
        }
        let mut req = IpcMsg {
            tag: AUDIO_OP_ADJUST_VOLUME,
            ..IpcMsg::default()
        };
        req.words[0] = (delta as i64) as u64;
        let _ = sys::ipc_call_timeout(SLOT_AUDIO_EP, &req, AUDIO_HOTKEY_TIMEOUT_NS);
    }

    fn toggle_audio_mute(&self) {
        if !self.has_audio {
            return;
        }
        let req = IpcMsg {
            tag: AUDIO_OP_TOGGLE_MUTE,
            ..IpcMsg::default()
        };
        let _ = sys::ipc_call_timeout(SLOT_AUDIO_EP, &req, AUDIO_HOTKEY_TIMEOUT_NS);
    }

    fn set_tx_irq(&self, enable: bool) {
        if self.kind == SERIAL_UART16550_IO {
            let ier = if enable { 0x03 } else { 0x01 }; // ERBFI | optional ETBEI
            sys::ioport_out(SLOT_HW_REG, 1, 1, ier);
        } else if self.kind == SERIAL_PL011_MMIO && self.mmio_va != 0 {
            let imsc = (1 << 4) | (1 << 6) | if enable { 1 << 5 } else { 0 };
            // SAFETY: `self.mmio_va` maps the 4 KiB PL011 MMIO page; offset 0x38 is `UARTIMSC`.
            unsafe { write_volatile((self.mmio_va + 0x38) as *mut u32, imsc) };
        }
    }

    fn rearm_edge_irq(&self, tx_q: &VecDeque<u8>) {
        if self.kind == SERIAL_UART16550_IO {
            // Drain pending 16550A IIR interrupt latches (bounded) and only pulse `IER` low -> active
            // if an RX byte or TX-empty edge is actually pending in `LSR`, avoiding spurious
            // double-IRQ storms while the 16-byte TX FIFO is still draining.
            for _ in 0..16 {
                let iir = sys::ioport_in(SLOT_HW_REG, 2, 1);
                if (iir & 0x01) != 0 {
                    break;
                }
                match (iir >> 1) & 0x07 {
                    0x03 => {
                        let _ = sys::ioport_in(SLOT_HW_REG, 5, 1); // Clear RLS (`LSR`)
                    }
                    0x00 => {
                        let _ = sys::ioport_in(SLOT_HW_REG, 6, 1); // Clear MS (`MSR`)
                    }
                    _ => break,
                }
            }
            let lsr = sys::ioport_in(SLOT_HW_REG, 5, 1);
            let rx_ready = (lsr & 0x01) != 0;
            let tx_ready = !tx_q.is_empty() && (lsr & 0x20) != 0;
            if rx_ready || tx_ready {
                let ier = if !tx_q.is_empty() { 0x03 } else { 0x01 };
                sys::ioport_out(SLOT_HW_REG, 1, 1, 0x00);
                sys::ioport_out(SLOT_HW_REG, 1, 1, ier);
            }
        }
    }

    fn drain_rx(&mut self, out: &mut VecDeque<u8>, vt_switch: &mut Option<usize>) -> bool {
        if let Some(ref mut vcon) = self.vcon {
            return vcon.drain_rx(out);
        }
        let mut got_any = false;
        if self.kind == SERIAL_UART16550_IO {
            // Bounded read of 16550A RX FIFO (at most 16 bytes per interrupt).
            for _ in 0..32 {
                let lsr = sys::ioport_in(SLOT_HW_REG, 5, 1);
                if (lsr & 0x01) == 0 {
                    break;
                }
                let b = sys::ioport_in(SLOT_HW_REG, 0, 1) as u8;
                if out.len() < UART_RX_BUF_CAP {
                    out.push_back(b);
                }
                got_any = true;
            }
        } else if self.kind == SERIAL_PL011_MMIO && self.mmio_va != 0 {
            // SAFETY: `self.mmio_va` maps the 4 KiB PL011 MMIO page (`DR` @ 0x00, `FR` @ 0x18, `ICR` @ 0x44).
            unsafe {
                for _ in 0..64 {
                    let fr = read_volatile((self.mmio_va + 0x18) as *const u32);
                    if (fr & (1 << 4)) != 0 {
                        break; // `RXFE` (RX FIFO empty)
                    }
                    let dr = read_volatile(self.mmio_va as *const u32) as u8;
                    if out.len() < UART_RX_BUF_CAP {
                        out.push_back(dr);
                    }
                    got_any = true;
                }
                write_volatile((self.mmio_va + 0x44) as *mut u32, (1 << 4) | (1 << 6));
            }
        } else if self.kind == SERIAL_GOP_FB {
            got_any |= self.drain_i8042_rx(SLOT_HW_REG, out, vt_switch);
        }
        got_any
    }

    /// Drain i8042 PS/2 keyboard (and optional AUX mouse) scancodes from `io_slot`,
    /// routing to `InputShmRing` in graphics mode or active VT console in text mode.
    fn drain_i8042_rx(
        &mut self,
        io_slot: CapId,
        out: &mut VecDeque<u8>,
        vt_switch: &mut Option<usize>,
    ) -> bool {
        let mut got_any = false;
        let gfx_mode = self.input_ring.is_some_and(|r| r.is_gfx_active());
        let mut pushed_gfx = false;
        for _ in 0..64 {
            let status = sys::ioport_in(io_slot, 4, 1);
            if status == 0xFF || (status & 0x01) == 0 {
                break;
            }
            let sc = sys::ioport_in(io_slot, 0, 1) as u8;
            // Bit 5 indicates AUX/mouse byte from IRQ 12.
            if (status & 0x20) != 0 {
                if let Some(ev) = self.ps2_mouse.feed(sc) {
                    if gfx_mode {
                        if let Some(ring) = self.input_ring {
                            if ring.push(ev) {
                                pushed_gfx = true;
                            }
                        }
                    }
                }
                continue;
            }
            match self.ps2.vt_key(sc) {
                VtKey::Switch(vt) => {
                    *vt_switch = Some(vt);
                    got_any = true;
                    continue;
                }
                VtKey::Consume => continue,
                VtKey::Forward => {}
            }
            if gfx_mode {
                if let Some(ev) = self.ps2.decode_input(sc) {
                    if ev.is_ctrl_alt_delete() {
                        emergency_sync_and_reboot(self.has_vfs);
                    }
                    if let Some(ring) = self.input_ring {
                        if ring.push(ev) {
                            pushed_gfx = true;
                        }
                    }
                }
                continue;
            }
            let mut decoded = [0u8; 4];
            match self.ps2.decode(sc, &mut decoded) {
                Ps2Event::None => {}
                Ps2Event::CtrlAltDel => {
                    emergency_sync_and_reboot(self.has_vfs);
                }
                Ps2Event::ScaleFb(op) => {
                    let _ = sys::fb_console_set_scale(CAP_PERF_READER, op);
                }
                Ps2Event::AudioVol(delta) => {
                    self.adjust_audio(delta);
                }
                Ps2Event::AudioMute => {
                    self.toggle_audio_mute();
                }
                Ps2Event::Bytes(dlen) => {
                    for &ch in &decoded[..dlen] {
                        if out.len() < UART_RX_BUF_CAP {
                            out.push_back(ch);
                        }
                    }
                    got_any = true;
                }
            }
        }
        if pushed_gfx {
            let _ = sys::notify_signal(SLOT_INPUT_NOTIF, 1);
        }
        got_any
    }

    /// Drain USB HID text input and global VT shortcuts from `xhcid`.
    fn drain_usb_console_keys(&self, out: &mut VecDeque<u8>, vt_switch: &mut Option<usize>) -> bool {
        let Some(ring) = self.input_ring else {
            return false;
        };
        let mut got_any = false;
        while let Some(ev) = ring.pop_console() {
            if ev.kind != INPUT_KEY || !ev.is_pressed() || ev.is_modifier() {
                continue;
            }
            let ascii = ev.ascii();
            if ev.alt() && !ev.ctrl() {
                if (b'1'..=b'9').contains(&ascii) {
                    *vt_switch = Some((ascii - b'1') as usize);
                    got_any = true;
                    continue;
                }
                if ev.code == KEY_KP_SUBTRACT || ascii == b'-' || ascii == b'_' {
                    self.adjust_audio(-5);
                    continue;
                }
                if ev.code == KEY_KP_ADD || ascii == b'+' {
                    self.adjust_audio(5);
                    continue;
                }
                if ascii == b'=' {
                    self.toggle_audio_mute();
                    continue;
                }
            }
            if ev.ctrl() && !ev.alt() {
                match ascii {
                    b'+' | b'=' => {
                        let _ = sys::fb_console_set_scale(CAP_PERF_READER, 10);
                        continue;
                    }
                    b'-' | b'_' => {
                        let _ = sys::fb_console_set_scale(CAP_PERF_READER, 11);
                        continue;
                    }
                    b'0' => {
                        let _ = sys::fb_console_set_scale(CAP_PERF_READER, 0);
                        continue;
                    }
                    _ => {}
                }
            }
            let seq: &[u8] = match ev.code {
                KEY_UP => b"\x1b[A",
                KEY_DOWN => b"\x1b[B",
                KEY_RIGHT => b"\x1b[C",
                KEY_LEFT => b"\x1b[D",
                KEY_HOME => b"\x1b[H",
                KEY_END => b"\x1b[F",
                KEY_INSERT => b"\x1b[2~",
                KEY_DELETE => b"\x1b[3~",
                KEY_PGUP => b"\x1b[5~",
                KEY_PGDN => b"\x1b[6~",
                KEY_ENTER | KEY_KP_ENTER => b"\n",
                KEY_BS => b"\x08",
                KEY_TAB => b"\t",
                KEY_ESC => b"\x1b",
                _ => &[],
            };
            if !seq.is_empty() {
                for &b in seq {
                    if out.len() < UART_RX_BUF_CAP {
                        out.push_back(b);
                    }
                }
                got_any = true;
            } else if ascii != 0 {
                let b = if ev.ctrl() && ascii.is_ascii_alphabetic() {
                    ascii.to_ascii_lowercase() - b'a' + 1
                } else {
                    ascii
                };
                if out.len() < UART_RX_BUF_CAP {
                    out.push_back(b);
                }
                got_any = true;
            }
        }
        got_any
    }

    fn pump_tx(&mut self, active_vt: usize, tx_q: &mut VecDeque<u8>) {
        if let Some(ref mut vcon) = self.vcon {
            vcon.pump_tx(tx_q);
            return;
        }
        if self.kind == SERIAL_GOP_FB {
            let mut chunk = [0u8; 256];
            while !tx_q.is_empty() {
                let n = tx_q.len().min(chunk.len());
                for b in chunk.iter_mut().take(n) {
                    *b = tx_q.pop_front().unwrap_or(0);
                }
                let _ = sys::fb_console_write_vt(CAP_PERF_READER, active_vt as u8, &chunk[..n]);
            }
            return;
        }
        if self.kind == SERIAL_UART16550_IO {
            // 16550A `THRE` (`LSR & 0x20`) indicates the entire 16-byte TX FIFO is empty.
            // Burst up to 16 bytes per `THRE` check so real 115200-baud UART hardware runs at
            // ~720 IRQs/s instead of ~11,520 IRQs/s (and ~16x fewer `ioport` syscalls).
            for _ in 0..16 {
                if tx_q.is_empty() {
                    break;
                }
                if (sys::ioport_in(SLOT_HW_REG, 5, 1) & 0x20) == 0 {
                    break;
                }
                for _ in 0..16 {
                    let Some(b) = tx_q.pop_front() else {
                        break;
                    };
                    sys::ioport_out(SLOT_HW_REG, 0, 1, b as u32);
                }
            }
            self.set_tx_irq(!tx_q.is_empty());
        } else if self.kind == SERIAL_PL011_MMIO && self.mmio_va != 0 {
            // SAFETY: `self.mmio_va` maps the 4 KiB PL011 MMIO page (`DR` @ 0x00, `FR` @ 0x18, `ICR` @ 0x44).
            unsafe {
                for _ in 0..256 {
                    let Some(&b) = tx_q.front() else {
                        break;
                    };
                    let fr = read_volatile((self.mmio_va + 0x18) as *const u32);
                    if (fr & (1 << 5)) != 0 {
                        break; // `TXFF` (TX FIFO full)
                    }
                    tx_q.pop_front();
                    write_volatile(self.mmio_va as *mut u32, b as u32);
                }
                write_volatile((self.mmio_va + 0x44) as *mut u32, 1 << 5);
            }
            self.set_tx_irq(!tx_q.is_empty());
        }
    }
}

struct VtChannel {
    canonical: bool,
    echo: bool,
    sigint_pending: bool,
    sigtstp_pending: bool,
    line_edit: VecDeque<u8>,
    ready_rx: VecDeque<u8>,
    pending_reads: VecDeque<PendingRead>,
    replay_buf: VecDeque<u8>,
}

impl VtChannel {
    fn new() -> Self {
        Self {
            canonical: true,
            echo: true,
            sigint_pending: false,
            sigtstp_pending: false,
            line_edit: VecDeque::new(),
            ready_rx: VecDeque::new(),
            pending_reads: VecDeque::new(),
            replay_buf: VecDeque::new(),
        }
    }

    fn record_replay(&mut self, bytes: &[u8]) {
        if bytes.windows(4).any(|w| w == b"\x1b[2J") {
            self.replay_buf.clear();
        }
        for &b in bytes {
            if self.replay_buf.len() >= VT_REPLAY_CAP {
                self.replay_buf.pop_front();
            }
            self.replay_buf.push_back(b);
        }
    }

    fn feed_rx_byte(&mut self, mut b: u8, tx_q: &mut VecDeque<u8>, mirror_vt: Option<usize>) {
        if !self.canonical {
            if self.ready_rx.len() < UART_RX_BUF_CAP {
                self.ready_rx.push_back(b);
            }
            return;
        }
        if b == 0x03 {
            // Ctrl-C in canonical mode: discard partial line and signal foreground SIGINT.
            self.line_edit.clear();
            self.sigint_pending = true;
            if self.echo {
                enqueue_tx_buf(tx_q, b"^C\n");
                if let Some(vt) = mirror_vt {
                    let _ = sys::fb_console_write_vt(CAP_PERF_READER, vt as u8, b"^C\n");
                }
            }
            return;
        }
        if b == 0x1A {
            // Ctrl-Z in canonical mode: discard partial line and signal foreground SIGTSTP.
            self.line_edit.clear();
            self.sigtstp_pending = true;
            if self.echo {
                enqueue_tx_buf(tx_q, b"^Z\n");
                if let Some(vt) = mirror_vt {
                    let _ = sys::fb_console_write_vt(CAP_PERF_READER, vt as u8, b"^Z\n");
                }
            }
            return;
        }
        if b == b'\r' {
            b = b'\n';
        }
        if b == 0x7F || b == 0x08 {
            // Erase a full UTF-8 scalar value (lead byte + any trailing 0x80..=0xBF bytes).
            let mut popped = false;
            while let Some(prev) = self.line_edit.pop_back() {
                popped = true;
                if (prev & 0xC0) != 0x80 {
                    break;
                }
            }
            if popped && self.echo {
                enqueue_tx_buf(tx_q, b"\x08 \x08");
                if let Some(vt) = mirror_vt {
                    let _ = sys::fb_console_write_vt(CAP_PERF_READER, vt as u8, b"\x08 \x08");
                }
            }
            return;
        }
        if self.echo {
            if b == b'\n' {
                enqueue_tx_buf(tx_q, b"\n");
                if let Some(vt) = mirror_vt {
                    let _ = sys::fb_console_write_vt(CAP_PERF_READER, vt as u8, b"\n");
                }
            } else if b >= 0x20 {
                enqueue_tx_buf(tx_q, &[b]);
                if let Some(vt) = mirror_vt {
                    let _ = sys::fb_console_write_vt(CAP_PERF_READER, vt as u8, &[b]);
                }
            }
        }
        self.line_edit.push_back(b);
        if b == b'\n' || b == 0x04 {
            while let Some(c) = self.line_edit.pop_front() {
                if self.ready_rx.len() < UART_RX_BUF_CAP {
                    self.ready_rx.push_back(c);
                }
            }
        }
    }

    fn satisfy_readers(&mut self, scratch_va: u64) {
        while !self.ready_rx.is_empty() && !self.pending_reads.is_empty() {
            let pr = self.pending_reads.pop_front().unwrap();
            let got = corgos_servers::posix_state::read_queue_to_shm(
                &mut self.ready_rx, pr.max_len.min(4096), pr.shm_cap, scratch_va,
            );
            if pr.shm_cap != 0 {
                let _ = sys::cap_delete(pr.shm_cap);
            }
            let mut reply = IpcMsg::default();
            reply.words[0] = got as u64;
            let _ = sys::ipc_reply(pr.reply_cap, &reply);
        }
    }
}

const UART_MIRROR_TX_BUF_CAP: usize = 4096;

fn enqueue_tx_buf_capped(tx_q: &mut VecDeque<u8>, bytes: &[u8], cap: usize) {
    for &b in bytes {
        if b == b'\n' && tx_q.len() + 2 <= cap {
            tx_q.push_back(b'\r');
        }
        if tx_q.len() < cap {
            tx_q.push_back(b);
        }
    }
}

fn enqueue_tx_buf(tx_q: &mut VecDeque<u8>, bytes: &[u8]) {
    enqueue_tx_buf_capped(tx_q, bytes, UART_TX_BUF_CAP);
}

struct TtyMux {
    vts: Vec<VtChannel>,
    active_vt: usize,
    vt_generation: u64,
    tx_q: VecDeque<u8>,
    esc_meta_deadline: Option<u64>,
    lock: corgos_elf_posix::console_lock::ConsoleLock<NUM_VTS>,
    attempt_deadline: Option<u64>,
    mic: Option<microphone::Prompt>,
    ring: Option<InputShmRing>,
    vt_since: u64,
    is_fb: bool,
    mirror_fb: bool,
    is_secondary: bool,
}

impl TtyMux {
    fn new(is_fb: bool, mirror_fb: bool, is_secondary: bool, ring: Option<InputShmRing>) -> Self {
        let mut vts = Vec::with_capacity(NUM_VTS);
        for _ in 0..NUM_VTS {
            vts.push(VtChannel::new());
        }
        Self {
            vts,
            active_vt: ring.map_or(0, |r| r.console_vt().min(NUM_VTS - 1)),
            lock: corgos_elf_posix::console_lock::ConsoleLock::new(sys::clock_ns()),
            attempt_deadline: None,
            mic: None,
            ring,
            vt_since: sys::clock_ns(),
            vt_generation: 0,
            tx_q: VecDeque::new(),
            esc_meta_deadline: None,
            is_fb,
            mirror_fb,
            is_secondary,
        }
    }

    fn switch_vt(&mut self, new_vt: usize) {
        if new_vt >= NUM_VTS || self.lock.locked(self.active_vt) || !self.lock.synced() {
            return;
        }
        let changed = new_vt != self.active_vt;
        if changed {
            self.esc_meta_deadline = None;
            self.end_mic();
        }
        self.active_vt = new_vt;
        if changed {
            self.vt_since = sys::clock_ns();
            if let Some(ring) = self.ring {
                ring.set_console_vt(new_vt);
            }
            self.lock.expire(new_vt, self.vt_since);
            if self.lock.locked(new_vt) {
                self.show_lock();
                return;
            }
            self.vt_generation = self.vt_generation.wrapping_add(1);
            if self.is_fb {
                let _ = sys::fb_console_switch_vt(CAP_PERF_READER, new_vt as u8);
            } else {
                if self.mirror_fb {
                    let _ = sys::fb_console_switch_vt(CAP_PERF_READER, new_vt as u8);
                }
                enqueue_tx_buf(&mut self.tx_q, b"\x1b[2J\x1b[H");
                let replay: Vec<u8> = self.vts[new_vt].replay_buf.iter().copied().collect();
                enqueue_tx_buf(&mut self.tx_q, &replay);
            }
        }
        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1u64 << (WAKE_VT_BASE_BIT + new_vt as u32));
    }

    /// A lone Escape is input too. Wait briefly for a serial Alt+digit
    /// sequence, then wake the reader even if the next key never arrives.
    fn input_deadline(&mut self, hw: &mut SerialHw, scratch_va: u64) -> u64 {
        let lock = self.lock_deadline(hw);
        let Some(due) = self.esc_meta_deadline else { return lock };
        let left = due.saturating_sub(sys::clock_ns());
        if left != 0 {
            return if lock == 0 { left } else { lock.min(left) };
        }
        self.esc_meta_deadline = None;
        if self.is_secondary || (self.lock.synced() && !self.lock.locked(self.active_vt)) {
            let mirror = self.mirror_fb.then_some(self.active_vt);
            self.vts[self.active_vt].feed_rx_byte(0x1b, &mut self.tx_q, mirror);
            self.satisfy_and_signal(scratch_va);
            hw.pump_tx(self.active_vt, &mut self.tx_q);
        }
        lock
    }

    /// Process raw bytes from UART/VirtIO-Console/PS2/USB-HID, intercepting serial `ESC 1..9`
    /// (`Alt+1..9`) VT switches on non-PS2 backends and routing all remaining input to `vts[active_vt]`.
    fn process_raw_rx(&mut self, raw: &mut VecDeque<u8>) {
        if !self.is_secondary {
            if !self.lock.synced() || self.lock.locked(self.active_vt) {
                self.lock_input(raw);
                return;
            }
            if !raw.is_empty() {
                self.lock.activity(self.active_vt, sys::clock_ns());
            }
            if self.mic_input(raw) {
                return;
            }
        }
        while let Some(b) = raw.pop_front() {
            let mirror = self.mirror_fb.then_some(self.active_vt);
            if !self.is_fb {
                if self.esc_meta_deadline.take().is_some() {
                    if (b'1'..=b'9').contains(&b) {
                        self.switch_vt((b - b'1') as usize);
                        if self.lock.locked(self.active_vt) {
                            self.lock_input(raw);
                            return;
                        }
                        if !raw.is_empty() {
                            self.lock.activity(self.active_vt, sys::clock_ns());
                        }
                        continue;
                    }
                    self.vts[self.active_vt].feed_rx_byte(0x1B, &mut self.tx_q, mirror);
                    self.vts[self.active_vt].feed_rx_byte(b, &mut self.tx_q, mirror);
                    continue;
                }
                if b == 0x1B {
                    self.esc_meta_deadline = Some(sys::clock_ns().saturating_add(60_000_000));
                    continue;
                }
            }
            self.vts[self.active_vt].feed_rx_byte(b, &mut self.tx_q, mirror);
        }
    }

    fn write_vt(&mut self, vt: usize, src: &[u8], mirror_debug: bool) {
        let idx = vt.min(NUM_VTS - 1);
        if self.is_fb {
            let _ = sys::fb_console_write_vt(CAP_PERF_READER, idx as u8, src);
        } else {
            if self.mirror_fb {
                let _ = sys::fb_console_write_vt(CAP_PERF_READER, idx as u8, src);
            }
            if self.lock.locked(self.active_vt) {
                self.vts[idx].record_replay(src);
                return;
            }
            if mirror_debug {
                let mut off = 0usize;
                while off < src.len() {
                    let chunk = (src.len() - off).min(512);
                    sys::debug_write(&src[off..off + chunk]);
                    off += chunk;
                }
            } else {
                self.vts[idx].record_replay(src);
                if idx == self.active_vt {
                    let cap = if self.mirror_fb {
                        UART_MIRROR_TX_BUF_CAP
                    } else {
                        UART_TX_BUF_CAP
                    };
                    enqueue_tx_buf_capped(&mut self.tx_q, src, cap);
                }
            }
        }
    }

    fn satisfy_and_signal(&mut self, scratch_va: u64) {
        let mut any_rx = false;
        let mut sigint_mask = 0u64;
        for (vt, ch) in self.vts.iter_mut().enumerate() {
            ch.satisfy_readers(scratch_va);
            if !ch.ready_rx.is_empty() {
                any_rx = true;
            }
            if ch.sigint_pending {
                ch.sigint_pending = false;
                if self.is_secondary {
                    sigint_mask |= 1u64 << WAKE_SIGINT_SEC_BIT;
                } else {
                    sigint_mask |= 1u64 << (WAKE_SIGINT_VT_BASE_BIT + vt as u32);
                }
            }
            if ch.sigtstp_pending {
                ch.sigtstp_pending = false;
                if self.is_secondary {
                    sigint_mask |= 1u64 << WAKE_SIGTSTP_SEC_BIT;
                } else {
                    sigint_mask |= 1u64 << (WAKE_SIGTSTP_VT_BASE_BIT + vt as u32);
                }
            }
        }
        if any_rx {
            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1);
        }
        if sigint_mask != 0 {
            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, sigint_mask);
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("seriald notif");
    let hw_present = (cfg.hw_present & 1) != 0;
    let is_secondary = (cfg.hw_present & 2) != 0;
    let mut hw = SerialHw::init(&cfg, irq_notif);
    let is_fb = cfg.serial_kind == SERIAL_GOP_FB;
    let sys_info = sys::sysinfo().unwrap_or_default();
    let mirror_fb = !is_fb
        && !is_secondary
        && sys_info.fb_phys != 0
        && sys_info.fb_width > 0
        && sys_info.fb_height > 0;
    let mut mux = TtyMux::new(is_fb, mirror_fb, is_secondary, hw.input_ring);
    let mut raw_rx = VecDeque::new();
    let scratch_va = heap::reserve_va_range(4096);

    let backend_name = match cfg.serial_kind {
        SERIAL_VIRTIO_CONSOLE => "VirtIO-Console DMA",
        SERIAL_PL011_MMIO => "PL011 UART",
        SERIAL_UART16550_IO => "16550A UART",
        SERIAL_GOP_FB => "GOP-FB + i8042",
        _ => "none",
    };
    uprintln!(
        "[seriald] {} TTY online on CPU {} (kind={}, irq={}, vts={}, fb_mirror={}, usb_kbd={}, ps2_kbd={})",
        backend_name,
        cfg.target_cpu,
        cfg.serial_kind,
        cfg.irq_num,
        NUM_VTS,
        mirror_fb,
        hw.has_con_input && hw.input_ring.is_some(),
        hw.sideband_ps2_irq || (cfg.serial_kind == SERIAL_GOP_FB && hw_present)
    );

    let mut wait_items = [
        EventWaitItem {
            cap: irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        },
        EventWaitItem {
            cap: SLOT_SVC_EP,
            kind: 1,
            user_data: 2,
            triggered_badge: 0,
        },
        EventWaitItem {
            cap: SLOT_CON_INPUT_NOTIF,
            kind: 0,
            user_data: 3,
            triggered_badge: 0,
        },
    ];
    let wait_len = if hw.has_con_input { 3 } else { 2 };

    signal_daemon_ready();
    if !is_secondary {
        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1 << corgos_servers::WAKE_LOCK_BIT);
    }

    loop {
        for item in wait_items.iter_mut().take(wait_len) {
            item.triggered_badge = 0;
        }
        let timeout = mux.input_deadline(&mut hw, scratch_va);
        if sys::event_wait(&mut wait_items[..wait_len], timeout).is_err() {
            continue;
        }
        mux.input_deadline(&mut hw, scratch_va);

        // USB reboot requests bypass the ring in both text and graphics modes.
        if wait_items[2].triggered_badge & CON_INPUT_REBOOT != 0 {
            emergency_sync_and_reboot(hw.has_vfs);
        }
        if wait_items[2].triggered_badge & CON_INPUT_KEYS != 0 {
            let mut vt_sw = None;
            if hw.drain_usb_console_keys(&mut raw_rx, &mut vt_sw) {
                mux.process_raw_rx(&mut raw_rx);
                if let Some(target_vt) = vt_sw {
                    hw.pump_tx(mux.active_vt, &mut mux.tx_q);
                    mux.switch_vt(target_vt);
                }
                hw.pump_tx(mux.active_vt, &mut mux.tx_q);
                mux.satisfy_and_signal(scratch_va);
            }
        }

        // 1. Hardware UART / PS2 IRQ event (RX bytes, AUX mouse, sideband i8042 kbd, VT switch, or TX FIFO empty):
        if wait_items[0].triggered_badge != 0 {
            let irq_badge = wait_items[0].triggered_badge;
            let mut vt_sw = None;
            let mut got_rx = false;
            if (irq_badge & 3) != 0 {
                got_rx |= hw.drain_rx(&mut raw_rx, &mut vt_sw);
            }
            if hw.sideband_ps2_irq && (irq_badge & 4) != 0 {
                got_rx |= hw.drain_i8042_rx(SLOT_HW_REG1, &mut raw_rx, &mut vt_sw);
            }
            if got_rx {
                mux.process_raw_rx(&mut raw_rx);
                if let Some(target_vt) = vt_sw {
                    hw.pump_tx(mux.active_vt, &mut mux.tx_q);
                    mux.switch_vt(target_vt);
                }
            }
            hw.pump_tx(mux.active_vt, &mut mux.tx_q);
            mux.satisfy_and_signal(scratch_va);
            if hw_present {
                if (irq_badge & 1) != 0 {
                    let _ = sys::irq_ack(SLOT_HW_IRQ);
                }
                if hw.aux_irq_enabled && (irq_badge & 2) != 0 {
                    let _ = sys::irq_ack(SLOT_AUX_IRQ);
                }
                if hw.sideband_ps2_irq && (irq_badge & 4) != 0 {
                    let _ = sys::irq_ack(SLOT_HW_IRQ1);
                }
                // Re-drain after IRQ unmask and pulse 16550A `IER` so edge-triggered ISA IRQs
                // cannot stall if RX/TX activity occurred while the IOAPIC pin was masked.
                let mut vt_sw2 = None;
                let mut got_rx2 = false;
                if (irq_badge & 3) != 0 {
                    got_rx2 |= hw.drain_rx(&mut raw_rx, &mut vt_sw2);
                }
                if hw.sideband_ps2_irq && (irq_badge & 4) != 0 {
                    got_rx2 |= hw.drain_i8042_rx(SLOT_HW_REG1, &mut raw_rx, &mut vt_sw2);
                }
                if got_rx2 {
                    mux.process_raw_rx(&mut raw_rx);
                    if let Some(target_vt) = vt_sw2 {
                        hw.pump_tx(mux.active_vt, &mut mux.tx_q);
                        mux.switch_vt(target_vt);
                    }
                    mux.satisfy_and_signal(scratch_va);
                }
                hw.pump_tx(mux.active_vt, &mut mux.tx_q);
                if (irq_badge & 1) != 0 {
                    hw.rearm_edge_irq(&mux.tx_q);
                }
            }
        }

        // 2. Drain up to 16 queued service IPC requests (`SerialWrite`, `SerialRead`, `SerialSetMode`, `Poll`):
        if wait_items[1].triggered_badge != 0 {
            let mut tx_dirty = false;
            for _ in 0..16 {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                let op = msg.tag;
                if op == PosixOp::SerialMicConsent as u64 && !is_secondary {
                    let reply = mux.mic_request(&msg);
                    tx_dirty = true;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::SerialLock as u64 && !is_secondary {
                    let reply = mux.lock_request(&msg, scratch_va);
                    tx_dirty = true;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::SerialActiveVt as u64 {
                    let mut reply = IpcMsg::default();
                    reply.words[0] = (mux.active_vt + 1) as u64;
                    reply.words[1] = mux.vt_generation;
                    reply.words[2] = u64::from(!is_secondary
                        && (!mux.lock.synced() || mux.lock.locked(mux.active_vt)));
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::SerialWrite as u64 {
                    let len = ((msg.words[0] & 0xFFFF) as usize).min(4096);
                    let vt = ((msg.words[0] >> 16) as usize).min(NUM_VTS - 1);
                    let mirror_debug = !is_fb && !hw_present;
                    let mut written = len as i64;
                    if msg.cap_count > 0 {
                        let shm = msg.caps[0];
                        if len > 0 && sys::vm_map(CAP_SELF_ASPACE, shm, scratch_va, VmPerms::READ, 1).is_ok() {
                            // SAFETY: `scratch_va` maps `shm` readable for 4096 bytes (`len <= 4096`).
                            let src = unsafe {
                                core::slice::from_raw_parts(scratch_va as *const u8, len)
                            };
                            mux.write_vt(vt, src, mirror_debug);
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                        } else if len > 0 {
                            written = -corgos_abi::posix::EFAULT as i64;
                        }
                        let _ = sys::cap_delete(shm);
                    } else if len > 0 && len <= 40 {
                        // Inline write payload in `words[1..6]` (up to 40 bytes without mapping SHM).
                        let mut inline = [0u8; 40];
                        for w in 0..5 {
                            inline[w * 8..(w + 1) * 8]
                                .copy_from_slice(&msg.words[w + 1].to_le_bytes());
                        }
                        mux.write_vt(vt, &inline[..len], mirror_debug);
                    } else if len > 0 {
                        written = -corgos_abi::posix::EFAULT as i64;
                    }
                    tx_dirty |= written > 0;
                    let mut reply = IpcMsg::default();
                    reply.words[0] = written as u64;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::SerialRead as u64 {
                    let max_len = (msg.words[0] as usize).min(4096);
                    let nonblock = msg.words[1] != 0;
                    let vt = (msg.words[2] as usize).min(NUM_VTS - 1);
                    let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                    let watch = IdleWatch::decode(&msg);
                    if max_len == 0 || nonblock && (mux.vts[vt].ready_rx.is_empty() || mux.lock.interrupted(vt, watch)) {
                        if shm_cap != 0 {
                            let _ = sys::cap_delete(shm_cap);
                        }
                        let mut reply = IpcMsg::default();
                        reply.words[0] = if max_len == 0 { 0 } else { (-corgos_abi::posix::EAGAIN as i64) as u64 };
                        let _ = sys::ipc_reply(reply_cap, &reply);
                    } else {
                        mux.vts[vt].pending_reads.push_back(PendingRead {
                            reply_cap,
                            max_len,
                            shm_cap,
                        });
                        mux.vts[vt].satisfy_readers(scratch_va);
                    }
                } else if op == PosixOp::SerialSetMode as u64 {
                    let vt = (msg.words[2] as usize).min(NUM_VTS - 1);
                    let new_canon = msg.words[0] != 0;
                    if vt == mux.active_vt && mux.vts[vt].canonical != new_canon {
                        mux.esc_meta_deadline = None;
                    }
                    mux.vts[vt].canonical = new_canon;
                    mux.vts[vt].echo = msg.words[1] != 0;
                    if !new_canon {
                        while let Some(c) = mux.vts[vt].line_edit.pop_front() {
                            if mux.vts[vt].ready_rx.len() < UART_RX_BUF_CAP {
                                mux.vts[vt].ready_rx.push_back(c);
                            }
                        }
                        mux.vts[vt].satisfy_readers(scratch_va);
                    }
                    let mut reply = IpcMsg::default();
                    reply.words[0] = 0;
                    reply.words[1] = mux.lock.generation(vt);
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::Poll as u64 {
                    let vt = (msg.words[0] as usize).min(NUM_VTS - 1);
                    let mut revents = corgos_abi::posix::POLLOUT as u64;
                    let watch = IdleWatch::decode(&msg);
                    if mux.lock.interrupted(vt, watch) {
                        revents |= corgos_abi::posix::POLLPRI as u64;
                    } else if !mux.vts[vt].ready_rx.is_empty() {
                        revents |= corgos_abi::posix::POLLIN as u64;
                    }
                    let mut reply = IpcMsg::default();
                    reply.words[0] = revents;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else {
                    let mut reply = IpcMsg::default();
                    reply.words[0] = (-corgos_abi::posix::ENOSYS as i64) as u64;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                }
            }
            if tx_dirty {
                hw.pump_tx(mux.active_vt, &mut mux.tx_q);
            }
        }
    }
}
