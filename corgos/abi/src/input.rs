//! Shared hardware input event ABI (`InputEvent`) and PS/2 AUX mouse packet
//! decoder (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub const INPUT_NONE: u8 = 0;
pub const INPUT_KEY: u8 = 1;
pub const INPUT_MOUSE_MOVE: u8 = 2;
pub const INPUT_MOUSE_SCROLL: u8 = 3;
pub const INPUT_DISPLAY_CHANGED: u8 = 4;
pub const INPUT_AUDIO_CHANGED: u8 = 5;

pub const KEY_FLAG_PRESSED: u8 = 1 << 0;
pub const KEY_MOD_SHIFT: u8 = 1 << 1;
pub const KEY_MOD_CTRL: u8 = 1 << 2;
pub const KEY_MOD_ALT: u8 = 1 << 3;
pub const KEY_MOD_SUPER: u8 = 1 << 4;

pub const MOUSE_BTN_LEFT: u8 = 1 << 0;
pub const MOUSE_BTN_RIGHT: u8 = 1 << 1;
pub const MOUSE_BTN_MIDDLE: u8 = 1 << 2;

pub const KEY_BS: u16 = 0x08;
pub const KEY_TAB: u16 = 0x09;
pub const KEY_ENTER: u16 = 0x0A;
pub const KEY_ESC: u16 = 0x1B;
pub const KEY_UP: u16 = 0x100;
pub const KEY_DOWN: u16 = 0x101;
pub const KEY_LEFT: u16 = 0x102;
pub const KEY_RIGHT: u16 = 0x103;
pub const KEY_HOME: u16 = 0x104;
pub const KEY_END: u16 = 0x105;
pub const KEY_PGUP: u16 = 0x106;
pub const KEY_PGDN: u16 = 0x107;
pub const KEY_DELETE: u16 = 0x108;
pub const KEY_INSERT: u16 = 0x109;
pub const KEY_PRINTSCREEN: u16 = 0x10A;
pub const KEY_PAUSE: u16 = 0x10B;
pub const KEY_CAPSLOCK: u16 = 0x10C;
pub const KEY_NUMLOCK: u16 = 0x10D;
pub const KEY_SCROLLLOCK: u16 = 0x10E;
pub const KEY_MENU: u16 = 0x10F;
pub const KEY_F1: u16 = 0x110;
pub const KEY_F2: u16 = 0x111;
pub const KEY_F3: u16 = 0x112;
pub const KEY_F4: u16 = 0x113;
pub const KEY_F5: u16 = 0x114;
pub const KEY_F6: u16 = 0x115;
pub const KEY_F7: u16 = 0x116;
pub const KEY_F8: u16 = 0x117;
pub const KEY_F9: u16 = 0x118;
pub const KEY_F10: u16 = 0x119;
pub const KEY_F11: u16 = 0x11A;
pub const KEY_F12: u16 = 0x11B;
pub const KEY_LSHIFT: u16 = 0x120;
pub const KEY_RSHIFT: u16 = 0x121;
pub const KEY_LCTRL: u16 = 0x122;
pub const KEY_RCTRL: u16 = 0x123;
pub const KEY_LALT: u16 = 0x124;
pub const KEY_RALT: u16 = 0x125;
pub const KEY_LSUPER: u16 = 0x126;
pub const KEY_RSUPER: u16 = 0x127;
pub const KEY_KP_0: u16 = 0x130;
pub const KEY_KP_1: u16 = 0x131;
pub const KEY_KP_2: u16 = 0x132;
pub const KEY_KP_3: u16 = 0x133;
pub const KEY_KP_4: u16 = 0x134;
pub const KEY_KP_5: u16 = 0x135;
pub const KEY_KP_6: u16 = 0x136;
pub const KEY_KP_7: u16 = 0x137;
pub const KEY_KP_8: u16 = 0x138;
pub const KEY_KP_9: u16 = 0x139;
pub const KEY_KP_DECIMAL: u16 = 0x13A;
pub const KEY_KP_DIVIDE: u16 = 0x13B;
pub const KEY_KP_MULTIPLY: u16 = 0x13C;
pub const KEY_KP_SUBTRACT: u16 = 0x13D;
pub const KEY_KP_ADD: u16 = 0x13E;
pub const KEY_KP_ENTER: u16 = 0x13F;

/// Fixed 16-byte POD input event passed through `InputShmRing` and Wayland IPC.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputEvent {
    pub kind: u8,
    /// For `INPUT_KEY`: `KEY_FLAG_PRESSED | KEY_MOD_*`. For mouse: `MOUSE_BTN_*`.
    pub flags: u8,
    /// Keycode (`0x20..=0x7E` ASCII or `KEY_*` constants).
    pub code: u16,
    /// Mouse relative `dx` (or decoded printable ASCII byte for key events).
    pub dx: i16,
    /// Mouse relative `dy` (downward positive) or vertical scroll delta.
    pub dy: i16,
    pub timestamp_ms: u32,
    pub _pad: u32,
}

impl InputEvent {
    #[inline]
    pub const fn key(code: u16, ascii: u8, mods: u8, pressed: bool) -> Self {
        Self {
            kind: INPUT_KEY,
            flags: (mods & !KEY_FLAG_PRESSED) | if pressed { KEY_FLAG_PRESSED } else { 0 },
            code,
            dx: ascii as i16,
            dy: 0,
            timestamp_ms: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn mouse_move(dx: i16, dy: i16, buttons: u8) -> Self {
        Self {
            kind: INPUT_MOUSE_MOVE,
            flags: buttons,
            code: 0,
            dx,
            dy,
            timestamp_ms: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn mouse_scroll(delta: i16, buttons: u8) -> Self {
        Self {
            kind: INPUT_MOUSE_SCROLL,
            flags: buttons,
            code: 0,
            dx: 0,
            dy: delta,
            timestamp_ms: 0,
            _pad: 0,
        }
    }

    /// Notify Wayland clients that the active display output geometry changed.
    #[inline]
    pub const fn display_changed(logical_w: u16, logical_h: u16) -> Self {
        Self {
            kind: INPUT_DISPLAY_CHANGED,
            flags: 0,
            code: 0,
            dx: logical_w as i16,
            dy: logical_h as i16,
            timestamp_ms: 0,
            _pad: 0,
        }
    }

    /// Notify Wayland clients that master audio volume or mute state changed.
    #[inline]
    pub const fn audio_changed(vol_pct: u16, muted: bool) -> Self {
        Self {
            kind: INPUT_AUDIO_CHANGED,
            flags: if muted { 1 } else { 0 },
            code: vol_pct,
            dx: vol_pct as i16,
            dy: 0,
            timestamp_ms: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn is_pressed(self) -> bool {
        (self.flags & KEY_FLAG_PRESSED) != 0
    }

    #[inline]
    pub const fn ascii(self) -> u8 {
        if self.kind == INPUT_KEY && self.dx >= 0 && self.dx <= 0x7F {
            self.dx as u8
        } else {
            0
        }
    }

    #[inline]
    pub const fn ctrl(self) -> bool {
        (self.flags & KEY_MOD_CTRL) != 0
    }

    #[inline]
    pub const fn alt(self) -> bool {
        (self.flags & KEY_MOD_ALT) != 0
    }

    pub const fn is_ctrl_alt_delete(self) -> bool {
        self.kind == INPUT_KEY && self.code == KEY_DELETE
            && self.is_pressed() && self.ctrl() && self.alt()
    }

    #[inline]
    pub const fn shift(self) -> bool {
        (self.flags & KEY_MOD_SHIFT) != 0
    }

    #[inline]
    pub const fn super_key(self) -> bool {
        (self.flags & KEY_MOD_SUPER) != 0
    }

    /// True if this `INPUT_KEY` event represents a standalone modifier key press/release.
    #[inline]
    pub const fn is_modifier(self) -> bool {
        self.kind == INPUT_KEY && self.code >= KEY_LSHIFT && self.code <= KEY_RSUPER
    }

    /// Pack into two `u64` words for zero-SHM IPC transfer.
    #[inline]
    pub const fn to_u64s(self) -> (u64, u64) {
        let w0 = (self.kind as u64)
            | ((self.flags as u64) << 8)
            | ((self.code as u64) << 16)
            | (((self.dx as u16) as u64) << 32)
            | (((self.dy as u16) as u64) << 48);
        let w1 = (self.timestamp_ms as u64) | ((self._pad as u64) << 32);
        (w0, w1)
    }

    #[inline]
    pub const fn from_u64s(w0: u64, w1: u64) -> Self {
        Self {
            kind: (w0 & 0xFF) as u8,
            flags: ((w0 >> 8) & 0xFF) as u8,
            code: ((w0 >> 16) & 0xFFFF) as u16,
            dx: ((w0 >> 32) & 0xFFFF) as u16 as i16,
            dy: ((w0 >> 48) & 0xFFFF) as u16 as i16,
            timestamp_ms: (w1 & 0xFFFF_FFFF) as u32,
            _pad: ((w1 >> 32) & 0xFFFF_FFFF) as u32,
        }
    }
}

/// 3-byte PS/2 AUX mouse packet decoder with sync-bit validation and Y-axis inversion.
#[derive(Debug, Default)]
pub struct Ps2MouseDecoder {
    buf: [u8; 3],
    idx: usize,
}

impl Ps2MouseDecoder {
    pub const fn new() -> Self {
        Self {
            buf: [0; 3],
            idx: 0,
        }
    }

    pub fn reset(&mut self) {
        self.idx = 0;
    }

    pub fn feed(&mut self, byte: u8) -> Option<InputEvent> {
        if self.idx == 0 {
            // Byte 0 of a valid standard PS/2 mouse packet always has bit 3 set.
            if (byte & 0x08) == 0 {
                return None;
            }
            self.buf[0] = byte;
            self.idx = 1;
            return None;
        }
        self.buf[self.idx] = byte;
        self.idx += 1;
        if self.idx < 3 {
            return None;
        }
        self.idx = 0;
        let flags = self.buf[0];
        // Drop packets with X/Y hardware overflow bits set.
        if (flags & 0xC0) != 0 {
            return None;
        }
        let raw_x = self.buf[1] as i16 - if (flags & 0x10) != 0 { 256 } else { 0 };
        let raw_y = self.buf[2] as i16 - if (flags & 0x20) != 0 { 256 } else { 0 };
        let buttons = flags & 0x07;
        // PS/2 Y-axis increases upward; screen coordinates increase downward.
        Some(InputEvent::mouse_move(raw_x, -raw_y, buttons))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_alt_delete_requires_the_delete_press() {
        let mods = KEY_MOD_CTRL | KEY_MOD_ALT;
        assert!(InputEvent::key(KEY_DELETE, 0, mods, true).is_ctrl_alt_delete());
        assert!(!InputEvent::key(KEY_DELETE, 0, mods, false).is_ctrl_alt_delete());
        assert!(!InputEvent::key(KEY_BS, 0, mods, true).is_ctrl_alt_delete());
        for partial in [0, KEY_MOD_CTRL, KEY_MOD_ALT] {
            assert!(!InputEvent::key(KEY_DELETE, 0, partial, true).is_ctrl_alt_delete());
        }
    }

    #[test]
    fn test_input_event_pack_roundtrip() {
        let ev = InputEvent::mouse_move(-14, 27, MOUSE_BTN_LEFT | MOUSE_BTN_RIGHT);
        let (w0, w1) = ev.to_u64s();
        assert_eq!(InputEvent::from_u64s(w0, w1), ev);

        let kev = InputEvent::key(b'c' as u16, b'c', KEY_MOD_CTRL, true);
        let (k0, k1) = kev.to_u64s();
        let dec = InputEvent::from_u64s(k0, k1);
        assert_eq!(dec, kev);
        assert!(dec.is_pressed() && dec.ctrl() && dec.ascii() == b'c');
    }

    #[test]
    fn test_ps2_mouse_decoder_resync_and_signed_deltas() {
        let mut dec = Ps2MouseDecoder::new();
        // Leading garbage byte without bit 3 set is dropped.
        assert_eq!(dec.feed(0x00), None);
        // Move right +5, up +3 (screen dy = -3), left button down.
        assert_eq!(dec.feed(0x09), None);
        assert_eq!(dec.feed(5), None);
        assert_eq!(dec.feed(3), Some(InputEvent::mouse_move(5, -3, MOUSE_BTN_LEFT)));
        // Move left -4 (0xFC, X sign bit 0x10), down -6 (0xFA, Y sign bit 0x20 -> screen dy = +6).
        assert_eq!(dec.feed(0x38), None);
        assert_eq!(dec.feed(0xFC), None);
        assert_eq!(dec.feed(0xFA), Some(InputEvent::mouse_move(-4, 6, 0)));
    }
}
