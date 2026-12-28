//! Lock-free single-page shared-memory ring (`InputShmRing`) carrying hardware
//! keyboard and pointer `InputEvent`s from `seriald` (i8042 PS/2) and `xhcid`
//! (USB HID) to the `gfxd` Wayland compositor, plus a dedicated console keyboard
//! queue routing USB HID keys from `xhcid` to `seriald` in text mode and VT
//! hotkeys in graphics mode.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use corgos_abi::input::{InputEvent, INPUT_KEY, INPUT_MOUSE_MOVE, INPUT_MOUSE_SCROLL};

pub const INPUT_RING_CAP: usize = 192;
pub const CONSOLE_RING_CAP: usize = 48;
pub const INPUT_RING_MAGIC: u32 = 0x494E_5052; // "INPR"

/// Per keyboard, outside the SHM page. A VT shortcut owns the digit until
/// key-up, even if Alt is released or the display changes hands first.
#[derive(Default)]
pub struct VtKeys {
    down: u16,
    captured: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VtKey {
    Forward,
    Switch(usize),
    Consume,
}

impl VtKeys {
    /// The top row is indexed from 0 (1) to 8 (9). Typematic make codes
    /// must neither start a shortcut mid-press nor repeat a switch.
    pub fn digit(&mut self, index: usize, pressed: bool, shortcut: bool) -> VtKey {
        if index >= 9 {
            return VtKey::Forward;
        }
        let bit = 1 << index;
        let captured = self.captured & bit != 0;
        if !pressed {
            self.down &= !bit;
            self.captured &= !bit;
        } else if self.down & bit == 0 {
            self.down |= bit;
            if shortcut {
                self.captured |= bit;
                return VtKey::Switch(index);
            }
        }
        if captured { VtKey::Consume } else { VtKey::Forward }
    }

    pub fn usb(&mut self, ev: InputEvent) -> VtKey {
        if ev.kind != corgos_abi::input::INPUT_KEY || ev.code > 0x7f {
            return VtKey::Forward;
        }
        let ascii = ev.ascii();
        if (b'1'..=b'9').contains(&ascii) {
            self.digit((ascii - b'1') as usize, ev.is_pressed(), ev.alt() && !ev.ctrl())
        } else if let Some(index) = b"!@#$%^&*(".iter().position(|&c| c == ascii) {
            // Shift can change between a HID make and break report.
            self.digit(index, ev.is_pressed(), false)
        } else {
            VtKey::Forward
        }
    }
}

#[repr(C)]
struct InputRingHeader {
    magic: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    /// Non-zero while `gfxd` owns the display and wants PS/2 + USB HID events routed here.
    gfx_active: AtomicU32,
    /// Spinlock serializing multiple producers (`seriald` + `xhcid`).
    prod_lock: AtomicU32,
    con_head: AtomicU32,
    con_tail: AtomicU32,
    con_lock: AtomicU32,
    /// Only seriald advances this. Odd generations route input to the lock prompt.
    lock_epoch: AtomicU32,
    console_vt: AtomicU32,
    last_gfx_input_ns: AtomicU64,
}

#[repr(C)]
struct InputRingLayout {
    hdr: InputRingHeader,
    slots: [UnsafeCell<InputEvent>; INPUT_RING_CAP],
    con_slots: [UnsafeCell<InputEvent>; CONSOLE_RING_CAP],
}

const _: () = assert!(core::mem::size_of::<InputRingLayout>() <= 4096);

#[derive(Clone, Copy)]
pub struct InputShmRing {
    base: *mut InputRingLayout,
}

// SAFETY: `InputShmRing` points to a shared memory page synchronized exclusively via
// atomics (`prod_lock` + acquire/release `head`/`tail` indices).
unsafe impl Send for InputShmRing {}
// SAFETY: Concurrent access is synchronized by atomic indices and `prod_lock`.
unsafe impl Sync for InputShmRing {}

impl InputShmRing {
    /// Wrap a mapped 4 KiB RW shared-memory page.
    ///
    /// # Safety
    /// `va` must be a valid, 4 KiB-aligned, mapped read/write page for the lifetime of this handle.
    pub unsafe fn from_mapped(va: u64) -> Self {
        Self {
            base: va as *mut InputRingLayout,
        }
    }

    pub fn init_header(&self) {
        // SAFETY: `self.base` points to an exclusively mapped 4 KiB `InputRingLayout` page.
        let layout = unsafe { &*self.base };
        layout.hdr.head.store(0, Ordering::Relaxed);
        layout.hdr.tail.store(0, Ordering::Relaxed);
        layout.hdr.gfx_active.store(0, Ordering::Relaxed);
        layout.hdr.prod_lock.store(0, Ordering::Relaxed);
        layout.hdr.con_head.store(0, Ordering::Relaxed);
        layout.hdr.con_tail.store(0, Ordering::Relaxed);
        layout.hdr.con_lock.store(0, Ordering::Relaxed);
        layout.hdr.lock_epoch.store(0, Ordering::Relaxed);
        layout.hdr.console_vt.store(0, Ordering::Relaxed);
        layout.hdr.last_gfx_input_ns.store(0, Ordering::Relaxed);
        layout.hdr.magic.store(INPUT_RING_MAGIC, Ordering::Release);
    }

    fn header(&self) -> &InputRingHeader {
        // SAFETY: The shared page is mapped for the lifetime of the ring.
        unsafe { &(*self.base).hdr }
    }

    pub fn set_console_vt(&self, vt: usize) {
        self.header().console_vt.store(vt as u32, Ordering::Release);
    }

    pub fn console_vt(&self) -> usize {
        self.header().console_vt.load(Ordering::Acquire) as usize
    }

    pub fn set_console_locked(&self, locked: bool) {
        let hdr = self.header();
        let epoch = hdr.lock_epoch.load(Ordering::Relaxed);
        // A restarted seriald presents a fresh prompt even if its predecessor
        // was already locked. Invalidate input without an unlocked interval.
        if locked || epoch & 1 != 0 {
            let next = epoch.wrapping_add(1) | u32::from(locked);
            hdr.lock_epoch.store(next, Ordering::Release);
        }
    }

    pub fn console_lock_epoch(&self) -> u32 {
        self.header().lock_epoch.load(Ordering::Acquire)
    }

    pub fn console_locked(&self) -> bool {
        self.console_lock_epoch() & 1 != 0
    }

    pub fn last_gfx_input_ns(&self) -> u64 {
        self.header().last_gfx_input_ns.load(Ordering::Acquire)
    }

    /// A stationary USB mouse can report the same buttons indefinitely.
    pub fn record_gfx_input(&self, ev: InputEvent, buttons: u8, now: impl FnOnce() -> u64) {
        let active = match ev.kind {
            INPUT_KEY => ev.is_pressed(),
            INPUT_MOUSE_MOVE => ev.dx != 0 || ev.dy != 0 || ev.flags != buttons,
            INPUT_MOUSE_SCROLL => ev.dy != 0,
            _ => false,
        };
        if active && self.is_gfx_active() {
            self.header().last_gfx_input_ns.store(now(), Ordering::Release);
        }
    }

    pub fn set_gfx_active(&self, active: bool) {
        // SAFETY: `self.base` is a valid mapped `InputRingLayout`.
        let layout = unsafe { &*self.base };
        layout
            .hdr
            .gfx_active
            .store(u32::from(active), Ordering::Release);
    }

    pub fn is_gfx_active(&self) -> bool {
        // SAFETY: `self.base` is a valid mapped `InputRingLayout`.
        let layout = unsafe { &*self.base };
        layout.hdr.magic.load(Ordering::Acquire) == INPUT_RING_MAGIC
            && layout.hdr.gfx_active.load(Ordering::Acquire) != 0
            && !self.console_locked()
    }

    /// Push one hardware `InputEvent` into the shared ring (bounded lock acquisition).
    pub fn push(&self, mut ev: InputEvent) -> bool {
        // SAFETY: `self.base` is a valid mapped `InputRingLayout`.
        let layout = unsafe { &*self.base };
        ev._pad = self.console_lock_epoch();
        if layout.hdr.magic.load(Ordering::Acquire) != INPUT_RING_MAGIC || ev._pad & 1 != 0 {
            return false;
        }
        let mut acquired = false;
        for _ in 0..4096 {
            if layout
                .hdr
                .prod_lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                acquired = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !acquired {
            return false;
        }
        let head = layout.hdr.head.load(Ordering::Relaxed);
        let tail = layout.hdr.tail.load(Ordering::Acquire);
        let next = (head + 1) % (INPUT_RING_CAP as u32);
        let ok = if next != tail {
            // SAFETY: Holding `prod_lock` guarantees exclusive write access to `slots[head]`,
            // which the consumer will not read until `head` advances with `Release` ordering.
            unsafe {
                core::ptr::write_volatile(layout.slots[head as usize].get(), ev);
            }
            layout.hdr.head.store(next, Ordering::Release);
            true
        } else {
            false
        };
        layout.hdr.prod_lock.store(0, Ordering::Release);
        ok
    }

    /// Pop the oldest queued `InputEvent` (single consumer: `gfxd`).
    pub fn pop(&self) -> Option<InputEvent> {
        // SAFETY: `self.base` is a valid mapped `InputRingLayout`.
        let layout = unsafe { &*self.base };
        self.dequeue(&layout.slots, &layout.hdr.head, &layout.hdr.tail)
    }

    /// Push one USB HID keyboard `InputEvent` into the text-console queue (`xhcid` -> `seriald`).
    pub fn push_console(&self, mut ev: InputEvent, epoch: u32) -> bool {
        // SAFETY: `self.base` is a valid mapped `InputRingLayout`.
        let layout = unsafe { &*self.base };
        if layout.hdr.magic.load(Ordering::Acquire) != INPUT_RING_MAGIC {
            return false;
        }
        let mut acquired = false;
        for _ in 0..4096 {
            if layout
                .hdr
                .con_lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                acquired = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !acquired {
            return false;
        }
        let head = layout.hdr.con_head.load(Ordering::Relaxed);
        let tail = layout.hdr.con_tail.load(Ordering::Acquire);
        let next = (head + 1) % (CONSOLE_RING_CAP as u32);
        let ok = if next != tail {
            // Keep each report on the side of the lock boundary it came from,
            // even when seriald unlocks while a USB transfer is being decoded.
            ev._pad = epoch;
            // SAFETY: Holding `con_lock` guarantees exclusive write access to `con_slots[head]`,
            // which `seriald` will not read until `con_head` advances with `Release` ordering.
            unsafe {
                core::ptr::write_volatile(layout.con_slots[head as usize].get(), ev);
            }
            layout.hdr.con_head.store(next, Ordering::Release);
            true
        } else {
            false
        };
        layout.hdr.con_lock.store(0, Ordering::Release);
        ok
    }

    /// Pop the oldest queued console USB HID `InputEvent` (single consumer: `seriald`).
    pub fn pop_console(&self) -> Option<InputEvent> {
        // SAFETY: `self.base` is a valid mapped `InputRingLayout`.
        let layout = unsafe { &*self.base };
        self.dequeue(&layout.con_slots, &layout.hdr.con_head, &layout.hdr.con_tail)
    }

    /// Drain at most one head snapshot. A lock/unlock pair can coalesce into
    /// one notification, so clearing queues on notification alone is unsafe.
    fn dequeue<const N: usize>(
        &self,
        slots: &[UnsafeCell<InputEvent>; N],
        head: &AtomicU32,
        tail: &AtomicU32,
    ) -> Option<InputEvent> {
        if self.header().magic.load(Ordering::Acquire) != INPUT_RING_MAGIC {
            return None;
        }
        let mut index = tail.load(Ordering::Relaxed);
        let end = head.load(Ordering::Acquire);
        while index != end {
            // SAFETY: The sole consumer exclusively owns this slot until tail is
            // advanced. Do not leave password keys in the shared page.
            let mut ev = unsafe {
                let slot = slots[index as usize].get();
                let ev = core::ptr::read_volatile(slot);
                core::ptr::write_volatile(slot, InputEvent::default());
                ev
            };
            index = (index + 1) % N as u32;
            tail.store(index, Ordering::Release);
            if ev._pad == self.console_lock_epoch() {
                ev._pad = 0;
                return Some(ev);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct TestPage([u64; 512]);

    #[test]
    fn lock_transitions_discard_queued_input_and_survive_remapping() {
        let mut page = TestPage([0; 512]);
        let va = page.0.as_mut_ptr() as u64;
        // SAFETY: An aligned 4 KiB page remains valid throughout this test.
        let ring = unsafe { InputShmRing::from_mapped(va) };
        ring.init_header();
        ring.set_console_vt(4);
        ring.set_gfx_active(true);
        let key = InputEvent::key(97, b'a', 0, true);
        assert!(ring.push(key));
        assert!(ring.push_console(key, ring.console_lock_epoch()));
        ring.set_console_locked(true);
        // SAFETY: A restarted daemon maps the same live page without initializing it.
        let restarted = unsafe { InputShmRing::from_mapped(va) };
        assert_eq!(restarted.console_vt(), 4);
        assert!(restarted.console_locked());
        assert!(!ring.is_gfx_active());
        assert!(!ring.push(key));
        assert_eq!(restarted.pop_console(), None);
        let locked = ring.console_lock_epoch();
        assert!(ring.push_console(key, locked));
        assert_eq!(restarted.pop_console(), Some(key));
        assert!(ring.push_console(key, locked));
        restarted.set_console_locked(true);
        assert!(ring.console_locked());
        assert_ne!(ring.console_lock_epoch(), locked);
        assert_eq!(restarted.pop_console(), None);
        let locked = ring.console_lock_epoch();
        assert!(ring.push_console(key, locked));
        restarted.set_console_locked(false);
        assert!(ring.is_gfx_active());
        assert!(ring.push_console(key, locked)); // HID report decoded across unlock
        assert_eq!(restarted.pop_console(), None);
        assert_eq!(ring.pop(), None);
        assert!(ring.push(key));
        assert_eq!(ring.pop(), Some(key));
    }

    #[test]
    fn only_real_graphics_activity_defers_the_lock() {
        let mut page = TestPage([0; 512]);
        // SAFETY: An aligned 4 KiB page remains valid throughout this test.
        let ring = unsafe { InputShmRing::from_mapped(page.0.as_mut_ptr() as u64) };
        ring.init_header();
        ring.set_gfx_active(true);
        ring.record_gfx_input(InputEvent::mouse_move(1, 0, 0), 0, || 1);
        assert_eq!(ring.last_gfx_input_ns(), 1);
        ring.record_gfx_input(InputEvent::mouse_move(0, 0, 1), 0, || 2);
        assert_eq!(ring.last_gfx_input_ns(), 2);
        ring.record_gfx_input(InputEvent::mouse_move(0, 0, 1), 1, || 3);
        ring.record_gfx_input(InputEvent::display_changed(80, 25), 1, || 4);
        assert_eq!(ring.last_gfx_input_ns(), 2);
        ring.record_gfx_input(InputEvent::mouse_scroll(1, 1), 1, || 5);
        assert_eq!(ring.last_gfx_input_ns(), 5);
        let key = InputEvent::key(97, b'a', 0, true);
        ring.record_gfx_input(key, 1, || 6);
        ring.set_console_locked(true);
        ring.record_gfx_input(key, 1, || 7);
        assert_eq!(ring.last_gfx_input_ns(), 6);
    }
}
