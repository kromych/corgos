//! Early boot and panic-safe kernel debug serial output.
//!
//! Runtime interactive serial TTY is owned by userspace `seriald` via interrupts;
//! this module is used during early kernel boot, `SYS_DEBUG_WRITE`, and fatal panics.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use corgos_abi::boot::{
    SERIAL_GOP_FB, SERIAL_PL011_MMIO, SERIAL_UART16550_IO, SERIAL_XHCI_DBC,
};
#[cfg(target_arch = "aarch64")]
use crate::layout;
use spin::Mutex;

static SERIAL_KIND: AtomicU32 = AtomicU32::new(0);
static SERIAL_BASE: AtomicU64 = AtomicU64::new(0);
static SERIAL_HANDED_OFF: AtomicBool = AtomicBool::new(false);
static BOOT_FLAGS: AtomicU32 = AtomicU32::new(0);
static CONSOLE_LOCK: Mutex<()> = Mutex::new(());
static CONSOLE_LOG_NOTIF: AtomicU64 = AtomicU64::new(0);
static SIGNALING_LOG_NOTIF: AtomicBool = AtomicBool::new(false);

const CONSOLE_RING_CAP: usize = 262_144;

struct ConsoleRing {
    buf: [u8; CONSOLE_RING_CAP],
    write_pos: u64,
    cleared_pos: u64,
    at_line_start: bool,
}

static CONSOLE_RING: Mutex<ConsoleRing> = Mutex::new(ConsoleRing {
    buf: [0; CONSOLE_RING_CAP],
    write_pos: 0,
    cleared_pos: 0,
    at_line_start: true,
});

fn push_ring_raw(ring: &mut ConsoleRing, bytes: &[u8]) {
    for &b in bytes {
        let idx = (ring.write_pos as usize) & (CONSOLE_RING_CAP - 1);
        ring.buf[idx] = b;
        ring.write_pos = ring.write_pos.wrapping_add(1);
    }
}

fn format_uptime_prefix(ns: u64, out: &mut [u8; 16]) -> usize {
    let secs = (ns / 1_000_000_000) % 100_000;
    let usec = (ns % 1_000_000_000) / 1_000;
    out[0] = b'[';
    let mut s = secs;
    for i in (1..6).rev() {
        out[i] = if s > 0 || i == 5 {
            b'0' + (s % 10) as u8
        } else {
            b' '
        };
        s /= 10;
    }
    out[6] = b'.';
    let mut u = usec;
    for i in (7..13).rev() {
        out[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    out[13] = b']';
    out[14] = b' ';
    15
}

fn append_ring(bytes: &[u8], with_timestamp: bool) {
    if bytes.is_empty() {
        return;
    }
    if let Some(mut ring) = CONSOLE_RING.try_lock() {
        let mut ts_buf = [0u8; 16];
        let ts_len = if with_timestamp {
            format_uptime_prefix(crate::arch::monotonic_ns(), &mut ts_buf)
        } else {
            0
        };
        for &b in bytes {
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                push_ring_raw(&mut ring, b"\n");
                ring.at_line_start = true;
                continue;
            }
            if ring.at_line_start {
                if ts_len > 0 {
                    push_ring_raw(&mut ring, &ts_buf[..ts_len]);
                }
                ring.at_line_start = false;
            }
            push_ring_raw(&mut ring, &[b]);
        }
    }
}

fn maybe_signal_log_notif() {
    let notif_id = CONSOLE_LOG_NOTIF.load(Ordering::Acquire);
    if notif_id != 0 && !SIGNALING_LOG_NOTIF.swap(true, Ordering::AcqRel) {
        crate::ipc::notification_signal(notif_id, 1);
        SIGNALING_LOG_NOTIF.store(false, Ordering::Release);
    }
}

pub fn active_kind() -> u32 {
    SERIAL_KIND.load(Ordering::Acquire)
}

pub fn active_base() -> u64 {
    SERIAL_BASE.load(Ordering::Acquire)
}

pub fn bind_log_notif(notif_obj_id: u64) {
    CONSOLE_LOG_NOTIF.store(notif_obj_id, Ordering::Release);
    if notif_obj_id != 0 {
        let has_data = CONSOLE_RING.lock().write_pos > 0;
        if has_data {
            maybe_signal_log_notif();
        }
    }
}

/// Clear the visible kernel log ring for subsequent `dmesg` reads without disrupting
/// monotonic cursors held by streaming consumers such as `netconsole`.
pub fn clear_log() {
    let irq = crate::arch::irq_save_disable();
    let mut ring = CONSOLE_RING.lock();
    ring.cleared_pos = ring.write_pos;
    ring.at_line_start = true;
    drop(ring);
    crate::arch::irq_restore(irq);
}

/// Copy unread bytes from `CONSOLE_RING` starting at monotonic `cursor` into `dst`.
/// Returns `(copied_bytes, next_cursor)`. If the reader fell behind by more than `CONSOLE_RING_CAP`,
/// advances `cursor` to the oldest retained byte.
pub fn read_log(cursor: u64, dst: &mut [u8]) -> (usize, u64) {
    let irq = crate::arch::irq_save_disable();
    let ring = CONSOLE_RING.lock();
    let wpos = ring.write_pos;
    let oldest = wpos
        .saturating_sub(CONSOLE_RING_CAP as u64)
        .max(ring.cleared_pos);
    let mut cur = cursor.max(oldest).min(wpos);
    let avail = (wpos - cur) as usize;
    let take = avail.min(dst.len());
    for slot in dst.iter_mut().take(take) {
        *slot = ring.buf[(cur as usize) & (CONSOLE_RING_CAP - 1)];
        cur = cur.wrapping_add(1);
    }
    drop(ring);
    crate::arch::irq_restore(irq);
    (take, cur)
}

/// Non-blocking `try_lock` read from `CONSOLE_RING` safe to call inside `write_bytes_unlocked`
/// or panic handlers without deadlocking.
#[allow(dead_code)]
pub fn read_log_nonblocking(cursor: u64, dst: &mut [u8]) -> (usize, u64) {
    let Some(ring) = CONSOLE_RING.try_lock() else {
        return (0, cursor);
    };
    let wpos = ring.write_pos;
    let oldest = wpos
        .saturating_sub(CONSOLE_RING_CAP as u64)
        .max(ring.cleared_pos);
    let mut cur = cursor.max(oldest).min(wpos);
    let avail = (wpos - cur) as usize;
    let take = avail.min(dst.len());
    for slot in dst.iter_mut().take(take) {
        *slot = ring.buf[(cur as usize) & (CONSOLE_RING_CAP - 1)];
        cur = cur.wrapping_add(1);
    }
    (take, cur)
}

/// Non-blocking snapshot of the trailing bytes of `CONSOLE_RING` for crash dump capture.
pub fn read_tail_nonblocking(dst: &mut [u8]) -> usize {
    let Some(ring) = CONSOLE_RING.try_lock() else {
        return 0;
    };
    let wpos = ring.write_pos;
    let avail = (wpos.min(CONSOLE_RING_CAP as u64) as usize).min(dst.len());
    let mut cur = wpos.saturating_sub(avail as u64);
    for slot in dst.iter_mut().take(avail) {
        *slot = ring.buf[(cur as usize) & (CONSOLE_RING_CAP - 1)];
        cur = cur.wrapping_add(1);
    }
    avail
}

pub fn init(kind: u32, base: u64, flags: u32) {
    SERIAL_KIND.store(kind, Ordering::Release);
    SERIAL_BASE.store(base, Ordering::Release);
    SERIAL_HANDED_OFF.store(false, Ordering::Release);
    BOOT_FLAGS.store(flags, Ordering::Release);
}

/// BSP only, after the GOP reset and before the first kernel banner. Seed
/// the actual VT so a redraw or VT switch keeps the loader history. Serial
/// hardware has already received the original records.
pub fn import_loader_log(bytes: &[u8]) {
    if !corgos_abi::boot::LoaderLog::valid_text(bytes) {
        return;
    }
    append_ring(bytes, true);
    if corgos_abi::boot::echo_log(BOOT_FLAGS.load(Ordering::Relaxed), true) {
        crate::fbcon::write_bytes_vt(0, bytes);
    }
}

/// Write interactive TTY bytes directly to virtual console `vt` (`0..9`) on the UEFI GOP
/// framebuffer without appending them into the kernel `dmesg` log ring.
pub fn write_tty_fb(vt: usize, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    crate::fbcon::write_bytes_vt(vt, bytes);
    drop(_guard);
    crate::arch::irq_restore(irq);
}

/// Switch the active UEFI GOP framebuffer virtual console (`0..9`, `Alt+1`..`Alt+9`).
pub fn switch_tty_fb(vt: usize) {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    crate::fbcon::switch_vt(vt);
    drop(_guard);
    crate::arch::irq_restore(irq);
}

/// Return active UEFI GOP framebuffer `(cols, rows)`, if present.
pub fn fb_tty_size() -> Option<(usize, usize)> {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    let sz = crate::fbcon::size();
    drop(_guard);
    crate::arch::irq_restore(irq);
    sz
}

/// Suspend or resume kernel GOP framebuffer console painting when `gfxd` owns scanout.
pub fn set_fb_tty_suspended(suspended: bool) {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    crate::fbcon::set_suspended(suspended);
    drop(_guard);
    crate::arch::irq_restore(irq);
}

/// Retarget kernel framebuffer console to a new scanout buffer on external display switch.
pub fn reconfigure_tty_fb(
    fb_phys: u64,
    phys_w: u32,
    phys_h: u32,
    phys_stride: u32,
    rotation: u32,
) -> bool {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    let ok = crate::fbcon::reconfigure(fb_phys, phys_w, phys_h, phys_stride, rotation);
    drop(_guard);
    crate::arch::irq_restore(irq);
    ok
}

/// Adjust console font scale (`0` = auto, `1..=4` = explicit `1x..=4x`, `10` = +1, `11` = -1).
pub fn adjust_tty_fb_scale(op: u64) -> Option<usize> {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    let res = crate::fbcon::adjust_scale(op);
    drop(_guard);
    crate::arch::irq_restore(irq);
    res
}

#[allow(dead_code)]
pub fn mark_handed_off() {
    SERIAL_HANDED_OFF.store(true, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
pub fn enable_xhci_dbc(dbc_phys: u64) {
    SERIAL_KIND.store(SERIAL_XHCI_DBC, Ordering::Release);
    SERIAL_BASE.store(dbc_phys, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
fn write_byte_raw(byte: u8) {
    let port = SERIAL_BASE.load(Ordering::Relaxed) as u16;
    if port == 0 {
        return;
    }
    // SAFETY: Kernel runs in Ring 0 and `port` is the validated 16550A COM base from `BootInfo`.
    unsafe {
        let mut status: u8;
        // Bounded hardware TX FIFO readiness guard (early boot / panic only).
        for _ in 0..100_000 {
            core::arch::asm!(
                "in al, dx",
                out("al") status,
                in("dx") (port + 5),
                options(nomem, nostack)
            );
            if (status & 0x20) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") byte,
            options(nomem, nostack)
        );
    }
}

#[cfg(target_arch = "aarch64")]
fn write_byte_raw(byte: u8) {
    let base = SERIAL_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    let va = (layout::get().mmio + base) as *mut u32;
    // SAFETY: `base` is the validated PL011 UART MMIO base from `BootInfo`, mapped Device_nGnRnE under `layout::get().mmio`.
    unsafe {
        let fr = va.byte_add(0x18) as *const u32;
        for _ in 0..100_000 {
            if (core::ptr::read_volatile(fr) & 0x20) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(va, byte as u32);
    }
}

pub fn active_transport_name() -> &'static str {
    match SERIAL_KIND.load(Ordering::Acquire) {
        SERIAL_XHCI_DBC => "xhci-usb3-dbc",
        SERIAL_UART16550_IO => "uart-16550a",
        SERIAL_PL011_MMIO => "uart-pl011",
        SERIAL_GOP_FB => "gop-fb-i8042",
        _ => "none",
    }
}

/// Write a single raw byte with no newline conversion (used by GDB RSP stub).
#[allow(dead_code)]
pub fn write_raw_byte(byte: u8) {
    let kind = SERIAL_KIND.load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    if kind == SERIAL_XHCI_DBC {
        crate::arch::x86_64::xhci_dbc::write_bytes(&[byte]);
        return;
    }
    if kind == SERIAL_UART16550_IO || kind == SERIAL_PL011_MMIO {
        write_byte_raw(byte);
    }
}

/// Write raw byte slice without `\n` -> `\r\n` translation (used by GDB RSP stub flush).
pub fn write_raw_bytes(bytes: &[u8]) -> usize {
    let kind = SERIAL_KIND.load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    if kind == SERIAL_XHCI_DBC {
        return crate::arch::x86_64::xhci_dbc::write_bytes(bytes);
    }
    if kind == SERIAL_UART16550_IO || kind == SERIAL_PL011_MMIO {
        for &b in bytes {
            write_byte_raw(b);
        }
        return bytes.len();
    }
    0
}

/// Non-blocking read of one raw byte from Serial UART or xHCI DbC (used inside halted GDB trap).
pub fn try_read_raw_byte() -> Option<u8> {
    let kind = SERIAL_KIND.load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    {
        if kind == SERIAL_XHCI_DBC {
            return crate::arch::x86_64::xhci_dbc::try_read_byte();
        }
        if kind == SERIAL_UART16550_IO {
            let port = SERIAL_BASE.load(Ordering::Relaxed) as u16;
            if port == 0 {
                return None;
            }
            // SAFETY: Kernel runs in Ring 0 and `port` is the validated 16550A COM base from `BootInfo`.
            unsafe {
                let mut lsr: u8;
                core::arch::asm!("in al, dx", out("al") lsr, in("dx") (port + 5), options(nomem, nostack));
                if (lsr & 0x01) != 0 {
                    let mut b: u8;
                    core::arch::asm!("in al, dx", out("al") b, in("dx") port, options(nomem, nostack));
                    return Some(b);
                }
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if kind == SERIAL_PL011_MMIO {
            let base = SERIAL_BASE.load(Ordering::Relaxed);
            if base == 0 {
                return None;
            }
            let va = (layout::get().mmio + base) as *const u32;
            // SAFETY: `base` is the validated PL011 UART MMIO base mapped Device_nGnRnE under `layout::get().mmio`.
            unsafe {
                let fr = core::ptr::read_volatile(va.byte_add(0x18));
                if (fr & (1 << 4)) == 0 {
                    return Some((core::ptr::read_volatile(va) & 0xFF) as u8);
                }
            }
        }
    }
    None
}

fn write_bytes_unlocked(bytes: &[u8], milestone: bool) {
    append_ring(bytes, true);
    if !corgos_abi::boot::echo_log(BOOT_FLAGS.load(Ordering::Relaxed), milestone) {
        return;
    }
    crate::fbcon::write_bytes(bytes);
    let kind = SERIAL_KIND.load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    if kind == SERIAL_XHCI_DBC {
        crate::arch::x86_64::xhci_dbc::write_console_bytes(bytes);
        return;
    }
    if kind != SERIAL_UART16550_IO && kind != SERIAL_PL011_MMIO {
        return;
    }
    for &b in bytes {
        if b == b'\n' {
            write_byte_raw(b'\r');
        }
        write_byte_raw(b);
    }
}

pub fn write_bytes(bytes: &[u8], milestone: bool) {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    write_bytes_unlocked(bytes, milestone);
    drop(_guard);
    crate::arch::irq_restore(irq);
    maybe_signal_log_notif();
}

/// Lock-free emergency panic write (never deadlocks even if panic occurred inside console lock).
pub fn write_panic_str(s: &str) {
    append_ring(s.as_bytes(), false);
    crate::fbcon::write_panic_str(s);
    let kind = SERIAL_KIND.load(Ordering::Relaxed);
    #[cfg(target_arch = "x86_64")]
    if kind == SERIAL_XHCI_DBC {
        crate::arch::x86_64::xhci_dbc::write_console_bytes(s.as_bytes());
        return;
    }
    if kind != SERIAL_UART16550_IO && kind != SERIAL_PL011_MMIO {
        return;
    }
    for b in s.bytes() {
        if b == b'\n' {
            write_byte_raw(b'\r');
        }
        write_byte_raw(b);
    }
}

struct LockedKernelWriter {
    milestone: bool,
}

impl Write for LockedKernelWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes_unlocked(s.as_bytes(), self.milestone);
        Ok(())
    }
}

/// Format a complete log line while holding `CONSOLE_LOCK` so SMP CPUs do not interleave mid-line.
pub fn _print(args: fmt::Arguments<'_>, milestone: bool) {
    let irq = crate::arch::irq_save_disable();
    let _guard = CONSOLE_LOCK.lock();
    let _ = LockedKernelWriter { milestone }.write_fmt(args);
    drop(_guard);
    crate::arch::irq_restore(irq);
    maybe_signal_log_notif();
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => ($crate::console::_print(format_args!($($arg)*), false));
}

/// Public startup messages only. Never pass credentials, unique IDs or addresses here.
#[macro_export]
macro_rules! bootln {
    ($($arg:tt)*) => ($crate::console::_print(format_args!("{}\n", format_args!($($arg)*)), true));
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => ($crate::kprint!("{}\n", format_args!($($arg)*)));
}
