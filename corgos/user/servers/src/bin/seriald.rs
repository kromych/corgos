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
//! Limitations: RX and TX ring buffers are fixed at 8 KiB and 16 KiB (excess bytes are
//! dropped when full), and line discipline does not implement `SIGINT`/`SIGTSTP` job
//! control or full `termios` flags.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::VecDeque;
use core::ptr::{read_volatile, write_volatile};
use corgos_abi::boot::{
    SERIAL_GOP_FB, SERIAL_PL011_MMIO, SERIAL_UART16550_IO, SERIAL_VIRTIO_CONSOLE,
};
use corgos_abi::cap::{CapId, CapKind, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::PosixOp;
use corgos_abi::vm::VmPerms;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, ServerBootConfig, SLOT_HW_IRQ, SLOT_HW_REG,
    SLOT_SVC_EP, SLOT_WAKE_NOTIF,
};
use libcorgo::virtio::{self, VirtQueue};
use libcorgo::{heap, sys, uprintln};

const UART_RX_BUF_CAP: usize = 8192;
const UART_TX_BUF_CAP: usize = 16384;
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

struct Ps2KbdState {
    shift: bool,
    ctrl: bool,
    caps: bool,
    extended: bool,
}

impl Ps2KbdState {
    const fn new() -> Self {
        Self {
            shift: false,
            ctrl: false,
            caps: false,
            extended: false,
        }
    }

    /// Decode a Set-1 PS/2 scancode byte into 0..=4 UTF-8 / ANSI VT100 bytes.
    fn decode(&mut self, sc: u8, out: &mut [u8; 4]) -> usize {
        if sc == 0xE0 {
            self.extended = true;
            return 0;
        }
        let ext = self.extended;
        self.extended = false;
        let released = (sc & 0x80) != 0;
        let code = sc & 0x7F;
        match code {
            0x2A | 0x36 if !ext => {
                self.shift = !released;
                return 0;
            }
            0x1D => {
                self.ctrl = !released;
                return 0;
            }
            0x3A if !ext && !released => {
                self.caps = !self.caps;
                return 0;
            }
            _ => {}
        }
        if released {
            return 0;
        }
        if ext {
            let seq: &[u8] = match code {
                0x48 => b"\x1b[A",  // Up
                0x50 => b"\x1b[B",  // Down
                0x4D => b"\x1b[C",  // Right
                0x4B => b"\x1b[D",  // Left
                0x47 => b"\x1b[H",  // Home
                0x4F => b"\x1b[F",  // End
                0x53 => b"\x1b[3~", // Delete
                0x1C => b"\n",      // Keypad Enter
                0x35 => b"/",       // Keypad Slash
                _ => return 0,
            };
            out[..seq.len()].copy_from_slice(seq);
            return seq.len();
        }
        const LOWER: &[u8; 58] = b"\0\x1b1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
        const UPPER: &[u8; 58] = b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";
        if (code as usize) >= LOWER.len() {
            return 0;
        }
        let base = LOWER[code as usize];
        if base == 0 {
            return 0;
        }
        if self.ctrl && base.is_ascii_lowercase() {
            out[0] = base - b'a' + 1;
            return 1;
        }
        let is_alpha = base.is_ascii_lowercase();
        let use_upper = if is_alpha {
            self.shift ^ self.caps
        } else {
            self.shift
        };
        out[0] = if use_upper { UPPER[code as usize] } else { base };
        1
    }
}

struct SerialHw {
    kind: u32,
    mmio_va: u64,
    vcon: Option<VirtioConsoleHw>,
    ps2: Ps2KbdState,
}

impl SerialHw {
    fn init(cfg: &ServerBootConfig, irq_notif: CapId) -> Self {
        let mut mmio_va = 0u64;
        let mut vcon = None;
        if cfg.serial_kind == SERIAL_VIRTIO_CONSOLE && cfg.hw_present != 0 {
            vcon = Some(VirtioConsoleHw::init(cfg, irq_notif));
        } else if cfg.serial_kind == SERIAL_PL011_MMIO && cfg.hw_present != 0 {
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
        } else if cfg.serial_kind == SERIAL_UART16550_IO && cfg.hw_present != 0 {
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
        } else if cfg.serial_kind == SERIAL_GOP_FB && cfg.hw_present != 0 {
            // Drain any stale i8042 output buffer bytes and bind PS/2 keyboard IRQ 1.
            for _ in 0..32 {
                if (sys::ioport_in(SLOT_HW_REG, 4, 1) & 0x01) == 0 {
                    break;
                }
                let _ = sys::ioport_in(SLOT_HW_REG, 0, 1);
            }
            let _ = sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu);
        }
        Self {
            kind: cfg.serial_kind,
            mmio_va,
            vcon,
            ps2: Ps2KbdState::new(),
        }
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
            // Drain pending 16550A IIR interrupt latches (bounded) and pulse `IER` low -> active.
            // On bare-metal x86_64 edge-triggered ISA IRQs (such as COM2 IRQ 3), toggling `IER`
            // forces the UART's `INTR` pin low and generates a fresh rising edge if any
            // RX byte or TX-empty condition became pending while the IOAPIC pin was masked.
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
            let ier = if !tx_q.is_empty() { 0x03 } else { 0x01 };
            sys::ioport_out(SLOT_HW_REG, 1, 1, 0x00);
            sys::ioport_out(SLOT_HW_REG, 1, 1, ier);
        }
    }

    fn drain_rx(&mut self, out: &mut VecDeque<u8>) -> bool {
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
            for _ in 0..32 {
                let status = sys::ioport_in(SLOT_HW_REG, 4, 1);
                if (status & 0x01) == 0 {
                    break;
                }
                let sc = sys::ioport_in(SLOT_HW_REG, 0, 1) as u8;
                // Bit 5 indicates AUX/mouse byte; skip non-keyboard bytes.
                if (status & 0x20) != 0 {
                    continue;
                }
                let mut decoded = [0u8; 4];
                let dlen = self.ps2.decode(sc, &mut decoded);
                if dlen > 0 {
                    for &ch in &decoded[..dlen] {
                        if out.len() < UART_RX_BUF_CAP {
                            out.push_back(ch);
                        }
                    }
                    got_any = true;
                }
            }
        }
        got_any
    }

    fn pump_tx(&mut self, tx_q: &mut VecDeque<u8>) {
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
                let _ = sys::fb_console_write(CAP_PERF_READER, &chunk[..n]);
            }
            return;
        }
        if self.kind == SERIAL_UART16550_IO {
            // Write up to 256 bytes while THR is empty, then enable `ETBEI` if queued bytes remain.
            for _ in 0..256 {
                let Some(&b) = tx_q.front() else {
                    break;
                };
                if (sys::ioport_in(SLOT_HW_REG, 5, 1) & 0x20) == 0 {
                    break;
                }
                tx_q.pop_front();
                sys::ioport_out(SLOT_HW_REG, 0, 1, b as u32);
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

struct TtyState {
    canonical: bool,
    echo: bool,
    sigint_pending: bool,
    line_edit: VecDeque<u8>,
    ready_rx: VecDeque<u8>,
    tx_q: VecDeque<u8>,
    pending_reads: VecDeque<PendingRead>,
}

impl TtyState {
    fn new() -> Self {
        Self {
            canonical: true,
            echo: true,
            sigint_pending: false,
            line_edit: VecDeque::new(),
            ready_rx: VecDeque::new(),
            tx_q: VecDeque::new(),
            pending_reads: VecDeque::new(),
        }
    }

    fn enqueue_tx(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\n' && self.tx_q.len() + 2 <= UART_TX_BUF_CAP {
                self.tx_q.push_back(b'\r');
            }
            if self.tx_q.len() < UART_TX_BUF_CAP {
                self.tx_q.push_back(b);
            }
        }
    }

    fn process_raw_rx(&mut self, raw: &mut VecDeque<u8>) {
        while let Some(mut b) = raw.pop_front() {
            if !self.canonical {
                if self.ready_rx.len() < UART_RX_BUF_CAP {
                    self.ready_rx.push_back(b);
                }
                continue;
            }
            if b == 0x03 {
                // Ctrl-C in canonical mode: discard partial line and signal foreground SIGINT.
                self.line_edit.clear();
                self.sigint_pending = true;
                if self.echo {
                    self.enqueue_tx(b"^C\n");
                }
                continue;
            }
            if b == b'\r' {
                b = b'\n';
            }
            if b == 0x7F || b == 0x08 {
                if self.line_edit.pop_back().is_some() && self.echo {
                    self.enqueue_tx(b"\x08 \x08");
                }
                continue;
            }
            if self.echo {
                if b == b'\n' {
                    self.enqueue_tx(b"\n");
                } else if b >= 0x20 {
                    self.enqueue_tx(&[b]);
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
    }

    fn satisfy_readers(&mut self, scratch_va: u64) {
        while !self.ready_rx.is_empty() && !self.pending_reads.is_empty() {
            let pr = self.pending_reads.pop_front().unwrap();
            let take = pr.max_len.min(self.ready_rx.len()).min(4096);
            if pr.shm_cap != 0 {
                if sys::vm_map(
                    CAP_SELF_ASPACE,
                    pr.shm_cap,
                    scratch_va,
                    VmPerms::READ | VmPerms::WRITE,
                    1,
                )
                .is_ok()
                {
                    // SAFETY: `scratch_va` maps `pr.shm_cap` RW for 4096 bytes (`take <= 4096`).
                    let dst = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, take) };
                    for slot in dst.iter_mut() {
                        *slot = self.ready_rx.pop_front().unwrap_or(0);
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                }
                let _ = sys::cap_delete(pr.shm_cap);
            }
            let mut reply = IpcMsg::default();
            reply.words[0] = take as u64;
            let _ = sys::ipc_reply(pr.reply_cap, &reply);
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("seriald notif");
    let mut hw = SerialHw::init(&cfg, irq_notif);
    let mut tty = TtyState::new();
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
        "[seriald] Event-driven {} TTY online on CPU {} (kind={}, irq={})",
        backend_name,
        cfg.target_cpu,
        cfg.serial_kind,
        cfg.irq_num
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
    ];

    signal_daemon_ready();

    loop {
        if sys::event_wait(&mut wait_items, 0).is_err() {
            continue;
        }

        // 1. Hardware UART IRQ event (RX bytes or TX FIFO empty):
        if wait_items[0].triggered_badge != 0 {
            if hw.drain_rx(&mut raw_rx) {
                tty.process_raw_rx(&mut raw_rx);
            }
            hw.pump_tx(&mut tty.tx_q);
            tty.satisfy_readers(scratch_va);
            if !tty.ready_rx.is_empty() {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1);
            }
            if tty.sigint_pending {
                tty.sigint_pending = false;
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1 << 3);
            }
            if cfg.hw_present != 0 {
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                // Re-drain after IRQ unmask and pulse 16550A `IER` so edge-triggered ISA IRQs
                // cannot stall if RX/TX activity occurred while the IOAPIC pin was masked.
                if hw.drain_rx(&mut raw_rx) {
                    tty.process_raw_rx(&mut raw_rx);
                    tty.satisfy_readers(scratch_va);
                    if !tty.ready_rx.is_empty() {
                        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1);
                    }
                    if tty.sigint_pending {
                        tty.sigint_pending = false;
                        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1 << 3);
                    }
                }
                hw.pump_tx(&mut tty.tx_q);
                hw.rearm_edge_irq(&tty.tx_q);
            }
        }

        // 2. Service IPC requests (`SerialWrite`, `SerialRead`, `SerialSetMode`):
        if wait_items[1].triggered_badge != 0 {
            if let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) {
                let op = msg.tag;
                if op == PosixOp::SerialWrite as u64 {
                    let len = (msg.words[0] as usize).min(4096);
                    let use_fb = cfg.serial_kind == SERIAL_GOP_FB;
                    let mirror_debug = !use_fb && cfg.hw_present == 0;
                    if msg.cap_count > 0 && len > 0 {
                        let shm = msg.caps[0];
                        if sys::vm_map(CAP_SELF_ASPACE, shm, scratch_va, VmPerms::READ, 1).is_ok() {
                            // SAFETY: `scratch_va` maps `shm` readable for 4096 bytes (`len <= 4096`).
                            let src = unsafe {
                                core::slice::from_raw_parts(scratch_va as *const u8, len)
                            };
                            if use_fb {
                                let _ = sys::fb_console_write(CAP_PERF_READER, src);
                            } else if mirror_debug {
                                let mut off = 0usize;
                                while off < src.len() {
                                    let chunk = (src.len() - off).min(512);
                                    sys::debug_write(&src[off..off + chunk]);
                                    off += chunk;
                                }
                            } else {
                                tty.enqueue_tx(src);
                            }
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                        }
                        let _ = sys::cap_delete(shm);
                    } else if len > 0 && len <= 40 {
                        // Inline write payload in `words[1..6]` (up to 40 bytes without mapping SHM).
                        let mut inline = [0u8; 40];
                        for w in 0..5 {
                            inline[w * 8..(w + 1) * 8]
                                .copy_from_slice(&msg.words[w + 1].to_le_bytes());
                        }
                        if use_fb {
                            let _ = sys::fb_console_write(CAP_PERF_READER, &inline[..len]);
                        } else if mirror_debug {
                            sys::debug_write(&inline[..len]);
                        } else {
                            tty.enqueue_tx(&inline[..len]);
                        }
                    }
                    hw.pump_tx(&mut tty.tx_q);
                    let mut reply = IpcMsg::default();
                    reply.words[0] = len as u64;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::SerialRead as u64 {
                    let max_len = (msg.words[0] as usize).min(4096);
                    let nonblock = msg.words[1] != 0;
                    let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                    if nonblock && tty.ready_rx.is_empty() {
                        if shm_cap != 0 {
                            let _ = sys::cap_delete(shm_cap);
                        }
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-corgos_abi::posix::EAGAIN as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                    } else {
                        tty.pending_reads.push_back(PendingRead {
                            reply_cap,
                            max_len,
                            shm_cap,
                        });
                        tty.satisfy_readers(scratch_va);
                    }
                } else if op == PosixOp::SerialSetMode as u64 {
                    tty.canonical = msg.words[0] != 0;
                    tty.echo = msg.words[1] != 0;
                    let mut reply = IpcMsg::default();
                    reply.words[0] = 0;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::Poll as u64 {
                    let mut revents = corgos_abi::posix::POLLOUT as u64;
                    if !tty.ready_rx.is_empty() {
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
        }
    }
}
