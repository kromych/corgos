//! Kernel GDB Remote Serial Protocol (RSP) stub integration (`gdbstub`).
//!
//! Runs over whichever debug transport is active (`16550A` UART, `PL011` UART, or
//! xHCI USB3 Debug Capability) and persists `PersistentGdbSession` and software
//! breakpoints across stops for backtraces, breakpoints, and single-stepping.
//!
//! Limitations: single-threaded stop model serialized by `GDB_LOCK`; does not halt
//! other CPUs while stopped.

use crate::console;
use crate::layout::phys_to_hhdm;
use crate::mm::virt;
use crate::sched;
use core::arch::asm;
use core::hint::black_box;
use corgos_abi::vm::{is_canonical_48, is_kernel_va, is_user_va, KERNEL_IMAGE_BASE};
use corgos_gdb::target::{DebugMemory, ResumeAction};
use corgos_gdb::transport::{DebugByteTransport, TransportError};
use corgos_gdb::{GdbSessionOutcome, PersistentGdbSession};
use gdbstub::common::Signal;
use gdbstub::stub::SingleThreadStopReason;
use spin::Mutex;

// Only the explicit boot wait can arm the stub. Detach or an RSP error disarms it.
static GDB_LOCK: Mutex<bool> = Mutex::new(false);
static mut GDB_PKT_BUF: [u8; 4096] = [0u8; 4096];

/// Buffered raw byte transport over active kernel console (Serial UART or xHCI USB3 DbC).
struct KernelGdbTransport {
    tx_buf: [u8; 256],
    tx_len: usize,
}

impl KernelGdbTransport {
    const fn new() -> Self {
        Self {
            tx_buf: [0; 256],
            tx_len: 0,
        }
    }
}

impl DebugByteTransport for KernelGdbTransport {
    fn write_byte(&mut self, byte: u8) -> Result<(), TransportError> {
        if self.tx_len == self.tx_buf.len() {
            self.flush()?;
        }
        self.tx_buf[self.tx_len] = byte;
        self.tx_len += 1;
        if self.tx_len >= self.tx_buf.len() {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), TransportError> {
        if self.tx_len > 0 {
            let sent = console::write_raw_bytes(&self.tx_buf[..self.tx_len]);
            self.tx_buf.copy_within(sent..self.tx_len, 0);
            self.tx_len -= sent;
            if self.tx_len != 0 {
                return Err(TransportError);
            }
        }
        Ok(())
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        console::try_read_raw_byte()
    }

    fn wait_hint(&mut self) {
        core::hint::spin_loop();
    }
}

/// Memory accessor for GDB inspection. Translates VAs through the page tables before
/// reading RAM so unmapped guard pages return `None` instead of faulting.
struct KernelDebugMem {
    active_aspace_id: u64,
}

impl KernelDebugMem {
    fn new() -> Self {
        let tid = sched::current_tid();
        let as_id = if tid != 0 { sched::current_aspace_id() } else { 0 };
        Self {
            active_aspace_id: as_id,
        }
    }
}

impl DebugMemory for KernelDebugMem {
    fn image_slide(&self) -> u64 {
        crate::layout::image_base().wrapping_sub(KERNEL_IMAGE_BASE)
    }

    fn read_byte(&self, addr: u64) -> Option<u8> {
        if !is_canonical_48(addr) {
            return None;
        }
        if is_user_va(addr) {
            if self.active_aspace_id == 0 {
                return None;
            }
            let (pa, _) =
                sched::try_with_aspace(self.active_aspace_id, |pa| pa.aspace.translate(addr))??;
            // SAFETY: `translate` verified `addr` maps to live RAM at `pa`, accessible via HHDM.
            return Some(unsafe { core::ptr::read_volatile(phys_to_hhdm(pa) as *const u8) });
        }
        if is_kernel_va(addr) {
            // Translate via recursive page-table walk so mapped kernel memory is readable while
            // unmapped guard pages return `None`.
            let (pa, perms) = virt::translate_kernel_va(addr)?;
            if perms.contains(corgos_abi::vm::VmPerms::DEVICE) {
                return None;
            }
            // SAFETY: `translate_kernel_va` verified `addr` is mapped non-device RAM at `pa`.
            return Some(unsafe { core::ptr::read_volatile(phys_to_hhdm(pa) as *const u8) });
        }
        None
    }

    fn write_byte(&mut self, addr: u64, val: u8) -> bool {
        if !is_canonical_48(addr) {
            return false;
        }
        if is_user_va(addr) {
            if self.active_aspace_id == 0 {
                return false;
            }
            if let Some(Some((pa, _))) =
                sched::try_with_aspace(self.active_aspace_id, |pa| pa.aspace.translate(addr))
            {
                // SAFETY: `translate` verified `addr` maps to live user RAM at `pa`.
                unsafe { core::ptr::write_volatile(phys_to_hhdm(pa) as *mut u8, val) };
                return true;
            }
            return false;
        }
        if is_kernel_va(addr) {
            return virt::gdb_write_kernel_byte(addr, val);
        }
        false
    }
}

#[cfg(target_arch = "x86_64")]
mod x64_stub {
    use super::*;
    use corgos_gdb::target::CorgosX64Target;
    use gdbstub_arch::x86::reg::X86_64CoreRegs;

    static mut TARGET: Option<CorgosX64Target<KernelDebugMem>> = None;
    static mut SESSION: Option<
        PersistentGdbSession<'static, CorgosX64Target<KernelDebugMem>, KernelGdbTransport>,
    > = None;

    pub(super) fn handle_debug_trap(
        tf: &mut crate::arch::x86_64::TrapFrame,
        is_step: bool,
    ) -> GdbSessionOutcome {
        let mut regs = X86_64CoreRegs {
            regs: [
                tf.rax, tf.rbx, tf.rcx, tf.rdx, tf.rsi, tf.rdi, tf.rbp, tf.rsp, tf.r8, tf.r9,
                tf.r10, tf.r11, tf.r12, tf.r13, tf.r14, tf.r15,
            ],
            rip: tf.rip,
            eflags: tf.rflags as u32,
            ..X86_64CoreRegs::default()
        };
        regs.segments.cs = tf.cs as u32;
        regs.segments.ss = tf.ss as u32;

        // SAFETY: Exclusively accessed while `GDB_LOCK` is held with interrupts disabled on IST3.
        let target = unsafe {
            let slot = &mut *core::ptr::addr_of_mut!(TARGET);
            if slot.is_none() {
                *slot = Some(CorgosX64Target::new(regs.clone(), KernelDebugMem::new()));
            }
            let t = slot.as_mut().unwrap();
            t.mem = KernelDebugMem::new();
            t
        };

        // On x86_64, `0xCC` (`int3`) advances RIP past the 1-byte opcode; rewind RIP when
        // `RIP - 1` matches an active GDB software breakpoint.
        let hit_sw_bp = !is_step && target.has_sw_breakpoint(tf.rip.wrapping_sub(1));
        if hit_sw_bp {
            regs.rip = tf.rip.wrapping_sub(1);
        }
        target.regs = regs;

        let stop = if is_step {
            SingleThreadStopReason::DoneStep
        } else if hit_sw_bp {
            SingleThreadStopReason::SwBreak(())
        } else {
            SingleThreadStopReason::Signal(Signal::SIGTRAP)
        };

        // SAFETY: `SESSION` and `GDB_PKT_BUF` are exclusively accessed under `GDB_LOCK`.
        let outcome = unsafe {
            let sess_slot = &mut *core::ptr::addr_of_mut!(SESSION);
            if sess_slot.is_none() {
                let buf = &mut *core::ptr::addr_of_mut!(GDB_PKT_BUF);
                *sess_slot =
                    PersistentGdbSession::start(target, KernelGdbTransport::new(), buf).ok();
            }
            match sess_slot.as_mut() {
                Some(sess) => sess.handle_stop(target, Some(stop)),
                None => GdbSessionOutcome::Error,
            }
        };

        if matches!(
            outcome,
            GdbSessionOutcome::Disconnected(_) | GdbSessionOutcome::Error
        ) {
            target.clear_all_sw_breakpoints();
            // SAFETY: Protected by `GDB_LOCK`.
            unsafe {
                *core::ptr::addr_of_mut!(SESSION) = None;
            }
        }

        // Write updated GDB registers back to the exception TrapFrame.
        tf.rax = target.regs.regs[0];
        tf.rbx = target.regs.regs[1];
        tf.rcx = target.regs.regs[2];
        tf.rdx = target.regs.regs[3];
        tf.rsi = target.regs.regs[4];
        tf.rdi = target.regs.regs[5];
        tf.rbp = target.regs.regs[6];
        tf.rsp = target.regs.regs[7];
        tf.r8 = target.regs.regs[8];
        tf.r9 = target.regs.regs[9];
        tf.r10 = target.regs.regs[10];
        tf.r11 = target.regs.regs[11];
        tf.r12 = target.regs.regs[12];
        tf.r13 = target.regs.regs[13];
        tf.r14 = target.regs.regs[14];
        tf.r15 = target.regs.regs[15];
        tf.rip = target.regs.rip;
        tf.rflags = (tf.rflags & !0xFFFF_FFFF) | (target.regs.eflags as u64);

        // Set or clear x86 `RFLAGS.TF` (bit 8) for hardware single-step.
        if matches!(outcome, GdbSessionOutcome::Resume(ResumeAction::SingleStep)) {
            tf.rflags |= 1 << 8;
        } else {
            tf.rflags &= !(1 << 8);
        }
        outcome
    }
}

#[cfg(target_arch = "aarch64")]
mod arm64_stub {
    use super::*;
    use corgos_gdb::target::CorgosArm64Target;
    use gdbstub_arch::aarch64::reg::AArch64CoreRegs;

    static mut TARGET: Option<CorgosArm64Target<KernelDebugMem>> = None;
    static mut SESSION: Option<
        PersistentGdbSession<'static, CorgosArm64Target<KernelDebugMem>, KernelGdbTransport>,
    > = None;

    fn set_el1_single_step_hw(enable: bool) {
        // SAFETY: Configuring `MDSCR_EL1.SS` (bit 0) and `MDSCR_EL1.KDE` (bit 13) in EL1 enables
        // architectural ARMv8 software single-stepping across `eret`.
        unsafe {
            let mut mdscr: u64;
            asm!("mrs {}, MDSCR_EL1", out(reg) mdscr, options(nomem, nostack));
            if enable {
                mdscr |= (1 << 0) | (1 << 13);
            } else {
                mdscr &= !(1 << 0);
            }
            asm!("msr MDSCR_EL1, {}; isb", in(reg) mdscr, options(nostack));
        }
    }

    pub(super) fn handle_debug_trap(
        tf: &mut crate::arch::aarch64::TrapFrame,
        is_step: bool,
    ) -> GdbSessionOutcome {
        let orig_elr = tf.elr_el1;
        let regs = AArch64CoreRegs {
            x: tf.x,
            sp: tf.prev_sp_el1,
            pc: orig_elr,
            cpsr: tf.spsr_el1 as u32,
            ..AArch64CoreRegs::default()
        };

        // SAFETY: Exclusively accessed under `GDB_LOCK` on the dedicated fault stack.
        let target = unsafe {
            let slot = &mut *core::ptr::addr_of_mut!(TARGET);
            if slot.is_none() {
                *slot = Some(CorgosArm64Target::new(regs.clone(), KernelDebugMem::new()));
            }
            let t = slot.as_mut().unwrap();
            t.mem = KernelDebugMem::new();
            t
        };

        let hit_sw_bp = !is_step && target.has_sw_breakpoint(orig_elr);
        target.regs = regs;

        let stop = if is_step {
            SingleThreadStopReason::DoneStep
        } else if hit_sw_bp {
            SingleThreadStopReason::SwBreak(())
        } else {
            SingleThreadStopReason::Signal(Signal::SIGTRAP)
        };

        // SAFETY: `SESSION` and `GDB_PKT_BUF` are exclusively accessed under `GDB_LOCK`.
        let outcome = unsafe {
            let sess_slot = &mut *core::ptr::addr_of_mut!(SESSION);
            if sess_slot.is_none() {
                let buf = &mut *core::ptr::addr_of_mut!(GDB_PKT_BUF);
                *sess_slot =
                    PersistentGdbSession::start(target, KernelGdbTransport::new(), buf).ok();
            }
            match sess_slot.as_mut() {
                Some(sess) => sess.handle_stop(target, Some(stop)),
                None => GdbSessionOutcome::Error,
            }
        };

        if matches!(
            outcome,
            GdbSessionOutcome::Disconnected(_) | GdbSessionOutcome::Error
        ) {
            target.clear_all_sw_breakpoints();
            // SAFETY: Protected by `GDB_LOCK`.
            unsafe {
                *core::ptr::addr_of_mut!(SESSION) = None;
            }
        }

        tf.x = target.regs.x;
        tf.elr_el1 = if !is_step && !hit_sw_bp && target.regs.pc == orig_elr {
            // Advance past hardcoded initial `brk #0` unless GDB rewrote PC or this was a `Z0` breakpoint.
            orig_elr.wrapping_add(4)
        } else {
            target.regs.pc
        };
        tf.spsr_el1 = (tf.spsr_el1 & !0xFFFF_FFFF) | (target.regs.cpsr as u64);

        if matches!(outcome, GdbSessionOutcome::Resume(ResumeAction::SingleStep)) {
            set_el1_single_step_hw(true);
            tf.spsr_el1 |= 1 << 21; // `PSTATE.SS = 1`
            tf.spsr_el1 &= !(1 << 9); // `PSTATE.D = 0` (unmask debug exceptions in EL1)
        } else {
            set_el1_single_step_hw(false);
            tf.spsr_el1 &= !(1 << 21);
        }
        outcome
    }
}

/// An unarmed kernel breakpoint or single-step is a normal kernel exception.
/// Keep the check and session teardown under the same lock on all CPUs.
pub fn handle_debug_trap(tf: &mut crate::arch::TrapFrame, is_step: bool) -> bool {
    let mut active = GDB_LOCK.lock();
    if !*active {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    let outcome = x64_stub::handle_debug_trap(tf, is_step);
    #[cfg(target_arch = "aarch64")]
    let outcome = arm64_stub::handle_debug_trap(tf, is_step);
    *active = matches!(outcome, GdbSessionOutcome::Resume(_));
    true
}

// ============================================================================
// Multi-frame GDB/LLDB live breakpoint & backtrace verification entry chain
// (only invoked when bootloader INI sets `wait_for_start = true`).
// ============================================================================

#[no_mangle]
#[inline(never)]
pub extern "C" fn gdb_demo_bp_target(x: u64) -> u64 {
    let a = black_box(x.wrapping_mul(3));
    let b = black_box(a.wrapping_add(7));
    black_box(b ^ 0x5A5A)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn gdb_demo_leaf(val: u64) -> u64 {
    let v = black_box(val.wrapping_add(1));
    // Expose the published layout to the opt-in debugger at the initial stop
    // only. The live test checks every window across boots without logging it.
    let layout = crate::layout::get() as *const _;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Deliberate debug trap entering our in-kernel `gdbstub 0.7` handler on IST3.
    unsafe {
        asm!("int3", in("r10") layout, options(nostack));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Deliberate EL1 `brk #0` entering our in-kernel `gdbstub 0.7` handler on fault stack.
    unsafe {
        asm!("brk #0", in("x10") layout, options(nostack));
    }
    black_box(gdb_demo_bp_target(v))
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn gdb_demo_inner(val: u64) -> u64 {
    let v = black_box(val.wrapping_add(10));
    black_box(gdb_demo_leaf(v))
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn gdb_demo_outer(seed: u64) -> u64 {
    let v = black_box(seed.wrapping_add(100));
    black_box(gdb_demo_inner(v))
}

pub fn init(boot_flags: u32) {
    use corgos_abi::boot;

    if boot_flags & boot::BOOT_FLAG_GDB_WAIT == 0 {
        crate::kprintln!("[gdb] Disabled");
        return;
    }
    #[cfg(target_arch = "x86_64")]
    let supported = match console::active_kind() {
        boot::SERIAL_UART16550_IO => {
            crate::arch::xhci_dbc::probe_com1_present(console::active_base() as u16)
        }
        boot::SERIAL_XHCI_DBC => true,
        _ => false,
    };
    #[cfg(target_arch = "aarch64")]
    let supported = console::active_kind() == boot::SERIAL_PL011_MMIO;
    if !supported || console::active_base() == 0 {
        crate::kprintln!("[gdb] Disabled (no debug transport)");
        return;
    }
    *GDB_LOCK.lock() = true;
    crate::kprintln!(
        "[gdb] Waiting for GDB/LLDB connection over {}...",
        console::active_transport_name()
    );
    black_box(gdb_demo_outer(black_box(42)));
    crate::kprintln!("[gdb] Boot debug demo complete");
}
