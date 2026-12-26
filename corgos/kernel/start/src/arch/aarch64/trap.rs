//! ARMv8.4-A EL1/EL0 synchronous (`svc #0` and aborts) and IRQ handlers.

use crate::arch::aarch64::{gic, timer, TrapFrame};
use crate::irq;
use crate::kprintln;
use crate::percpu::current_cpu;
use crate::sched;
use crate::syscall;
use core::arch::{asm, global_asm};
use core::sync::atomic::Ordering;

global_asm!(include_str!("vectors.S"));

const EC_SVC64: u64 = 0x15;
const EC_IABT_LOWER: u64 = 0x20;
const EC_DABT_LOWER: u64 = 0x24;
const EC_DABT_CURR: u64 = 0x25;
const EC_SOFT_STEP_CURR: u64 = 0x33;
const EC_BRK64: u64 = 0x3C;

#[no_mangle]
extern "C" fn arm64_rust_sync_handler(tf: &mut TrapFrame, from_user: u64) {
    let esr: u64;
    let far: u64;
    // SAFETY: Reading `ESR_EL1` and `FAR_EL1` inside the EL1 synchronous exception handler is side-effect free.
    unsafe {
        asm!("mrs {}, ESR_EL1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, FAR_EL1", out(reg) far, options(nomem, nostack));
    }
    let ec = (esr >> 26) & 0x3F;

    if from_user != 0 && ec == EC_SVC64 {
        // Enable IRQs while executing microkernel syscall (matches x86_64 behavior).
        // SAFETY: `TrapFrame` is saved on the thread's kernel stack; unmasking DAIF.I allows preemptive IRQs.
        unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) }
        sched::save_current_trap_frame(tf);
        // ARM64 CorgOS & Linux syscall ABI: x8 = syscall number, x0..x5 = args, x0 = return.
        let ret = syscall::dispatch(tf.x[8], tf.x[0], tf.x[1], tf.x[2], tf.x[3], tf.x[4], tf.x[5]);
        tf.x[0] = ret;
        sched::maybe_preempt();
        // SAFETY: Re-mask DAIF.I before `vectors.S` restores `TrapFrame` and executes `eret`.
        unsafe { asm!("msr daifset, #2", options(nomem, nostack)) }
        return;
    }

    if from_user == 0 && (ec == EC_BRK64 || ec == EC_SOFT_STEP_CURR) {
        crate::gdb::handle_arm64_debug_trap(tf, ec == EC_SOFT_STEP_CURR);
        return;
    }

    if from_user == 0 && ec == EC_DABT_CURR {
        let is_write = (esr & (1 << 6)) != 0;
        if let Some(resume_elr) = crate::mm::pt_protect::try_handle_ro_probe_fault(far, is_write) {
            tf.elr_el1 = resume_elr;
            return;
        }
    }

    if from_user == 0 && ec == 0 {
        // Under Apple Silicon HVF (`-accel hvf` without `-semihosting`), `hlt #0xF000` (0xD45E0000)
        // traps with `EC=0`; fall back to PSCI `SYSTEM_OFF` (`0x8400_0008`) to power off the VM.
        if (tf.elr_el1 & 3) == 0 && crate::mm::virt::translate_kernel_va(tf.elr_el1).is_some() {
            // SAFETY: `translate_kernel_va` verified `tf.elr_el1` is a mapped 4-byte aligned kernel instruction.
            let insn = unsafe { core::ptr::read_volatile(tf.elr_el1 as *const u32) };
            if insn == 0xD45E_0000 {
                // SAFETY: PSCI SYSTEM_OFF (`0x8400_0008`) via `hvc #0` powers off QEMU `virt`.
                unsafe {
                    asm!("hvc #0", in("x0") 0x8400_0008u64, options(noreturn, nostack));
                }
            }
        }
    }

    if from_user != 0 {
        // Resolve Copy-on-Write or demand-zero user write faults (`WnR` bit 6).
        if ec == EC_DABT_LOWER && (esr & (1 << 6)) != 0 {
            match sched::try_resolve_user_cow_fault(far) {
                crate::mm::virt::CowFaultResult::Resolved => return,
                crate::mm::virt::CowFaultResult::Oom => {
                    kprintln!(
                        "[oom] EL0 CoW/demand-zero physical OOM on CPU {} tid={} FAR={far:#018x} ELR={:#018x}",
                        current_cpu().cpu_id,
                        sched::current_tid(),
                        tf.elr_el1
                    );
                    sched::exit_faulted_user_thread(
                        tf,
                        corgos_abi::posix::SIGKILL,
                        far,
                        true,
                    );
                }
                crate::mm::virt::CowFaultResult::NotCow => {}
            }
        }
        if ec == EC_DABT_LOWER || ec == EC_IABT_LOWER {
            current_cpu().perf.page_faults.fetch_add(1, Ordering::Relaxed);
        }
        let sig = match ec {
            EC_BRK64 | 0x32 => corgos_abi::posix::SIGTRAP,
            0x00 | 0x0E => corgos_abi::posix::SIGILL,
            0x22 | 0x26 => corgos_abi::posix::SIGBUS,
            0x2C => corgos_abi::posix::SIGFPE,
            _ => corgos_abi::posix::SIGSEGV,
        };
        let fault_addr = if ec == EC_DABT_LOWER || ec == EC_IABT_LOWER || ec == 0x22 {
            far
        } else {
            tf.elr_el1
        };
        kprintln!(
            "[fault] EL0 sync exception (SIG{}={}) on CPU {} tid={} EC={ec:#x} ESR={esr:#x} FAR={far:#018x} ELR={:#018x} SP={:#018x}",
            corgos_abi::posix::signal_name(sig).unwrap_or("?"),
            sig,
            current_cpu().cpu_id,
            sched::current_tid(),
            tf.elr_el1,
            tf.sp_el0
        );
        sched::exit_faulted_user_thread(tf, sig, fault_addr, false);
    }

    crate::crash::record_crash(
        corgos_abi::crash::CrashKind::KernelException,
        b"kernel",
        ec as i32,
        tf.elr_el1,
        far,
        tf.sp_el0,
        b"ARM64 EL1 synchronous exception",
    );
    panic!(
        "EL1 sync exception on CPU {}: EC={ec:#x} ESR={esr:#x} FAR={far:#018x} ELR={:#018x}",
        current_cpu().cpu_id,
        tf.elr_el1
    );
}

#[no_mangle]
extern "C" fn arm64_rust_irq_handler(tf: &mut TrapFrame, from_user: u64) {
    let intid = gic::ack_irq();
    if intid >= 1020 {
        return; // Spurious
    }

    let timer_ppi = timer::timer_ppi_intid();
    if intid == gic::SGI_RESCHED {
        gic::eoi_irq(intid);
        current_cpu().perf.ipis_recv.fetch_add(1, Ordering::Relaxed);
        crate::perf::snapshot_ipi(tf, from_user != 0);
        sched::drain_local_inbox();
        if from_user != 0 {
            sched::save_current_trap_frame(tf);
            sched::maybe_preempt();
        }
    } else if intid == gic::SGI_TLB {
        gic::eoi_irq(intid);
        current_cpu().perf.ipis_recv.fetch_add(1, Ordering::Relaxed);
        sched::drain_local_inbox();
    } else if intid == timer_ppi {
        gic::eoi_irq(intid);
        sched::on_local_timer_irq(tf, from_user != 0);
        if from_user != 0 {
            sched::save_current_trap_frame(tf);
            sched::maybe_preempt();
        }
    } else {
        // External SPI device IRQ: mask and route to the bound userspace driver Notification.
        gic::eoi_irq(intid);
        irq::handle_device_irq(intid);
        if from_user != 0 {
            sched::save_current_trap_frame(tf);
            sched::maybe_preempt();
        }
    }
}

#[no_mangle]
extern "C" fn arm64_rust_serror_handler(tf: &mut TrapFrame, from_user: u64) {
    let esr: u64;
    // SAFETY: Reading `ESR_EL1` in the EL1 SError handler is side-effect free.
    unsafe { asm!("mrs {}, ESR_EL1", out(reg) esr, options(nomem, nostack)) }
    crate::crash::record_crash(
        corgos_abi::crash::CrashKind::KernelException,
        b"kernel",
        esr as i32,
        tf.elr_el1,
        esr,
        tf.sp_el0,
        b"ARM64 SError/FIQ",
    );
    panic!(
        "ARM64 SError/FIQ (from_user={from_user}) on CPU {}: ESR={esr:#x} ELR={:#018x}",
        current_cpu().cpu_id,
        tf.elr_el1
    );
}
