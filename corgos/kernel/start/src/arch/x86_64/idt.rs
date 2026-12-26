//! x86_64 256-entry IDT and exception/IRQ/IPI/syscall Rust dispatch handlers.

use crate::arch::x86_64::{apic, TrapFrame, KERNEL_CS};
use crate::irq;
use crate::kprintln;
use crate::percpu::current_cpu;
use crate::sched;
use crate::syscall;
use core::arch::{asm, global_asm};
use core::sync::atomic::Ordering;

pub const VEC_IRQ_BASE: u8 = 0x20;
pub const VEC_IRQ_END: u8 = 0xEF;
pub const VEC_IPI_RESCHED: u8 = 0xF0;
pub const VEC_IPI_TLB: u8 = 0xF1;
pub const VEC_LAPIC_TIMER: u8 = 0xFE;
pub const VEC_LAPIC_SPURIOUS: u8 = 0xFF;

global_asm!(include_str!("trap.S"));

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_lo: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_hi: u32,
    _zero: u32,
}

impl IdtEntry {
    const ZERO: Self = Self {
        offset_lo: 0,
        selector: 0,
        ist: 0,
        type_attr: 0,
        offset_mid: 0,
        offset_hi: 0,
        _zero: 0,
    };

    fn interrupt_gate(handler: u64, ist: u8) -> Self {
        Self {
            offset_lo: handler as u16,
            selector: KERNEL_CS as u16,
            ist,
            type_attr: 0x8E, // Present, `DPL=0`, 64-bit Interrupt Gate
            offset_mid: (handler >> 16) as u16,
            offset_hi: (handler >> 32) as u32,
            _zero: 0,
        }
    }
}

#[repr(C, packed)]
struct IdtPtr {
    limit: u16,
    base: u64,
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::ZERO; 256];

extern "C" {
    static x64_isr_stub_table: [u64; 256];
}

pub fn init_global_idt() {
    // SAFETY: Called once on BSP before interrupts or APs are enabled; populates all 256 IDT
    // gates from `trap.S`'s static `x64_isr_stub_table`.
    unsafe {
        for v in 0..256usize {
            // Dedicated hardware IST stacks per fault class (never share thread kernel stack):
            // IST1: #DF (Double Fault)
            // IST2: NMI
            // IST3: #MC (Machine Check), #DB, #BP
            // IST4: All other synchronous CPU faults (0..31: `#DE`, `#UD`, `#SS`, `#GP`, `#PF`, ...)
            let ist = match v {
                8 => 1,
                2 => 2,
                1 | 3 | 18 => 3,
                0..=31 => 4,
                _ => 0,
            };
            IDT[v] = IdtEntry::interrupt_gate(x64_isr_stub_table[v], ist);
        }
    }
}

pub fn load_idt() {
    // SAFETY: `IDT` is fully initialized with `'static` lifetime and never mutated after `init_global_idt`.
    unsafe {
        let idtr = IdtPtr {
            limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
            base: core::ptr::addr_of!(IDT) as u64,
        };
        asm!("lidt [{}]", in(reg) &idtr, options(nostack));
    }
}

#[no_mangle]
extern "C" fn x64_rust_trap_handler(tf: &mut TrapFrame) {
    let vec = tf.vector as u8;
    let from_user = (tf.cs & 3) != 0;

    if vec < 32 {
        // Route kernel/debug `#DB` (vec 1) and `#BP` (vec 3) traps on the dedicated IST3 stack to `gdbstub`.
        if !from_user && (vec == 1 || vec == 3) {
            crate::gdb::handle_x64_debug_trap(tf, vec == 1);
            return;
        }
        if vec == 14 {
            let cr2: u64;
            // SAFETY: Reading CR2 in Ring 0 `#PF` handler retrieves the faulting linear address.
            unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack)) }
            if !from_user {
                if let Some(resume_rip) =
                    crate::mm::pt_protect::try_handle_ro_probe_fault(cr2, (tf.err_code & 2) != 0)
                {
                    tf.rip = resume_rip;
                    return;
                }
            }
            if from_user && (tf.err_code & 2) != 0 {
                match sched::try_resolve_user_cow_fault(cr2) {
                    crate::mm::virt::CowFaultResult::Resolved => return,
                    crate::mm::virt::CowFaultResult::Oom => {
                        kprintln!(
                            "[oom] user CoW/demand-zero physical OOM on CPU {} tid={} rip={:#018x} cr2={:#018x}",
                            current_cpu().cpu_id,
                            sched::current_tid(),
                            tf.rip,
                            cr2
                        );
                        sched::exit_faulted_user_thread(
                            tf,
                            corgos_abi::posix::SIGKILL,
                            cr2,
                            true,
                        );
                    }
                    crate::mm::virt::CowFaultResult::NotCow => {}
                }
            }
            current_cpu().perf.page_faults.fetch_add(1, Ordering::Relaxed);
            if from_user {
                kprintln!(
                    "[fault] user #PF (SIGSEGV) on CPU {} tid={} rip={:#018x} cr2={:#018x} rsp={:#018x} err={:#x}",
                    current_cpu().cpu_id,
                    sched::current_tid(),
                    tf.rip,
                    cr2,
                    tf.rsp,
                    tf.err_code
                );
                sched::exit_faulted_user_thread(tf, corgos_abi::posix::SIGSEGV, cr2, false);
            }
            crate::crash::record_crash(
                corgos_abi::crash::CrashKind::KernelException,
                b"kernel",
                14,
                tf.rip,
                cr2,
                tf.rsp,
                b"kernel page fault (#PF)",
            );
            panic!(
                "Kernel #PF on CPU {}: rip={:#018x} cr2={:#018x} err={:#x} rsp={:#018x}",
                current_cpu().cpu_id,
                tf.rip,
                cr2,
                tf.err_code,
                tf.rsp
            );
        }
        if from_user {
            let sig = match vec {
                0 | 16 | 19 => corgos_abi::posix::SIGFPE,
                1 | 3 => corgos_abi::posix::SIGTRAP,
                6 => corgos_abi::posix::SIGILL,
                17 => corgos_abi::posix::SIGBUS,
                _ => corgos_abi::posix::SIGSEGV,
            };
            kprintln!(
                "[fault] user exception vec={} (SIG{}={}) on CPU {} tid={} rip={:#018x} rsp={:#018x} err={:#x}",
                vec,
                corgos_abi::posix::signal_name(sig).unwrap_or("?"),
                sig,
                current_cpu().cpu_id,
                sched::current_tid(),
                tf.rip,
                tf.rsp,
                tf.err_code
            );
            sched::exit_faulted_user_thread(tf, sig, tf.rip, false);
        }
        crate::crash::record_crash(
            corgos_abi::crash::CrashKind::KernelException,
            b"kernel",
            vec as i32,
            tf.rip,
            tf.err_code,
            tf.rsp,
            b"kernel CPU exception",
        );
        panic!(
            "Kernel CPU {} exception vec={vec} err={:#x} rip={:#018x} rsp={:#018x}",
            current_cpu().cpu_id,
            tf.err_code,
            tf.rip,
            tf.rsp
        );
    }

    match vec {
        VEC_LAPIC_SPURIOUS => {}
        VEC_LAPIC_TIMER => {
            apic::eoi();
            sched::on_local_timer_irq(tf, from_user);
            if from_user {
                sched::save_current_trap_frame(tf);
                sched::maybe_preempt();
            }
        }
        VEC_IPI_RESCHED => {
            apic::eoi();
            current_cpu().perf.ipis_recv.fetch_add(1, Ordering::Relaxed);
            crate::perf::snapshot_ipi(tf, from_user);
            sched::drain_local_inbox();
            if from_user {
                sched::save_current_trap_frame(tf);
                sched::maybe_preempt();
            }
        }
        VEC_IPI_TLB => {
            apic::eoi();
            current_cpu().perf.ipis_recv.fetch_add(1, Ordering::Relaxed);
            sched::drain_local_inbox();
        }
        VEC_IRQ_BASE..=VEC_IRQ_END => {
            let irq_num = (vec - VEC_IRQ_BASE) as u32;
            apic::eoi();
            irq::handle_device_irq(irq_num);
            if from_user {
                sched::save_current_trap_frame(tf);
                sched::maybe_preempt();
            }
        }
        _ => {
            apic::eoi();
        }
    }
}

#[no_mangle]
extern "C" fn x64_rust_syscall_handler(tf: &mut TrapFrame) {
    sched::save_current_trap_frame(tf);
    let ret = syscall::dispatch(tf.rax, tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9);
    tf.rax = ret;
    sched::maybe_preempt();
}
