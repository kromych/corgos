//! Raw userspace microkernel syscall bindings for x86-64-v3 (`syscall`) and ARMv8.4-A (`svc #0`).

use core::arch::asm;
use corgos_abi::acpi::{AcpiTableSummary, ACPI_OP_LIST, ACPI_OP_READ};
use corgos_abi::cap::{CapId, CapKind, CapRights};
use corgos_abi::efi::{
    EfiVarReq, EfiVarStorageInfo, EFI_VAR_OP_GET, EFI_VAR_OP_NEXT, EFI_VAR_OP_QUERY_INFO,
    EFI_VAR_OP_SET,
};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::jail::{JailKernelConfig, JailKernelUsage, JAIL_OP_SET, JAIL_OP_STAT};
use corgos_abi::perf::{
    comm_to_u64s, PerfImages, PerfProfileHeader, PerfReadout, PerfStackSample, PerfStackSnapshot,
    PERF_PROF_READ, PERF_PROF_READ_RVA, PERF_PROF_RESET, PERF_PROF_SET_LAYOUT,
    PERF_PROF_SET_NAME, PERF_PROF_SNAPSHOT, PERF_PROF_SNAPSHOT_READ,
    PERF_PROF_SNAPSHOT_READ_WITH_IMAGES, PERF_PROF_START, PERF_PROF_STATUS, PERF_PROF_STOP,
};
use corgos_abi::syscall::*;
use corgos_abi::time::{ClockSource, RealtimeClockSnapshot, CLOCK_OP_ADJ_OFFSET, CLOCK_OP_STEP};
use corgos_abi::vm::VmPerms;

#[cfg(target_arch = "x86_64")]
#[inline]
pub fn raw_syscall(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let ret: u64;
    // SAFETY: Follows CorgOS's x86_64 `syscall` ABI (`rax` = num/ret, `rdi/rsi/rdx/r10/r8` = args,
    // clobbers `rcx` and `r11`); kernel preserves all callee-saved registers and stack pointer.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") num => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn raw_syscall(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let ret: u64;
    // SAFETY: Follows CorgOS's AArch64 `svc #0` ABI (`x8` = num, `x0..x4` = args, `x0` = ret);
    // kernel preserves all callee-saved registers and SP_EL0.
    unsafe {
        asm!(
            "svc #0",
            in("x8") num,
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn raw_syscall(_n: u64, _a0: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64) -> u64 {
    SysError::InvalidSyscall.as_raw()
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub fn raw_syscall6(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {
    let ret: u64;
    // SAFETY: Follows CorgOS's x86_64 `syscall` ABI (`rax` = num/ret, `rdi/rsi/rdx/r10/r8/r9` = args,
    // clobbers `rcx` and `r11`); kernel preserves all callee-saved registers and stack pointer.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") num => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn raw_syscall6(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {
    let ret: u64;
    // SAFETY: Follows CorgOS's AArch64 `svc #0` ABI (`x8` = num, `x0..x5` = args, `x0` = ret);
    // kernel preserves all callee-saved registers and SP_EL0.
    unsafe {
        asm!(
            "svc #0",
            in("x8") num,
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn raw_syscall6(_n: u64, _a0: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64, _a5: u64) -> u64 {
    SysError::InvalidSyscall.as_raw()
}

pub fn ipc_call(ep: CapId, msg: &IpcMsg) -> Result<IpcMsg, SysError> {
    ipc_call_watched(ep, msg, 0, 0)
}

/// Bound a call by one relative deadline. An accepted message may still have
/// effects after timeout, so do not reuse its buffers or assume rollback.
pub fn ipc_call_timeout(ep: CapId, msg: &IpcMsg, timeout_ns: u64) -> Result<IpcMsg, SysError> {
    if timeout_ns == 0 {
        return Err(SysError::InvalidArg);
    }
    ipc_call_watched(ep, msg, 0, timeout_ns)
}

/// Return Revoked if a matching notification interrupts the call. The
/// caller must be the sole consumer of the notification. Its bits remain
/// pending. An accepted request may still have had side effects.
pub fn ipc_call_watched(ep: CapId, msg: &IpcMsg, notif: CapId, mask: u64) -> Result<IpcMsg, SysError> {
    let mut reply = IpcMsg::default();
    SysError::from_raw(raw_syscall(
        SYS_IPC_CALL,
        ep as u64,
        msg as *const IpcMsg as u64,
        &mut reply as *mut IpcMsg as u64,
        notif as u64,
        mask,
    ))?;
    Ok(reply)
}

pub fn ipc_send(ep: CapId, msg: &IpcMsg) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_IPC_SEND,
        ep as u64,
        msg as *const IpcMsg as u64,
        0,
        0,
        0,
    ))?;
    Ok(())
}

pub fn ipc_recv(ep: CapId) -> Result<(IpcMsg, CapId), SysError> {
    let mut msg = IpcMsg::default();
    let reply_cap = SysError::from_raw(raw_syscall(
        SYS_IPC_RECV,
        ep as u64,
        &mut msg as *mut IpcMsg as u64,
        0,
        0,
        0,
    ))?;
    Ok((msg, reply_cap as CapId))
}

pub fn ipc_try_recv(ep: CapId) -> Result<(IpcMsg, CapId), SysError> {
    let mut msg = IpcMsg::default();
    let reply_cap = SysError::from_raw(raw_syscall(
        SYS_IPC_RECV,
        ep as u64,
        &mut msg as *mut IpcMsg as u64,
        1,
        0,
        0,
    ))?;
    Ok((msg, reply_cap as CapId))
}

pub fn ipc_reply(reply_cap: CapId, msg: &IpcMsg) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_IPC_REPLY,
        reply_cap as u64,
        msg as *const IpcMsg as u64,
        0,
        0,
        0,
    ))?;
    Ok(())
}

pub fn notify_signal(notif: CapId, bits: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_NOTIFY_SIGNAL, notif as u64, bits, 0, 0, 0))?;
    Ok(())
}

pub fn notify_wait(notif: CapId) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(SYS_NOTIFY_WAIT, notif as u64, 0, 0, 0, 0))
}

pub fn notify_wait_timeout(notif: CapId, timeout_ns: u64) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(
        SYS_NOTIFY_WAIT_TIMEOUT,
        notif as u64,
        timeout_ns,
        0,
        0,
        0,
    ))
}

pub fn event_wait(items: &mut [EventWaitItem], timeout_ns: u64) -> Result<usize, SysError> {
    let n = SysError::from_raw(raw_syscall(
        SYS_EVENT_WAIT,
        items.as_mut_ptr() as u64,
        items.len() as u64,
        timeout_ns,
        0,
        0,
    ))?;
    Ok(n as usize)
}

pub fn cap_create(kind: CapKind, a1: u64, a2: u64, a3: u64) -> Result<CapId, SysError> {
    let id = SysError::from_raw(raw_syscall(SYS_CAP_CREATE, kind as u64, a1, a2, a3, 0))?;
    Ok(id as CapId)
}

pub fn cap_derive(src: CapId, mask: CapRights, badge: u64) -> Result<CapId, SysError> {
    let id = SysError::from_raw(raw_syscall(
        SYS_CAP_DERIVE,
        src as u64,
        mask.bits() as u64,
        badge,
        0,
        0,
    ))?;
    Ok(id as CapId)
}

pub fn cap_copy(src: CapId, dst_aspace: CapId, dst_slot: CapId) -> Result<CapId, SysError> {
    let id = SysError::from_raw(raw_syscall(
        SYS_CAP_COPY,
        src as u64,
        dst_aspace as u64,
        dst_slot as u64,
        0,
        0,
    ))?;
    Ok(id as CapId)
}

/// Install a non-delegable client capability, or remove the destination slot.
pub fn client_cap(src: CapId, aspace: CapId, slot: CapId, enable: bool) -> Result<(), SysError> {
    let op = if enable { CAP_COPY_CLIENT } else { CAP_COPY_REMOVE };
    SysError::from_raw(raw_syscall(SYS_CAP_COPY, src as u64, aspace as u64, slot as u64, op, 0))?;
    Ok(())
}

pub fn cap_delete(cap: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_CAP_DELETE, cap as u64, 0, 0, 0, 0))?;
    Ok(())
}

pub fn frame_alloc(pages: usize) -> Result<(CapId, u64), SysError> {
    let mut phys = 0u64;
    let cap = SysError::from_raw(raw_syscall(
        SYS_FRAME_ALLOC,
        pages as u64,
        &mut phys as *mut u64 as u64,
        0,
        0,
        0,
    ))?;
    Ok((cap as CapId, phys))
}

pub fn dma_alloc(pages: usize) -> Result<(CapId, u64), SysError> {
    let mut phys = 0u64;
    let cap = SysError::from_raw(raw_syscall(
        SYS_DMA_ALLOC,
        pages as u64,
        &mut phys as *mut u64 as u64,
        0,
        0,
        0,
    ))?;
    Ok((cap as CapId, phys))
}

pub fn frame_phys(cap: CapId) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(SYS_FRAME_PHYS, cap as u64, 0, 0, 0, 0))
}

pub fn vm_map(
    aspace: CapId,
    frame: CapId,
    va: u64,
    perms: VmPerms,
    pages: u64,
) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_VM_MAP,
        aspace as u64,
        frame as u64,
        va,
        perms.bits(),
        pages,
    ))?;
    Ok(())
}

pub fn vm_unmap(aspace: CapId, va: u64, pages: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_VM_UNMAP, aspace as u64, va, pages, 0, 0))?;
    Ok(())
}

pub fn vm_protect(aspace: CapId, va: u64, pages: u64, perms: VmPerms) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_VM_PROTECT,
        aspace as u64,
        va,
        pages,
        perms.bits(),
        0,
    ))?;
    Ok(())
}

pub fn vm_clone(src_aspace: CapId) -> Result<CapId, SysError> {
    let id = SysError::from_raw(raw_syscall(SYS_VM_CLONE, src_aspace as u64, 0, 0, 0, 0))?;
    Ok(id as CapId)
}

pub fn thread_spawn(
    aspace: CapId,
    entry: u64,
    sp: u64,
    arg0: u64,
    target_cpu: u32,
) -> Result<u32, SysError> {
    let tid = SysError::from_raw(raw_syscall(
        SYS_THREAD_SPAWN,
        aspace as u64,
        entry,
        sp,
        arg0,
        target_cpu as u64,
    ))?;
    Ok(tid as u32)
}

pub fn thread_spawn_clone(
    aspace: CapId,
    src_aspace: CapId,
    src_tid: u32,
    child_sp: u64,
    child_tls: u64,
    target_cpu: u32,
) -> Result<u32, SysError> {
    let packed_src = (src_aspace as u64) | ((src_tid as u64) << 32);
    let tid = SysError::from_raw(raw_syscall6(
        SYS_THREAD_SPAWN,
        aspace as u64,
        0,
        packed_src,
        child_sp,
        (target_cpu & 0xFFFF) as u64,
        child_tls,
    ))?;
    Ok(tid as u32)
}

pub fn thread_exit(code: i32) -> ! {
    raw_syscall(SYS_THREAD_EXIT, code as u64, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

pub fn thread_yield() {
    raw_syscall(SYS_THREAD_YIELD, 0, 0, 0, 0, 0);
}

pub fn thread_sleep_ns(ns: u64) {
    raw_syscall(SYS_THREAD_SLEEP_NS, ns, 0, 0, 0, 0);
}

pub fn thread_set_affinity(cpu: u32) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_THREAD_SET_AFFINITY, cpu as u64, 0, 0, 0, 0))?;
    Ok(())
}

pub fn thread_self() -> u32 {
    raw_syscall(SYS_THREAD_SELF, 0, 0, 0, 0, 0) as u32
}

pub fn thread_fork(replace_cap: CapId, replace_slot: CapId, target_cpu: u32) -> Result<u32, SysError> {
    let tid = SysError::from_raw(raw_syscall(
        SYS_THREAD_FORK,
        replace_cap as u64,
        replace_slot as u64,
        target_cpu as u64,
        0,
        0,
    ))?;
    Ok(tid as u32)
}

pub fn thread_fork_with_aspace(
    replace_cap: CapId,
    replace_slot: CapId,
    target_cpu: u32,
) -> Result<(u32, CapId), SysError> {
    let mut child_aspace: CapId = 0;
    let tid = SysError::from_raw(raw_syscall(
        SYS_THREAD_FORK,
        replace_cap as u64,
        replace_slot as u64,
        target_cpu as u64,
        &mut child_aspace as *mut CapId as u64,
        0,
    ))?;
    Ok((tid as u32, child_aspace))
}

pub fn aspace_kill(aspace: CapId) -> Result<u32, SysError> {
    let killed = SysError::from_raw(raw_syscall(SYS_ASPACE_KILL, aspace as u64, 0, 0, 0, 0))?;
    Ok(killed as u32)
}

pub fn aspace_stop(aspace: CapId) -> Result<u32, SysError> {
    let stopped = SysError::from_raw(raw_syscall(SYS_ASPACE_KILL, aspace as u64, 1, 0, 0, 0))?;
    Ok(stopped as u32)
}

pub fn aspace_continue(aspace: CapId) -> Result<u32, SysError> {
    let resumed = SysError::from_raw(raw_syscall(SYS_ASPACE_KILL, aspace as u64, 2, 0, 0, 0))?;
    Ok(resumed as u32)
}

pub fn aspace_watch(aspace: CapId, notif: CapId, badge: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_ASPACE_WATCH,
        aspace as u64,
        notif as u64,
        badge,
        0,
        0,
    ))?;
    Ok(())
}

/// Query `(exited, exit_code)` for a watched `AddressSpace` capability.
pub fn aspace_exit_status(aspace: CapId) -> Result<(bool, i32), SysError> {
    let packed = SysError::from_raw(raw_syscall(SYS_ASPACE_WATCH, aspace as u64, 0, 0, 0, 0))?;
    Ok(((packed >> 32) != 0, (packed as u32) as i32))
}

pub fn crash_read_prev(auth_cap: CapId, dst: &mut [u8]) -> Result<usize, SysError> {
    let n = SysError::from_raw(raw_syscall6(
        SYS_CRASH_LOG,
        auth_cap as u64,
        CRASH_OP_READ_PREV,
        dst.as_mut_ptr() as u64,
        dst.len() as u64,
        0,
        0,
    ))?;
    Ok(n as usize)
}

pub fn crash_consume_prev(ctrl_cap: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall6(
        SYS_CRASH_LOG,
        ctrl_cap as u64,
        CRASH_OP_CONSUME_PREV,
        0,
        0,
        0,
        0,
    ))?;
    Ok(())
}

pub fn crash_record(
    ctrl_cap: CapId,
    kind: corgos_abi::crash::CrashKind,
    daemon_name: &[u8],
    exit_code: i32,
    msg: &[u8],
) -> Result<(), SysError> {
    let packed_meta = (kind as u32 as u64) | ((exit_code as u32 as u64) << 32);
    let packed_lens = (daemon_name.len() as u64) | ((msg.len() as u64) << 32);
    SysError::from_raw(raw_syscall6(
        SYS_CRASH_LOG,
        ctrl_cap as u64,
        CRASH_OP_RECORD,
        packed_meta,
        daemon_name.as_ptr() as u64,
        packed_lens,
        msg.as_ptr() as u64,
    ))?;
    Ok(())
}

pub fn crash_panic_reboot(
    ctrl_cap: CapId,
    kind: corgos_abi::crash::CrashKind,
    daemon_name: &[u8],
    exit_code: i32,
    msg: &[u8],
) -> ! {
    let packed_meta = (kind as u32 as u64) | ((exit_code as u32 as u64) << 32);
    let packed_lens = (daemon_name.len() as u64) | ((msg.len() as u64) << 32);
    raw_syscall6(
        SYS_CRASH_LOG,
        ctrl_cap as u64,
        CRASH_OP_PANIC_REBOOT,
        packed_meta,
        daemon_name.as_ptr() as u64,
        packed_lens,
        msg.as_ptr() as u64,
    );
    loop {
        core::hint::spin_loop();
    }
}

pub fn crash_test_panic(ctrl_cap: CapId) -> ! {
    raw_syscall6(
        SYS_CRASH_LOG,
        ctrl_cap as u64,
        CRASH_OP_TEST_PANIC,
        0,
        0,
        0,
        0,
    );
    loop {
        core::hint::spin_loop();
    }
}

pub fn personality_bind(aspace: CapId, ep: CapId, badge: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERSONALITY_BIND,
        aspace as u64,
        ep as u64,
        badge,
        0,
        0,
    ))?;
    Ok(())
}

/// Bind a fault notification endpoint onto `aspace` without diverting native CorgOS syscalls.
pub fn fault_bind(aspace: CapId, ep: CapId, badge: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERSONALITY_BIND,
        aspace as u64,
        ep as u64,
        badge,
        1,
        0,
    ))?;
    Ok(())
}

pub fn aspace_jail_cpu_ns(aspace: CapId) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(
        SYS_ASPACE_INSPECT, aspace as u64, INSPECT_OP_JAIL_CPU_NS, 0, 0, 0,
    ))
}

/// Read the captured (or live-thread fallback) register/fault snapshot for `aspace`.
pub fn aspace_inspect_regs(
    aspace: CapId,
) -> Result<corgos_abi::crash::FaultCoreSnapshot, SysError> {
    let mut snap = corgos_abi::crash::FaultCoreSnapshot::default();
    SysError::from_raw(raw_syscall(
        SYS_ASPACE_INSPECT,
        aspace as u64,
        INSPECT_OP_FAULT_REGS,
        &mut snap as *mut corgos_abi::crash::FaultCoreSnapshot as u64,
        0,
        0,
    ))?;
    Ok(snap)
}

/// Collect coalesced user virtual memory regions from `aspace` into `dst`, returning the count.
pub fn aspace_inspect_regions(
    aspace: CapId,
    dst: &mut [corgos_abi::crash::VmMapRegion],
) -> Result<usize, SysError> {
    if dst.is_empty() {
        return Ok(0);
    }
    let n = SysError::from_raw(raw_syscall(
        SYS_ASPACE_INSPECT,
        aspace as u64,
        INSPECT_OP_VM_REGIONS,
        dst.as_mut_ptr() as u64,
        dst.len() as u64,
        0,
    ))?;
    Ok(n as usize)
}

pub fn aspace_set_tls(aspace: CapId, tls: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_ASPACE_SET_TLS, aspace as u64, tls, 0, 0, 0))?;
    Ok(())
}

pub fn aspace_set_thread_tls(aspace: CapId, tls: u64, tid: u32) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_ASPACE_SET_TLS,
        aspace as u64,
        tls,
        tid as u64,
        0,
        0,
    ))?;
    Ok(())
}

pub fn vm_read(aspace: CapId, remote_va: u64, dst: &mut [u8]) -> Result<usize, SysError> {
    let mut done = 0usize;
    while done < dst.len() {
        let n = SysError::from_raw(raw_syscall(
            SYS_VM_READ,
            aspace as u64,
            remote_va.wrapping_add(done as u64),
            dst[done..].as_mut_ptr() as u64,
            (dst.len() - done) as u64,
            0,
        ))? as usize;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

pub fn vm_write(aspace: CapId, remote_va: u64, src: &[u8]) -> Result<usize, SysError> {
    let mut done = 0usize;
    while done < src.len() {
        let n = SysError::from_raw(raw_syscall(
            SYS_VM_WRITE,
            aspace as u64,
            remote_va.wrapping_add(done as u64),
            src[done..].as_ptr() as u64,
            (src.len() - done) as u64,
            0,
        ))? as usize;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

pub fn irq_bind(irq: CapId, notif: CapId, badge: u64, target_cpu: u32) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_IRQ_BIND,
        irq as u64,
        notif as u64,
        badge,
        target_cpu as u64,
        0,
    ))?;
    Ok(())
}

pub fn irq_ack(irq: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_IRQ_ACK, irq as u64, 0, 0, 0, 0))?;
    Ok(())
}

pub fn mmio_map(aspace: CapId, mmio: CapId, va: u64, pages: u64) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_MMIO_MAP,
        aspace as u64,
        mmio as u64,
        va,
        pages,
        0,
    ))?;
    Ok(())
}

pub fn ioport_in(cap: CapId, offset: u64, width: u8) -> u32 {
    raw_syscall(SYS_IOPORT_IN, cap as u64, offset, width as u64, 0, 0) as u32
}

pub fn ioport_out(cap: CapId, offset: u64, width: u8, val: u32) {
    raw_syscall(SYS_IOPORT_OUT, cap as u64, offset, width as u64, val as u64, 0);
}

pub fn perf_read(perf_cap: CapId, cpu_id: u32) -> Result<PerfReadout, SysError> {
    let mut out = PerfReadout::default();
    SysError::from_raw(raw_syscall(
        SYS_PERF_READ,
        perf_cap as u64,
        cpu_id as u64,
        &mut out as *mut PerfReadout as u64,
        0,
        0,
    ))?;
    Ok(out)
}

pub fn console_log_read(
    auth_cap: CapId,
    cursor: &mut u64,
    dst: &mut [u8],
) -> Result<usize, SysError> {
    let n = SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        0,
        cursor as *mut u64 as u64,
        dst.as_mut_ptr() as u64,
        dst.len() as u64,
    ))?;
    Ok(n as usize)
}

pub fn console_log_bind(auth_cap: CapId, notif: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        1,
        notif as u64,
        0,
        0,
    ))?;
    Ok(())
}

pub fn console_log_clear(auth_cap: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(SYS_CONSOLE_LOG, auth_cap as u64, 2, 0, 0, 0))?;
    Ok(())
}

pub fn fb_console_write_vt(auth_cap: CapId, vt: u8, data: &[u8]) -> Result<usize, SysError> {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(4096);
        let n = SysError::from_raw(raw_syscall(
            SYS_CONSOLE_LOG,
            auth_cap as u64,
            3,
            data[off..].as_ptr() as u64,
            chunk as u64,
            vt as u64,
        ))?;
        off += n as usize;
        if n == 0 {
            break;
        }
    }
    Ok(off)
}

pub fn fb_console_switch_vt(auth_cap: CapId, vt: u8) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        4,
        vt as u64,
        0,
        0,
    ))?;
    Ok(())
}

/// Return active UEFI GOP framebuffer dimensions `(cols, rows)`, or `None` on serial consoles.
pub fn fb_console_size(auth_cap: CapId) -> Option<(usize, usize)> {
    let packed = SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        5,
        0,
        0,
        0,
    ))
    .ok()?;
    let cols = (packed >> 16) as usize;
    let rows = (packed & 0xFFFF) as usize;
    if cols > 0 && rows > 0 {
        Some((cols, rows))
    } else {
        None
    }
}

/// Suspend (`true`) or resume (`false`) kernel GOP framebuffer text painting when `gfxd` owns scanout.
pub fn fb_console_set_suspended(auth_cap: CapId, suspended: bool) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        6,
        u64::from(suspended),
        0,
        0,
    ))?;
    Ok(())
}

/// Retarget kernel framebuffer text console to an external or restored internal framebuffer.
pub fn fb_console_reconfigure(
    auth_cap: CapId,
    fb_phys: u64,
    phys_w: u32,
    phys_h: u32,
    stride: u32,
    rotation: u32,
) -> Result<(), SysError> {
    let dims = (phys_w as u64) | ((phys_h as u64) << 32);
    let sr = (stride as u64) | ((rotation as u64) << 32);
    SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        7,
        fb_phys,
        dims,
        sr,
    ))?;
    Ok(())
}

/// Adjust kernel framebuffer console scale (`0`=auto, `1..=4`=1x..4x, `10`=+1, `11`=-1).
pub fn fb_console_set_scale(auth_cap: CapId, op: u64) -> Result<usize, SysError> {
    let s = SysError::from_raw(raw_syscall(
        SYS_CONSOLE_LOG,
        auth_cap as u64,
        8,
        op,
        0,
        0,
    ))?;
    Ok(s as usize)
}

pub fn perf_profile_start(perf_cap: CapId, sample_hz: u32) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_START,
        perf_cap as u64,
        sample_hz as u64,
        0,
        0,
    ))?;
    Ok(())
}

pub fn perf_profile_stop(perf_cap: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_STOP,
        perf_cap as u64,
        0,
        0,
        0,
    ))?;
    Ok(())
}

pub fn perf_profile_reset(perf_cap: CapId) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_RESET,
        perf_cap as u64,
        0,
        0,
        0,
    ))?;
    Ok(())
}

pub fn perf_profile_status(perf_cap: CapId) -> Result<PerfProfileHeader, SysError> {
    let mut hdr = PerfProfileHeader::default();
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_STATUS,
        perf_cap as u64,
        &mut hdr as *mut PerfProfileHeader as u64,
        0,
        0,
    ))?;
    Ok(hdr)
}

/// Drain up to `out.len()` lock-free stack backtrace samples from `cpu_id` starting at `min_seq`.
/// Returns `(count, next_min_seq, dropped_count)`.
pub fn perf_profile_read(
    perf_cap: CapId,
    cpu_id: u32,
    min_seq: u64,
    out: &mut [PerfStackSample],
) -> Result<(usize, u64, u64), SysError> {
    read_profile_samples(PERF_PROF_READ, perf_cap, cpu_id, min_seq, out)
}

/// Like perf_profile_read, with image-relative PCs for user profiles.
pub fn perf_profile_read_rva(
    perf_cap: CapId,
    cpu_id: u32,
    min_seq: u64,
    out: &mut [PerfStackSample],
) -> Result<(usize, u64, u64), SysError> {
    read_profile_samples(PERF_PROF_READ_RVA, perf_cap, cpu_id, min_seq, out)
}

fn read_profile_samples(
    op: u64,
    perf_cap: CapId,
    cpu_id: u32,
    min_seq: u64,
    out: &mut [PerfStackSample],
) -> Result<(usize, u64, u64), SysError> {
    if out.is_empty() {
        return Ok((0, min_seq, 0));
    }
    let packed = (cpu_id as u64) | ((out.len() as u64) << 32);
    let mut meta = [0u64; 2];
    let n = SysError::from_raw(raw_syscall6(
        SYS_PERF_PROFILE,
        op,
        perf_cap as u64,
        packed,
        min_seq,
        out.as_mut_ptr() as u64,
        meta.as_mut_ptr() as u64,
    ))?;
    Ok((n as usize, meta[0], meta[1]))
}

/// Query once per report. Every kernel frame from this boot uses the same map.
pub fn perf_kernel_id(perf_cap: CapId) -> Result<corgos_abi::perf::KernelId, SysError> {
    use corgos_abi::perf::{KernelId, PERF_PROF_KERNEL_ID};
    let mut id = KernelId::default();
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_KERNEL_ID,
        perf_cap as u64,
        &mut id as *mut KernelId as u64,
        0,
        0,
    ))?;
    Ok(id)
}

/// Request a one-shot CPU stack snapshot. Nearby requests share a generation.
pub fn perf_snapshot(perf_cap: CapId) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_SNAPSHOT,
        perf_cap as u64,
        0,
        0,
        0,
    ))
}

/// Returns WouldBlock when this CPU has no sample for the requested generation.
pub fn perf_snapshot_read(
    perf_cap: CapId,
    cpu_id: u32,
    generation: u64,
) -> Result<PerfStackSample, SysError> {
    let mut sample = PerfStackSample::default();
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_SNAPSHOT_READ,
        perf_cap as u64,
        cpu_id as u64,
        generation,
        &mut sample as *mut PerfStackSample as u64,
    ))?;
    Ok(sample)
}

/// Read raw PCs with the executable and interpreter layout at capture time.
pub fn perf_snapshot_read_with_images(
    perf_cap: CapId,
    cpu_id: u32,
    generation: u64,
) -> Result<PerfStackSnapshot, SysError> {
    let mut snapshot = PerfStackSnapshot::default();
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_SNAPSHOT_READ_WITH_IMAGES,
        perf_cap as u64,
        cpu_id as u64,
        generation,
        &mut snapshot as *mut PerfStackSnapshot as u64,
    ))?;
    Ok(snapshot)
}

pub fn aspace_set_images(aspace: CapId, images: &PerfImages) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_SET_LAYOUT,
        aspace as u64,
        images as *const PerfImages as u64,
        0,
        0,
    ))?;
    Ok(())
}

pub fn aspace_set_name(aspace: CapId, path_or_name: &str) -> Result<(), SysError> {
    let (lo, hi) = comm_to_u64s(path_or_name);
    SysError::from_raw(raw_syscall(
        SYS_PERF_PROFILE,
        PERF_PROF_SET_NAME,
        aspace as u64,
        lo,
        hi,
        0,
    ))?;
    Ok(())
}

pub fn sysinfo() -> Result<SysInfo, SysError> {
    let mut info = SysInfo::default();
    SysError::from_raw(raw_syscall(
        SYS_SYSINFO,
        &mut info as *mut SysInfo as u64,
        0,
        0,
        0,
        0,
    ))?;
    Ok(info)
}

/// Query the actual scheduler-to-interrupt-controller mapping. Requires init's CPU control cap.
pub fn sysinfo_with_cpu_ids() -> Result<(SysInfo, CpuHardwareIds), SysError> {
    let mut info = SysInfo::default();
    let mut ids = [CPU_OFFLINE; corgos_abi::acpi::MAX_ACPI_CPUS];
    SysError::from_raw(raw_syscall(
        SYS_SYSINFO,
        &mut info as *mut SysInfo as u64,
        0,
        ids.as_mut_ptr() as u64,
        0,
        0,
    ))?;
    Ok((info, ids))
}

/// Query the boot volume selector without changing the original SysInfo ABI.
pub fn root_partition_guid() -> Result<[u8; 16], SysError> {
    let mut info = SysInfo::default();
    let mut guid = [0u8; 16];
    SysError::from_raw(raw_syscall(
        SYS_SYSINFO,
        &mut info as *mut SysInfo as u64,
        guid.as_mut_ptr() as u64,
        0,
        0,
        0,
    ))?;
    Ok(guid)
}

pub fn mem_stats() -> Result<KernelMemStats, SysError> {
    let mut stats = KernelMemStats::default();
    SysError::from_raw(raw_syscall(
        SYS_MEM_STATS,
        &mut stats as *mut KernelMemStats as u64,
        0,
        0,
        0,
        0,
    ))?;
    Ok(stats)
}

/// Enumerate ACPI tables into `out`, returning the total number of tables discovered by the kernel.
pub fn acpi_list_tables(
    auth_cap: CapId,
    out: &mut [AcpiTableSummary],
) -> Result<usize, SysError> {
    let n = SysError::from_raw(raw_syscall6(
        SYS_ACPI_TABLE,
        auth_cap as u64,
        ACPI_OP_LIST,
        out.as_mut_ptr() as u64,
        out.len() as u64,
        0,
        0,
    ))?;
    Ok(n as usize)
}

/// Read up to `dst.len()` bytes of ACPI table `table_idx` starting at byte `offset`.
pub fn acpi_read_table(
    auth_cap: CapId,
    table_idx: usize,
    offset: usize,
    dst: &mut [u8],
) -> Result<usize, SysError> {
    if dst.is_empty() {
        return Ok(0);
    }
    let n = SysError::from_raw(raw_syscall6(
        SYS_ACPI_TABLE,
        auth_cap as u64,
        ACPI_OP_READ,
        table_idx as u64,
        offset as u64,
        dst.as_mut_ptr() as u64,
        dst.len() as u64,
    ))?;
    Ok(n as usize)
}

/// Read a UEFI NVRAM variable into `data_out`. Returns `(efi_status, attributes, reported_len)`.
pub fn efi_var_get(
    auth_cap: CapId,
    name: &[u8],
    guid: &[u8; 16],
    data_out: &mut [u8],
) -> Result<(u64, u32, usize), SysError> {
    let mut req = EfiVarReq {
        guid: *guid,
        name_va: name.as_ptr() as u64,
        name_len: name.len() as u32,
        name_cap: name.len() as u32,
        data_va: if data_out.is_empty() {
            0
        } else {
            data_out.as_mut_ptr() as u64
        },
        data_len: 0,
        data_cap: data_out.len() as u32,
        attributes: 0,
        _pad: 0,
        efi_status: 0,
    };
    SysError::from_raw(raw_syscall(
        SYS_EFI_VAR,
        auth_cap as u64,
        EFI_VAR_OP_GET,
        &mut req as *mut EfiVarReq as u64,
        0,
        0,
    ))?;
    Ok((req.efi_status, req.attributes, req.data_len as usize))
}

/// Advance UEFI NVRAM variable enumeration. Pass empty `name_buf[..name_len]` for the first entry.
/// Updates `name_buf` and `guid` in place and returns `(efi_status, next_name_len)`.
pub fn efi_var_next(
    auth_cap: CapId,
    name_buf: &mut [u8],
    cur_name_len: usize,
    guid: &mut [u8; 16],
) -> Result<(u64, usize), SysError> {
    let mut req = EfiVarReq {
        guid: *guid,
        name_va: name_buf.as_mut_ptr() as u64,
        name_len: cur_name_len as u32,
        name_cap: name_buf.len() as u32,
        data_va: 0,
        data_len: 0,
        data_cap: 0,
        attributes: 0,
        _pad: 0,
        efi_status: 0,
    };
    SysError::from_raw(raw_syscall(
        SYS_EFI_VAR,
        auth_cap as u64,
        EFI_VAR_OP_NEXT,
        &mut req as *mut EfiVarReq as u64,
        0,
        0,
    ))?;
    *guid = req.guid;
    Ok((req.efi_status, req.name_len as usize))
}

/// Write or delete (when `data.is_empty()`) a UEFI NVRAM variable. Requires `CapRights::CONTROL`.
pub fn efi_var_set(
    auth_cap: CapId,
    name: &[u8],
    guid: &[u8; 16],
    attributes: u32,
    data: &[u8],
) -> Result<u64, SysError> {
    let mut req = EfiVarReq {
        guid: *guid,
        name_va: name.as_ptr() as u64,
        name_len: name.len() as u32,
        name_cap: name.len() as u32,
        data_va: if data.is_empty() {
            0
        } else {
            data.as_ptr() as u64
        },
        data_len: data.len() as u32,
        data_cap: data.len() as u32,
        attributes,
        _pad: 0,
        efi_status: 0,
    };
    SysError::from_raw(raw_syscall(
        SYS_EFI_VAR,
        auth_cap as u64,
        EFI_VAR_OP_SET,
        &mut req as *mut EfiVarReq as u64,
        0,
        0,
    ))?;
    Ok(req.efi_status)
}

/// Query UEFI NVRAM storage capacity for the specified attribute bitmask.
pub fn efi_var_query_info(
    auth_cap: CapId,
    attributes: u32,
) -> Result<EfiVarStorageInfo, SysError> {
    let mut info = EfiVarStorageInfo {
        attributes,
        ..EfiVarStorageInfo::default()
    };
    SysError::from_raw(raw_syscall(
        SYS_EFI_VAR,
        auth_cap as u64,
        EFI_VAR_OP_QUERY_INFO,
        &mut info as *mut EfiVarStorageInfo as u64,
        0,
        0,
    ))?;
    Ok(info)
}

pub fn clock_ns() -> u64 {
    raw_syscall(SYS_CLOCK_NS, 0, 0, 0, 0, 0)
}

pub fn clock_realtime_ns() -> u64 {
    raw_syscall(SYS_CLOCK_REALTIME, 0, 0, 0, 0, 0)
}

pub fn clock_realtime_snapshot() -> RealtimeClockSnapshot {
    let mut snap = RealtimeClockSnapshot::default();
    let _ = raw_syscall(
        SYS_CLOCK_REALTIME,
        &mut snap as *mut RealtimeClockSnapshot as u64,
        0,
        0,
        0,
        0,
    );
    snap
}

pub fn clock_step(
    cap: CapId,
    unix_secs: u64,
    unix_nsec: u32,
    source: ClockSource,
    stratum: u32,
    rtt_ns: u64,
) -> Result<(), SysError> {
    let packed = (unix_nsec as u64)
        | (((source as u32 & 0xFF) as u64) << 32)
        | (((stratum & 0xFF) as u64) << 40);
    SysError::from_raw(raw_syscall(
        SYS_CLOCK_SET,
        cap as u64,
        CLOCK_OP_STEP,
        unix_secs,
        packed,
        rtt_ns,
    ))?;
    Ok(())
}

pub fn clock_adjust_offset(
    cap: CapId,
    offset_ns: i64,
    source: ClockSource,
    stratum: u32,
    rtt_ns: u64,
) -> Result<(), SysError> {
    let packed = ((source as u32) & 0xFF) as u64 | (((stratum & 0xFF) as u64) << 8);
    SysError::from_raw(raw_syscall(
        SYS_CLOCK_SET,
        cap as u64,
        CLOCK_OP_ADJ_OFFSET,
        offset_ns as u64,
        packed,
        rtt_ns,
    ))?;
    Ok(())
}

pub fn jail_set_config(
    ctrl_cap: CapId,
    jail_id: u32,
    cfg: &JailKernelConfig,
) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_JAIL_CONFIG,
        ctrl_cap as u64,
        jail_id as u64,
        JAIL_OP_SET,
        cfg as *const JailKernelConfig as u64,
        0,
    ))?;
    Ok(())
}

pub fn jail_peak_mem(ctrl_cap: CapId, jail_id: u32) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(
        SYS_JAIL_CONFIG,
        ctrl_cap as u64,
        jail_id as u64,
        corgos_abi::jail::JAIL_OP_PEAK_MEM,
        0,
        0,
    ))
}

pub fn jail_get_usage(ctrl_cap: CapId, jail_id: u32) -> Result<JailKernelUsage, SysError> {
    let mut out = JailKernelUsage::default();
    SysError::from_raw(raw_syscall(
        SYS_JAIL_CONFIG,
        ctrl_cap as u64,
        jail_id as u64,
        JAIL_OP_STAT,
        &mut out as *mut JailKernelUsage as u64,
        0,
    ))?;
    Ok(out)
}

pub fn aspace_set_jail(
    aspace_cap: CapId,
    ctrl_cap: CapId,
    jail_id: u32,
) -> Result<(), SysError> {
    SysError::from_raw(raw_syscall(
        SYS_ASPACE_SET_JAIL,
        aspace_cap as u64,
        ctrl_cap as u64,
        jail_id as u64,
        0,
        0,
    ))?;
    Ok(())
}

pub fn debug_write(s: &[u8]) {
    write_log(0, s);
}

/// Root supervisor boot milestones also go to the physical console by default.
pub fn boot_status(ctrl: CapId, message: &str) {
    write_log(ctrl, message.as_bytes());
}

fn write_log(ctrl: CapId, s: &[u8]) {
    let mut off = 0;
    while off < s.len() {
        let chunk = (s.len() - off).min(512);
        raw_syscall(
            SYS_DEBUG_WRITE,
            s[off..].as_ptr() as u64,
            chunk as u64,
            ctrl as u64,
            0,
            0,
        );
        off += chunk;
    }
}

pub fn boot_info_map(
    aspace: CapId,
    ctrl_cap: CapId,
    phys: u64,
    va: u64,
    size: u64,
) -> Result<u64, SysError> {
    SysError::from_raw(raw_syscall(
        SYS_BOOT_INFO_MAP,
        aspace as u64,
        ctrl_cap as u64,
        phys,
        va,
        size,
    ))
}

pub fn shutdown(code: u64) -> ! {
    raw_syscall(SYS_SHUTDOWN, code, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

/// 63 independent random bits. The sign bit is reserved for syscall errors.
pub fn random_word() -> u64 {
    let n = raw_syscall(SYS_RANDOM, 0, 0, 0, 0, 0);
    assert!((n as i64) >= 0, "kernel RNG unavailable");
    n
}

pub fn random_bytes(out: &mut [u8]) {
    for chunk in out.chunks_mut(256) {
        let n = raw_syscall(SYS_RANDOM, chunk.as_mut_ptr() as u64, chunk.len() as u64, 0, 0, 0);
        assert_eq!(n as usize, chunk.len(), "kernel RNG unavailable");
    }
}
