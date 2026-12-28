//! Capability-checked microkernel syscall dispatcher and personality reflection hook.
//!
//! Native processes invoke CorgOS microkernel syscalls directly; address spaces bound to
//! a personality endpoint (such as `posixd`) have all syscalls reflected over synchronous IPC.

use crate::cap::{CapEntry, Delivery};
use crate::console;
use crate::ipc;
use crate::irq;
use crate::mm::phys::{self, PageTag};
use crate::mm::virt::{copy_from_user, copy_to_user};
use crate::perf;
use crate::percpu::{current_cpu, current_cpu_id, online_cpus, total_cpus};
use crate::sched;
use core::sync::atomic::Ordering;
use corgos_abi::cap::{
    CapId, CapKind, CapRights, CAP_NULL, CAP_PERF_READER, CAP_ROOT_CPU_CONTROL,
};
use corgos_abi::daemon::SyscallRole;
use corgos_abi::ipc::{EventWaitItem, IpcMsg, EVENT_SET_MAX, IPC_MAX_CAPS};
use corgos_abi::perf::{
    PerfImages, PerfProfileHeader, PerfReadout, PerfStackSample, PERF_PROF_READ, PERF_PROF_READ_RVA,
    PERF_PROF_RESET, PERF_PROF_SET_LAYOUT,
    PERF_PROF_SET_NAME, PERF_PROF_SNAPSHOT, PERF_PROF_SNAPSHOT_READ,
    PERF_PROF_SNAPSHOT_READ_WITH_IMAGES, PERF_PROF_START, PERF_PROF_STATUS, PERF_PROF_STOP, PERF_RING_CAP,
};
use corgos_abi::syscall::*;
use corgos_abi::vm::{align_down, checked_align_up, VmPerms, PAGE_SIZE};

fn copy_struct_from_user<T: Copy + Default>(aspace_id: u64, va: u64) -> Result<T, SysError> {
    let mut val = T::default();
    // SAFETY: `val` is initialized via `T::default()`, all callers pass `#[repr(C)]` POD ABI
    // structs (`IpcMsg`, `EventWaitItem`, `u64`), and `bytes` lives strictly within this call.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(&mut val as *mut T as *mut u8, core::mem::size_of::<T>())
    };
    sched::with_aspace(aspace_id, |pa| copy_from_user(&pa.aspace, va, bytes))?;
    Ok(val)
}

fn copy_struct_to_user<T: Copy>(aspace_id: u64, va: u64, val: &T) -> Result<(), SysError> {
    // SAFETY: All callers pass initialized `#[repr(C)]` POD ABI structs (`IpcMsg`, `EventWaitItem`,
    // `PerfReadout`, `SysInfo`, `u64`) with no uninitialized padding bytes.
    let bytes = unsafe {
        core::slice::from_raw_parts(val as *const T as *const u8, core::mem::size_of::<T>())
    };
    sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, va, bytes))
}

fn extract_transfer_caps(
    aspace_id: u64,
    msg: &IpcMsg,
) -> Result<ipc::Transfer, SysError> {
    let count = msg.cap_count as usize;
    if count > IPC_MAX_CAPS {
        return Err(SysError::InvalidArg);
    }
    let mut out = ipc::Transfer::EMPTY;
    if count == 0 {
        return Ok(out);
    }
    sched::with_aspace(aspace_id, |pa| {
        let cs = pa.cspace.read();
        for &id in &msg.caps[..count] {
            let entry = cs.get_any(id)?;
            if !entry.rights.contains(CapRights::GRANT) {
                return Err(SysError::AccessDenied);
            }
            out.push(entry)?;
        }
        Ok(out)
    })
}

fn discard_delivery(aspace_id: u64, delivery: &Delivery) {
    if delivery.reply == CAP_NULL && delivery.msg.cap_count == 0 {
        return;
    }
    let mut removed = [CapEntry::EMPTY; IPC_MAX_CAPS + 1];
    let mut n = 0;
    sched::with_aspace(aspace_id, |pa| {
        pa.cspace.write().undo_ipc(delivery, |cap| {
            removed[n] = cap;
            n += 1;
        });
    });
    for cap in &removed[..n] {
        sched::on_cap_removed(aspace_id, cap);
    }
}

fn copy_delivery(aspace_id: u64, dst: u64, delivery: &Delivery) -> Result<(), SysError> {
    copy_struct_to_user(aspace_id, dst, &delivery.msg).inspect_err(|_| {
        discard_delivery(aspace_id, delivery);
    })
}

fn sys_ipc_send_or_call(
    aspace_id: u64,
    ep_cap: CapId,
    msg_va: u64,
    reply_va: u64,
    is_call: bool,
    watch: (CapId, u64),
) -> Result<u64, SysError> {
    let entry = sched::get_current_cap(ep_cap, CapKind::Endpoint, CapRights::SEND)?;
    let msg: IpcMsg = copy_struct_from_user(aspace_id, msg_va)?;
    let caps = extract_transfer_caps(aspace_id, &msg)?;
    let cancel = if watch.0 == CAP_NULL {
        None
    } else {
        let notif = sched::get_current_cap(watch.0, CapKind::Notification, CapRights::WAIT)?;
        Some((notif.object_id, watch.1))
    };
    let timeout_ns = if is_call && watch.0 == CAP_NULL { watch.1 } else { 0 };
    let reply = ipc::endpoint_send_or_call(
        entry.object_id, entry.badge, msg, caps, is_call, cancel, timeout_ns,
    )?;
    if is_call && reply_va != 0 {
        copy_delivery(aspace_id, reply_va, &reply)?;
    } else {
        discard_delivery(aspace_id, &reply);
    }
    Ok(0)
}

fn sys_ipc_recv(
    aspace_id: u64,
    ep_cap: CapId,
    out_msg_va: u64,
    nonblocking: bool,
) -> Result<u64, SysError> {
    let entry = sched::get_current_cap(ep_cap, CapKind::Endpoint, CapRights::RECV)?;
    let delivery = ipc::endpoint_recv(entry.object_id, nonblocking)?;
    copy_delivery(aspace_id, out_msg_va, &delivery)?;
    Ok(delivery.reply as u64)
}

fn sys_ipc_reply(aspace_id: u64, reply_cap: CapId, msg_va: u64) -> Result<u64, SysError> {
    let entry = sched::with_aspace(aspace_id, |pa| {
        let mut cs = pa.cspace.write();
        let e = cs.get(reply_cap, CapKind::Reply, CapRights::SEND)?;
        let _ = cs.delete(reply_cap);
        Ok::<_, SysError>(e)
    })?;
    // Consuming the one-shot capability commits us to replying or aborting.
    let result = (|| {
        let msg: IpcMsg = copy_struct_from_user(aspace_id, msg_va)?;
        let caps = extract_transfer_caps(aspace_id, &msg)?;
        ipc::endpoint_reply(entry.object_id, msg, caps)
    })();
    result.inspect_err(|_| ipc::abort_reply_token(entry.object_id))?;
    Ok(0)
}

fn sys_event_wait(
    aspace_id: u64,
    items_va: u64,
    count: usize,
    timeout_ns: u64,
) -> Result<u64, SysError> {
    if count == 0 || count > EVENT_SET_MAX {
        return Err(SysError::InvalidArg);
    }
    let mut items = [EventWaitItem::default(); EVENT_SET_MAX];
    let mut resolved = [(0u64, 0u32); EVENT_SET_MAX];
    for (i, item) in items.iter_mut().enumerate().take(count) {
        let off = (i * core::mem::size_of::<EventWaitItem>()) as u64;
        let va = items_va.checked_add(off).ok_or(SysError::Fault)?;
        *item = copy_struct_from_user(aspace_id, va)?;
        item.triggered_badge = 0;
    }
    sched::with_aspace(aspace_id, |pa| {
        let cs = pa.cspace.read();
        for i in 0..count {
            let e = cs.get_any(items[i].cap)?;
            match e.kind {
                CapKind::Notification if e.rights.contains(CapRights::WAIT) => {
                    resolved[i] = (e.object_id, 0);
                    items[i].kind = 0;
                }
                CapKind::Endpoint if e.rights.contains(CapRights::RECV) => {
                    resolved[i] = (e.object_id, 1);
                    items[i].kind = 1;
                }
                _ => return Err(SysError::AccessDenied),
            }
        }
        Ok(())
    })?;

    let ready = ipc::event_wait(&mut items[..count], &resolved[..count], timeout_ns)?;
    for (i, item) in items.iter().enumerate().take(count) {
        let off = (i * core::mem::size_of::<EventWaitItem>()) as u64;
        copy_struct_to_user(aspace_id, items_va + off, item)?;
    }
    Ok(ready as u64)
}

fn sys_cap_create(
    aspace_id: u64,
    kind_raw: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> Result<u64, SysError> {
    let kind = u8::try_from(kind_raw).ok().and_then(CapKind::from_u8).ok_or(SysError::InvalidArg)?;
    // Keep the creator's reference through publication or allocation failure.
    let object;
    let entry = match kind {
        CapKind::Endpoint | CapKind::Notification => {
            object = if kind == CapKind::Endpoint {
                ipc::create_endpoint()?
            } else {
                ipc::create_notification()?
            };
            CapEntry {
                kind,
                rights: CapRights::all(),
                object_id: object.id,
                ..CapEntry::EMPTY
            }
        }
        CapKind::AddressSpace => CapEntry {
            kind: CapKind::AddressSpace,
            rights: CapRights::all(),
            object_id: sched::create_aspace(
                1,
                sched::current_syscall_role().child_role(arg1).ok_or(SysError::AccessDenied)?,
            )?,
            badge: 0,
            extra: 0,
            generation: 0,
            parent_gen: 0,
        },
        CapKind::Irq => {
            let _ = sched::get_current_cap(arg1 as CapId, CapKind::CpuControl, CapRights::CONTROL)?;
            CapEntry {
                kind: CapKind::Irq,
                rights: CapRights::CONTROL | CapRights::GRANT | CapRights::DERIVE | CapRights::REVOKE,
                object_id: arg2,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            }
        }
        CapKind::MmioRegion => {
            let _ = sched::get_current_cap(arg1 as CapId, CapKind::CpuControl, CapRights::CONTROL)?;
            let phys = align_down(arg2, PAGE_SIZE as u64);
            let size =
                checked_align_up(arg3.max(PAGE_SIZE as u64), PAGE_SIZE as u64).ok_or(SysError::InvalidArg)?;
            CapEntry {
                kind: CapKind::MmioRegion,
                rights: CapRights::READ
                    | CapRights::WRITE
                    | CapRights::MAP
                    | CapRights::GRANT
                    | CapRights::DERIVE,
                object_id: phys,
                badge: 0,
                extra: size,
                generation: 0,
                parent_gen: 0,
            }
        }
        CapKind::IoPort => {
            let _ = sched::get_current_cap(arg1 as CapId, CapKind::CpuControl, CapRights::CONTROL)?;
            CapEntry {
                kind: CapKind::IoPort,
                rights: CapRights::READ
                    | CapRights::WRITE
                    | CapRights::GRANT
                    | CapRights::DERIVE,
                object_id: arg2,
                badge: 0,
                extra: arg3.max(1),
                generation: 0,
                parent_gen: 0,
            }
        }
        CapKind::ClockControl => {
            let _ = sched::get_current_cap(arg1 as CapId, CapKind::CpuControl, CapRights::CONTROL)?;
            CapEntry {
                kind: CapKind::ClockControl,
                rights: CapRights::CONTROL | CapRights::GRANT | CapRights::DERIVE,
                object_id: 1,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            }
        }
        CapKind::JailControl => {
            let _ = sched::get_current_cap(arg1 as CapId, CapKind::CpuControl, CapRights::CONTROL)?;
            CapEntry {
                kind: CapKind::JailControl,
                rights: CapRights::CONTROL | CapRights::GRANT | CapRights::DERIVE,
                object_id: 1,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            }
        }
        _ => return Err(SysError::InvalidArg),
    };
    match sched::with_aspace(aspace_id, |pa| pa.cspace.write().alloc_slot(entry)) {
        Ok(slot) => Ok(slot as u64),
        Err(e) => {
            // Roll back kernel object allocation so a full CSpace does not leak objects.
            if entry.kind == CapKind::AddressSpace {
                sched::dec_aspace_external_ref(entry.object_id);
            }
            Err(e)
        }
    }
}

/// RAII rollback guard ensuring newly allocated physical frames are freed if user copy or
/// CSpace insertion fails.
struct ContigFrameGuard {
    pa: u64,
    pages: usize,
    tag: PageTag,
}

impl ContigFrameGuard {
    fn defuse(mut self) -> u64 {
        let pa = self.pa;
        self.pa = 0;
        pa
    }
}

impl Drop for ContigFrameGuard {
    fn drop(&mut self) {
        if self.pa != 0 {
            phys::free_contiguous_tagged(self.pa, self.pages, self.tag);
        }
    }
}

fn sys_frame_alloc(aspace_id: u64, pages: usize, is_dma: bool, out_phys_va: u64) -> Result<u64, SysError> {
    if pages == 0 || pages > 8192 {
        return Err(SysError::InvalidArg);
    }
    let tag = if is_dma {
        PageTag::DmaCap
    } else {
        PageTag::FrameCap
    };
    let frame_guard = ContigFrameGuard {
        pa: phys::alloc_contiguous_zeroed_tagged(pages, tag).ok_or(SysError::OutOfMemory)?,
        pages,
        tag,
    };
    if out_phys_va != 0 {
        // Clients address ordinary shared memory through capabilities.
        let pa = if !is_dma && sched::current_syscall_role() == SyscallRole::Client {
            0
        } else {
            frame_guard.pa
        };
        copy_struct_to_user(aspace_id, out_phys_va, &pa)?;
    }
    let entry = CapEntry {
        kind: if is_dma {
            CapKind::DmaFrame
        } else {
            CapKind::Frame
        },
        rights: CapRights::READ
            | CapRights::WRITE
            | CapRights::EXEC
            | CapRights::MAP
            | CapRights::GRANT
            | CapRights::DERIVE
            | CapRights::REVOKE,
        object_id: frame_guard.pa,
        badge: 0,
        extra: (pages * PAGE_SIZE) as u64,
        generation: 0,
        parent_gen: 0,
    };
    let slot = sched::with_aspace(aspace_id, |p| p.cspace.write().alloc_slot(entry))?;
    let pa = frame_guard.defuse();
    phys::register_managed_run(pa, pages, is_dma);
    Ok(slot as u64)
}

fn sys_vm_map(
    cur_aspace_id: u64,
    aspace_cap: CapId,
    frame_cap: CapId,
    va: u64,
    perms_raw: u64,
    page_count: u64,
) -> Result<u64, SysError> {
    let target_aspace = sched::get_current_cap(aspace_cap, CapKind::AddressSpace, CapRights::MAP)?;
    let mut perms = VmPerms::from_bits_truncate(perms_raw) | VmPerms::USER;
    // Demand-zero anonymous mapping (`frame_cap == CAP_NULL`): maps shared CoW zero pages
    // into `target_aspace`, reclaiming private copies on unmap or exit.
    if frame_cap == CAP_NULL {
        perms.remove(VmPerms::SHARED);
        if !perms.is_valid() || perms.contains(VmPerms::DEVICE) {
            return Err(SysError::WxViolation);
        }
        let count = page_count.max(1);
        if count > 65536 {
            return Err(SysError::InvalidArg);
        }
        let bytes = count.checked_mul(PAGE_SIZE as u64).ok_or(SysError::OutOfMemory)?;
        let jid = sched::with_aspace(target_aspace.object_id, |pa| pa.jail_id.load(Ordering::Acquire));
        if jid != 0 && !crate::jail::try_charge_mem(jid, bytes) {
            return Err(SysError::OutOfMemory);
        }
        let res = sched::with_aspace(target_aspace.object_id, |pa| {
            let r = pa.aspace.map_anon_user_range(va, count, perms);
            if r.is_ok() {
                pa.jail_charged_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            r
        });
        if res.is_err() && jid != 0 {
            crate::jail::release_mem(jid, bytes);
        }
        res?;
        return Ok(0);
    }
    let frame = sched::with_aspace(cur_aspace_id, |pa| pa.cspace.read().get_any(frame_cap))?;
    if !frame.rights.contains(CapRights::MAP) {
        return Err(SysError::AccessDenied);
    }
    match frame.kind {
        CapKind::Frame => {}
        CapKind::DmaFrame => {
            // x86-64 PCIe/NVMe/xHCI/NIC DMA is hardware cache-coherent via CPU snooping, so
            // mapping DMA buffers Write-Back (WB) matches Linux `dma_alloc_coherent` and avoids
            // uncacheable memcpy bottlenecks on physical Intel/AMD silicon. Keep Normal
            // Non-Cacheable on ARMv8.4-A for peripherals without hardware I/O coherency.
            #[cfg(not(target_arch = "x86_64"))]
            {
                perms |= VmPerms::UNCACHED;
            }
        }
        CapKind::MmioRegion => {
            perms |= VmPerms::DEVICE;
            perms.remove(VmPerms::EXEC);
        }
        _ => return Err(SysError::InvalidCap),
    }
    if !perms.is_valid() {
        return Err(SysError::WxViolation);
    }
    if perms.contains(VmPerms::WRITE) && !frame.rights.contains(CapRights::WRITE) {
        return Err(SysError::AccessDenied);
    }
    if perms.contains(VmPerms::EXEC) && !frame.rights.contains(CapRights::EXEC) {
        return Err(SysError::AccessDenied);
    }
    let max_pages = frame.extra / PAGE_SIZE as u64;
    let count = if page_count == 0 { max_pages } else { page_count };
    if count == 0 || count > max_pages {
        return Err(SysError::InvalidArg);
    }
    let bytes = count.checked_mul(PAGE_SIZE as u64).ok_or(SysError::OutOfMemory)?;
    let is_refcounted_frame = matches!(frame.kind, CapKind::Frame | CapKind::DmaFrame);
    let jid = if is_refcounted_frame {
        sched::with_aspace(target_aspace.object_id, |pa| pa.jail_id.load(Ordering::Acquire))
    } else {
        0
    };
    if jid != 0 && !crate::jail::try_charge_mem(jid, bytes) {
        return Err(SysError::OutOfMemory);
    }
    if is_refcounted_frame {
        phys::cow_share_inc_range(frame.object_id, count as usize);
    }
    let res = sched::with_aspace(target_aspace.object_id, |pa| {
        let r = if is_refcounted_frame {
            pa.aspace
                .map_user_range_owned(va, frame.object_id, count, perms)
        } else {
            pa.aspace.map_user_range(va, frame.object_id, count, perms)
        };
        if r.is_ok() && is_refcounted_frame {
            pa.jail_charged_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        r
    });
    if res.is_err() {
        if is_refcounted_frame {
            phys::release_owned_range(frame.object_id, count as usize);
        }
        if jid != 0 {
            crate::jail::release_mem(jid, bytes);
        }
    }
    res?;
    Ok(0)
}

fn sys_jail_config(
    aspace_id: u64,
    ctrl_cap: CapId,
    jail_id: u32,
    op: u64,
    ptr_va: u64,
) -> Result<u64, SysError> {
    let _ = sched::get_current_cap(ctrl_cap, CapKind::JailControl, CapRights::CONTROL)?;
    match op {
        corgos_abi::jail::JAIL_OP_SET => {
            let cfg: corgos_abi::jail::JailKernelConfig = copy_struct_from_user(aspace_id, ptr_va)?;
            crate::jail::set_config(jail_id, cfg)?;
            Ok(0)
        }
        corgos_abi::jail::JAIL_OP_PEAK_MEM => crate::jail::peak_mem(jail_id),
        corgos_abi::jail::JAIL_OP_STAT => {
            let usage = crate::jail::get_usage(jail_id)?;
            copy_struct_to_user(aspace_id, ptr_va, &usage)?;
            Ok(0)
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn sys_aspace_set_jail(
    target_aspace_cap: CapId,
    ctrl_cap: CapId,
    jail_id: u32,
) -> Result<u64, SysError> {
    let _ = sched::get_current_cap(ctrl_cap, CapKind::JailControl, CapRights::CONTROL)?;
    let target = sched::get_current_cap(target_aspace_cap, CapKind::AddressSpace, CapRights::CONTROL)?;
    sched::set_aspace_jail(target.object_id, jail_id)?;
    Ok(0)
}

fn sys_boot_info_map(
    aspace_cap: CapId,
    ctrl_cap: CapId,
    phys_addr: u64,
    va: u64,
    size: u64,
) -> Result<u64, SysError> {
    let _ = sched::get_current_cap(ctrl_cap, CapKind::CpuControl, CapRights::CONTROL)?;
    let target = sched::get_current_cap(aspace_cap, CapKind::AddressSpace, CapRights::MAP)?;
    let base_pa = align_down(phys_addr, PAGE_SIZE as u64);
    let clamped_size = size.max(PAGE_SIZE as u64);
    let aligned_size = checked_align_up(clamped_size, PAGE_SIZE as u64).ok_or(SysError::InvalidArg)?;
    let pages = aligned_size / PAGE_SIZE as u64;
    sched::with_aspace(target.object_id, |pa| {
        pa.aspace
            .map_user_range(va, base_pa, pages, VmPerms::READ | VmPerms::USER)
    })?;
    pages.checked_mul(PAGE_SIZE as u64).ok_or(SysError::InvalidArg)
}

fn sys_clock_realtime(aspace_id: u64, out_snap_va: u64) -> Result<u64, SysError> {
    let snap = crate::time::snapshot();
    let rt_ns = (snap.unix_sec.max(0) as u64)
        .saturating_mul(corgos_abi::time::NS_PER_SEC)
        .saturating_add(snap.unix_nsec as u64);
    if out_snap_va != 0 {
        copy_struct_to_user(aspace_id, out_snap_va, &snap).map(|()| rt_ns)
    } else {
        Ok(rt_ns)
    }
}

fn sys_clock_set(cap: CapId, mode: u64, a2: u64, a3: u64, a4: u64) -> Result<u64, SysError> {
    let _ = sched::get_current_cap(cap, CapKind::ClockControl, CapRights::CONTROL)?;
    match mode {
        corgos_abi::time::CLOCK_OP_STEP => {
            let unix_secs = a2;
            let unix_nsec = (a3 & 0xFFFF_FFFF) as u32;
            let src = corgos_abi::time::ClockSource::from_u32(((a3 >> 32) & 0xFF) as u32);
            let stratum = ((a3 >> 40) & 0xFF) as u32;
            crate::time::step(unix_secs, unix_nsec, src, stratum, a4);
            Ok(0)
        }
        corgos_abi::time::CLOCK_OP_ADJ_OFFSET => {
            let offset_ns = a2 as i64;
            let src = corgos_abi::time::ClockSource::from_u32((a3 & 0xFF) as u32);
            let stratum = ((a3 >> 8) & 0xFF) as u32;
            crate::time::adjust_offset(offset_ns, src, stratum, a4);
            Ok(0)
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn sys_perf_profile(
    aspace_id: u64,
    op: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, SysError> {
    match op {
        PERF_PROF_START => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)
                .or_else(|_| {
                    sched::get_current_cap(a1 as CapId, CapKind::CpuControl, CapRights::CONTROL)
                })?;
            perf::profile_start(a2 as u32);
            Ok(0)
        }
        PERF_PROF_STOP => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)
                .or_else(|_| {
                    sched::get_current_cap(a1 as CapId, CapKind::CpuControl, CapRights::CONTROL)
                })?;
            perf::profile_stop();
            Ok(0)
        }
        PERF_PROF_RESET => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)
                .or_else(|_| {
                    sched::get_current_cap(a1 as CapId, CapKind::CpuControl, CapRights::CONTROL)
                })?;
            perf::profile_reset();
            Ok(0)
        }
        corgos_abi::perf::PERF_PROF_KERNEL_ID => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)?;
            copy_struct_to_user(aspace_id, a2, &perf::kernel_id())?;
            Ok(0)
        }
        PERF_PROF_STATUS => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)?;
            let hdr: PerfProfileHeader = perf::profile_status();
            copy_struct_to_user(aspace_id, a2, &hdr)?;
            Ok(0)
        }
        PERF_PROF_READ | PERF_PROF_READ_RVA => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)?;
            let cpu_id = (a2 & 0xFFFF_FFFF) as u32;
            let max_cnt = ((a2 >> 32) as usize).clamp(1, PERF_RING_CAP);
            let min_seq = a3;
            let out_buf_va = a4;
            let out_meta_va = a5;
            let mut tmp = alloc::vec![PerfStackSample::default(); max_cnt];
            let (count, next_seq, dropped) =
                perf::profile_read_cpu(cpu_id, min_seq, &mut tmp, op == PERF_PROF_READ_RVA)
                    .ok_or(SysError::InvalidArg)?;
            if count > 0 {
                let sample_sz = core::mem::size_of::<PerfStackSample>();
                let byte_len = count * sample_sz;
                // SAFETY: `PerfStackSample` is `#[repr(C)]` POD with no uninitialized padding.
                let bytes = unsafe {
                    core::slice::from_raw_parts(tmp.as_ptr() as *const u8, byte_len)
                };
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, out_buf_va, bytes))?;
            }
            if out_meta_va != 0 {
                let meta: [u64; 2] = [next_seq, dropped];
                copy_struct_to_user(aspace_id, out_meta_va, &meta)?;
            }
            Ok(count as u64)
        }
        PERF_PROF_SNAPSHOT => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)?;
            perf::request_snapshot().ok_or(SysError::WouldBlock)
        }
        PERF_PROF_SNAPSHOT_READ | PERF_PROF_SNAPSHOT_READ_WITH_IMAGES => {
            let _ = sched::get_current_cap(a1 as CapId, CapKind::PerfReader, CapRights::CONTROL)?;
            if a2 >= u64::from(crate::percpu::total_cpus()) || a3 == 0 {
                return Err(SysError::InvalidArg);
            }
            let snapshot = perf::read_snapshot(a2 as u32, a3).ok_or(SysError::WouldBlock)?;
            if op == PERF_PROF_SNAPSHOT_READ {
                copy_struct_to_user(aspace_id, a4, &snapshot.sample)?;
            } else {
                copy_struct_to_user(aspace_id, a4, &snapshot)?;
            }
            Ok(0)
        }
        PERF_PROF_SET_LAYOUT => {
            let target =
                sched::get_current_cap(a1 as CapId, CapKind::AddressSpace, CapRights::CONTROL)?;
            let images: PerfImages = copy_struct_from_user(aspace_id, a2)?;
            if !images.valid() {
                return Err(SysError::InvalidArg);
            }
            perf::set_images(target.object_id, images);
            Ok(0)
        }
        PERF_PROF_SET_NAME => {
            let target =
                sched::get_current_cap(a1 as CapId, CapKind::AddressSpace, CapRights::CONTROL)?;
            sched::set_aspace_name(target.object_id, a2, a3);
            Ok(0)
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn sys_console_log(
    aspace_id: u64,
    auth_cap: CapId,
    op: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> Result<u64, SysError> {
    let required_rights = match op {
        7 => CapRights::WRITE | CapRights::CONTROL,
        _ => CapRights::CONTROL,
    };
    let authorized = sched::get_current_cap(auth_cap, CapKind::PerfReader, required_rights)
        .or_else(|_| sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL));
    authorized?;
    match op {
        0 => {
            // Read unread bytes from kernel console ring: `a2` = `&mut cursor`, `a3` = `dst_va`, `a4` = `dst_len`.
            let cursor: u64 = copy_struct_from_user(aspace_id, a2)?;
            let want = (a4 as usize).min(4096);
            let mut tmp = [0u8; 4096];
            let (got, next_cursor) = console::read_log(cursor, &mut tmp[..want]);
            if got > 0 {
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, a3, &tmp[..got]))?;
            }
            copy_struct_to_user(aspace_id, a2, &next_cursor)?;
            Ok(got as u64)
        }
        1 => {
            // Bind a Notification cap (`a2`, or `CAP_NULL` to unbind) for console log wakeups.
            if a2 == 0 {
                console::bind_log_notif(0);
                Ok(0)
            } else {
                let notif =
                    sched::get_current_cap(a2 as CapId, CapKind::Notification, CapRights::SIGNAL)?;
                console::bind_log_notif(notif.object_id);
                Ok(0)
            }
        }
        2 => {
            // Clear visible kernel log ring for subsequent `dmesg` reads.
            console::clear_log();
            Ok(0)
        }
        3 => {
            // Interactive GOP framebuffer TTY output (`a2` = `src_va`, `a3` = `src_len`, `a4` = `vt`).
            let len = (a3 as usize).min(4096);
            let vt = a4 as usize;
            let mut tmp = [0u8; 4096];
            if len > 0 {
                sched::with_aspace(aspace_id, |pa| copy_from_user(&pa.aspace, a2, &mut tmp[..len]))?;
                console::write_tty_fb(vt, &tmp[..len]);
            }
            Ok(len as u64)
        }
        4 => {
            // Switch active UEFI GOP framebuffer virtual console (`a2` = `vt`, `0..9`).
            console::switch_tty_fb(a2 as usize);
            Ok(0)
        }
        5 => {
            // Query UEFI GOP framebuffer text geometry: `(cols << 16) | rows`, or `0` if absent.
            let packed = console::fb_tty_size()
                .map_or(0u64, |(c, r)| ((c as u64) << 16) | ((r as u64) & 0xFFFF));
            Ok(packed)
        }
        6 => {
            // Suspend (`a2 != 0`) or resume (`a2 == 0`) kernel GOP framebuffer console painting
            // when userspace `gfxd` claims or releases the display scanout.
            console::set_fb_tty_suspended(a2 != 0);
            Ok(0)
        }
        7 => {
            // Retarget kernel framebuffer console to a new linear framebuffer (`a2` = phys,
            // `a3` = `phys_w | (phys_h << 32)`, `a4` = `stride | (rotation << 32)`).
            let phys_w = (a3 & 0xFFFF_FFFF) as u32;
            let phys_h = (a3 >> 32) as u32;
            let stride = (a4 & 0xFFFF_FFFF) as u32;
            let rot = (a4 >> 32) as u32;
            if a2 == 0
                || !a2.is_multiple_of(PAGE_SIZE as u64)
                || phys_w == 0
                || phys_h == 0
                || phys_w > 7680
                || phys_h > 4320
                || stride < phys_w
                || stride > 8192
            {
                return Err(SysError::InvalidArg);
            }
            if console::reconfigure_tty_fb(a2, phys_w, phys_h, stride, rot) {
                Ok(0)
            } else {
                Err(SysError::InvalidArg)
            }
        }
        8 => {
            // Adjust kernel framebuffer console scale (`a2`: `0`=auto, `1..=4`=1x..4x, `10`=+1, `11`=-1).
            console::adjust_tty_fb_scale(a2)
                .map(|s| s as u64)
                .ok_or(SysError::InvalidArg)
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn sys_aspace_watch(
    target_aspace_cap: CapId,
    notif_cap: CapId,
    badge: u64,
) -> Result<u64, SysError> {
    let target =
        sched::get_current_cap(target_aspace_cap, CapKind::AddressSpace, CapRights::CONTROL)?;
    if notif_cap == CAP_NULL {
        let (exited, code) = sched::get_aspace_exit_status(target.object_id)?;
        return Ok(((exited as u64) << 32) | (code as u32 as u64));
    }
    let notif = sched::get_current_cap(notif_cap, CapKind::Notification, CapRights::SIGNAL)?;
    sched::set_aspace_watch(target.object_id, notif.object_id, badge)?;
    Ok(0)
}

fn sys_crash_log(
    aspace_id: u64,
    auth_cap: CapId,
    op: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, SysError> {
    match op {
        CRASH_OP_READ_PREV => {
            let _ = sched::get_current_cap(auth_cap, CapKind::PerfReader, CapRights::CONTROL)
                .or_else(|_| {
                    sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL)
                })?;
            let max_len = (a3 as usize).min(corgos_abi::crash::CRASH_STORE_BYTES);
            if max_len == 0 {
                return Ok(0);
            }
            let mut buf = alloc::vec![0u8; max_len];
            let n = crate::crash::read_prev_report(&mut buf);
            if n > 0 {
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, a2, &buf[..n]))?;
            }
            Ok(n as u64)
        }
        CRASH_OP_RECORD | CRASH_OP_PANIC_REBOOT => {
            let _ = sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL)?;
            let kind = corgos_abi::crash::CrashKind::from_u32((a2 & 0xFFFF_FFFF) as u32);
            let exit_code = ((a2 >> 32) as u32) as i32;
            let name_len = ((a4 & 0xFFFF_FFFF) as usize).min(corgos_abi::crash::CRASH_DAEMON_NAME_CAP - 1);
            let msg_len = (((a4 >> 32) & 0xFFFF_FFFF) as usize).min(corgos_abi::crash::CRASH_MSG_CAP);
            let mut name_buf = [0u8; corgos_abi::crash::CRASH_DAEMON_NAME_CAP];
            let mut msg_buf = [0u8; corgos_abi::crash::CRASH_MSG_CAP];
            if name_len > 0 && a3 != 0 {
                sched::with_aspace(aspace_id, |pa| {
                    copy_from_user(&pa.aspace, a3, &mut name_buf[..name_len])
                })?;
            }
            if msg_len > 0 && a5 != 0 {
                sched::with_aspace(aspace_id, |pa| {
                    copy_from_user(&pa.aspace, a5, &mut msg_buf[..msg_len])
                })?;
            }
            if op == CRASH_OP_RECORD {
                crate::crash::record_user_event(
                    kind,
                    &name_buf[..name_len],
                    exit_code,
                    &msg_buf[..msg_len],
                );
                Ok(0)
            } else {
                crate::crash::record_crash(
                    kind,
                    &name_buf[..name_len],
                    exit_code,
                    0,
                    &msg_buf[..msg_len],
                );
                let name_s = core::str::from_utf8(&name_buf[..name_len]).unwrap_or("daemon");
                let msg_s = core::str::from_utf8(&msg_buf[..msg_len]).unwrap_or("fatal exit");
                panic!(
                    "supervisor panic_reboot ({}) daemon={name_s} exit={exit_code}: {msg_s}",
                    kind.as_str()
                );
            }
        }
        CRASH_OP_CONSUME_PREV => {
            let _ = sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL)?;
            crate::crash::consume_prev();
            Ok(0)
        }
        CRASH_OP_TEST_PANIC => {
            let _ = sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL)?;
            panic!("deliberate resilience verification kernel panic");
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn sys_sysinfo(aspace_id: u64, out_va: u64, root_guid_va: u64, cpu_ids_va: u64) -> Result<u64, SysError> {
    let bi = crate::boot_info_snapshot();
    // Keep the original SysInfo layout for existing userspace binaries.
    if cpu_ids_va != 0 {
        sched::get_current_cap(CAP_ROOT_CPU_CONTROL, CapKind::CpuControl, CapRights::CONTROL)?;
        let mut ids: CpuHardwareIds = [CPU_OFFLINE; corgos_abi::acpi::MAX_ACPI_CPUS];
        for (index, id) in ids.iter_mut().enumerate().take(total_cpus() as usize) {
            let cpu = crate::percpu::cpu_by_id(index as u32);
            if cpu.online.load(Ordering::Acquire) {
                *id = cpu.hw_id.load(Ordering::Acquire);
            }
        }
        copy_struct_to_user(aspace_id, cpu_ids_va, &ids)?;
    }
    if root_guid_va != 0 {
        copy_struct_to_user(aspace_id, root_guid_va, &bi.root_part_guid)?;
    }
    let mut info = SysInfo {
        arch: bi.arch,
        cpu_count: total_cpus(),
        online_cpus: online_cpus(),
        current_cpu: current_cpu_id(),
        total_ram_bytes: phys::usable_ram_bytes(),
        free_ram_bytes: phys::free_bytes_exact(),
        uptime_ns: crate::arch::monotonic_ns(),
        rsdp_phys: bi.rsdp_phys,
        initrd_phys: bi.initrd_phys,
        initrd_size: bi.initrd_size,
        serial_kind: console::active_kind(),
        serial_irq: bi.serial_irq,
        serial_base: console::active_base(),
        cpu_features_lo: bi.cpu_features_lo,
        cpu_features_hi: bi.cpu_features_hi,
        netconsole_ip: bi.netconsole_ip,
        netconsole_port: bi.netconsole_port,
        boot_generation: bi.boot_generation,
        boot_flags: bi.boot_flags,
        fb_rotation: bi.fb_rotation,
        fb_phys: bi.fb_phys,
        fb_width: bi.fb_width,
        fb_height: bi.fb_height,
        fb_stride: bi.fb_stride,
        fb_pixel_format: bi.fb_pixel_format,
    };
    if sched::get_current_cap(CAP_PERF_READER, CapKind::PerfReader, CapRights::CONTROL).is_err()
        && sched::get_current_cap(CAP_ROOT_CPU_CONTROL, CapKind::CpuControl, CapRights::CONTROL).is_err()
    {
        info.rsdp_phys = 0;
        info.initrd_phys = 0;
        info.fb_phys = 0;
        info.serial_base = 0;
        info.netconsole_ip = 0;
        info.netconsole_port = 0;
    }
    copy_struct_to_user(aspace_id, out_va, &info).map(|()| 0)
}

fn sys_cap_copy(aspace_id: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> Result<u64, SysError> {
    let dst_as = sched::get_current_cap(a1 as CapId, CapKind::AddressSpace, CapRights::WRITE);
    dst_as.and_then(|dst| {
        let mut src = sched::with_aspace(aspace_id, |pa| {
            let e = pa.cspace.read().get_any(a0 as CapId)?;
            if !e.rights.contains(CapRights::GRANT) {
                return Err(SysError::AccessDenied);
            }
            Ok(e)
        })?;
        let slot = a2 as CapId;
        if a3 == CAP_COPY_REMOVE {
            if src.kind != CapKind::PerfReader || !src.rights.contains(CapRights::CONTROL)
                || !matches!(slot, CAP_PERF_READER | corgos_abi::cap::CAP_GFX_ENDPOINT
                    | corgos_abi::cap::CAP_AUDIO_ENDPOINT)
            {
                return Err(SysError::AccessDenied);
            }
            // Revocation cannot require a spare slot in either CSpace.
            let old = sched::with_aspace(dst.object_id, |pa| {
                let mut cs = pa.cspace.write();
                Ok(cs.delete(slot).ok())
            })?;
            if let Some(old) = old {
                sched::on_cap_removed(dst.object_id, &old);
            }
            return Ok(slot as u64);
        }
        if a3 == CAP_COPY_CLIENT {
            src.rights &= CapRights::CONTROL | CapRights::READ | CapRights::SEND;
        }
        let (out_slot, replaced) = sched::with_aspace(dst.object_id, |pa| {
            let mut cs = pa.cspace.write();
            if slot == CAP_NULL {
                cs.alloc_slot(src).map(|c| (c as u64, None))
            } else {
                cs.insert_at(slot, src).map(|prev| (slot as u64, prev))
            }
        })?;
        if let Some(old) = replaced {
            sched::on_cap_removed(dst.object_id, &old);
        }
        sched::on_cap_inserted(dst.object_id, &src);
        Ok(out_slot)
    })
}

fn sys_mem_stats(aspace_id: u64, out_va: u64) -> Result<u64, SysError> {
    let bi = crate::boot_info_snapshot();
    let (active_aspaces, active_threads) = sched::live_object_counts();
    let stats = phys::mem_stats(bi.initrd_size, active_aspaces, active_threads);
    copy_struct_to_user(aspace_id, out_va, &stats).map(|()| 0)
}

fn require_firmware_read_cap(auth_cap: CapId) -> Result<(), SysError> {
    sched::get_current_cap(auth_cap, CapKind::PerfReader, CapRights::CONTROL)
        .or_else(|_| sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL))
        .map(|_| ())
}

fn require_firmware_ctrl_cap(auth_cap: CapId) -> Result<(), SysError> {
    sched::get_current_cap(auth_cap, CapKind::PerfReader, CapRights::CONTROL)
        .or_else(|_| sched::get_current_cap(auth_cap, CapKind::CpuControl, CapRights::CONTROL))
        .map(|_| ())
}

fn sys_acpi_table(
    aspace_id: u64,
    auth_cap: CapId,
    op: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> Result<u64, SysError> {
    require_firmware_read_cap(auth_cap)?;
    let rsdp = crate::boot_info_snapshot().rsdp_phys;
    if rsdp == 0 {
        return Err(SysError::NotFound);
    }
    let mut entries =
        alloc::vec![corgos_abi::acpi::AcpiTableSummary::default(); corgos_abi::acpi::MAX_ACPI_TABLES];
    // SAFETY: `rsdp` was validated by `boot_loader` and all ACPI physical tables lie within HHDM.
    let count = unsafe {
        corgos_abi::acpi::enumerate_tables(
            rsdp,
            |p| crate::layout::phys_to_hhdm(p) as *const u8,
            &mut entries,
        )
    };
    match op {
        corgos_abi::acpi::ACPI_OP_LIST => {
            let out_va = a1;
            let max_items = (a2 as usize).min(count);
            if out_va != 0 && max_items > 0 {
                let byte_len =
                    max_items * core::mem::size_of::<corgos_abi::acpi::AcpiTableSummary>();
                // SAFETY: `AcpiTableSummary` is `#[repr(C)]` POD with no uninitialized padding.
                let bytes = unsafe {
                    core::slice::from_raw_parts(entries.as_ptr() as *const u8, byte_len)
                };
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, out_va, bytes))?;
            }
            Ok(count as u64)
        }
        corgos_abi::acpi::ACPI_OP_READ => {
            let idx = a1 as usize;
            let offset = a2 as usize;
            let out_va = a3;
            let req_len = (a4 as usize).min(65536);
            if idx >= count {
                return Err(SysError::NotFound);
            }
            let entry = entries[idx];
            let tbl_len = entry.length as usize;
            if offset >= tbl_len || req_len == 0 {
                return Ok(0);
            }
            let take = (tbl_len - offset).min(req_len);
            if entry.phys_addr.saturating_add(tbl_len as u64) > corgos_abi::vm::MAX_PHYS_MEMORY {
                return Err(SysError::Fault);
            }
            // SAFETY: `entry.phys_addr..entry.phys_addr + tbl_len` is a validated ACPI table mapped in HHDM.
            let src = unsafe {
                core::slice::from_raw_parts(
                    (crate::layout::phys_to_hhdm(entry.phys_addr) as *const u8).add(offset),
                    take,
                )
            };
            sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, out_va, src))?;
            Ok(take as u64)
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn sys_efi_var(aspace_id: u64, auth_cap: CapId, op: u64, req_va: u64) -> Result<u64, SysError> {
    use corgos_abi::efi::*;
    match op {
        EFI_VAR_OP_GET => {
            require_firmware_read_cap(auth_cap)?;
            let mut req: EfiVarReq = copy_struct_from_user(aspace_id, req_va)?;
            let nlen = req.name_len as usize;
            if nlen == 0 || nlen > EFI_VAR_MAX_NAME_BYTES || req.name_va == 0 {
                return Err(SysError::InvalidArg);
            }
            let mut name_buf = alloc::vec![0u8; nlen];
            sched::with_aspace(aspace_id, |pa| {
                copy_from_user(&pa.aspace, req.name_va, &mut name_buf)
            })?;
            let max_out = (req.data_cap as usize).min(EFI_VAR_MAX_DATA_BYTES);
            let (status, attrs, reported_len, data) =
                crate::efi_rt::get_variable(&name_buf, &req.guid, max_out);
            req.efi_status = status;
            req.attributes = attrs;
            req.data_len = reported_len as u32;
            if status == EFI_SUCCESS && !data.is_empty() && req.data_va != 0 {
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, req.data_va, &data))?;
            }
            copy_struct_to_user(aspace_id, req_va, &req)?;
            Ok(0)
        }
        EFI_VAR_OP_NEXT => {
            require_firmware_read_cap(auth_cap)?;
            let mut req: EfiVarReq = copy_struct_from_user(aspace_id, req_va)?;
            let nlen = req.name_len as usize;
            if nlen > EFI_VAR_MAX_NAME_BYTES || req.name_va == 0 || req.name_cap == 0 {
                return Err(SysError::InvalidArg);
            }
            let mut cur_name = alloc::vec![0u8; nlen];
            if nlen > 0 {
                sched::with_aspace(aspace_id, |pa| {
                    copy_from_user(&pa.aspace, req.name_va, &mut cur_name)
                })?;
            }
            let (status, next_name, next_guid) =
                crate::efi_rt::get_next_variable_name(&cur_name, &req.guid);
            req.efi_status = status;
            if status == EFI_SUCCESS {
                req.guid = next_guid;
                req.name_len = next_name.len() as u32;
                if next_name.len() > req.name_cap as usize {
                    req.efi_status = EFI_BUFFER_TOO_SMALL;
                } else if !next_name.is_empty() {
                    sched::with_aspace(aspace_id, |pa| {
                        copy_to_user(&pa.aspace, req.name_va, &next_name)
                    })?;
                }
            }
            copy_struct_to_user(aspace_id, req_va, &req)?;
            Ok(0)
        }
        EFI_VAR_OP_SET => {
            require_firmware_ctrl_cap(auth_cap)?;
            let mut req: EfiVarReq = copy_struct_from_user(aspace_id, req_va)?;
            let nlen = req.name_len as usize;
            let dlen = req.data_len as usize;
            if nlen == 0
                || nlen > EFI_VAR_MAX_NAME_BYTES
                || req.name_va == 0
                || dlen > EFI_VAR_MAX_DATA_BYTES
                || (dlen > 0 && req.data_va == 0)
            {
                return Err(SysError::InvalidArg);
            }
            let mut name_buf = alloc::vec![0u8; nlen];
            sched::with_aspace(aspace_id, |pa| {
                copy_from_user(&pa.aspace, req.name_va, &mut name_buf)
            })?;
            let mut data_buf = alloc::vec![0u8; dlen];
            if dlen > 0 {
                sched::with_aspace(aspace_id, |pa| {
                    copy_from_user(&pa.aspace, req.data_va, &mut data_buf)
                })?;
            }
            req.efi_status =
                crate::efi_rt::set_variable(&name_buf, &req.guid, req.attributes, &data_buf);
            copy_struct_to_user(aspace_id, req_va, &req)?;
            Ok(0)
        }
        EFI_VAR_OP_QUERY_INFO => {
            require_firmware_read_cap(auth_cap)?;
            let req: EfiVarStorageInfo = copy_struct_from_user(aspace_id, req_va)?;
            let attrs = if req.attributes == 0 {
                EFI_VARIABLE_DEFAULT_NV_BS_RT
            } else {
                req.attributes
            };
            let info = crate::efi_rt::query_variable_info(attrs);
            copy_struct_to_user(aspace_id, req_va, &info)?;
            Ok(0)
        }
        _ => Err(SysError::InvalidArg),
    }
}

/// Atomically clone the calling AddressSpace and CSpace at the current syscall TrapFrame,
/// optionally replace `replace_slot` with `replace_cap` in the child CSpace, optionally
/// return a parent-side child `AddressSpace` capability at `out_aspace_va`, and spawn the child.
fn sys_thread_fork(
    aspace_id: u64,
    replace_cap: CapId,
    replace_slot: CapId,
    target_cpu: u32,
    out_aspace_va: u64,
) -> Result<u64, SysError> {
    let replacement = if replace_cap != CAP_NULL && replace_slot != CAP_NULL {
        let e = sched::with_aspace(aspace_id, |pa| {
            let e = pa.cspace.read().get_any(replace_cap)?;
            if !e.rights.contains(CapRights::GRANT) {
                return Err(SysError::AccessDenied);
            }
            Ok(e)
        })?;
        Some(e)
    } else {
        None
    };
    sched::clone_aspace_for_fork(aspace_id, 1).and_then(|new_aspace_id| {
        if let Some(entry) = replacement {
            let (replaced, deleted) = sched::with_aspace(new_aspace_id, |pa| {
                let mut cs = pa.cspace.write();
                let rep = cs.insert_at(replace_slot, entry).ok().flatten();
                let del = if replace_cap != replace_slot {
                    cs.delete(replace_cap).ok()
                } else {
                    None
                };
                (rep, del)
            });
            sched::on_cap_inserted(new_aspace_id, &entry);
            if let Some(old) = replaced {
                sched::on_cap_removed(new_aspace_id, &old);
            }
            if let Some(old) = deleted {
                sched::on_cap_removed(new_aspace_id, &old);
            }
            // Inherit the parent's fault endpoint atomically with the child's PID badge
            // before the forked child thread is enqueued, eliminating any fork-vs-fault race.
            let parent_fault_ep =
                sched::with_aspace(aspace_id, |pa| pa.fault_ep.load(Ordering::Acquire));
            if parent_fault_ep != 0 && entry.badge != 0 {
                sched::with_aspace(new_aspace_id, |pa| {
                    pa.fault_ep.store(parent_fault_ep, Ordering::Release);
                    pa.fault_badge.store(entry.badge, Ordering::Release);
                });
            }
        }
        let parent_as_slot = if out_aspace_va != 0 {
            let as_entry = CapEntry {
                kind: CapKind::AddressSpace,
                rights: CapRights::all(),
                object_id: new_aspace_id,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            };
            let slot = match sched::with_aspace(aspace_id, |pa| pa.cspace.write().alloc_slot(as_entry)) {
                Ok(s) => s,
                Err(e) => {
                    sched::dec_aspace_external_ref(new_aspace_id);
                    return Err(e);
                }
            };
            if let Err(e) = copy_struct_to_user(aspace_id, out_aspace_va, &slot) {
                let _ = sched::with_aspace(aspace_id, |pa| pa.cspace.write().delete(slot));
                sched::dec_aspace_external_ref(new_aspace_id);
                return Err(e);
            }
            Some(slot)
        } else {
            None
        };
        let tf = sched::current_trap_frame();
        let res = sched::spawn_forked_thread(new_aspace_id, &tf, target_cpu);
        match res {
            Ok(tid) => {
                if parent_as_slot.is_none() {
                    sched::dec_aspace_external_ref(new_aspace_id);
                }
                Ok(tid as u64)
            }
            Err(e) => {
                if let Some(slot) = parent_as_slot {
                    let _ = sched::with_aspace(aspace_id, |pa| pa.cspace.write().delete(slot));
                }
                sched::dec_aspace_external_ref(new_aspace_id);
                Err(e)
            }
        }
    })
}

/// Primary syscall entry point invoked from `SYSCALL` (x86_64) or `SVC #0` (aarch64).
fn sys_aspace_inspect(aspace_id: u64, cap: CapId, op: u64, out_va: u64, max_items: u64) -> Result<u64, SysError> {
    sched::get_current_cap(CAP_PERF_READER, CapKind::PerfReader, CapRights::CONTROL)?;
    let target = sched::get_current_cap(cap, CapKind::AddressSpace, CapRights::READ)?;
    match op {
        INSPECT_OP_JAIL_CPU_NS => sched::aspace_jail_cpu_ns(target.object_id),
        INSPECT_OP_FAULT_REGS => {
            let snap = sched::inspect_aspace_regs(target.object_id)?;
            copy_struct_to_user(aspace_id, out_va, &snap)?;
            Ok(0)
        }
        INSPECT_OP_VM_REGIONS => {
            let max_cnt = (max_items as usize).clamp(1, 256);
            let regions = sched::with_aspace(target.object_id, |pa| {
                pa.aspace.collect_user_regions(max_cnt)
            });
            if !regions.is_empty() {
                let byte_len =
                    regions.len() * core::mem::size_of::<corgos_abi::crash::VmMapRegion>();
                // SAFETY: `VmMapRegion` is `#[repr(C)]` POD (3x `u64`, zero padding).
                let bytes = unsafe {
                    core::slice::from_raw_parts(regions.as_ptr() as *const u8, byte_len)
                };
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, out_va, bytes))?;
            }
            Ok(regions.len() as u64)
        }
        _ => Err(SysError::InvalidArg),
    }
}

fn forbidden_syscall(role: SyscallRole, num: u64) -> ! {
    // Both ABIs save the next instruction. Preserve the original number
    // and arguments and point the ELF core at the offending instruction.
    let mut tf = sched::current_trap_frame();
    #[cfg(target_arch = "x86_64")]
    let pc = {
        tf.rip = tf.rip.saturating_sub(2); // syscall
        tf.rip
    };
    #[cfg(target_arch = "aarch64")]
    let pc = {
        tf.elr_el1 = tf.elr_el1.saturating_sub(4); // svc
        tf.elr_el1
    };
    if role != SyscallRole::Client {
        // Supervised services report exit status to init outside the POSIX core path.
        crate::kprintln!("[kernel] SIGSYS role={role:?} syscall={num}");
    }
    sched::exit_faulted_user_thread(&tf, corgos_abi::posix::SIGSYS, pc, false)
}

fn sys_shutdown_op(mode: u64) -> Result<u64, SysError> {
    let can_shutdown =
        sched::get_current_cap(CAP_PERF_READER, CapKind::PerfReader, CapRights::CONTROL)
            .or_else(|_| {
                sched::get_current_cap(
                    CAP_ROOT_CPU_CONTROL,
                    CapKind::CpuControl,
                    CapRights::CONTROL,
                )
            })
            .is_ok();
    if !can_shutdown {
        return Err(SysError::AccessDenied);
    }
    if mode == SHUTDOWN_SYNC_FAILED {
        crate::crash::record_boot_log(b"shutdown_sync_failed");
        crate::wdat::hardware_reset();
    }
    if mode == 3 {
        crate::crash::record_boot_log(b"userspace reboot --save-log");
        crate::wdat::hardware_reset();
    }
    crate::crash::mark_clean_shutdown();
    if mode == 2 {
        crate::wdat::hardware_reset();
    }
    let smh = semihosting::Semihosting;
    if mode == 0 {
        smh.exit_host_success();
    } else {
        smh.exit_host_failure();
    }
    // On bare metal where QEMU semihosting / isa-debug-exit is absent, trigger hardware reset.
    crate::wdat::hardware_reset();
}

pub fn dispatch(num: u64, args: [u64; 6], user_flags: &mut u64, second_result: &mut u64) -> u64 {
    let [a0, a1, a2, a3, a4, a5] = args;
    current_cpu().perf.syscalls.fetch_add(1, Ordering::Relaxed);
    if sched::is_current_killed() {
        sched::exit_current_thread();
    }
    let aspace_id = sched::current_aspace_id();

    // Personality reflection: check cached per-CPU flag first so native CorgOS servers
    // incur zero `ASPACES` locks on syscall entry (`SYS_CLOCK_NS`, `SYS_NOTIFY_WAIT`, `SYS_IRQ_ACK`).
    let (p_ep, p_badge) = if current_cpu().current_has_personality.load(Ordering::Relaxed) {
        sched::with_aspace(aspace_id, |pa| {
            (
                pa.personality_ep.load(Ordering::Acquire),
                pa.personality_badge.load(Ordering::Acquire),
            )
        })
    } else {
        (0, 0)
    };
    if p_ep != 0 {
        let cur_tid = sched::current_tid();
        let saved_tf = sched::current_trap_frame();
        sched::save_thread_reflected_tf(cur_tid, saved_tf);
        sched::with_aspace(aspace_id, |pa| *pa.reflected_tf.lock() = saved_tf);
        let full_badge = (p_badge & 0xFFFF_FFFF) | ((cur_tid as u64) << 32);
        let req = IpcMsg {
            tag: num,
            badge: full_badge,
            words: [a0, a1, a2, a3, a4, a5],
            caps: [0; IPC_MAX_CAPS],
            cap_count: 0,
            _pad: [0; 7],
        };
        match ipc::endpoint_send_or_call(p_ep, full_badge, req, ipc::Transfer::EMPTY, true, None, 0) {
            Ok(rep) => {
                discard_delivery(aspace_id, &rep);
                if rep.msg.tag == 0xDEAD_E001 || sched::is_current_killed() {
                    sched::exit_current_thread();
                }
                sched::block_while_stopped();
                let t_tls = sched::get_thread_tls(cur_tid);
                let tls = if t_tls != 0 {
                    t_tls
                } else {
                    sched::with_aspace(aspace_id, |pa| pa.user_tls.load(Ordering::Acquire))
                };
                if tls != 0 {
                    crate::arch::set_user_tls(tls);
                }
                if p_badge & corgos_abi::jail::ERROR_CARRY != 0 {
                    // Only the carry flag belongs to the syscall return convention.
                    let bit = if cfg!(target_arch = "aarch64") { 1 << 29 } else { 1 };
                    let (value, failed) = corgos_abi::jail::carry_result(rep.msg.words[0]);
                    *user_flags = (*user_flags & !bit) | if failed { bit } else { 0 };
                    // The BSD fork and vfork libc stubs also inspect the second return register.
                    if !failed && matches!(num, 2 | 66) {
                        *second_result = 0;
                    }
                    return value;
                }
                return rep.msg.words[0];
            }
            Err(_) => sched::exit_current_thread(),
        }
    }

    // Linux numbers belong to the personality above. All native entry
    // instructions converge here, before dispatch or any user pointer access.
    let role = sched::current_syscall_role();
    if !role.permits_native(num, a0, a1)
        || (num == SYS_DMA_ALLOC && role == SyscallRole::Client
            && sched::get_current_cap(CAP_PERF_READER, CapKind::PerfReader, CapRights::CONTROL).is_err())
    {
        forbidden_syscall(role, num);
    }

    let res: Result<u64, SysError> = match num {
        SYS_IPC_CALL => sys_ipc_send_or_call(aspace_id, a0 as CapId, a1, a2, true, (a3 as CapId, a4)),
        SYS_IPC_SEND => sys_ipc_send_or_call(aspace_id, a0 as CapId, a1, 0, false, (CAP_NULL, 0)),
        SYS_IPC_RECV => sys_ipc_recv(aspace_id, a0 as CapId, a1, a2 != 0),
        SYS_IPC_REPLY => sys_ipc_reply(aspace_id, a0 as CapId, a1),
        SYS_IPC_REPLY_RECV => {
            let replied = if a0 as CapId != CAP_NULL {
                sys_ipc_reply(aspace_id, a0 as CapId, a1)
            } else {
                Ok(0)
            };
            replied.and_then(|_| sys_ipc_recv(aspace_id, a2 as CapId, a3, false))
        }
        SYS_NOTIFY_SIGNAL => {
            let entry = sched::get_current_cap(a0 as CapId, CapKind::Notification, CapRights::SIGNAL);
            match entry {
                Ok(e) => {
                    ipc::notification_signal(e.object_id, if a1 == 0 { e.badge } else { a1 });
                    Ok(0)
                }
                Err(e) => Err(e),
            }
        }
        SYS_NOTIFY_WAIT => {
            let entry = sched::get_current_cap(a0 as CapId, CapKind::Notification, CapRights::WAIT);
            entry.and_then(|e| ipc::notification_wait(e.object_id, 0))
        }
        SYS_NOTIFY_WAIT_TIMEOUT => {
            let entry = sched::get_current_cap(a0 as CapId, CapKind::Notification, CapRights::WAIT);
            entry.and_then(|e| ipc::notification_wait(e.object_id, a1))
        }
        SYS_EVENT_WAIT => sys_event_wait(aspace_id, a0, a1 as usize, a2),

        SYS_CAP_CREATE => sys_cap_create(aspace_id, a0, a1, a2, a3),
        SYS_CAP_DERIVE => {
            let mask = CapRights::from_bits_truncate(a1 as u32);
            let badge = if a2 == 0 { None } else { Some(a2) };
            let (slot, derived_entry) = match sched::with_aspace(aspace_id, |pa| {
                let mut cs = pa.cspace.write();
                let s = cs.derive(a0 as CapId, mask, badge)?;
                let e = cs.get_any(s)?;
                Ok::<_, SysError>((s, e))
            }) {
                Ok(v) => v,
                Err(e) => return e.as_raw(),
            };
            sched::on_cap_inserted(aspace_id, &derived_entry);
            Ok(slot as u64)
        }
        SYS_CAP_COPY => sys_cap_copy(aspace_id, a0, a1, a2, a3),
        SYS_CAP_DELETE => {
            let removed = sched::with_aspace(aspace_id, |pa| pa.cspace.write().delete(a0 as CapId));
            removed.map(|old| {
                sched::on_cap_removed(aspace_id, &old);
                if old.kind == CapKind::AddressSpace {
                    sched::reap_dead_resources();
                }
                0
            })
        }
        SYS_CAP_REVOKE => {
            let mut removed_caps = alloc::vec::Vec::new();
            let res = sched::with_aspace(aspace_id, |pa| {
                pa.cspace
                    .write()
                    .revoke_children_with(a0 as CapId, |e| removed_caps.push(e))
                    .map(|n| n as u64)
            });
            for old in &removed_caps {
                sched::on_cap_removed(aspace_id, old);
            }
            res
        }

        SYS_FRAME_ALLOC => sys_frame_alloc(aspace_id, a0 as usize, false, a1),
        SYS_DMA_ALLOC => sys_frame_alloc(aspace_id, a0 as usize, true, a1),
        SYS_FRAME_PHYS => sched::with_aspace(aspace_id, |pa| {
            let e = pa.cspace.read().get_any(a0 as CapId)?;
            if matches!(e.kind, CapKind::Frame | CapKind::DmaFrame | CapKind::MmioRegion) {
                Ok(e.object_id)
            } else {
                Err(SysError::InvalidCap)
            }
        }),
        SYS_VM_READ => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::READ);
            target.and_then(|t| {
                let len = (a3 as usize).min(262_144);
                let mut tmp = alloc::vec![0u8; len];
                sched::with_aspace(t.object_id, |pa| copy_from_user(&pa.aspace, a1, &mut tmp))?;
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, a2, &tmp))?;
                Ok(len as u64)
            })
        }
        SYS_VM_WRITE => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::WRITE);
            target.and_then(|t| {
                let len = (a3 as usize).min(262_144);
                let mut tmp = alloc::vec![0u8; len];
                sched::with_aspace(aspace_id, |pa| copy_from_user(&pa.aspace, a2, &mut tmp))?;
                sched::with_aspace(t.object_id, |pa| copy_to_user(&pa.aspace, a1, &tmp))?;
                Ok(len as u64)
            })
        }
        SYS_VM_MAP => sys_vm_map(aspace_id, a0 as CapId, a1 as CapId, a2, a3, a4),
        SYS_VM_UNMAP => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::MAP);
            target.and_then(|t| {
                let count = a2.clamp(1, 65536);
                let bytes = count.saturating_mul(PAGE_SIZE as u64);
                let (jid, released) = sched::with_aspace(t.object_id, |pa| {
                    pa.aspace.unmap_user_range(a1, count)?;
                    let jid = pa.jail_id.load(Ordering::Acquire);
                    let mut rel = 0u64;
                    let _ = pa.jail_charged_bytes.try_update(
                        Ordering::AcqRel,
                        Ordering::Acquire,
                        |cur| {
                            rel = cur.min(bytes);
                            Some(cur - rel)
                        },
                    );
                    Ok((jid, rel))
                })?;
                if jid != 0 && released > 0 {
                    crate::jail::release_mem(jid, released);
                }
                Ok(0)
            })
        }
        SYS_VM_PROTECT => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::MAP);
            let perms = VmPerms::from_bits_truncate(a3);
            target.and_then(|t| {
                let count = a2.clamp(1, 65536);
                sched::with_aspace(t.object_id, |pa| {
                    pa.aspace.protect_user_range(a1, count, perms)?;
                    Ok(0)
                })
            })
        }
        SYS_VM_CLONE => {
            let src = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::READ);
            src.and_then(|s| {
                let new_id = sched::clone_aspace_for_fork(s.object_id, 1)?;
                let entry = CapEntry {
                    kind: CapKind::AddressSpace,
                    rights: CapRights::all(),
                    object_id: new_id,
                    badge: 0,
                    extra: 0,
                    generation: 0,
                    parent_gen: 0,
                };
                match sched::with_aspace(aspace_id, |pa| pa.cspace.write().alloc_slot(entry)) {
                    Ok(c) => Ok(c as u64),
                    Err(e) => {
                        sched::dec_aspace_external_ref(new_id);
                        Err(e)
                    }
                }
            })
        }

        SYS_THREAD_SPAWN => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::CONTROL);
            target.and_then(|t| {
                let cpu = (a4 & 0xFFFF) as u32;
                let tid = if a1 == 0 {
                    // Fork / clone spawn: `a2` is source aspace cap (low 32) | optional source tid (high 32),
                    // `a3` is optional custom child_sp (`!= 0` for `CLONE_VM | CLONE_THREAD`),
                    // `a4 >> 16` is optional `child_tls` (or inherited from aspace if 0).
                    let src_as_cap = (a2 & 0xFFFF_FFFF) as CapId;
                    let src_tid = (a2 >> 32) as u32;
                    let mut tf = if src_tid != 0 {
                        sched::get_thread_reflected_tf(src_tid).ok_or(SysError::NotFound)?
                    } else if src_as_cap != 0 {
                        let src = sched::get_current_cap(
                            src_as_cap,
                            CapKind::AddressSpace,
                            CapRights::READ,
                        )?;
                        sched::with_aspace(src.object_id, |pa| *pa.reflected_tf.lock())
                    } else {
                        sched::current_trap_frame()
                    };
                    // The fork child resumes without passing through the
                    // personality reply path. Mark its FreeBSD return successful.
                    let badge = sched::with_aspace(t.object_id, |pa| pa.personality_badge.load(Ordering::Acquire));
                    if badge & corgos_abi::jail::ERROR_CARRY != 0 {
                        #[cfg(target_arch = "x86_64")]
                        { tf.rflags &= !1; tf.rdx = 1; }
                        #[cfg(target_arch = "aarch64")]
                        { tf.spsr_el1 &= !(1 << 29); tf.x[1] = 1; }
                    }
                    if a3 != 0 || a5 != 0 {
                        let tls = if a5 != 0 {
                            a5
                        } else {
                            sched::with_aspace(t.object_id, |pa| pa.user_tls.load(Ordering::Acquire))
                        };
                        sched::spawn_cloned_thread(t.object_id, &tf, a3, tls, cpu)?
                    } else {
                        sched::spawn_forked_thread(t.object_id, &tf, cpu)?
                    }
                } else {
                    sched::spawn_user_thread(t.object_id, a1, a2, a3, cpu)?
                };
                Ok(tid as u64)
            })
        }
        SYS_THREAD_EXIT => sched::exit_current_thread_with_code(Some(a0 as i32)),
        SYS_THREAD_YIELD => {
            sched::yield_now();
            Ok(0)
        }
        SYS_THREAD_SLEEP_NS => {
            sched::sleep_ns(a0);
            Ok(0)
        }
        SYS_THREAD_SET_AFFINITY => sched::set_thread_affinity(sched::current_tid(), a0 as u32).map(|()| 0),
        SYS_THREAD_SELF => Ok(sched::current_tid() as u64),
        SYS_THREAD_SET_TLS => {
            sched::set_thread_tls(sched::current_tid(), a0);
            crate::arch::set_user_tls(a0);
            Ok(0)
        }
        SYS_THREAD_FORK => sys_thread_fork(aspace_id, a0 as CapId, a1 as CapId, a2 as u32, a3),
        SYS_PERSONALITY_BIND => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::CONTROL);
            let ep = sched::get_current_cap(a1 as CapId, CapKind::Endpoint, CapRights::SEND);
            target.and_then(|t| {
                let e = ep?;
                let badge = if a2 == 0 { e.badge } else { a2 };
                let fault_only = a3 != 0;
                sched::with_aspace(t.object_id, |pa| {
                    pa.fault_ep.store(e.object_id, Ordering::Release);
                    pa.fault_badge.store(badge, Ordering::Release);
                    if !fault_only {
                        pa.personality_ep.store(e.object_id, Ordering::Release);
                        pa.personality_badge.store(badge, Ordering::Release);
                        let cpu = current_cpu();
                        if cpu.current_aspace_id.load(Ordering::Relaxed) == t.object_id {
                            cpu.current_has_personality.store(true, Ordering::Relaxed);
                        }
                        if cpu.lazy_aspace_id.load(Ordering::Relaxed) == t.object_id {
                            cpu.lazy_has_personality.store(true, Ordering::Relaxed);
                        }
                    }
                });
                Ok(0)
            })
        }
        SYS_ASPACE_SET_TLS => {
            let target = sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::CONTROL);
            target.map(|t| {
                if a2 != 0 {
                    sched::set_thread_tls(a2 as u32, a1);
                } else {
                    sched::with_aspace(t.object_id, |pa| {
                        pa.user_tls.store(a1, Ordering::Release);
                    });
                }
                0
            })
        }

        SYS_IRQ_BIND => {
            let irq_e = sched::get_current_cap(a0 as CapId, CapKind::Irq, CapRights::CONTROL);
            let notif_e = sched::get_current_cap(a1 as CapId, CapKind::Notification, CapRights::SIGNAL);
            irq_e.and_then(|ie| {
                let ne = notif_e?;
                let cpu = crate::percpu::online_target(a3 as u32);
                irq::bind(ie.object_id as u32, ne.object_id, a2, cpu).map(|()| 0)
            })
        }
        SYS_IRQ_ACK => {
            let irq_e = sched::get_current_cap(a0 as CapId, CapKind::Irq, CapRights::CONTROL);
            irq_e.and_then(|ie| irq::ack(ie.object_id as u32).map(|()| 0))
        }
        SYS_MMIO_MAP => sys_vm_map(
            aspace_id,
            a0 as CapId,
            a1 as CapId,
            a2,
            (VmPerms::READ | VmPerms::WRITE | VmPerms::DEVICE).bits(),
            a3,
        ),
        SYS_IOPORT_IN => {
            let cap = sched::get_current_cap(a0 as CapId, CapKind::IoPort, CapRights::READ);
            cap.and_then(|c| {
                if !matches!(a2, 1 | 2 | 4) || a1 >= c.extra {
                    return Err(SysError::AccessDenied);
                }
                let port = c
                    .object_id
                    .checked_add(a1)
                    .filter(|&p| p <= u16::MAX as u64)
                    .ok_or(SysError::InvalidArg)?;
                Ok(crate::arch::ioport_in(port as u16, a2 as u8) as u64)
            })
        }
        SYS_IOPORT_OUT => {
            let cap = sched::get_current_cap(a0 as CapId, CapKind::IoPort, CapRights::WRITE);
            cap.and_then(|c| {
                if !matches!(a2, 1 | 2 | 4) || a1 >= c.extra {
                    return Err(SysError::AccessDenied);
                }
                let port = c
                    .object_id
                    .checked_add(a1)
                    .filter(|&p| p <= u16::MAX as u64)
                    .ok_or(SysError::InvalidArg)?;
                crate::arch::ioport_out(port as u16, a2 as u8, a3 as u32);
                Ok(0)
            })
        }

        SYS_PERF_READ => {
            let cap = sched::get_current_cap(a0 as CapId, CapKind::PerfReader, CapRights::CONTROL);
            cap.and_then(|_| {
                let readout: PerfReadout =
                    perf::read_cpu_perf(a1 as u32).ok_or(SysError::InvalidArg)?;
                copy_struct_to_user(aspace_id, a2, &readout)?;
                Ok(0)
            })
        }
        SYS_PERF_PROFILE => sys_perf_profile(aspace_id, a0, a1, a2, a3, a4, a5),
        SYS_SYSINFO => sys_sysinfo(aspace_id, a0, a1, a2),
        SYS_CLOCK_NS => Ok(crate::arch::monotonic_ns()),
        SYS_RANDOM => {
            if a1 == 0 {
                Ok(crate::random::word() & i64::MAX as u64)
            } else {
                let mut buf = [0; 256];
                let n = buf.len().min(a1 as usize);
                crate::random::fill(&mut buf[..n]);
                sched::with_aspace(aspace_id, |pa| copy_to_user(&pa.aspace, a0, &buf[..n]))
                    .map(|_| n as u64)
            }
        }
        SYS_CLOCK_REALTIME => sys_clock_realtime(aspace_id, a0),
        SYS_CLOCK_SET => sys_clock_set(a0 as CapId, a1, a2, a3, a4),
        SYS_JAIL_CONFIG => sys_jail_config(aspace_id, a0 as CapId, a1 as u32, a2, a3),
        SYS_ASPACE_SET_JAIL => sys_aspace_set_jail(a0 as CapId, a1 as CapId, a2 as u32),
        SYS_ASPACE_KILL => {
            let target =
                sched::get_current_cap(a0 as CapId, CapKind::AddressSpace, CapRights::CONTROL);
            target.and_then(|t| {
                if t.object_id == aspace_id {
                    return Err(SysError::InvalidArg);
                }
                match a1 {
                    0 => Ok(sched::kill_aspace(t.object_id) as u64),
                    1 => Ok(sched::stop_aspace(t.object_id) as u64),
                    2 => Ok(sched::continue_aspace(t.object_id) as u64),
                    _ => Err(SysError::InvalidArg),
                }
            })
        }
        SYS_CONSOLE_LOG => sys_console_log(aspace_id, a0 as CapId, a1, a2, a3, a4),
        SYS_ASPACE_WATCH => sys_aspace_watch(a0 as CapId, a1 as CapId, a2),
        SYS_CRASH_LOG => sys_crash_log(aspace_id, a0 as CapId, a1, a2, a3, a4, a5),
        SYS_ASPACE_INSPECT => sys_aspace_inspect(aspace_id, a0 as CapId, a1, a2, a3),
        SYS_MEM_STATS => sys_mem_stats(aspace_id, a0),
        SYS_ACPI_TABLE => sys_acpi_table(aspace_id, a0 as CapId, a1, a2, a3, a4, a5),
        SYS_EFI_VAR => sys_efi_var(aspace_id, a0 as CapId, a1, a2),
        SYS_DEBUG_WRITE => {
            // Only the boot supervisor may mark sanitized startup milestones for
            // public display. Apply the normal log quota and redaction either way.
            let milestone = a2 != 0
                && sched::get_current_cap(a2 as CapId, CapKind::CpuControl, CapRights::CONTROL)
                    .is_ok();
            let len = (a1 as usize).min(512);
            let mut buf = [0u8; 512];
            sched::with_aspace(aspace_id, |pa| {
                copy_from_user(&pa.aspace, a0, &mut buf[..len])?;
                let now = crate::arch::monotonic_ns();
                Ok(pa.debug_limit.lock().admit(now, &buf[..len]))
            })
            .map(|admitted| {
                // Drop the budget lock before taking any console or IPC lock.
                if let Some(skipped) = admitted {
                    if skipped.writes != 0 {
                        crate::kprintln!(
                            "[debug] aspace={aspace_id} suppressed {} writes ({} bytes)",
                            skipped.writes, skipped.bytes
                        );
                    }
                    corgos_abi::crash::redact_kernel_addresses(&mut buf[..len]);
                    console::write_bytes(&buf[..len], milestone);
                }
                // Debug output is best effort. Never make a caller retry a dropped write.
                len as u64
            })
        }
        SYS_BOOT_INFO_MAP => sys_boot_info_map(a0 as CapId, a1 as CapId, a2, a3, a4),
        SYS_SHUTDOWN => sys_shutdown_op(a0),
        _ => Err(SysError::InvalidSyscall),
    };

    if sched::is_current_killed() {
        sched::exit_current_thread();
    }
    sched::block_while_stopped();
    match res {
        Ok(v) => v,
        Err(e) => e.as_raw(),
    }
}
