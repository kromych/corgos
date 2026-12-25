//! Microkernel IPC primitives:
//! - Synchronous `Endpoint` rendezvous with capability transfer and one-shot `Reply` tokens.
//! - Asynchronous `Notification` objects with an atomic 64-bit badge and waiter list.
//! - `event_wait` multiplexing across Notifications and Endpoints.
//!
//! Limitations: fixed global pools (`MAX_ENDPOINTS`, `MAX_NOTIFICATIONS`, `MAX_REPLIES`)
//! and wait queues bounded by `WAIT_Q_CAP` (`MAX_THREADS`); signaling a `Notification` wakes all
//! registered waiters.

extern crate alloc;

use alloc::collections::VecDeque;
use crate::cap::CapEntry;
use crate::percpu::current_cpu;
use crate::sched;
use crate::sync::CheckedIrqMutex;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use corgos_abi::cap::{CapKind, CapRights};
use corgos_abi::ipc::{EventWaitItem, IpcMsg, EVENT_SET_MAX, IPC_MAX_CAPS};
use corgos_abi::syscall::SysError;

pub const MAX_ENDPOINTS: usize = 256;
pub const MAX_NOTIFICATIONS: usize = 256;
pub const MAX_REPLIES: usize = 512;
const WAIT_Q_CAP: usize = sched::MAX_THREADS;

#[derive(Clone, Copy)]
struct PendingSend {
    sender_tid: u32,
    msg: IpcMsg,
    caps: [CapEntry; IPC_MAX_CAPS],
    cap_count: usize,
    needs_reply: bool,
    reply_id: u64,
}

#[derive(Clone, Copy)]
struct WaitingReceiver {
    tid: u32,
    event_item_idx: Option<usize>,
}

struct EndpointInner {
    allocated: bool,
    senders: VecDeque<PendingSend>,
    receivers: VecDeque<WaitingReceiver>,
}

impl EndpointInner {
    const fn new() -> Self {
        Self {
            allocated: false,
            senders: VecDeque::new(),
            receivers: VecDeque::new(),
        }
    }

    fn push_sender(&mut self, item: PendingSend) -> bool {
        if self.senders.len() >= WAIT_Q_CAP {
            return false;
        }
        self.senders.push_back(item);
        true
    }

    fn pop_sender(&mut self) -> Option<PendingSend> {
        self.senders.pop_front()
    }

    fn push_receiver(&mut self, item: WaitingReceiver) -> bool {
        if self.receivers.len() >= WAIT_Q_CAP {
            return false;
        }
        self.receivers.push_back(item);
        true
    }

    fn pop_receiver(&mut self) -> Option<WaitingReceiver> {
        self.receivers.pop_front()
    }

    fn reset_in_place(&mut self, allocated: bool) {
        self.allocated = allocated;
        self.senders.clear();
        self.receivers.clear();
    }

    fn remove_receiver(&mut self, tid: u32) {
        self.receivers.retain(|r| r.tid != tid);
    }

    fn remove_sender(&mut self, tid: u32) {
        self.senders.retain(|s| s.sender_tid != tid);
    }
}

struct ReplySlot {
    active: bool,
    caller_tid: u32,
    gen: u64,
}

impl ReplySlot {
    const fn new() -> Self {
        Self {
            active: false,
            caller_tid: 0,
            gen: 0,
        }
    }
}

const REPLY_IDX_MASK: u64 = 0xFFFF;
const REPLY_GEN_SHIFT: u32 = 16;
const REPLY_GEN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
static NEXT_REPLY_GEN: AtomicU64 = AtomicU64::new(1);

struct NotificationSlot {
    allocated: AtomicBool,
    badge: AtomicU64,
    waiters: CheckedIrqMutex<[u32; WAIT_Q_CAP]>,
    waiter_count: AtomicU64,
}

impl NotificationSlot {
    const fn new() -> Self {
        Self {
            allocated: AtomicBool::new(false),
            badge: AtomicU64::new(0),
            waiters: CheckedIrqMutex::new("NOTIF_WAITERS", [0; WAIT_Q_CAP]),
            waiter_count: AtomicU64::new(0),
        }
    }
}

static ENDPOINTS: [CheckedIrqMutex<EndpointInner>; MAX_ENDPOINTS] =
    [const { CheckedIrqMutex::new("ENDPOINT", EndpointInner::new()) }; MAX_ENDPOINTS];
static NOTIFICATIONS: [NotificationSlot; MAX_NOTIFICATIONS] =
    [const { NotificationSlot::new() }; MAX_NOTIFICATIONS];
static REPLIES: CheckedIrqMutex<[ReplySlot; MAX_REPLIES]> =
    CheckedIrqMutex::new("REPLIES", [const { ReplySlot::new() }; MAX_REPLIES]);

pub fn create_endpoint() -> Result<u64, SysError> {
    // Pre-allocate wait queues outside the `ENDPOINT` lock so `push_sender`/`push_receiver`
    // never invoke the heap allocator with IRQs disabled.
    let mut pre_senders = VecDeque::with_capacity(WAIT_Q_CAP);
    let mut pre_receivers = VecDeque::with_capacity(WAIT_Q_CAP);
    for (idx, ep_lock) in ENDPOINTS.iter().enumerate().skip(1) {
        let mut ep = ep_lock.lock();
        if !ep.allocated {
            ep.reset_in_place(true);
            if ep.senders.capacity() < WAIT_Q_CAP {
                core::mem::swap(&mut ep.senders, &mut pre_senders);
            }
            if ep.receivers.capacity() < WAIT_Q_CAP {
                core::mem::swap(&mut ep.receivers, &mut pre_receivers);
            }
            return Ok(idx as u64);
        }
    }
    Err(SysError::OutOfMemory)
}

pub fn free_endpoint(ep_id: u64) {
    let idx = ep_id as usize;
    if idx > 0 && idx < MAX_ENDPOINTS {
        let mut ep = ENDPOINTS[idx].lock();
        ep.reset_in_place(false);
    }
}

pub fn create_notification() -> Result<u64, SysError> {
    for (idx, slot) in NOTIFICATIONS.iter().enumerate().skip(1) {
        if !slot.allocated.swap(true, Ordering::AcqRel) {
            slot.badge.store(0, Ordering::Release);
            slot.waiter_count.store(0, Ordering::Release);
            return Ok(idx as u64);
        }
    }
    Err(SysError::OutOfMemory)
}

pub fn free_notification(notif_id: u64) {
    let idx = notif_id as usize;
    if idx > 0 && idx < MAX_NOTIFICATIONS {
        let slot = &NOTIFICATIONS[idx];
        slot.badge.store(0, Ordering::Release);
        slot.waiter_count.store(0, Ordering::Release);
        slot.allocated.store(false, Ordering::Release);
    }
}

fn free_reply_token(reply_token: u64) {
    let idx = (reply_token & REPLY_IDX_MASK) as usize;
    let gen = reply_token >> REPLY_GEN_SHIFT;
    if idx > 0 && idx < MAX_REPLIES {
        let mut table = REPLIES.lock();
        if table[idx].active && table[idx].gen == gen {
            table[idx].active = false;
            table[idx].caller_tid = 0;
        }
    }
}

/// RAII rollback guard ensuring an allocated reply slot is never leaked on early IPC errors.
struct ReplyTokenGuard(u64);

impl ReplyTokenGuard {
    fn defuse(mut self) -> u64 {
        let id = self.0;
        self.0 = 0;
        id
    }
}

impl Drop for ReplyTokenGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            free_reply_token(self.0);
        }
    }
}

fn alloc_reply_token(caller_tid: u32) -> Result<u64, SysError> {
    let mut table = REPLIES.lock();
    for (idx, slot) in table.iter_mut().enumerate().skip(1) {
        if !slot.active {
            let raw = NEXT_REPLY_GEN.fetch_add(1, Ordering::Relaxed) & REPLY_GEN_MASK;
            let gen = if raw == 0 { 1 } else { raw };
            slot.active = true;
            slot.caller_tid = caller_tid;
            slot.gen = gen;
            return Ok((gen << REPLY_GEN_SHIFT) | (idx as u64));
        }
    }
    Err(SysError::OutOfMemory)
}

/// Signal a `Notification` with bitmask `bits`. Safe from both syscalls and ISRs.
pub fn notification_signal(notif_id: u64, bits: u64) {
    let idx = notif_id as usize;
    if idx == 0 || idx >= MAX_NOTIFICATIONS {
        return;
    }
    let slot = &NOTIFICATIONS[idx];
    if !slot.allocated.load(Ordering::Acquire) {
        return;
    }
    let mask = if bits == 0 { 1 } else { bits };
    slot.badge.fetch_or(mask, Ordering::AcqRel);
    core::sync::atomic::fence(Ordering::SeqCst);

    // Wake all threads currently waiting on this Notification (single wait or event_wait).
    if slot.waiter_count.load(Ordering::Acquire) > 0 {
        let irq = crate::arch::irq_save_disable();
        let q = slot.waiters.lock();
        let count = slot.waiter_count.swap(0, Ordering::AcqRel) as usize;
        let mut to_wake = [0u32; WAIT_Q_CAP];
        let n = count.min(WAIT_Q_CAP);
        to_wake[..n].copy_from_slice(&q[..n]);
        drop(q);
        crate::arch::irq_restore(irq);

        for &tid in &to_wake[..n] {
            if tid != 0 {
                sched::wake_thread(tid);
            }
        }
    }
}

fn notif_register_waiter(notif_id: u64, tid: u32) {
    let idx = notif_id as usize;
    if idx == 0 || idx >= MAX_NOTIFICATIONS {
        return;
    }
    let slot = &NOTIFICATIONS[idx];
    let irq = crate::arch::irq_save_disable();
    let mut q = slot.waiters.lock();
    let c = slot.waiter_count.load(Ordering::Acquire) as usize;
    if c < WAIT_Q_CAP && !q[..c].contains(&tid) {
        q[c] = tid;
        slot.waiter_count.store((c + 1) as u64, Ordering::Release);
    }
    drop(q);
    crate::arch::irq_restore(irq);
}

fn notif_unregister_waiter(notif_id: u64, tid: u32) {
    let idx = notif_id as usize;
    if idx == 0 || idx >= MAX_NOTIFICATIONS {
        return;
    }
    let slot = &NOTIFICATIONS[idx];
    let irq = crate::arch::irq_save_disable();
    let mut q = slot.waiters.lock();
    let c = slot.waiter_count.load(Ordering::Acquire) as usize;
    let mut out = 0usize;
    for i in 0..c.min(WAIT_Q_CAP) {
        if q[i] != tid {
            q[out] = q[i];
            out += 1;
        }
    }
    slot.waiter_count.store(out as u64, Ordering::Release);
    drop(q);
    crate::arch::irq_restore(irq);
}

/// Block until `notif_id` has a non-zero badge or optional `timeout_ns` expires.
pub fn notification_wait(notif_id: u64, timeout_ns: u64) -> Result<u64, SysError> {
    let idx = notif_id as usize;
    if idx == 0 || idx >= MAX_NOTIFICATIONS {
        return Err(SysError::InvalidCap);
    }
    let slot = &NOTIFICATIONS[idx];
    if !slot.allocated.load(Ordering::Acquire) {
        return Err(SysError::InvalidCap);
    }

    let deadline = if timeout_ns > 0 {
        Some(crate::arch::monotonic_ns().saturating_add(timeout_ns))
    } else {
        None
    };

    loop {
        if sched::is_current_killed() {
            return Err(SysError::Revoked);
        }
        let bits = slot.badge.swap(0, Ordering::AcqRel);
        if bits != 0 {
            return Ok(bits);
        }
        if let Some(dl) = deadline {
            if crate::arch::monotonic_ns() >= dl {
                return Err(SysError::TimedOut);
            }
        }
        let tid = sched::current_tid();
        sched::prepare_block(tid);
        notif_register_waiter(notif_id, tid);
        core::sync::atomic::fence(Ordering::SeqCst);
        // Lost-wakeup barrier: re-check badge after registering the waiter.
        let bits = slot.badge.swap(0, Ordering::AcqRel);
        if bits != 0 {
            notif_unregister_waiter(notif_id, tid);
            sched::cancel_block(tid);
            return Ok(bits);
        }
        sched::commit_block(deadline);
        notif_unregister_waiter(notif_id, tid);
    }
}

/// Block until at least one Notification or Endpoint in `items` is ready, or `timeout_ns` elapses.
pub fn event_wait(
    items: &mut [EventWaitItem],
    resolved: &[(u64, u32)], // (object_id, kind: 0=Notification, 1=Endpoint)
    timeout_ns: u64,
) -> Result<usize, SysError> {
    let n = items.len().min(EVENT_SET_MAX);
    let deadline = if timeout_ns > 0 {
        Some(crate::arch::monotonic_ns().saturating_add(timeout_ns))
    } else {
        None
    };

    loop {
        if sched::is_current_killed() {
            return Err(SysError::Revoked);
        }
        let mut ready = 0usize;
        for i in 0..n {
            let (obj_id, kind) = resolved[i];
            if kind == 0 {
                let b = NOTIFICATIONS[obj_id as usize]
                    .badge
                    .swap(0, Ordering::AcqRel);
                if b != 0 {
                    items[i].triggered_badge = b;
                    ready += 1;
                }
            } else if kind == 1 {
                let ep = ENDPOINTS[obj_id as usize].lock();
                if !ep.senders.is_empty() {
                    items[i].triggered_badge = ep.senders.len() as u64;
                    ready += 1;
                }
            }
        }
        if ready > 0 {
            return Ok(ready);
        }
        if let Some(dl) = deadline {
            if crate::arch::monotonic_ns() >= dl {
                return Err(SysError::TimedOut);
            }
        }

        let tid = sched::current_tid();
        sched::prepare_block(tid);
        for (i, &(obj_id, kind)) in resolved.iter().enumerate().take(n) {
            if kind == 0 {
                notif_register_waiter(obj_id, tid);
            } else if kind == 1 {
                let mut ep = ENDPOINTS[obj_id as usize].lock();
                let _ = ep.push_receiver(WaitingReceiver {
                    tid,
                    event_item_idx: Some(i),
                });
            }
        }

        // Full SeqCst Dekker barrier (required on ARMv8.4-A weak memory model) before lost-wakeup re-check.
        core::sync::atomic::fence(Ordering::SeqCst);

        // Lost-wakeup re-check after registration.
        let mut immediate = false;
        for &(obj_id, kind) in resolved.iter().take(n) {
            if kind == 0 && NOTIFICATIONS[obj_id as usize].badge.load(Ordering::Acquire) != 0 {
                immediate = true;
                break;
            }
            if kind == 1 && !ENDPOINTS[obj_id as usize].lock().senders.is_empty() {
                immediate = true;
                break;
            }
        }

        if immediate {
            sched::cancel_block(tid);
        } else {
            sched::commit_block(deadline);
        }

        for &(obj_id, kind) in resolved.iter().take(n) {
            if kind == 0 {
                notif_unregister_waiter(obj_id, tid);
            } else if kind == 1 {
                ENDPOINTS[obj_id as usize].lock().remove_receiver(tid);
            }
        }
    }
}

/// Synchronous Endpoint Send or Call (with optional capability transfer and one-shot Reply).
pub fn endpoint_send_or_call(
    ep_id: u64,
    badge: u64,
    mut msg: IpcMsg,
    transferred_caps: [CapEntry; IPC_MAX_CAPS],
    cap_count: usize,
    expect_reply: bool,
) -> Result<IpcMsg, SysError> {
    let idx = ep_id as usize;
    if idx == 0 || idx >= MAX_ENDPOINTS {
        return Err(SysError::InvalidCap);
    }
    current_cpu().perf.ipc_calls.fetch_add(1, Ordering::Relaxed);
    msg.badge = badge;
    let tid = sched::current_tid();
    let reply_guard = if expect_reply {
        ReplyTokenGuard(alloc_reply_token(tid)?)
    } else {
        ReplyTokenGuard(0)
    };
    let reply_id = reply_guard.0;

    let item = PendingSend {
        sender_tid: tid,
        msg,
        caps: transferred_caps,
        cap_count,
        needs_reply: expect_reply,
        reply_id,
    };

    sched::reset_ipc_done(tid);

    let irq = crate::arch::irq_save_disable();
    let mut ep = ENDPOINTS[idx].lock();
    if !ep.allocated {
        drop(ep);
        crate::arch::irq_restore(irq);
        return Err(SysError::InvalidCap);
    }

    // Check for an already-waiting receiver.
    let mut wake_tid = None;
    let mut direct_delivered = false;
    if let Some(rx) = ep.pop_receiver() {
        if rx.event_item_idx.is_some() {
            // Event-waiter: keep message in sender queue and wake the muxer.
            if !ep.push_sender(item) {
                drop(ep);
                crate::arch::irq_restore(irq);
                return Err(SysError::QueueFull);
            }
            wake_tid = Some(rx.tid);
            direct_delivered = false;
        } else {
            // Direct rendezvous handoff to the waiting `endpoint_recv` thread.
            sched::deliver_ipc_to_thread(
                rx.tid,
                item.msg,
                item.caps,
                item.cap_count,
                if item.needs_reply { Some(item.reply_id) } else { None },
            );
            wake_tid = Some(rx.tid);
            direct_delivered = true;
        }
    }

    if !direct_delivered && wake_tid.is_none() && !ep.push_sender(item) {
        drop(ep);
        crate::arch::irq_restore(irq);
        return Err(SysError::QueueFull);
    }

    // Message is now queued or directly delivered; commit ownership of the reply token.
    let _ = reply_guard.defuse();

    let need_wait = expect_reply || !direct_delivered;
    if need_wait {
        sched::prepare_block(tid);
    }
    drop(ep);
    crate::arch::irq_restore(irq);

    if let Some(wt) = wake_tid {
        sched::wake_thread(wt);
    }

    if need_wait {
        while !sched::is_ipc_done(tid) {
            if sched::is_current_killed() {
                return Err(SysError::Revoked);
            }
            sched::prepare_block(tid);
            core::sync::atomic::fence(Ordering::SeqCst);
            if sched::is_ipc_done(tid) || sched::is_current_killed() {
                sched::cancel_block(tid);
                break;
            }
            sched::commit_block(None);
        }
        if sched::is_current_killed() || sched::is_ipc_aborted(tid) {
            return Err(SysError::Revoked);
        }
    }

    if expect_reply {
        Ok(sched::take_thread_ipc_reply(tid))
    } else {
        Ok(IpcMsg::default())
    }
}

/// Non-blocking fault notification to a bound fault/personality endpoint.
/// Safe to call from dedicated per-CPU fault stacks because it never blocks or switches stacks.
pub fn endpoint_notify_fault(
    ep_id: u64,
    badge: u64,
    exit_code: i32,
    fault_addr: u64,
    flags: u32,
) {
    let idx = ep_id as usize;
    if idx == 0 || idx >= MAX_ENDPOINTS {
        return;
    }
    let msg = IpcMsg {
        tag: u64::MAX,
        badge,
        words: [exit_code as u64, fault_addr, flags as u64, 0, 0, 0],
        ..IpcMsg::default()
    };
    let item = PendingSend {
        sender_tid: 0,
        msg,
        caps: [CapEntry::EMPTY; IPC_MAX_CAPS],
        cap_count: 0,
        needs_reply: false,
        reply_id: 0,
    };
    let irq = crate::arch::irq_save_disable();
    let mut ep = ENDPOINTS[idx].lock();
    if !ep.allocated {
        drop(ep);
        crate::arch::irq_restore(irq);
        return;
    }
    let mut wake_tid = None;
    let mut direct = false;
    if let Some(rx) = ep.pop_receiver() {
        if rx.event_item_idx.is_some() {
            if ep.push_sender(item) {
                wake_tid = Some(rx.tid);
            }
        } else {
            sched::deliver_ipc_to_thread(rx.tid, item.msg, item.caps, 0, None);
            wake_tid = Some(rx.tid);
            direct = true;
        }
    }
    if !direct && wake_tid.is_none() {
        let _ = ep.push_sender(item);
    }
    drop(ep);
    crate::arch::irq_restore(irq);
    if let Some(rx_tid) = wake_tid {
        sched::wake_thread(rx_tid);
    }
}

/// Receive a message from `ep_id`, installing transferred capabilities and optional one-shot Reply cap.
/// When `nonblocking` is true, returns `Err(SysError::WouldBlock)` immediately if no sender is queued.
pub fn endpoint_recv(ep_id: u64, nonblocking: bool) -> Result<(IpcMsg, Option<u64>), SysError> {
    let idx = ep_id as usize;
    if idx == 0 || idx >= MAX_ENDPOINTS {
        return Err(SysError::InvalidCap);
    }
    let tid = sched::current_tid();

    let irq = crate::arch::irq_save_disable();
    let mut ep = ENDPOINTS[idx].lock();
    if !ep.allocated {
        drop(ep);
        crate::arch::irq_restore(irq);
        return Err(SysError::InvalidCap);
    }

    if let Some(pending) = ep.pop_sender() {
        let sender_tid = pending.sender_tid;
        let wake_sender = !pending.needs_reply;
        drop(ep);
        crate::arch::irq_restore(irq);

        let mut msg = pending.msg;
        let reply_cap = sched::install_received_caps(
            tid,
            &mut msg,
            &pending.caps,
            pending.cap_count,
            if pending.needs_reply {
                Some(pending.reply_id)
            } else {
                None
            },
        );
        if wake_sender && sender_tid != 0 {
            sched::mark_ipc_done(sender_tid);
            sched::wake_thread(sender_tid);
        }
        return Ok((msg, reply_cap));
    }

    if nonblocking {
        drop(ep);
        crate::arch::irq_restore(irq);
        return Err(SysError::WouldBlock);
    }

    sched::reset_ipc_done(tid);
    sched::prepare_block(tid);
    if !ep.push_receiver(WaitingReceiver {
        tid,
        event_item_idx: None,
    }) {
        sched::cancel_block(tid);
        drop(ep);
        crate::arch::irq_restore(irq);
        return Err(SysError::QueueFull);
    }
    drop(ep);
    crate::arch::irq_restore(irq);

    while !sched::is_ipc_done(tid) {
        if sched::is_current_killed() {
            let irq = crate::arch::irq_save_disable();
            ENDPOINTS[idx].lock().remove_receiver(tid);
            crate::arch::irq_restore(irq);
            return Err(SysError::Revoked);
        }
        sched::prepare_block(tid);
        core::sync::atomic::fence(Ordering::SeqCst);
        if sched::is_ipc_done(tid) || sched::is_current_killed() {
            sched::cancel_block(tid);
            break;
        }
        sched::commit_block(None);
    }
    if sched::is_current_killed() {
        let irq = crate::arch::irq_save_disable();
        ENDPOINTS[idx].lock().remove_receiver(tid);
        crate::arch::irq_restore(irq);
        return Err(SysError::Revoked);
    }
    Ok(sched::take_thread_ipc_recv(tid))
}

/// Consume a one-shot generation-tagged `Reply` token and wake the blocked `Call`er with `reply_msg`.
pub fn endpoint_reply(
    reply_token: u64,
    reply_msg: IpcMsg,
    caps: [CapEntry; IPC_MAX_CAPS],
    cap_count: usize,
) -> Result<(), SysError> {
    let idx = (reply_token & REPLY_IDX_MASK) as usize;
    let gen = reply_token >> REPLY_GEN_SHIFT;
    if idx == 0 || idx >= MAX_REPLIES || gen == 0 {
        return Err(SysError::InvalidCap);
    }
    let caller_tid = {
        let mut table = REPLIES.lock();
        let slot = &mut table[idx];
        if !slot.active || slot.gen != gen {
            return Err(SysError::Revoked);
        }
        slot.active = false;
        let tid = slot.caller_tid;
        slot.caller_tid = 0;
        tid
    };

    sched::deliver_ipc_reply(caller_tid, reply_msg, caps, cap_count);
    sched::wake_thread(caller_tid);
    Ok(())
}

/// Abort a pending one-shot generation-tagged `Reply` token (for example when the server holding
/// the `CapKind::Reply` capability deletes it or exits unexpectedly), immediately waking the
/// blocked `Call`er with `Err(SysError::Revoked)` so clients cannot deadlock on dead daemons.
pub fn abort_reply_token(reply_token: u64) {
    let idx = (reply_token & REPLY_IDX_MASK) as usize;
    let gen = reply_token >> REPLY_GEN_SHIFT;
    if idx == 0 || idx >= MAX_REPLIES || gen == 0 {
        return;
    }
    let caller_tid = {
        let irq = crate::arch::irq_save_disable();
        let mut table = REPLIES.lock();
        let slot = &mut table[idx];
        let tid = if slot.active && slot.gen == gen {
            slot.active = false;
            let t = slot.caller_tid;
            slot.caller_tid = 0;
            t
        } else {
            0
        };
        drop(table);
        crate::arch::irq_restore(irq);
        tid
    };
    if caller_tid != 0 {
        sched::deliver_ipc_abort(caller_tid);
        sched::wake_thread(caller_tid);
    }
}

/// Remove `tid` from all kernel Endpoint wait queues, Notification waiter lists, and Reply slots
/// when forcibly terminating a thread via `SYS_ASPACE_KILL`.
pub fn cancel_thread_waiters(tid: u32) {
    if tid == 0 {
        return;
    }
    {
        let irq = crate::arch::irq_save_disable();
        let mut table = REPLIES.lock();
        for slot in table.iter_mut().skip(1) {
            if slot.active && slot.caller_tid == tid {
                slot.active = false;
                slot.caller_tid = 0;
            }
        }
        drop(table);
        crate::arch::irq_restore(irq);
    }
    for ep_lock in ENDPOINTS.iter().skip(1) {
        let irq = crate::arch::irq_save_disable();
        let mut ep = ep_lock.lock();
        if ep.allocated {
            ep.remove_sender(tid);
            ep.remove_receiver(tid);
        }
        drop(ep);
        crate::arch::irq_restore(irq);
    }
    for (idx, slot) in NOTIFICATIONS.iter().enumerate().skip(1) {
        if slot.allocated.load(Ordering::Acquire) && slot.waiter_count.load(Ordering::Acquire) > 0 {
            notif_unregister_waiter(idx as u64, tid);
        }
    }
}

/// Helper to build a Reply capability entry when receiving a Call.
pub fn make_reply_cap(reply_id: u64) -> CapEntry {
    CapEntry {
        kind: CapKind::Reply,
        rights: CapRights::SEND,
        object_id: reply_id,
        badge: 0,
        extra: 0,
        generation: 0,
        parent_gen: 0,
    }
}
