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
use alloc::sync::Arc;
use crate::cap::{CapEntry, Delivery};
use crate::ipc_refs::{self, index, Pin};
use crate::percpu::current_cpu;
use crate::sched;
use crate::sync::CheckedIrqMutex;
use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::cap::{CapKind, CapRights};
use corgos_abi::ipc::{EventWaitItem, IpcMsg, EVENT_SET_MAX, IPC_MAX_CAPS};
use corgos_abi::syscall::SysError;

const MAX_ENDPOINTS: usize = ipc_refs::SLOTS;
const MAX_NOTIFICATIONS: usize = ipc_refs::SLOTS;
pub const MAX_REPLIES: usize = 512;
const WAIT_Q_CAP: usize = sched::MAX_THREADS;

/// The source task may delete a cap or exit before a queued message is
/// received. Hold independent references until installation or cancellation.
pub struct Transfer {
    entries: [CapEntry; IPC_MAX_CAPS],
    len: usize,
}

impl Transfer {
    pub const EMPTY: Self = Self { entries: [CapEntry::EMPTY; IPC_MAX_CAPS], len: 0 };

    pub fn push(&mut self, entry: CapEntry) -> Result<(), SysError> {
        ipc_refs::retain_cap(entry.kind, entry.object_id)?;
        sched::on_cap_inserted(0, &entry);
        self.entries[self.len] = entry;
        self.len += 1;
        Ok(())
    }

    pub fn entries(&self) -> &[CapEntry] {
        &self.entries[..self.len]
    }

    // Move the in-flight frame and address-space references to the receiver.
    // CSpace acquired its own IPC references. A self cap needs no external ref.
    pub fn commit(mut self, receiver: u64) {
        for cap in self.entries() {
            ipc_refs::release_cap(cap.kind, cap.object_id);
            if cap.kind == CapKind::AddressSpace && cap.object_id == receiver {
                sched::dec_aspace_external_ref(receiver);
            }
        }
        self.len = 0;
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        for cap in self.entries() {
            ipc_refs::release_cap(cap.kind, cap.object_id);
            sched::on_cap_removed(0, cap);
        }
    }
}

struct PendingSend {
    sender_tid: u32,
    msg: IpcMsg,
    caps: Transfer,
    needs_reply: bool,
    reply_id: u64,
}

#[derive(Clone, Copy)]
struct WaitingReceiver {
    tid: u32,
    event_wait: bool,
}

struct EndpointInner {
    senders: VecDeque<PendingSend>,
    receivers: VecDeque<WaitingReceiver>,
}

impl EndpointInner {
    const fn new() -> Self {
        Self {
            senders: VecDeque::new(),
            receivers: VecDeque::new(),
        }
    }

    /// A failed direct handoff must wake the receiver too.
    fn dispatch(&mut self, item: PendingSend) -> (Option<Arc<sched::Thread>>, bool, Result<(), SysError>) {
        let rx = self.pop_receiver();
        let peer = rx.and_then(|r| sched::get_thread(r.tid));
        if let (Some(t), Some(WaitingReceiver { event_wait: false, .. })) = (&peer, rx) {
            let result = sched::deliver_ipc_to_thread(
                t, item.msg, item.caps, item.needs_reply.then_some(item.reply_id),
            );
            return (peer, true, result);
        }
        // An event waiter only observes readiness. Leave the message queued for recv.
        if self.senders.len() >= WAIT_Q_CAP {
            return (peer, false, Err(SysError::QueueFull));
        }
        self.senders.push_back(item);
        (peer, false, Ok(()))
    }

    fn pop_sender(&mut self) -> Option<PendingSend> {
        self.senders.pop_front()
    }

    fn push_receiver(&mut self, item: WaitingReceiver) -> bool {
        // A wait set may contain multiple handles to this endpoint. Reserve
        // at most one waiter per thread so every live thread can register.
        if item.event_wait && self.receivers.iter().any(|r| r.tid == item.tid) {
            return true;
        }
        if self.receivers.len() >= WAIT_Q_CAP {
            return false;
        }
        self.receivers.push_back(item);
        true
    }

    fn pop_receiver(&mut self) -> Option<WaitingReceiver> {
        self.receivers.pop_front()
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
    badge: AtomicU64,
    waiters: CheckedIrqMutex<[u32; WAIT_Q_CAP]>,
    waiter_count: AtomicU64,
}

impl NotificationSlot {
    const fn new() -> Self {
        Self {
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

pub fn create_endpoint() -> Result<Pin, SysError> {
    let pin = ipc_refs::claim(CapKind::Endpoint)?;
    let lock = &ENDPOINTS[index(pin.id)];
    // Only the creator knows this generation. Reuse the bounded backing arrays,
    // discarding any queued fault records. Allocate outside the IRQ lock.
    {
        let mut ep = lock.lock();
        ep.senders.clear();
        ep.receivers.clear();
        if ep.senders.capacity() >= WAIT_Q_CAP {
            return Ok(pin);
        }
    }
    let senders = VecDeque::with_capacity(WAIT_Q_CAP);
    let receivers = VecDeque::with_capacity(WAIT_Q_CAP);
    *lock.lock() = EndpointInner { senders, receivers };
    Ok(pin)
}

pub fn create_notification() -> Result<Pin, SysError> {
    let pin = ipc_refs::claim(CapKind::Notification)?;
    let slot = &NOTIFICATIONS[index(pin.id)];
    slot.badge.store(0, Ordering::Release);
    slot.waiter_count.store(0, Ordering::Release);
    Ok(pin)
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
    let Ok(_pin) = ipc_refs::pin(CapKind::Notification, notif_id) else { return };
    let slot = &NOTIFICATIONS[index(notif_id)];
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
    let idx = index(notif_id);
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
    let idx = index(notif_id);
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
    let _pin = ipc_refs::pin(CapKind::Notification, notif_id)?;
    let slot = &NOTIFICATIONS[index(notif_id)];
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
    let mut pins = [const { None }; EVENT_SET_MAX];
    for (pin, &(id, kind)) in pins.iter_mut().zip(resolved).take(n) {
        let kind = if kind == 0 { CapKind::Notification } else { CapKind::Endpoint };
        *pin = Some(ipc_refs::pin(kind, id)?);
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
        let mut ready = 0usize;
        for i in 0..n {
            let (obj_id, kind) = resolved[i];
            if kind == 0 {
                let b = NOTIFICATIONS[index(obj_id)]
                    .badge
                    .swap(0, Ordering::AcqRel);
                if b != 0 {
                    items[i].triggered_badge = b;
                    ready += 1;
                }
            } else if kind == 1 {
                let ep = ENDPOINTS[index(obj_id)].lock();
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
        for &(obj_id, kind) in resolved.iter().take(n) {
            if kind == 0 {
                notif_register_waiter(obj_id, tid);
            } else if kind == 1 {
                let mut ep = ENDPOINTS[index(obj_id)].lock();
                let _ = ep.push_receiver(WaitingReceiver {
                    tid,
                    event_wait: true,
                });
            }
        }

        // Full SeqCst Dekker barrier (required on ARMv8.4-A weak memory model) before lost-wakeup re-check.
        core::sync::atomic::fence(Ordering::SeqCst);

        // Lost-wakeup re-check after registration.
        let mut immediate = false;
        for &(obj_id, kind) in resolved.iter().take(n) {
            if kind == 0 && NOTIFICATIONS[index(obj_id)].badge.load(Ordering::Acquire) != 0 {
                immediate = true;
                break;
            }
            if kind == 1 && !ENDPOINTS[index(obj_id)].lock().senders.is_empty() {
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
                ENDPOINTS[index(obj_id)].lock().remove_receiver(tid);
            }
        }
    }
}

// Observe without consuming the badge. The supervisor drains the exit events
// after the call returns, including any unrelated bits set at the same time.
fn cancel_pending((id, mask): (u64, u64)) -> bool {
    NOTIFICATIONS[index(id)].badge.load(Ordering::Acquire) & mask != 0
}

/// Synchronous Endpoint Send or Call (with optional capability transfer and one-shot Reply).
pub fn endpoint_send_or_call(
    ep_id: u64,
    badge: u64,
    mut msg: IpcMsg,
    transferred_caps: Transfer,
    expect_reply: bool,
    mut cancel: Option<(u64, u64)>,
    timeout_ns: u64,
) -> Result<Delivery, SysError> {
    let mut deadline = (expect_reply && timeout_ns != 0)
        .then(|| crate::arch::monotonic_ns().saturating_add(timeout_ns));
    let _pin = ipc_refs::pin(CapKind::Endpoint, ep_id)?;
    let idx = index(ep_id);
    let _cancel_pin = cancel.map(|(id, _)| ipc_refs::pin(CapKind::Notification, id)).transpose()?;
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
        needs_reply: expect_reply,
        reply_id,
    };

    sched::reset_ipc_done(tid);

    let irq = crate::arch::irq_save_disable();
    let mut ep = ENDPOINTS[idx].lock();

    if sched::is_current_killed() || cancel.is_some_and(cancel_pending) {
        drop(ep);
        crate::arch::irq_restore(irq);
        return Err(SysError::Revoked);
    }
    let (peer, direct, result) = ep.dispatch(item);
    let need_wait = expect_reply || !direct;
    drop(ep);
    crate::arch::irq_restore(irq);
    if let Some(peer) = peer {
        sched::wake_thread(peer.tid);
    }
    result?;
    reply_guard.defuse();

    if need_wait {
        while !sched::is_ipc_done(tid) {
            if sched::is_current_killed() {
                return Err(SysError::Revoked);
            }
            sched::prepare_block(tid);
            if let Some((id, _)) = cancel {
                notif_register_waiter(id, tid);
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            let interrupted = cancel.is_some_and(cancel_pending);
            let expired = deadline.is_some_and(|end| crate::arch::monotonic_ns() >= end);
            if interrupted || expired || sched::is_ipc_done(tid) || sched::is_current_killed() {
                sched::cancel_block(tid);
            } else {
                sched::commit_block(deadline);
            }
            if let Some((id, _)) = cancel {
                notif_unregister_waiter(id, tid);
            }
            if interrupted || expired {
                // A queued request must not reach the replacement daemon. For
                // an accepted request, winning the token race rejects late replies.
                // If a reply already won, wait for its delivery to finish.
                ENDPOINTS[idx].lock().remove_sender(tid);
                if take_reply_caller(reply_id).is_ok() {
                    return Err(if expired { SysError::TimedOut } else { SysError::Revoked });
                }
                cancel = None;
                deadline = None;
            }
        }
        if sched::is_current_killed() || sched::is_ipc_aborted(tid) {
            return Err(SysError::Revoked);
        }
    }

    if expect_reply {
        Ok(sched::take_thread_ipc(tid))
    } else {
        Ok(Delivery::default())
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
    let Ok(_pin) = ipc_refs::pin(CapKind::Endpoint, ep_id) else { return };
    let idx = index(ep_id);
    let msg = IpcMsg {
        tag: u64::MAX,
        badge,
        words: [exit_code as u64, fault_addr, flags as u64, 0, 0, 0],
        ..IpcMsg::default()
    };
    let item = PendingSend {
        sender_tid: 0,
        msg,
        caps: Transfer::EMPTY,
        needs_reply: false,
        reply_id: 0,
    };
    let irq = crate::arch::irq_save_disable();
    let mut ep = ENDPOINTS[idx].lock();
    let (peer, _, _) = ep.dispatch(item);
    drop(ep);
    crate::arch::irq_restore(irq);
    if let Some(peer) = peer {
        sched::wake_thread(peer.tid);
    }
}

/// Receive a message from `ep_id`, installing transferred capabilities and optional one-shot Reply cap.
/// When `nonblocking` is true, returns `Err(SysError::WouldBlock)` immediately if no sender is queued.
pub fn endpoint_recv(ep_id: u64, nonblocking: bool) -> Result<Delivery, SysError> {
    let _pin = ipc_refs::pin(CapKind::Endpoint, ep_id)?;
    let idx = index(ep_id);
    let tid = sched::current_tid();

    let irq = crate::arch::irq_save_disable();
    let mut ep = ENDPOINTS[idx].lock();

    if let Some(pending) = ep.pop_sender() {
        let sender_tid = pending.sender_tid;
        let sender = sched::get_thread(sender_tid);
        drop(ep);
        crate::arch::irq_restore(irq);

        let delivery = sched::install_received_caps(
            &sched::require_thread(tid),
            pending.msg,
            pending.caps,
            pending.needs_reply.then_some(pending.reply_id),
        );
        if pending.needs_reply {
            if delivery.is_err() {
                abort_reply_token(pending.reply_id);
            }
        } else if sender_tid != 0 && sender.is_some() {
            if delivery.is_err() {
                sched::deliver_ipc_abort(sender_tid);
            } else {
                sched::mark_ipc_done(sender_tid);
            }
            sched::wake_thread(sender_tid);
        }
        return delivery;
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
        event_wait: false,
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
    if sched::is_ipc_aborted(tid) {
        return Err(SysError::Revoked);
    }
    Ok(sched::take_thread_ipc(tid))
}

/// Consume a one-shot generation-tagged `Reply` token and wake the blocked `Call`er with `reply_msg`.
pub fn endpoint_reply(
    reply_token: u64,
    reply_msg: IpcMsg,
    caps: Transfer,
) -> Result<(), SysError> {
    let caller = take_reply_caller(reply_token)?;
    let result = sched::deliver_ipc_to_thread(&caller, reply_msg, caps, None);
    sched::wake_thread(caller.tid);
    result
}

// Hold a thread reference across delivery and wake so its TID cannot be
// recycled after the token has been removed from the cancellation table.
fn take_reply_caller(reply_token: u64) -> Result<Arc<sched::Thread>, SysError> {
    let idx = (reply_token & REPLY_IDX_MASK) as usize;
    let gen = reply_token >> REPLY_GEN_SHIFT;
    if idx == 0 || idx >= MAX_REPLIES || gen == 0 {
        return Err(SysError::InvalidCap);
    }
    let mut table = REPLIES.lock();
    let slot = &mut table[idx];
    if !slot.active || slot.gen != gen {
        return Err(SysError::Revoked);
    }
    slot.active = false;
    let tid = core::mem::take(&mut slot.caller_tid);
    sched::get_thread(tid).ok_or(SysError::Revoked)
}

/// Abort a pending one-shot generation-tagged `Reply` token (for example when the server holding
/// the `CapKind::Reply` capability deletes it or exits unexpectedly), immediately waking the
/// blocked `Call`er with `Err(SysError::Revoked)` so clients cannot deadlock on dead daemons.
pub fn abort_reply_token(reply_token: u64) {
    if let Ok(caller) = take_reply_caller(reply_token) {
        sched::deliver_ipc_abort(caller.tid);
        sched::wake_thread(caller.tid);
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
        ep.remove_sender(tid);
        ep.remove_receiver(tid);
        drop(ep);
        crate::arch::irq_restore(irq);
    }
    for (idx, slot) in NOTIFICATIONS.iter().enumerate().skip(1) {
        if slot.waiter_count.load(Ordering::Acquire) > 0 {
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
