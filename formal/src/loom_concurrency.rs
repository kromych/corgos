//! Loom weak-memory-model concurrency checks (C11/Rust Acquire/Release/SeqCst).
//!
//! Explores legal atomic interleavings of simplified models of CorgOS's SMP primitives:
//! 1. Vyukov bounded MPSC cross-CPU inbox (2 concurrent remote producers + 1 local consumer)
//! 2. Wait-free writer seqlock used by the periodic per-CPU PMU perf collector
//! 3. Cross-CPU idle/IPI handshake (`is_idle` + `SeqCst` fence + inbox)
//! 4. Event Notification badge `fetch_or`/`swap` + waiter registration handshake
//! 5. `commit_block()` / `schedule_locked()` vs cross-CPU `wake_thread()` race
//! 6. Watched call cancellation vs dependency exit and reply
//! 7. Watchdog heartbeat vs clean reboot and fatal crash recording
//! 8. Timed call withdrawal vs server acceptance, reply and token reuse
//! 9. Wi-Fi disconnect acknowledgment vs in-flight TX and driver reconnect
//! 10. Full NIC TX ring vs the driver's last drain and wakeup

use loom::cell::UnsafeCell;
use loom::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use loom::sync::Arc;
use loom::thread;

const RING_CAP: usize = 4;

struct LoomSlot {
    seq: AtomicUsize,
    val: UnsafeCell<u32>,
}

struct LoomMpsc {
    head: UnsafeCell<usize>,
    tail: AtomicUsize,
    slots: [LoomSlot; RING_CAP],
}

// SAFETY: `LoomMpsc` uses Vyukov's atomic sequence-number protocol so producers and the single
// consumer never alias `LoomSlot::val` or `head` concurrently (proven by Loom below).
unsafe impl Sync for LoomMpsc {}

impl LoomMpsc {
    fn new() -> Self {
        Self {
            head: UnsafeCell::new(0),
            tail: AtomicUsize::new(0),
            slots: [
                LoomSlot { seq: AtomicUsize::new(0), val: UnsafeCell::new(0) },
                LoomSlot { seq: AtomicUsize::new(1), val: UnsafeCell::new(0) },
                LoomSlot { seq: AtomicUsize::new(2), val: UnsafeCell::new(0) },
                LoomSlot { seq: AtomicUsize::new(3), val: UnsafeCell::new(0) },
            ],
        }
    }

    fn push(&self, v: u32) -> bool {
        let mask = RING_CAP - 1;
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq as isize - pos as isize;
            if diff == 0 {
                match self.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: CAS claimed exclusive producer ownership of `slot` (`seq == pos`).
                        slot.val.with_mut(|p| unsafe { *p = v });
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return false;
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
    }

    fn pop(&self) -> Option<u32> {
        let mask = RING_CAP - 1;
        // SAFETY: Single consumer exclusively owns `self.head`.
        let pos = self.head.with(|p| unsafe { *p });
        let slot = &self.slots[pos & mask];
        let seq = slot.seq.load(Ordering::Acquire);
        if seq == pos.wrapping_add(1) {
            // SAFETY: Observing `seq == pos + 1` with `Acquire` guarantees producer finished writing `slot.val`.
            let v = slot.val.with(|p| unsafe { *p });
            // SAFETY: Single consumer exclusively updates `self.head`.
            self.head.with_mut(|p| unsafe { *p = pos.wrapping_add(1) });
            slot.seq.store(pos.wrapping_add(RING_CAP), Ordering::Release);
            Some(v)
        } else {
            None
        }
    }
}

#[test]
fn formal_loom_vyukov_mpsc_inbox_linearizable() {
    loom::model(|| {
        let q = Arc::new(LoomMpsc::new());
        let q1 = Arc::clone(&q);
        let q2 = Arc::clone(&q);

        let p1 = thread::spawn(move || assert!(q1.push(11)));
        let p2 = thread::spawn(move || assert!(q2.push(22)));

        let mut seen = Vec::new();
        while seen.len() < 2 {
            if let Some(v) = q.pop() {
                seen.push(v);
            } else {
                thread::yield_now();
            }
        }
        p1.join().unwrap();
        p2.join().unwrap();
        seen.sort();
        assert_eq!(seen, vec![11, 22]);
    });
}

#[test]
fn formal_loom_perf_seqlock_snapshot_consistency() {
    struct PerfSeq {
        seq: AtomicU64,
        cycles: AtomicU64,
        insts: AtomicU64,
    }

    loom::model(|| {
        let st = Arc::new(PerfSeq {
            seq: AtomicU64::new(0),
            cycles: AtomicU64::new(0),
            insts: AtomicU64::new(0),
        });
        let st_w = Arc::clone(&st);

        // Writer publishes a coherent (cycles=100, insts=200) pair under wait-free seqlock.
        let writer = thread::spawn(move || {
            st_w.seq.fetch_add(1, Ordering::Release);
            fence(Ordering::Release);
            st_w.cycles.store(100, Ordering::Relaxed);
            st_w.insts.store(200, Ordering::Relaxed);
            fence(Ordering::Release);
            st_w.seq.fetch_add(1, Ordering::Release);
        });

        // Reader retries while sequence is odd or changed; must never observe torn (100, 0) or (0, 200).
        loop {
            let s1 = st.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                thread::yield_now();
                continue;
            }
            let c = st.cycles.load(Ordering::Relaxed);
            let i = st.insts.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let s2 = st.seq.load(Ordering::Acquire);
            if s1 == s2 {
                assert!(
                    (c == 0 && i == 0) || (c == 100 && i == 200),
                    "TORN PERF SNAPSHOT OBSERVED: cycles={c}, insts={i}"
                );
                break;
            }
            thread::yield_now();
        }
        writer.join().unwrap();
    });
}

#[test]
fn formal_loom_cross_cpu_idle_ipi_no_lost_wakeup() {
    struct Handshake {
        work: AtomicBool,
        is_idle: AtomicBool,
        ipi_sent: AtomicBool,
    }

    loom::model(|| {
        let h = Arc::new(Handshake {
            work: AtomicBool::new(false),
            is_idle: AtomicBool::new(false),
            ipi_sent: AtomicBool::new(false),
        });
        let h_waker = Arc::clone(&h);

        // Remote CPU waker: push work -> SeqCst fence -> load is_idle -> send IPI if true
        let waker = thread::spawn(move || {
            h_waker.work.store(true, Ordering::Release);
            fence(Ordering::SeqCst);
            if h_waker.is_idle.load(Ordering::Acquire) {
                h_waker.ipi_sent.store(true, Ordering::Release);
            }
        });

        // Local idle CPU: store is_idle=true -> SeqCst fence -> recheck work -> halt iff empty
        h.is_idle.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        let saw_work = h.work.load(Ordering::Acquire);

        waker.join().unwrap();

        // Verify Dekker/`SeqCst` guarantee: it is impossible for both
        // sleeper to miss work and waker to skip sending the IPI.
        let ipi = h.ipi_sent.load(Ordering::Acquire);
        assert!(
            saw_work || ipi,
            "LOST WAKEUP UNDER WEAK MEMORY MODEL: saw_work=false AND ipi_sent=false!"
        );
    });
}

#[test]
fn formal_loom_notification_signal_wait_no_lost_wakeup() {
    struct NotifHandshake {
        badge: AtomicU64,
        waiter_registered: AtomicBool,
        woken: AtomicBool,
    }

    loom::model(|| {
        let n = Arc::new(NotifHandshake {
            badge: AtomicU64::new(0),
            waiter_registered: AtomicBool::new(false),
            woken: AtomicBool::new(false),
        });
        let n_sig = Arc::clone(&n);

        // Signaler (ISR or syscall): fetch_or(badge) -> SeqCst fence -> wake if waiter registered
        let sig = thread::spawn(move || {
            n_sig.badge.fetch_or(1, Ordering::AcqRel);
            fence(Ordering::SeqCst);
            if n_sig.waiter_registered.load(Ordering::Acquire) {
                n_sig.woken.store(true, Ordering::Release);
            }
        });

        // Waiter: register waiter -> SeqCst fence -> recheck badge -> sleep iff 0
        n.waiter_registered.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        let observed = n.badge.swap(0, Ordering::AcqRel);

        sig.join().unwrap();

        assert!(
            observed != 0 || n.woken.load(Ordering::Acquire),
            "LOST NOTIFICATION WAKEUP!"
        );
    });
}

/// Theorem 5 (Loom): Weak-memory-model check of CorgOS's `commit_block()` +
/// `schedule_locked(blocking)` + `drain_local_inbox()` vs remote cross-CPU `wake_thread()`.
///
/// Models a race previously caught in QEMU: if `wake_thread(tid)` arrives between
/// `commit_block`'s initial check and `schedule_locked()`'s `drain_local_inbox()` while
/// `current_tid == tid`, `drain_local_inbox()` skips `tid == current_tid`, so `schedule_locked`
/// must re-check `wake_pending.swap(0)` after `drain_local_inbox()` before switching to `idle`.
#[test]
fn formal_loom_commit_block_vs_cross_cpu_wake_no_lost_wakeup() {
    const STATE_RUNNING: usize = 2;
    const STATE_BLOCKED: usize = 4;
    const STATE_RUNNABLE: usize = 1;

    struct SchedBlockRace {
        state: AtomicUsize,
        wake_pending: AtomicUsize,
        inbox_has_wake: AtomicBool,
        current_tid_is_self: AtomicBool,
        ready_has_self: AtomicBool,
    }

    loom::model(|| {
        let s = Arc::new(SchedBlockRace {
            state: AtomicUsize::new(STATE_RUNNING),
            wake_pending: AtomicUsize::new(0),
            inbox_has_wake: AtomicBool::new(false),
            current_tid_is_self: AtomicBool::new(true),
            ready_has_self: AtomicBool::new(false),
        });
        let sw = Arc::clone(&s);

        // Remote CPU: exact `wake_thread(self_tid)` sequence from `sched.rs`.
        let waker = thread::spawn(move || {
            sw.wake_pending.store(1, Ordering::Release);
            fence(Ordering::SeqCst);
            sw.state.swap(STATE_RUNNABLE, Ordering::AcqRel);
            sw.inbox_has_wake.store(true, Ordering::Release);
        });

        // Local CPU: exact `commit_block()` + `schedule_locked(blocking = true)` sequence from `sched.rs`.
        let mut stayed_running = false;
        let mut drained1 = false;
        let mut drained2 = false;
        s.state.store(STATE_BLOCKED, Ordering::Release);
        fence(Ordering::SeqCst);
        let wp1 = s
            .wake_pending
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        let mut wp2 = false;
        if wp1 {
            s.state.store(STATE_RUNNING, Ordering::Release);
            stayed_running = true;
        } else {
            // `schedule_locked(blocking = true)` -> `drain_local_inbox()`:
            if s.inbox_has_wake
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                drained1 = true;
                if !s.current_tid_is_self.load(Ordering::Acquire) {
                    s.ready_has_self.store(true, Ordering::Release);
                } else {
                    s.wake_pending.store(1, Ordering::Release);
                }
            }
            // Post-drain barrier in `schedule_locked(true)` catches wakeups drained while `current_tid == self`:
            wp2 = s
                .wake_pending
                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
            if wp2 {
                s.state.store(STATE_RUNNING, Ordering::Release);
                stayed_running = true;
            } else {
                // Switch away to idle (`current_tid` is no longer `self`).
                s.current_tid_is_self.store(false, Ordering::Release);
            }
        }

        waker.join().unwrap();

        // If local CPU switched away to idle, `enter_idle_loop` drains inbox once more:
        if !stayed_running
            && s.inbox_has_wake
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            drained2 = true;
            if !s.current_tid_is_self.load(Ordering::Acquire) {
                s.ready_has_self.store(true, Ordering::Release);
            }
        }

        assert!(
            stayed_running || s.ready_has_self.load(Ordering::Acquire),
            "STRANDED THREAD: wp1={wp1} drained1={drained1} wp2={wp2} drained2={drained2} cur_self={} inbox={}",
            s.current_tid_is_self.load(Ordering::Acquire),
            s.inbox_has_wake.load(Ordering::Acquire),
        );
    });
}

/// A dependency exit racing a watched call must wake the supervisor or
/// be observed before sleeping. Unlike notify_wait, cancellation preserves
/// all pending exit badges. Exactly one of cancel and reply owns the token.
#[test]
fn formal_loom_watched_call_vs_dependency_exit() {
    loom::model(|| {
        #[derive(Default)]
        struct Call {
            waiter: AtomicBool,
            badge: AtomicU64,
            wake: AtomicBool,
            token: AtomicBool,
        }

        let call = Arc::new(Call::default());
        call.badge.store(4, Ordering::Relaxed);
        call.token.store(true, Ordering::Relaxed);
        let caller = call.clone();
        let send = thread::spawn(move || {
            caller.waiter.store(true, Ordering::Release);
            fence(Ordering::SeqCst);
            let interrupted = caller.badge.load(Ordering::Acquire) & 3 != 0;
            let canceled = interrupted && caller.token.swap(false, Ordering::AcqRel);
            (interrupted, canceled)
        });
        let receiver = call.clone();
        let reply = thread::spawn(move || receiver.token.swap(false, Ordering::AcqRel));
        call.badge.fetch_or(2, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if call.waiter.load(Ordering::Acquire) {
            call.wake.store(true, Ordering::Release);
        }
        let (interrupted, canceled) = send.join().unwrap();
        assert!(interrupted || call.wake.load(Ordering::Acquire));
        assert_ne!(canceled, reply.join().unwrap());
        assert_eq!(call.badge.load(Ordering::Acquire), 6);
    });
}

/// Model endpoint dequeue and generation-tagged reply consumption as separate
/// linearization points. The receiver can accept a request before the timeout,
/// but its late reply cannot complete a subsequent call using the same slot.
#[test]
fn formal_loom_timed_call_withdrawal_and_reply_reuse() {
    loom::model(|| {
        let queued = Arc::new(AtomicBool::new(true));
        let token = Arc::new(AtomicUsize::new(1));
        let request = queued.clone();
        let reply = token.clone();
        let server = thread::spawn(move || {
            let accepted = request.swap(false, Ordering::AcqRel);
            let delivered = accepted
                && reply.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire).is_ok();
            (accepted, delivered)
        });
        let withdrawn = queued.swap(false, Ordering::AcqRel);
        let expired = token.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if expired {
            token.store(2, Ordering::Release);
        }
        let (accepted, delivered) = server.join().unwrap();
        assert_ne!(withdrawn, accepted);
        assert_ne!(expired, delivered);
        assert!(!withdrawn || expired);
        assert_eq!(token.load(Ordering::Acquire), if expired { 2 } else { 0 });
    });
}

/// A terminal writer that succeeds in draining the transient writer owns the
/// store even after it releases the lock. The watchdog can still tick between
/// clearing the magic and resetting the hardware.
#[test]
fn formal_loom_crash_store_shutdown_vs_heartbeat() {
    loom::model(|| {
        struct Store {
            sealed: AtomicBool,
            writer: loom::sync::Mutex<()>,
            magic: loom::cell::Cell<usize>,
        }
        impl Store {
            fn finish(&self, value: usize) -> bool {
                if self.sealed.swap(true, Ordering::AcqRel) {
                    return false;
                }
                drop(self.writer.lock().unwrap());
                self.magic.set(value);
                true
            }
        }
        let store = Arc::new(Store {
            sealed: AtomicBool::new(false),
            writer: loom::sync::Mutex::new(()),
            magic: loom::cell::Cell::new(1),
        });
        let tick = store.clone();
        let heartbeat = thread::spawn(move || {
            let _guard = tick.writer.lock().unwrap();
            if !tick.sealed.load(Ordering::Acquire) {
                tick.magic.set(1);
            }
        });
        let crash = store.clone();
        let fatal = thread::spawn(move || crash.finish(2));
        let clean = store.finish(0);
        heartbeat.join().unwrap();
        assert_ne!(clean, fatal.join().unwrap());
        assert_eq!(store.magic.get(), if clean { 0 } else { 2 });
    });
}

/// One full TX ring, one driver drain and no more incoming interrupts.
/// Model NicShmRing::push_tx and take_tx_blocked. A plain producer store
/// instead of the swap can miss the release when the driver goes first.
#[test]
fn nic_full_tx_ring_retries_or_observes_a_wakeup() {
    loom::model(|| {
        let ring = Arc::new((AtomicUsize::new(0), AtomicBool::new(false)));
        let driver = ring.clone();
        let notify = thread::spawn(move || {
            let (tail, blocked) = &*driver;
            tail.store(1, Ordering::Release);
            blocked.swap(false, Ordering::AcqRel)
        });
        let (tail, blocked) = &*ring;
        let mut sent = tail.load(Ordering::Acquire) == 1;
        if !sent {
            blocked.swap(true, Ordering::AcqRel);
            sent = tail.load(Ordering::Acquire) == 1;
            if sent {
                blocked.store(false, Ordering::Release);
            }
        }
        let wake = notify.join().unwrap();
        assert!(sent || wake);
    });
}

/// A driver may stop while netd still has one TX write in flight. Model the
/// final publication in each direction and one nonblocking reconnect attempt.
/// Mirrors NicShmRing::{begin,acknowledge,finish}_disconnect and netd's
/// single-threaded ordering between its last send and the link-down handler.
#[test]
fn nic_reconnect_never_reuses_frames_from_the_previous_link() {
    struct Link {
        up: AtomicBool,
        pending: AtomicBool,
        rx_head: AtomicUsize,
        rx_tail: AtomicUsize,
        tx_head: AtomicUsize,
        tx_tail: AtomicUsize,
    }
    loom::model(|| {
        let link = Arc::new(Link {
            up: AtomicBool::new(true),
            pending: AtomicBool::new(false),
            rx_head: AtomicUsize::new(usize::MAX),
            rx_tail: AtomicUsize::new(usize::MAX),
            tx_head: AtomicUsize::new(42),
            tx_tail: AtomicUsize::new(42),
        });
        let net = link.clone();
        let server = thread::spawn(move || {
            // Already admitted by the previous link-up snapshot.
            net.tx_head.store(43, Ordering::Release);
            if !net.up.load(Ordering::Acquire) && net.pending.load(Ordering::Acquire) {
                let last = net.rx_head.load(Ordering::Acquire);
                net.rx_tail.store(last, Ordering::Release);
                net.pending.store(false, Ordering::Release);
            }
        });
        link.rx_head.store(0, Ordering::Release); // final RX wraps the index
        link.up.store(false, Ordering::Release);
        link.pending.store(true, Ordering::Release);
        if !link.pending.load(Ordering::Acquire) && !link.up.load(Ordering::Acquire) {
            let last = link.tx_head.load(Ordering::Acquire);
            link.tx_tail.store(last, Ordering::Release);
            // Check before join so it cannot hide a missing synchronization.
            assert_eq!(link.rx_tail.load(Ordering::Relaxed), 0);
            assert_eq!(link.tx_tail.load(Ordering::Relaxed), 43);
        }
        server.join().unwrap();
    });
}
