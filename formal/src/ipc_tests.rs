use crate::cap::{CSpace, CapEntry};
use crate::ipc_refs::{claim, index, pin};
use corgos_abi::cap::{CapKind, CapRights, CAP_FIRST_FREE, MAX_CSPACE_SLOTS};
use corgos_abi::ipc::{IpcMsg, IPC_MAX_CAPS};
use corgos_abi::syscall::SysError;

fn entry(kind: CapKind, object_id: u64) -> CapEntry {
    CapEntry {
        kind,
        object_id,
        rights: CapRights::all(),
        ..CapEntry::EMPTY
    }
}

#[test]
fn handoff_is_atomic_at_every_capacity_and_transfer_width() {
    for free in 0..=IPC_MAX_CAPS + 1 {
        let mut cs = CSpace::new();
        let occupied = MAX_CSPACE_SLOTS - CAP_FIRST_FREE as usize - free;
        for i in 0..occupied {
            cs.insert_at(CAP_FIRST_FREE + i as u32, entry(CapKind::Frame, i as u64))
                .unwrap();
        }
        for n in 0..=IPC_MAX_CAPS {
            for reply in [None, Some(entry(CapKind::Reply, 123))] {
                let caps = [entry(CapKind::Frame, 1234); IPC_MAX_CAPS];
                let result = cs.install_ipc(IpcMsg::default(), &caps[..n], reply);
                if n + usize::from(reply.is_some()) > free {
                    assert!(matches!(result, Err(SysError::OutOfMemory)));
                } else {
                    let d = result.unwrap();
                    assert_eq!(d.msg.cap_count as usize, n);
                    assert_eq!(d.reply != 0, reply.is_some());
                    for &id in &d.msg.caps[..n] {
                        assert_eq!(
                            cs.get(id, CapKind::Frame, CapRights::READ)
                                .unwrap()
                                .object_id,
                            1234
                        );
                    }
                    let mut removed = 0;
                    cs.undo_ipc(&d, |_| removed += 1);
                    assert_eq!(removed, n + usize::from(reply.is_some()));
                }
                for i in MAX_CSPACE_SLOTS - free..MAX_CSPACE_SLOTS {
                    assert!(cs.get_any(i as u32).is_err());
                }
            }
        }
    }
}

#[test]
fn copy_failure_leaves_concurrently_replaced_slot_alone() {
    let mut cs = CSpace::new();
    let d = cs
        .install_ipc(
            IpcMsg::default(),
            &[entry(CapKind::Frame, 1)],
            Some(entry(CapKind::Reply, 2)),
        )
        .unwrap();
    let original = cs.delete(d.msg.caps[0]).unwrap();
    cs.insert_at(d.msg.caps[0], original).unwrap();
    let mut aborted = vec![];
    cs.undo_ipc(&d, |e| aborted.push(e.object_id));
    assert_eq!(aborted, [2]);
    assert_eq!(cs.get_any(d.msg.caps[0]).unwrap().object_id, 1);
}

#[test]
fn last_cap_and_last_waiter_control_reuse_across_fork_revoke_and_exit() {
    for kind in [CapKind::Endpoint, CapKind::Notification] {
        for _ in 0..300 {
            let creator = claim(kind).unwrap();
            let id = creator.id;
            let mut parent = CSpace::new();
            let root = parent.alloc_slot(entry(kind, id)).unwrap();
            drop(creator);
            let derived = parent.derive(root, CapRights::all(), Some(0)).unwrap();
            assert_eq!(parent.get_any(derived).unwrap().extra, 0);
            parent.alloc_slot(entry(CapKind::Reply, 123)).unwrap();
            let mut child = parent.clone_for_fork(|_, _| {});
            assert_eq!(parent.revoke_children_with(root, |_| {}).unwrap(), 1);
            parent.delete(root).unwrap();
            parent.drain_replies(|reply| assert_eq!(reply, 123));
            child.drain_replies(|_| panic!("fork copied a one-shot reply"));
            let waiter = pin(kind, id).unwrap();
            child.drain_all(|_| {});
            assert_ne!(index(claim(kind).unwrap().id), index(id));
            drop(waiter);
            assert!(pin(kind, id).is_err());
            let fresh = claim(kind).unwrap();
            assert_eq!(index(fresh.id), index(id));
            assert_ne!(fresh.id, id);
            assert!(pin(kind, id).is_err());
            let stale = [entry(kind, fresh.id), entry(kind, id)];
            assert!(matches!(
                parent.install_ipc(IpcMsg::default(), &stale, None),
                Err(SysError::Revoked)
            ));
            drop(fresh);
            assert!(pin(kind, stale[0].object_id).is_err());
        }
    }
}

/// Replay receiver pressure and delayed copy-out failures against real CSpace
/// slots. A failed transaction must not take any preexisting or reused slot.
#[test]
fn chaos_ipc_late_abort_preserves_replaced_grants_and_reply_slots() {
    let seed: u64 = std::env::var("CORGOS_CHAOS_SEED")
        .map(|s| s.parse().expect("decimal CORGOS_CHAOS_SEED"))
        .unwrap_or(167);
    let mut state = seed;
    let mut draw = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as usize
    };
    let mut cs = CSpace::new();
    const WIDTH: usize = IPC_MAX_CAPS + 1;
    let base = MAX_CSPACE_SLOTS - WIDTH;
    for i in CAP_FIRST_FREE as usize..base {
        cs.insert_at(i as u32, entry(CapKind::Frame, i as u64))
            .unwrap();
    }
    for round in 0..4096 {
        let occupied = draw() & ((1 << WIDTH) - 1);
        let mut expected = [None; WIDTH];
        for (i, slot) in expected.iter_mut().enumerate() {
            if occupied & (1 << i) != 0 {
                let id = (base + i) as u64;
                cs.insert_at(id as u32, entry(CapKind::Frame, id)).unwrap();
                *slot = Some(id);
            }
        }
        let width = draw() % (IPC_MAX_CAPS + 1);
        let reply = (draw() & 1 != 0).then(|| entry(CapKind::Reply, 5001));
        let caps = [entry(CapKind::Frame, 5000); IPC_MAX_CAPS];
        let install = cs.install_ipc(IpcMsg::default(), &caps[..width], reply);
        let needed = width + usize::from(reply.is_some());
        if needed > WIDTH - occupied.count_ones() as usize {
            assert!(
                matches!(install, Err(SysError::OutOfMemory)),
                "seed={seed} round={round}"
            );
        } else {
            let delivery = install.unwrap();
            let mut survivors = 0;
            for &id in delivery.msg.caps[..width]
                .iter()
                .chain([delivery.reply].iter())
            {
                if id != 0 && draw() & 1 != 0 {
                    let replacement = (10_000 + id) as u64;
                    cs.insert_at(id, entry(CapKind::Frame, replacement))
                        .unwrap();
                    expected[id as usize - base] = Some(replacement);
                    survivors += 1;
                }
            }
            let mut removed = 0;
            cs.undo_ipc(&delivery, |_| removed += 1);
            assert_eq!(removed + survivors, needed, "seed={seed} round={round}");
            cs.undo_ipc(&delivery, |_| {
                panic!("repeat abort seed={seed} round={round}")
            });
        }
        for (i, id) in expected.iter().enumerate() {
            let slot = (base + i) as u32;
            assert_eq!(
                cs.get_any(slot).ok().map(|e| e.object_id),
                *id,
                "seed={seed} round={round}"
            );
            if id.is_some() {
                cs.delete(slot).unwrap();
            }
        }
    }
}
