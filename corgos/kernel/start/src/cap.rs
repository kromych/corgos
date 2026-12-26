//! Per-process capability table (CSpace) with rights attenuation and local revocation.
//!
//! Limitations: fixed `MAX_CSPACE_SLOTS` slots per process, and `revoke_children_with`
//! revokes descendants only within the caller's own CSpace (transferred copies in other
//! address spaces are not tracked).

extern crate alloc;

use crate::ipc_refs;
use alloc::boxed::Box;
use corgos_abi::ipc::{IpcMsg, IPC_MAX_CAPS};
use core::sync::atomic::{AtomicU32, Ordering};
use corgos_abi::cap::{CapId, CapKind, CapRights, CAP_FIRST_FREE, CAP_NULL, MAX_CSPACE_SLOTS};
use corgos_abi::syscall::SysError;

static NEXT_GEN: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone, Copy)]
pub struct CapEntry {
    pub kind: CapKind,
    pub rights: CapRights,
    pub object_id: u64,
    pub badge: u64,
    pub extra: u64, // Size/port-len for MMIO/IoPort/Frame/DmaFrame
    pub generation: u32,
    pub parent_gen: u32,
}

impl CapEntry {
    pub const EMPTY: Self = Self {
        kind: CapKind::Empty,
        rights: CapRights::empty(),
        object_id: 0,
        badge: 0,
        extra: 0,
        generation: 0,
        parent_gen: 0,
    };

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.kind == CapKind::Empty
    }
}

/// Keep slot identities until the message has been copied to the receiving task.
#[derive(Default, Clone, Copy)]
pub struct Delivery {
    pub msg: IpcMsg,
    pub reply: CapId,
    pub(crate) generations: [u32; IPC_MAX_CAPS + 1],
}

pub struct CSpace {
    slots: Box<[CapEntry]>,
    // Copies share revocation ancestry but each installation has its own identity.
    installs: Box<[u32]>,
}

impl CSpace {
    pub fn new() -> Self {
        Self {
            slots: alloc::vec![CapEntry::EMPTY; MAX_CSPACE_SLOTS].into_boxed_slice(),
            installs: alloc::vec![0; MAX_CSPACE_SLOTS].into_boxed_slice(),
        }
    }

    pub fn insert_at(&mut self, slot: CapId, mut entry: CapEntry) -> Result<Option<CapEntry>, SysError> {
        let idx = slot as usize;
        if slot == CAP_NULL || idx >= MAX_CSPACE_SLOTS {
            return Err(SysError::InvalidCap);
        }
        ipc_refs::retain_cap(entry.kind, entry.object_id)?;
        if entry.generation == 0 {
            entry.generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
        }
        let prev = self.slots[idx];
        self.slots[idx] = entry;
        self.installs[idx] = self.installs[idx].wrapping_add(1);
        ipc_refs::release_cap(prev.kind, prev.object_id);
        Ok(if prev.is_empty() { None } else { Some(prev) })
    }

    pub fn alloc_slot(&mut self, entry: CapEntry) -> Result<CapId, SysError> {
        let idx = self.next_free(CAP_FIRST_FREE as usize)?;
        self.insert_at(idx as CapId, entry)?;
        Ok(idx as CapId)
    }

    fn next_free(&self, start: usize) -> Result<usize, SysError> {
        (start..self.slots.len())
            .find(|&i| self.slots[i].is_empty())
            .ok_or(SysError::OutOfMemory)
    }

    /// Reserve the entire handoff, including the one-shot reply. One forward scan,
    /// no heap allocation. The caller holds the CSpace write lock throughout.
    pub fn install_ipc(
        &mut self,
        msg: IpcMsg,
        caps: &[CapEntry],
        reply: Option<CapEntry>,
    ) -> Result<Delivery, SysError> {
        if caps.len() > IPC_MAX_CAPS {
            return Err(SysError::InvalidArg);
        }
        let mut delivery = Delivery { msg, ..Delivery::default() };
        delivery.msg.cap_count = 0;
        let mut next = CAP_FIRST_FREE as usize;
        for (i, &entry) in caps.iter().chain(reply.iter()).enumerate() {
            let result = self.next_free(next).and_then(|idx| {
                self.insert_at(idx as CapId, entry)?;
                Ok(idx)
            });
            let idx = match result {
                Ok(idx) => idx,
                Err(err) => {
                    self.undo_ipc(&delivery, |_| {});
                    return Err(err);
                }
            };
            delivery.generations[i] = self.installs[idx];
            if i == caps.len() {
                delivery.reply = idx as CapId;
            } else {
                delivery.msg.caps[i] = idx as CapId;
                delivery.msg.cap_count += 1;
            }
            next = idx + 1;
        }
        Ok(delivery)
    }

    pub fn undo_ipc(&mut self, delivery: &Delivery, mut removed: impl FnMut(CapEntry)) {
        let slots = &delivery.msg.caps[..delivery.msg.cap_count as usize];
        for (i, &id) in slots.iter().chain([delivery.reply].iter()).enumerate() {
            if id != CAP_NULL && self.installs[id as usize] == delivery.generations[i] {
                if let Ok(entry) = self.delete(id) {
                    removed(entry);
                }
            }
        }
    }

    pub fn get(
        &self,
        cap: CapId,
        expected_kind: CapKind,
        required_rights: CapRights,
    ) -> Result<CapEntry, SysError> {
        let idx = cap as usize;
        if cap == CAP_NULL || idx >= MAX_CSPACE_SLOTS {
            return Err(SysError::InvalidCap);
        }
        let entry = self.slots[idx];
        if entry.kind != expected_kind {
            return Err(SysError::InvalidCap);
        }
        if !entry.rights.authorizes(required_rights) {
            return Err(SysError::AccessDenied);
        }
        Ok(entry)
    }

    pub fn get_any(&self, cap: CapId) -> Result<CapEntry, SysError> {
        let idx = cap as usize;
        if cap == CAP_NULL || idx >= MAX_CSPACE_SLOTS {
            return Err(SysError::InvalidCap);
        }
        let entry = self.slots[idx];
        if entry.is_empty() {
            return Err(SysError::InvalidCap);
        }
        Ok(entry)
    }

    /// Derive a new capability with strictly attenuated rights (`R' = R & mask <= R`).
    ///
    /// Badge immutability: only an unbadged capability (`entry.badge == 0`) may mint a new badge.
    /// Once a capability carries a non-zero badge, any attempt to alter it via `derive` fails
    /// with `SysError::AccessDenied`, preventing badge spoofing across processes.
    pub fn derive(
        &mut self,
        src: CapId,
        mask: CapRights,
        new_badge: Option<u64>,
    ) -> Result<CapId, SysError> {
        let entry = self.get_any(src)?;
        if !entry.rights.contains(CapRights::DERIVE) {
            return Err(SysError::AccessDenied);
        }
        let badge = match (entry.badge, new_badge) {
            (0, Some(b)) => b,
            (0, None) => 0,
            (existing, None) => existing,
            (existing, Some(requested)) if requested == existing => existing,
            (_, Some(_)) => return Err(SysError::AccessDenied),
        };
        let derived = CapEntry {
            kind: entry.kind,
            rights: entry.rights.attenuate(mask),
            object_id: entry.object_id,
            badge,
            extra: entry.extra,
            generation: NEXT_GEN.fetch_add(1, Ordering::Relaxed),
            parent_gen: entry.generation,
        };
        self.alloc_slot(derived)
    }

    pub fn delete(&mut self, cap: CapId) -> Result<CapEntry, SysError> {
        let idx = cap as usize;
        if cap == CAP_NULL || idx >= MAX_CSPACE_SLOTS {
            return Err(SysError::InvalidCap);
        }
        let old = self.slots[idx];
        if old.is_empty() {
            return Err(SysError::InvalidCap);
        }
        self.slots[idx] = CapEntry::EMPTY;
        ipc_refs::release_cap(old.kind, old.object_id);
        Ok(old)
    }

    /// Revoke all local capabilities derived directly or transitively from `cap`, invoking
    /// `on_remove` for every revoked entry so external object references stay balanced.
    pub fn revoke_children_with(
        &mut self,
        cap: CapId,
        mut on_remove: impl FnMut(CapEntry),
    ) -> Result<usize, SysError> {
        let root = self.get_any(cap)?;
        if !root.rights.contains(CapRights::REVOKE) {
            return Err(SysError::AccessDenied);
        }
        let mut revoked = 0usize;
        let mut target_gens = alloc::vec![0u32; MAX_CSPACE_SLOTS];
        let mut q_len = 1usize;
        target_gens[0] = root.generation;
        let mut q_pos = 0usize;

        while q_pos < q_len {
            let parent_g = target_gens[q_pos];
            q_pos += 1;
            for slot in self.slots.iter_mut() {
                if !slot.is_empty() && slot.parent_gen == parent_g {
                    if q_len < MAX_CSPACE_SLOTS {
                        target_gens[q_len] = slot.generation;
                        q_len += 1;
                    }
                    let old = *slot;
                    *slot = CapEntry::EMPTY;
                    ipc_refs::release_cap(old.kind, old.object_id);
                    on_remove(old);
                    revoked += 1;
                }
            }
        }
        Ok(revoked)
    }

    pub fn drain_all(&mut self, mut f: impl FnMut(CapEntry)) {
        for slot in self.slots.iter_mut() {
            if !slot.is_empty() {
                let old = *slot;
                *slot = CapEntry::EMPTY;
                ipc_refs::release_cap(old.kind, old.object_id);
                f(old);
            }
        }
    }

    pub fn drain_replies(&mut self, mut f: impl FnMut(u64)) {
        for slot in self.slots.iter_mut() {
            if slot.kind == CapKind::Reply {
                let id = slot.object_id;
                *slot = CapEntry::EMPTY;
                f(id);
            }
        }
    }

    pub fn clone_for_fork(&self, mut on_copy: impl FnMut(usize, &CapEntry)) -> Self {
        let mut dst = Self::new();
        for i in 1..MAX_CSPACE_SLOTS {
            let e = self.slots[i];
            // The child may drop credentials before its parent binds the new
            // address space. posixd issues client grants only after ForkBind.
            use corgos_abi::cap::{CAP_AUDIO_ENDPOINT, CAP_GFX_ENDPOINT};
            if e.kind == CapKind::PerfReader
                || (e.kind == CapKind::Endpoint && matches!(i as CapId, CAP_AUDIO_ENDPOINT | CAP_GFX_ENDPOINT))
            {
                continue;
            }
            if !e.is_empty() && e.kind != CapKind::Reply {
                // The source CSpace still owns this slot while its read lock is held.
                ipc_refs::retain_cap(e.kind, e.object_id).expect("live fork capability");
                dst.slots[i] = e;
                on_copy(i, &e);
            }
        }
        dst
    }
}
