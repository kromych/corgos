//! Per-process capability table (CSpace) with rights attenuation and local revocation.
//!
//! Limitations: fixed `MAX_CSPACE_SLOTS` slots per process, and `revoke_children_with`
//! revokes descendants only within the caller's own CSpace (transferred copies in other
//! address spaces are not tracked).

extern crate alloc;

use alloc::boxed::Box;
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

pub struct CSpace {
    slots: Box<[CapEntry]>,
}

impl CSpace {
    pub fn new() -> Self {
        Self {
            slots: alloc::vec![CapEntry::EMPTY; MAX_CSPACE_SLOTS].into_boxed_slice(),
        }
    }

    pub fn insert_at(&mut self, slot: CapId, mut entry: CapEntry) -> Result<Option<CapEntry>, SysError> {
        let idx = slot as usize;
        if slot == CAP_NULL || idx >= MAX_CSPACE_SLOTS {
            return Err(SysError::InvalidCap);
        }
        if entry.generation == 0 {
            entry.generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
        }
        let prev = self.slots[idx];
        self.slots[idx] = entry;
        Ok(if prev.is_empty() { None } else { Some(prev) })
    }

    pub fn alloc_slot(&mut self, mut entry: CapEntry) -> Result<CapId, SysError> {
        for idx in (CAP_FIRST_FREE as usize)..MAX_CSPACE_SLOTS {
            if self.slots[idx].is_empty() {
                if entry.generation == 0 {
                    entry.generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
                }
                self.slots[idx] = entry;
                return Ok(idx as CapId);
            }
        }
        Err(SysError::OutOfMemory)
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
            if !e.is_empty() && e.kind != CapKind::Reply {
                dst.slots[i] = e;
                on_copy(i, &e);
            }
        }
        dst
    }
}
