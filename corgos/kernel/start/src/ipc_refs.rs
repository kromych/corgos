//! Lifetime of reusable Endpoint and Notification slots.
//!
//! Capabilities and operations using a slot hold strong references. Cached IDs
//! (IRQ bindings, exit watches and fault routes) are weak. They may acquire a
//! reference only while the same generation is live. One CAS checks both fields.

use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::cap::CapKind;
use corgos_abi::syscall::SysError;

pub const SLOTS: usize = 256;
const GENERATION: u64 = 1 << 32;
const COUNT: u64 = GENERATION - 1;

struct Slot(AtomicU64);

static ENDPOINTS: [Slot; SLOTS] = [const { Slot(AtomicU64::new(0)) }; SLOTS];
static NOTIFICATIONS: [Slot; SLOTS] = [const { Slot(AtomicU64::new(0)) }; SLOTS];

fn pool(kind: CapKind) -> Option<&'static [Slot; SLOTS]> {
    match kind {
        CapKind::Endpoint => Some(&ENDPOINTS),
        CapKind::Notification => Some(&NOTIFICATIONS),
        _ => None,
    }
}

pub fn index(id: u64) -> usize {
    (id & COUNT) as usize
}

pub struct Pin {
    slot: &'static Slot,
    pub id: u64,
}

impl Drop for Pin {
    fn drop(&mut self) {
        self.slot.0.fetch_sub(1, Ordering::Release);
    }
}

pub fn claim(kind: CapKind) -> Result<Pin, SysError> {
    for (idx, slot) in pool(kind)
        .ok_or(SysError::InvalidArg)?
        .iter()
        .enumerate()
        .skip(1)
    {
        let old = slot.0.load(Ordering::Relaxed);
        if old & COUNT != 0 {
            continue;
        }
        // Retire a slot on generation exhaustion to avoid aliasing any old ID.
        let Some(generation) = old.checked_add(GENERATION) else {
            continue;
        };
        if slot
            .0
            .compare_exchange(old, generation | 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(Pin {
                slot,
                id: generation | idx as u64,
            });
        }
    }
    Err(SysError::OutOfMemory)
}

pub fn pin(kind: CapKind, id: u64) -> Result<Pin, SysError> {
    let slot = pool(kind)
        .and_then(|p| p.get(index(id)))
        .ok_or(SysError::InvalidCap)?;
    slot.0
        .try_update(Ordering::Acquire, Ordering::Relaxed, |state| {
            let count = state & COUNT;
            if (state ^ id) & !COUNT == 0 && count > 0 && count < COUNT {
                Some(state + 1)
            } else {
                None
            }
        })
        .map_err(|_| SysError::Revoked)?;
    Ok(Pin { slot, id })
}

/// Each occupied CSpace slot owns one reference, released by removal or replacement.
pub fn retain_cap(kind: CapKind, id: u64) -> Result<(), SysError> {
    if pool(kind).is_some() {
        core::mem::forget(pin(kind, id)?);
    }
    Ok(())
}

pub fn release_cap(kind: CapKind, id: u64) {
    if let Some(pool) = pool(kind) {
        drop(Pin {
            slot: &pool[index(id)],
            id,
        });
    }
}
