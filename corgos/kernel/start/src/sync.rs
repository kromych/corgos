//! Spinlock wrappers (`CheckedMutex`, `CheckedIrqMutex`) with runtime deadlock checks.
//!
//! Each lock checks two conditions while spinning so lockups panic with the lock name and
//! CPU IDs instead of hanging silently:
//! 1. Same-CPU re-entrancy (`owner_cpu == current_cpu`), catching recursive or ISR self-deadlock.
//! 2. Bounded spin limit (`MAX_LOCK_SPINS`), catching cross-CPU lock-order stalls.
//!
//! Limitation: `MAX_LOCK_SPINS` is a fixed iteration count rather than a calibrated timeout.

use crate::percpu::current_cpu_id;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};
use spin::{Mutex, MutexGuard};

const NO_OWNER: u32 = u32::MAX;
const MAX_LOCK_SPINS: u32 = 50_000_000;

/// Spinlock with instant same-CPU self-deadlock assertion and bounded stall timeout assertion.
pub struct CheckedMutex<T> {
    name: &'static str,
    owner_cpu: AtomicU32,
    inner: Mutex<T>,
}

pub struct CheckedMutexGuard<'a, T> {
    owner_cpu: &'a AtomicU32,
    guard: ManuallyDrop<MutexGuard<'a, T>>,
}

impl<T> CheckedMutex<T> {
    pub const fn new(name: &'static str, val: T) -> Self {
        Self {
            name,
            owner_cpu: AtomicU32::new(NO_OWNER),
            inner: Mutex::new(val),
        }
    }

    #[inline]
    pub fn lock(&self) -> CheckedMutexGuard<'_, T> {
        let me = current_cpu_id();
        let mut spins = 0u32;
        loop {
            if let Some(g) = self.inner.try_lock() {
                self.owner_cpu.store(me, Ordering::Release);
                return CheckedMutexGuard {
                    owner_cpu: &self.owner_cpu,
                    guard: ManuallyDrop::new(g),
                };
            }
            let holder = self.owner_cpu.load(Ordering::Acquire);
            assert!(
                holder != me,
                "SELF-DEADLOCK on kernel lock '{}' on CPU {}!",
                self.name,
                me
            );
            spins += 1;
            assert!(
                spins < MAX_LOCK_SPINS,
                "LOCK STALL TIMEOUT on kernel lock '{}' on CPU {} (held by CPU {})!",
                self.name,
                me,
                holder
            );
            core::hint::spin_loop();
        }
    }
}

impl<T> Deref for CheckedMutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for CheckedMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for CheckedMutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.owner_cpu.store(NO_OWNER, Ordering::Release);
        // SAFETY: `self.guard` is dropped exactly once here in `Drop`.
        unsafe {
            ManuallyDrop::drop(&mut self.guard);
        }
    }
}

/// IRQ-safe spinlock that masks local IRQs before acquiring the lock, checks for
/// self-deadlock and spin timeout, and restores IRQs only after releasing the lock.
pub struct CheckedIrqMutex<T> {
    name: &'static str,
    owner_cpu: AtomicU32,
    inner: Mutex<T>,
}

pub struct CheckedIrqMutexGuard<'a, T> {
    owner_cpu: &'a AtomicU32,
    guard: ManuallyDrop<MutexGuard<'a, T>>,
    saved_irq: u64,
}

impl<T> CheckedIrqMutex<T> {
    pub const fn new(name: &'static str, val: T) -> Self {
        Self {
            name,
            owner_cpu: AtomicU32::new(NO_OWNER),
            inner: Mutex::new(val),
        }
    }

    #[inline]
    pub fn lock(&self) -> CheckedIrqMutexGuard<'_, T> {
        let saved_irq = crate::arch::irq_save_disable();
        let me = current_cpu_id();
        let mut spins = 0u32;
        loop {
            if let Some(g) = self.inner.try_lock() {
                self.owner_cpu.store(me, Ordering::Release);
                return CheckedIrqMutexGuard {
                    owner_cpu: &self.owner_cpu,
                    guard: ManuallyDrop::new(g),
                    saved_irq,
                };
            }
            let holder = self.owner_cpu.load(Ordering::Acquire);
            assert!(
                holder != me,
                "SELF-DEADLOCK on IRQ-safe kernel lock '{}' on CPU {}!",
                self.name,
                me
            );
            spins += 1;
            assert!(
                spins < MAX_LOCK_SPINS,
                "LOCK STALL TIMEOUT on IRQ-safe kernel lock '{}' on CPU {} (held by CPU {})!",
                self.name,
                me,
                holder
            );
            core::hint::spin_loop();
        }
    }

    #[inline]
    pub fn try_lock(&self) -> Option<CheckedIrqMutexGuard<'_, T>> {
        let saved_irq = crate::arch::irq_save_disable();
        if let Some(g) = self.inner.try_lock() {
            self.owner_cpu.store(current_cpu_id(), Ordering::Release);
            Some(CheckedIrqMutexGuard {
                owner_cpu: &self.owner_cpu,
                guard: ManuallyDrop::new(g),
                saved_irq,
            })
        } else {
            crate::arch::irq_restore(saved_irq);
            None
        }
    }
}

impl<T> Deref for CheckedIrqMutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for CheckedIrqMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for CheckedIrqMutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.owner_cpu.store(NO_OWNER, Ordering::Release);
        // SAFETY: `self.guard` is dropped before restoring local IRQs.
        unsafe {
            ManuallyDrop::drop(&mut self.guard);
        }
        crate::arch::irq_restore(self.saved_irq);
    }
}
