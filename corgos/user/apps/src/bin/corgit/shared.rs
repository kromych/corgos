//! One control page inherited by the Corgit workers. Anonymous pages
//! become private on write, so use an explicit shared frame here.
use core::{
    mem::{align_of, size_of},
    ops::Deref,
};
use corgos_abi::{
    cap::{CapId, CAP_SELF_ASPACE},
    posix::{ECHILD, SIGKILL, WNOHANG},
    vm::{VmPerms, PAGE_SIZE},
};
use libcorgo::{heap, sys};
use libposix as posix;

// A failed signal IPC must not turn a timeout into an unbounded wait.
// Check ownership before retrying, including after a lost waitpid reply.
pub(super) fn cancel_child(pid: i32) {
    let mut sent = false;
    for _ in 0..100 {
        match posix::waitpid(pid, WNOHANG) {
            Ok((0, _)) if !sent => {
                sent = posix::kill(pid as u32, SIGKILL) == 0;
                if sent {
                    continue;
                }
            }
            Ok((0, _)) => (),
            Ok(_) => return,
            Err(e) if e == -ECHILD => return,
            Err(_) => (),
        }
        sys::thread_sleep_ns(10_000_000);
    }
}

pub(super) struct Page<T> {
    ptr: *const T,
    cap: CapId,
}

impl<T: Send + Sync + 'static> Page<T> {
    pub(super) fn new(value: T) -> Option<Self> {
        const {
            assert!(size_of::<T>() <= PAGE_SIZE && align_of::<T>() <= PAGE_SIZE);
            assert!(!core::mem::needs_drop::<T>());
        }
        let (cap, _) = sys::frame_alloc(1).ok()?;
        let va = heap::reserve_va_range(PAGE_SIZE as u64);
        let perms = VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED;
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, perms, 1).is_err() {
            heap::release_va_range(va, PAGE_SIZE as u64);
            let _ = sys::cap_delete(cap);
            return None;
        }
        let ptr = va as *mut T;
        // SAFETY: this fresh page is writable, aligned and large enough for
        // T. Initialize it before forking or returning any references.
        unsafe { ptr.write(value) };
        Some(Self { ptr, cap })
    }
}

impl<T> Deref for Page<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the mapping lasts until this process drops Page. Only
        // shared references escape. All cross-process updates use atomics.
        unsafe { &*self.ptr }
    }
}

impl<T> Drop for Page<T> {
    fn drop(&mut self) {
        let va = self.ptr as u64;
        if sys::vm_unmap(CAP_SELF_ASPACE, va, 1).is_ok() {
            heap::release_va_range(va, PAGE_SIZE as u64);
        }
        let _ = sys::cap_delete(self.cap);
    }
}
