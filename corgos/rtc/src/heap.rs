//! Supply allocation for the private C archive using the application's normal
//! quota. Keep a 16-byte header so free can recover the exact Rust layout.
use alloc::alloc::{alloc, alloc_zeroed, dealloc, Layout};
use core::ptr::null_mut;

fn reserve(bytes: usize, zero: bool) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(bytes.saturating_add(16), 16) else {
        return null_mut();
    };
    // SAFETY: A valid nonempty layout reserves an aligned header, followed by
    // at least bytes bytes. The caller becomes the sole owner of the result.
    unsafe {
        let base = if zero {
            alloc_zeroed(layout)
        } else {
            alloc(layout)
        };
        if base.is_null() {
            return base;
        }
        base.cast::<usize>().write(layout.size());
        base.add(16)
    }
}

#[no_mangle]
extern "C" fn malloc(bytes: usize) -> *mut u8 {
    reserve(bytes, false)
}

#[no_mangle]
extern "C" fn calloc(count: usize, size: usize) -> *mut u8 {
    reserve(count.saturating_mul(size), true)
}

#[no_mangle]
extern "C" fn free(p: *mut u8) {
    if p.is_null() {
        return;
    }
    // SAFETY: The only callers are the linked C libraries, which return
    // unmodified malloc/calloc pointers exactly once. See reserve above.
    unsafe {
        let base = p.sub(16);
        let size = base.cast::<usize>().read();
        dealloc(base, Layout::from_size_align_unchecked(size, 16));
    }
}
