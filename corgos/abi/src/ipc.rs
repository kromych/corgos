//! Synchronous endpoint IPC messages and shared-memory submission/completion (`SQ`/`CQ`) ring structures.

use crate::cap::CapId;
use core::sync::atomic::{AtomicU32, Ordering};

pub const IPC_MAX_WORDS: usize = 6;
pub const IPC_MAX_CAPS: usize = 4;
pub const EVENT_SET_MAX: usize = 16;

/// Register-transferred synchronous microkernel IPC message.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IpcMsg {
    pub tag: u64,
    pub badge: u64,
    pub words: [u64; IPC_MAX_WORDS],
    pub caps: [CapId; IPC_MAX_CAPS],
    pub cap_count: u8,
    pub _pad: [u8; 7],
}

/// One entry passed to `SYS_EVENT_WAIT` to wait on up to `EVENT_SET_MAX`
/// Notification or Endpoint capabilities without polling.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct EventWaitItem {
    pub cap: CapId,
    pub kind: u32, // 0 = Notification, 1 = Endpoint readable
    pub user_data: u64,
    pub triggered_badge: u64,
}

/// Lock-free SPSC shared-memory ring header used by event-driven storage,
/// network, and TTY drivers (always paired with kernel Notification doorbells).
#[repr(C, align(64))]
pub struct ShmRingHeader {
    pub capacity: u32, // Power of 2
    pub mask: u32,
    pub head: AtomicU32, // Consumer index
    pub tail: AtomicU32, // Producer index
    pub dropped: AtomicU32,
    pub _pad: [u32; 11],
}

impl ShmRingHeader {
    pub fn init(&self, capacity: u32) {
        debug_assert!(capacity.is_power_of_two());
        // Caller initializes capacity/mask before publishing shared memory.
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
        self.dropped.store(0, Ordering::Release);
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire) == self.tail.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head) >= self.capacity
    }

    #[inline]
    pub fn len(&self) -> u32 {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }
}

/// Generic driver Submission Queue Entry (64 bytes, cache-line aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default)]
pub struct DriverSqe {
    pub req_id: u64,
    pub op: u32,
    pub flags: u32,
    pub lba_or_param: u64,
    pub buf_offset: u64,
    pub buf_len: u32,
    pub extra: u32,
    pub _reserved: [u64; 3],
}

/// Generic driver Completion Queue Entry (32 bytes).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, Default)]
pub struct DriverCqe {
    pub req_id: u64,
    pub status: i32,
    pub bytes_done: u32,
    pub flags: u64,
    pub _reserved: u64,
}
