//! Bounded reads of the local Wi-Fi configuration, firmware and board files.

mod read;

use crate::SLOT_VFS_EP;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::PosixOp;
use corgos_abi::syscall::SysError;
use corgos_abi::vm::{VmPerms, PAGE_SIZE};
use corgos_wifi::WifiConfig;
use libcorgo::{heap, sys};

const VFS_CHUNK: usize = 65536;

struct SharedFrame {
    cap: CapId,
    va: u64,
    pages: u64,
}

impl SharedFrame {
    fn new(len: usize) -> Option<Self> {
        let pages = len.div_ceil(PAGE_SIZE);
        let (cap, _) = sys::frame_alloc(pages).ok()?;
        let size = (pages * PAGE_SIZE) as u64;
        let va = heap::reserve_va_range(size);
        let pages = pages as u64;
        let perms = VmPerms::READ | VmPerms::WRITE;
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, perms, pages).is_err() {
            heap::release_va_range(va, size);
            let _ = sys::cap_delete(cap);
            return None;
        }
        Some(Self { cap, va, pages })
    }
}

impl Drop for SharedFrame {
    fn drop(&mut self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, self.pages).is_ok() {
            heap::release_va_range(self.va, self.pages * PAGE_SIZE as u64);
        }
        let _ = sys::cap_delete(self.cap);
    }
}

/// Read credentials before enabling a station driver. No credentials are logged.
pub fn read_config(card: corgos_wifi::WifiCard) -> Option<WifiConfig> {
    let bytes = read_bounded("/etc/wifi.conf", read::CONFIG_LIMIT, 2_000_000_000)?;
    read::config(&bytes, card)
}

/// Each firmware or board file has a single deadline, including VFS restarts.
pub fn vfs_read_all(path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    read_bounded(path, max_bytes, 10_000_000_000)
}

fn read_bounded(path: &str, max_bytes: usize, timeout_ns: u64) -> Option<Vec<u8>> {
    if path.is_empty() || path.len() > PAGE_SIZE || max_bytes == 0 {
        return None;
    }
    let deadline = sys::clock_ns().saturating_add(timeout_ns);
    let name = SharedFrame::new(path.len())?;
    // SAFETY: the fresh mapping is writable and holds at least path.len() bytes.
    unsafe { core::ptr::copy_nonoverlapping(path.as_ptr(), name.va as *mut u8, path.len()) };
    let chunk = VFS_CHUNK.min(max_bytes);
    let buf = SharedFrame::new(chunk)?;
    let mut req = IpcMsg {
        tag: PosixOp::Read as u64,
        cap_count: 2,
        ..IpcMsg::default()
    };
    req.words[0] = path.len() as u64;
    req.caps[0] = name.cap;
    req.caps[1] = buf.cap;
    read::read_file(max_bytes, chunk, |offset, dst| {
        req.words[1] = offset as u64;
        req.words[2] = dst.len() as u64;
        let reply = loop {
            let remaining = deadline.checked_sub(sys::clock_ns())?;
            match sys::ipc_call_timeout(SLOT_VFS_EP, &req, remaining) {
                Ok(reply) => break reply,
                // As in ipc_call_resilient, allow vfsd to restart.
                Err(SysError::Revoked) => sys::thread_sleep_ns(50_000_000),
                Err(_) => return None,
            }
        };
        let n = reply.words[0] as usize;
        let dst = dst.get_mut(..n)?;
        // SAFETY: VFS has replied, n <= dst capacity <= chunk, and buf is mapped.
        dst.copy_from_slice(unsafe { core::slice::from_raw_parts(buf.va as *const u8, n) });
        Some(n)
    })
}
