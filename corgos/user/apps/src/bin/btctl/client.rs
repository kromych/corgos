//! Read a bounded daemon response without mixing snapshots or slots.
use alloc::{string::String, vec::Vec};
use corgos_abi::{bt_control as ctl, cap::CAP_POSIX_ENDPOINT, ipc::IpcMsg, posix::*};
use libcorgo::sys;

pub(super) fn call(mut request: IpcMsg) -> Result<String, i32> {
    let slot = request.words[4];
    let mut bytes = Vec::new();
    let mut expected = None;
    loop {
        let reply = sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, &request, 2_500_000_000)
            .map_err(|_| -ETIMEDOUT)?;
        if reply.cap_count != 0 {
            for &cap in reply.caps.iter().take(reply.cap_count as usize) {
                let _ = sys::cap_delete(cap);
            }
            return Err(-EIO);
        }
        let [status, serial, count, _, _, _] = reply.words;
        if status != 0 {
            return Err(i32::try_from(status as i64).unwrap_or(-EIO));
        }
        let len = count as usize;
        if serial == 0
            || !(1..=ctl::MAX_RESPONSE).contains(&len)
            || expected.is_some_and(|prev| prev != (serial, count))
        {
            return Err(-EIO);
        }
        expected = Some((serial, count));
        for word in &reply.words[3..] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        if bytes.len() >= len {
            bytes.truncate(len);
            return String::from_utf8(bytes).map_err(|_| -EIO);
        }
        request = ctl::request(ctl::MORE, serial, bytes.len() as u64, 0);
        request.words[4] = slot;
    }
}
