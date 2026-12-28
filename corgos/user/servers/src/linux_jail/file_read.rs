//! Regular-file reads can span several VFS IPC windows. Keep one window in
//! memory at a time, and count only data successfully copied into the guest.
use corgos_abi::posix::{EFAULT, EINVAL, EIO};

/// Bound work in the single posixd dispatcher to the previous maximum readv
/// payload (64 windows of 256 KiB), including when several iovecs are large.
pub(super) const MAX_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn transfer(
    cursor: &mut usize,
    explicit: Option<usize>,
    dst: u64,
    count: usize,
    window: usize,
    mut copy: impl FnMut(usize, u64, usize) -> Result<usize, i32>,
) -> i64 {
    let start = explicit.unwrap_or(*cursor);
    if start > i64::MAX as usize || window == 0 {
        return -EINVAL as i64;
    }
    let count = count.min(MAX_BYTES);
    if dst.checked_add(count as u64).is_none() {
        return -EFAULT as i64;
    }
    let mut done = 0;
    loop {
        // Ask VFS even for count=0 so a write-only descriptor still fails.
        let want = (count - done).min(window);
        let got = match copy(start + done, dst + done as u64, want) {
            Ok(n) if n <= want => n,
            Ok(_) => return if done == 0 { -EIO as i64 } else { done as i64 },
            Err(e) => return if done == 0 { e as i64 } else { done as i64 },
        };
        done += got;
        if explicit.is_none() {
            *cursor = start + done;
        }
        if got < want || done == count {
            return done as i64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: usize = 262_144;

    #[test]
    fn fixdep_header_read_crosses_ipc_window_and_pread_keeps_offset() {
        let mut cursor = 19;
        let mut calls = Vec::new();
        let n = transfer(&mut cursor, None, 0x2000, 290_938, WINDOW, |off, va, len| {
            calls.push((off, va, len));
            Ok(len)
        });
        assert_eq!(n, 290_938);
        assert_eq!(calls, [(19, 0x2000, WINDOW), (19 + WINDOW, 0x42000, 28_794)]);
        assert_eq!(cursor, 19 + 290_938);
        let n = transfer(&mut cursor, Some(7), 0, WINDOW + 99, WINDOW, |off, va, len| {
            assert_eq!(off, 7 + va as usize);
            Ok(len.min((WINDOW + 10).saturating_sub(off)))
        });
        assert_eq!(n, (WINDOW + 3) as i64);
        assert_eq!(cursor, 19 + 290_938);
    }

    #[test]
    fn only_successful_copies_advance_the_description() {
        let mut cursor = 11;
        for err in [-EFAULT, -EIO] {
            let n = transfer(&mut cursor, None, 0, 8, 4, |_, _, _| Err(err));
            assert_eq!(n, err as i64);
            let n = transfer(&mut cursor, None, 0, 8, 4, |_, va, len| {
                if va == 0 { Ok(len) } else { Err(err) }
            });
            assert_eq!(n, 4);
        }
        assert_eq!(cursor, 19);
        assert_eq!(transfer(&mut cursor, None, 0, 8, 4, |_, _, _| Ok(0)), 0);
        assert_eq!(transfer(&mut cursor, None, 0, 0, 4, |_, _, len| Ok(len)), 0);
        assert_eq!(cursor, 19);
    }

    #[test]
    fn guest_lengths_cannot_wrap_or_hold_the_dispatcher_indefinitely() {
        let mut cursor = 0;
        let n = transfer(&mut cursor, None, u64::MAX - 1, 2, WINDOW, |_, _, _| unreachable!());
        assert_eq!(n, -EFAULT as i64);
        let n = transfer(&mut cursor, Some(usize::MAX), 0, 1, WINDOW, |_, _, _| unreachable!());
        assert_eq!(n, -EINVAL as i64);
        let n = transfer(&mut cursor, None, 0, usize::MAX, WINDOW, |_, _, len| Ok(len));
        assert_eq!(n, MAX_BYTES as i64);
        assert_eq!(cursor, MAX_BYTES);
    }
}
