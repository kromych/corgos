//! Regular-file I/O can span several VFS IPC windows. Keep one window in
//! memory at a time and count only data delivered to the destination.
use corgos_abi::posix::{EFAULT, EINVAL, EIO};

/// Bound work in the single posixd dispatcher to the previous maximum readv
/// payload (64 windows of 256 KiB), including when several iovecs are large.
pub(super) const MAX_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn read(
    cursor: &mut usize,
    explicit: Option<usize>,
    dst: u64,
    count: usize,
    window: usize,
    copy: impl FnMut(usize, u64, usize) -> Result<usize, i32>,
) -> i64 {
    let n = transfer(explicit.unwrap_or(*cursor), dst, count, window, copy);
    if explicit.is_none() && n > 0 {
        *cursor += n as usize;
    }
    n
}

pub(super) fn write(
    explicit: Option<usize>,
    src: u64,
    count: usize,
    buf: &mut [u8],
    mut fetch: impl FnMut(u64, &mut [u8]) -> Option<usize>,
    mut store: impl FnMut(Option<usize>, &[u8]) -> i64,
) -> i64 {
    transfer(explicit.unwrap_or(0), src, count, buf.len(), |off, va, want| {
        let bytes = &mut buf[..want];
        if fetch(va, bytes) != Some(want) {
            return Err(-EFAULT);
        }
        // Only pwrite supplies offsets. VFS owns append positioning, the
        // shared file cursor, and disk charges for every completed window.
        let n = store(explicit.map(|_| off), bytes);
        if n < 0 { Err(n as i32) } else { Ok(n as usize) }
    })
}

/// A short write ends the syscall, even in the middle of one vector.
pub(super) fn writev(spans: &[(u64, usize)], mut send: impl FnMut(u64, usize) -> i64) -> i64 {
    let mut total = 0;
    for &(addr, len) in spans {
        if len == 0 {
            continue;
        }
        let n = send(addr, len.min(MAX_BYTES - total));
        if n <= 0 {
            return if total == 0 { n } else { total as i64 };
        }
        total += n as usize;
        if total == MAX_BYTES || (n as usize) < len {
            break;
        }
    }
    total as i64
}

fn transfer(
    start: usize,
    addr: u64,
    count: usize,
    window: usize,
    mut copy: impl FnMut(usize, u64, usize) -> Result<usize, i32>,
) -> i64 {
    if start > i64::MAX as usize || (window == 0 && count != 0) {
        return -EINVAL as i64;
    }
    let count = count.min(MAX_BYTES);
    if addr.checked_add(count as u64).is_none() {
        return -EFAULT as i64;
    }
    let mut done = 0;
    loop {
        // Ask VFS even for count=0 so it checks descriptor permissions.
        let want = (count - done).min(window);
        let got = match copy(start + done, addr + done as u64, want) {
            Ok(n) if n <= want => n,
            Ok(_) => return if done == 0 { -EIO as i64 } else { done as i64 },
            Err(e) => return if done == 0 { e as i64 } else { done as i64 },
        };
        done += got;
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
    fn writev_shares_the_budget_and_stops_at_the_first_short_transfer() {
        let spans = [(0, 0), (1, 3), (2, MAX_BYTES), (3, 1)];
        for (second, expected) in [(-EFAULT as i64, 3), (1, 4), ((MAX_BYTES - 3) as i64, MAX_BYTES as i64)] {
            let n = writev(&spans, |addr, len| match (addr, len) {
                (1, 3) => 3,
                (2, size) if size == MAX_BYTES - 3 => second,
                _ => panic!("unexpected vector"),
            });
            assert_eq!(n, expected);
        }
        assert_eq!(writev(&spans, |_, _| -EFAULT as i64), -EFAULT as i64);
    }

    #[test]
    fn ctf_object_write_and_pwrite_cross_two_ipc_boundaries() {
        let size = WINDOW * 2 + 137;
        let src: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut buf = vec![0; WINDOW];
        for explicit in [None, Some(51)] {
            let mut output = Vec::new();
            let n = write(
                explicit, 0x4000, size, &mut buf,
                |addr, bytes| {
                    let start = (addr - 0x4000) as usize;
                    bytes.copy_from_slice(&src[start..start + bytes.len()]);
                    Some(bytes.len())
                },
                |off, bytes| {
                    assert_eq!(off, explicit.map(|base| base + output.len()));
                    output.extend_from_slice(bytes);
                    bytes.len() as i64
                },
            );
            assert_eq!(n, size as i64);
            assert_eq!(output, src);
        }
    }

    #[test]
    fn write_stops_at_short_store_or_guest_fault_and_preserves_progress() {
        let mut buf = [0; 4];
        let fault = |_, _: &mut [u8]| Some(3);
        let ok = |_, bytes: &mut [u8]| Some(bytes.len());
        assert_eq!(write(None, 0, 8, &mut buf, fault, |_, _| unreachable!()), -EFAULT as i64);
        let n = write(None, 0, 8, &mut buf, |va, _| if va == 0 { Some(4) } else { None }, |_, _| 4);
        assert_eq!(n, 4);
        for last in [-EIO as i64, 0, 2] {
            let mut calls = 0;
            let n = write(None, 0, 12, &mut buf, ok, |_, _| {
                calls += 1;
                if calls == 1 { 4 } else { last }
            });
            assert_eq!(calls, 2);
            assert_eq!(n, 4 + last.max(0));
        }
        assert_eq!(write(None, 0, 0, &mut [], ok, |_, _| -EIO as i64), -EIO as i64);
    }

    #[test]
    fn fixdep_header_read_crosses_ipc_window_and_pread_keeps_offset() {
        let mut cursor = 19;
        let mut calls = Vec::new();
        let n = read(&mut cursor, None, 0x2000, 290_938, WINDOW, |off, va, len| {
            calls.push((off, va, len));
            Ok(len)
        });
        assert_eq!(n, 290_938);
        assert_eq!(calls, [(19, 0x2000, WINDOW), (19 + WINDOW, 0x42000, 28_794)]);
        assert_eq!(cursor, 19 + 290_938);
        let n = read(&mut cursor, Some(7), 0, WINDOW + 99, WINDOW, |off, va, len| {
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
            let n = read(&mut cursor, None, 0, 8, 4, |_, _, _| Err(err));
            assert_eq!(n, err as i64);
            let n = read(&mut cursor, None, 0, 8, 4, |_, va, len| {
                if va == 0 { Ok(len) } else { Err(err) }
            });
            assert_eq!(n, 4);
        }
        assert_eq!(cursor, 19);
        assert_eq!(read(&mut cursor, None, 0, 8, 4, |_, _, _| Ok(0)), 0);
        assert_eq!(read(&mut cursor, None, 0, 0, 4, |_, _, len| Ok(len)), 0);
        assert_eq!(cursor, 19);
    }

    #[test]
    fn guest_lengths_cannot_wrap_or_hold_the_dispatcher_indefinitely() {
        let mut cursor = 0;
        let n = read(&mut cursor, None, u64::MAX - 1, 2, WINDOW, |_, _, _| unreachable!());
        assert_eq!(n, -EFAULT as i64);
        let n = read(&mut cursor, Some(usize::MAX), 0, 1, WINDOW, |_, _, _| unreachable!());
        assert_eq!(n, -EINVAL as i64);
        let n = read(&mut cursor, None, 0, usize::MAX, WINDOW, |_, _, len| Ok(len));
        assert_eq!(n, MAX_BYTES as i64);
        assert_eq!(cursor, MAX_BYTES);
    }
}
