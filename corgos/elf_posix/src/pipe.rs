//! Bounded byte queues shared by pipes and terminal reads.
use alloc::collections::VecDeque;
use corgos_abi::posix::{EAGAIN, SIGINT, SIGTSTP};

/// Deliver at most two contiguous spans. A failed copy leaves the entire
/// prefix available for the next reader, including across a ring wrap.
pub fn read(
    buf: &mut VecDeque<u8>,
    limit: usize,
    copy: impl FnOnce(&[u8], &[u8]) -> Result<(), i32>,
) -> Result<usize, i32> {
    let n = limit.min(buf.len());
    if n > 0 {
        let (first, second) = buf.as_slices();
        let k = n.min(first.len());
        copy(&first[..k], &second[..n - k])?;
        buf.drain(..n);
    }
    Ok(n)
}

/// Inspect only the prefix actually accepted. A control byte in a short
/// write's remaining suffix belongs to the caller until it retries.
pub fn write(
    buf: &mut VecDeque<u8>,
    capacity: usize,
    data: &[u8],
    canonical_pty: bool,
) -> Result<(usize, Option<i32>), i32> {
    let n = data.len().min(capacity.saturating_sub(buf.len()));
    if n == 0 && !data.is_empty() {
        return Err(-EAGAIN);
    }
    let mut bytes = &data[..n];
    let mut signal = None;
    if canonical_pty {
        // The final Ctrl-C or Ctrl-Z cancels everything preceding it.
        if let Some(at) = bytes.iter().rposition(|&b| matches!(b, 3 | 26)) {
            signal = Some(if bytes[at] == 3 { SIGINT } else { SIGTSTP });
            buf.clear();
            bytes = &bytes[at + 1..];
        }
    }
    // Avoid repeated reallocation on bulk writes while keeping small pipes tiny.
    if bytes.len() >= 16384 && buf.capacity() < capacity {
        buf.reserve_exact(capacity - buf.len());
    }
    buf.extend(bytes);
    Ok((n, signal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use corgos_abi::posix::EFAULT;

    #[test]
    fn failed_delivery_is_retryable_including_a_wrapped_prefix() {
        let mut buf = VecDeque::with_capacity(4);
        buf.extend(b"abcd");
        buf.drain(..3);
        buf.extend(b"efg");
        assert!(!buf.as_slices().1.is_empty());
        assert_eq!(read(&mut buf, 3, |_, _| Err(-EFAULT)), Err(-EFAULT));
        assert_eq!(read(&mut buf, 0, |_, _| unreachable!()), Ok(0));
        assert_eq!(
            read(&mut buf, 3, |a, b| {
                assert_eq!([a, b].concat(), b"def");
                Ok(())
            }),
            Ok(3)
        );
        assert_eq!(buf, [b'g']);
    }

    #[test]
    fn canonical_signals_are_applied_once_in_the_accepted_prefix() {
        let mut buf = VecDeque::from(*b"abc");
        let bytes = b"d\x03e\x1af";
        assert_eq!(write(&mut buf, 4, bytes, true), Ok((1, None)));
        assert_eq!(write(&mut buf, 4, &bytes[1..], true), Err(-EAGAIN));
        assert_eq!(buf, *b"abcd");
        buf.clear();
        assert_eq!(
            write(&mut buf, 4, &bytes[1..], true),
            Ok((4, Some(SIGTSTP)))
        );
        assert_eq!(buf, *b"f");
        assert_eq!(write(&mut buf, 4, b"\x03a", false), Ok((2, None)));
        assert_eq!(buf, *b"f\x03a");
    }
}
