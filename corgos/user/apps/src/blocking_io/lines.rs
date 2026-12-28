use alloc::vec::Vec;
use corgos_abi::posix::{EINVAL, EMSGSIZE};

pub fn scan(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, i32>,
    limit: usize,
    mut visit: impl FnMut(&str) -> Result<bool, i32>,
) -> Result<(), i32> {
    let mut buf = [0; 8192];
    let mut line = Vec::new();
    loop {
        let n = read(&mut buf)?;
        if n == 0 {
            if !line.is_empty() {
                visit(core::str::from_utf8(&line).map_err(|_| -EINVAL)?)?;
            }
            return Ok(());
        }
        for part in buf[..n].split_inclusive(|&b| b == b'\n') {
            let end = part.strip_suffix(b"\n");
            let bytes = end.unwrap_or(part);
            if bytes.len() > limit - line.len() {
                return Err(-EMSGSIZE);
            }
            line.extend_from_slice(bytes);
            if end.is_some() {
                let text = core::str::from_utf8(&line).map_err(|_| -EINVAL)?;
                if !visit(text.strip_suffix('\r').unwrap_or(text))? {
                    return Ok(());
                }
                line.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_utf8_crlf_empty_and_unterminated_lines() {
        let data = "# first\n\n€cho\r\nend".as_bytes();
        for size in 1..=data.len() {
            let mut chunks = data.chunks(size);
            let mut expected = ["# first", "", "€cho", "end"].into_iter();
            scan(
                |buf| {
                    let chunk = chunks.next().unwrap_or_default();
                    buf[..chunk.len()].copy_from_slice(chunk);
                    Ok(chunk.len())
                },
                7,
                |line| {
                    assert_eq!(expected.next(), Some(line));
                    Ok(true)
                },
            )
            .unwrap();
            assert!(expected.next().is_none());
        }
    }

    #[test]
    fn only_complete_lines_on_error_and_no_read_after_early_exit() {
        for (input, result) in [
            (&b"abc"[..], Err(-5)),
            (&b"abcd"[..], Err(-EMSGSIZE)),
            (&b"\xff\n"[..], Err(-EINVAL)),
            (&b"ok\n"[..], Ok(())),
        ] {
            let mut pending = Some(input);
            assert_eq!(
                scan(
                    |buf| {
                        let bytes = pending.take().ok_or(-5)?;
                        buf[..bytes.len()].copy_from_slice(bytes);
                        Ok(bytes.len())
                    },
                    3,
                    |line| {
                        assert_eq!(line, "ok");
                        Ok(false)
                    }
                ),
                result
            );
        }
    }
}
