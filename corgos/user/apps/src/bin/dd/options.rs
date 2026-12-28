fn parse_size(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, mult) = match last {
        b'b' | b'B' => (&s[..s.len() - 1], 512u64),
        b'k' | b'K' => (&s[..s.len() - 1], 1024u64),
        b'm' | b'M' => (&s[..s.len() - 1], 1024 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    num_str.parse::<u64>().ok()?.checked_mul(mult)
}

pub struct Options<'a> {
    pub input: Option<&'a str>,
    pub output: Option<&'a str>,
    pub bs: usize,
    pub count: u64,
    pub skip: i64,
    pub seek: i64,
    pub quiet: bool,
}

pub fn parse<'a>(args: impl Iterator<Item = &'a str>) -> Option<Options<'a>> {
    let mut input = None;
    let mut output = None;
    let mut bs = 512;
    let mut count = u64::MAX;
    let mut skip = 0;
    let mut seek = 0;
    let mut quiet = false;
    for arg in args {
        match arg.split_once('=')? {
            ("if", path) if !path.is_empty() => input = Some(path),
            ("of", path) if !path.is_empty() => output = Some(path),
            ("bs", n) => bs = parse_size(n).filter(|n| (1..=4 * 1024 * 1024).contains(n))?,
            ("count", n) => count = parse_size(n)?,
            ("skip", n) => skip = parse_size(n)?,
            ("seek", n) => seek = parse_size(n)?,
            ("status", "none") => quiet = true,
            ("status", "progress") => quiet = false,
            _ => return None,
        }
    }
    Some(Options {
        input,
        output,
        bs: bs as usize,
        count,
        skip: i64::try_from(skip.checked_mul(bs)?).ok()?,
        seek: i64::try_from(seek.checked_mul(bs)?).ok()?,
        quiet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_offsets_and_counts_never_default_to_destructive_values() {
        for bad in [
            "seek=bad",
            "skip=-1",
            "count=",
            "bs=0",
            "bs=5M",
            "seek=18014398509481984",
            "skip=18446744073709551615",
            "of=",
            "seak=1",
        ] {
            assert!(parse(["of=out", bad].into_iter()).is_none(), "{bad}");
        }
    }

    #[test]
    fn offsets_use_final_block_size_and_zero_count_is_explicit() {
        let opts = parse(["seek=3", "count=0", "bs=4K", "skip=2"].into_iter()).unwrap();
        assert_eq!((opts.seek, opts.skip, opts.count), (12288, 8192, 0));
    }
}
