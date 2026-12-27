//! Conservative three-way text merge. Describe both sides as edits to
//! base lines and accept only disjoint or identical edits. Split inclusive
//! of LF so missing final newlines and CRLF survive unchanged.

use alloc::{vec, vec::Vec};

const MAX_FILE: usize = 256 * 1024;
const MAX_LINES: usize = 4096;
const MAX_CELLS: usize = 1_048_576;

#[derive(PartialEq)]
pub(crate) struct Edit<'a> {
    pub start: usize,
    pub end: usize,
    pub lines: &'a [&'a [u8]],
}

fn lines(data: &[u8]) -> Option<Vec<&[u8]>> {
    if data.len() > MAX_FILE || data.contains(&0) || core::str::from_utf8(data).is_err() {
        return None;
    }
    let lines: Vec<_> = data
        .split_inclusive(|b| *b == b'\n')
        .take(MAX_LINES + 1)
        .collect();
    (lines.len() <= MAX_LINES).then_some(lines)
}

/// Trim identical margins before allocating a bounded suffix-LCS table.
pub(crate) fn edits<'a>(
    base: &[&[u8]],
    side: &'a [&'a [u8]],
    budget: &mut usize,
) -> Option<Vec<Edit<'a>>> {
    let prefix = base.iter().zip(side).take_while(|(a, b)| a == b).count();
    let mut a = &base[prefix..];
    let mut b = &side[prefix..];
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    a = &a[..a.len() - suffix];
    b = &b[..b.len() - suffix];
    let stride = b.len() + 1;
    let cells = (a.len() + 1) * stride;
    if cells > MAX_CELLS {
        return None;
    }
    *budget = budget.checked_sub(cells)?;
    let mut lengths = vec![0u16; cells];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            let pos = i * stride + j;
            lengths[pos] = if a[i] == b[j] {
                lengths[pos + stride + 1] + 1
            } else {
                lengths[pos + stride].max(lengths[pos + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
            continue;
        }
        let (old, new) = (i, j);
        while i < a.len() || j < b.len() {
            if i < a.len() && j < b.len() && a[i] == b[j] {
                break;
            }
            let pos = i * stride + j;
            if j == b.len() || (i < a.len() && lengths[pos + stride] >= lengths[pos + 1]) {
                i += 1;
            } else {
                j += 1;
            }
        }
        out.push(Edit {
            start: old + prefix,
            end: i + prefix,
            lines: &b[new..j],
        });
    }
    Some(out)
}

pub(crate) fn combine(
    base: &[u8],
    left: &[u8],
    right: &[u8],
    budget: &mut usize,
) -> Option<Vec<u8>> {
    let (base, left, right) = (lines(base)?, lines(left)?, lines(right)?);
    let mut all = edits(&base, &left, budget)?;
    all.extend(edits(&base, &right, budget)?);
    all.sort_by_key(|e| e.start);
    all.dedup();
    let mut out = Vec::new();
    let mut cursor = 0;
    for (i, edit) in all.iter().enumerate() {
        // Adjacent changes without a shared line of context require review.
        if i != 0 && edit.start <= cursor {
            return None;
        }
        for line in base[cursor..edit.start].iter().chain(edit.lines) {
            out.extend_from_slice(line);
        }
        cursor = edit.end;
    }
    for line in &base[cursor..] {
        out.extend_from_slice(line);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separated_edits_insertions_shared_edits_and_final_newlines() {
        let mut budget = MAX_CELLS;
        assert_eq!(
            combine(
                b"a\nb\nc\nd\ne",
                b"A\nb\nc\nd\nE",
                b"a\nb\nC\nd\ne",
                &mut budget
            )
            .unwrap(),
            b"A\nb\nC\nd\nE"
        );
        assert_eq!(
            combine(
                b"a\r\nb\r\nc",
                b"before\na\r\nb\r\nc",
                b"a\r\nb\r\n",
                &mut budget
            )
            .unwrap(),
            b"before\na\r\nb\r\n"
        );
        assert_eq!(
            combine(b"a\nb\nc", b"A\nb\nc", b"A\nb\nC", &mut budget).unwrap(),
            b"A\nb\nC"
        );
        assert!(combine(b"x", b"a", b"b", &mut budget).is_none());
        assert!(combine(b"a\nb", b"a\nX\nb", b"a\nY\nb", &mut budget).is_none());
        assert!(combine(b"x\0y", b"x", b"y", &mut budget).is_none());
        assert!(combine(b"a\nb", b"A\nb", b"a\nB", &mut budget).is_none());
        budget = 1;
        assert!(combine(b"a\nb\nc", b"A\nb\nc", b"a\nb\nC", &mut budget).is_none());
    }
}
