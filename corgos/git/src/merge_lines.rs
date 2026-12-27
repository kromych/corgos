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

/// Render this side of one overlap group, including the unchanged lines
/// between its edits. Insertions consume no base lines.
fn section(base: &[&[u8]], mut start: usize, end: usize, edits: &[Edit<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for edit in edits {
        for line in base[start..edit.start].iter().chain(edit.lines) {
            out.extend_from_slice(line);
        }
        start = edit.end;
    }
    for line in &base[start..end] {
        out.extend_from_slice(line);
    }
    out
}

/// Prepare an editable template, never the committed result. Follow the
/// same adjacency rule as combine(). Keep whole-file markers as a fallback
/// if either line diff would exceed its ordinary merge budget.
pub(crate) fn markers(base: &[u8], left: &[u8], right: &[u8]) -> Option<Vec<u8>> {
    let (base, left, right) = (lines(base)?, lines(left)?, lines(right)?);
    let mut budget = 2 * MAX_CELLS;
    let left = edits(&base, &left, &mut budget)?;
    let right = edits(&base, &right, &mut budget)?;
    let (mut a, mut b, mut cursor) = (0, 0, 0);
    let mut out = Vec::new();
    while a < left.len() || b < right.len() {
        let start = left
            .get(a)
            .into_iter()
            .chain(right.get(b))
            .map(|e| e.start)
            .min()?;
        let (first_a, first_b, mut end) = (a, b, start);
        // An edit on one side can bridge multiple edits on the other.
        // Expand until neither side has another adjacent edit.
        loop {
            let before = (a, b);
            while let Some(e) = left.get(a).filter(|e| e.start <= end) {
                end = end.max(e.end);
                a += 1;
            }
            while let Some(e) = right.get(b).filter(|e| e.start <= end) {
                end = end.max(e.end);
                b += 1;
            }
            if before == (a, b) {
                break;
            }
        }
        for line in &base[cursor..start] {
            out.extend_from_slice(line);
        }
        let ours = section(&base, start, end, &left[first_a..a]);
        let theirs = section(&base, start, end, &right[first_b..b]);
        if first_a == a {
            out.extend_from_slice(&theirs);
        } else if first_b == b || ours == theirs {
            out.extend_from_slice(&ours);
        } else {
            for (header, data) in [
                ("<<<<<<< ours\n", ours),
                ("||||||| base\n", base[start..end].concat()),
                ("=======\n", theirs),
            ] {
                out.extend_from_slice(header.as_bytes());
                out.extend_from_slice(&data);
                if !data.is_empty() && !data.ends_with(b"\n") {
                    out.push(b'\n');
                }
            }
            out.extend_from_slice(b">>>>>>> theirs\n");
        }
        cursor = end;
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
    fn marker_groups_span_bridged_edits_insertions_and_deletions() {
        let base = b"x\na\nb\nc\ny\n";
        assert_eq!(
            markers(base, b"x\nA\nb\nC\ny\n", b"x\na\nB\nc\ny\n").unwrap(),
            b"x\n<<<<<<< ours\nA\nb\nC\n||||||| base\na\nb\nc\n=======\na\nB\nc\n>>>>>>> theirs\ny\n"
        );
        assert_eq!(
            markers(b"a\nz", b"a\n1\nz", b"a\n2\nz").unwrap(),
            b"a\n<<<<<<< ours\n1\n||||||| base\n=======\n2\n>>>>>>> theirs\nz"
        );
        assert_eq!(
            markers(b"original", b"", b"changed").unwrap(),
            b"<<<<<<< ours\n||||||| base\noriginal\n=======\nchanged\n>>>>>>> theirs\n"
        );
        assert!(markers(b"base", b"\0", b"b").is_none());
        assert!(markers(b"base", &vec![b'a'; MAX_FILE + 1], b"b").is_none());
        assert!(markers(&b"a\n".repeat(1200), &b"b\n".repeat(1200), b"other").is_none());
    }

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
