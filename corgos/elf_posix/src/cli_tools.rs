//! Zero-unsafe `#![no_std]` engines for `/bin/find` (glob matching), `/bin/grep` (extended regex
//! and fixed-string search), and `/bin/xxd` (canonical/plain hex dump and reverse decoding).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// POSIX-style glob matcher supporting `*`, `?`, `[a-z]` / `[!a-z]` / `[^a-z]`, and `\` escapes.
pub fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let pat: Vec<char> = if case_insensitive {
        pattern.chars().map(|c| c.to_ascii_lowercase()).collect()
    } else {
        pattern.chars().collect()
    };
    let txt: Vec<char> = if case_insensitive {
        text.chars().map(|c| c.to_ascii_lowercase()).collect()
    } else {
        text.chars().collect()
    };
    glob_match_slice(&pat, &txt, 0)
}

fn match_bracket(pat: &[char], ch: char) -> Option<(bool, usize)> {
    if pat.is_empty() || pat[0] != '[' {
        return None;
    }
    let mut i = 1usize;
    let negate = if i < pat.len() && (pat[i] == '!' || pat[i] == '^') {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let start = i;
    while i < pat.len() {
        if pat[i] == ']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < pat.len() && pat[i + 1] == '-' && pat[i + 2] != ']' {
            if ch >= pat[i] && ch <= pat[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == pat[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn glob_match_slice(pat: &[char], txt: &[char], depth: usize) -> bool {
    if depth > 128 {
        return false;
    }
    let mut pi = 0usize;
    let mut ti = 0usize;
    while pi < pat.len() {
        match pat[pi] {
            '*' => {
                while pi < pat.len() && pat[pi] == '*' {
                    pi += 1;
                }
                if pi == pat.len() {
                    return true;
                }
                for skip in ti..=txt.len() {
                    if glob_match_slice(&pat[pi..], &txt[skip..], depth + 1) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ti >= txt.len() {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            '\\' if pi + 1 < pat.len() => {
                if ti >= txt.len() || txt[ti] != pat[pi + 1] {
                    return false;
                }
                pi += 2;
                ti += 1;
            }
            '[' => {
                if ti >= txt.len() {
                    return false;
                }
                if let Some((ok, consumed)) = match_bracket(&pat[pi..], txt[ti]) {
                    if !ok {
                        return false;
                    }
                    pi += consumed;
                    ti += 1;
                } else {
                    if txt[ti] != '[' {
                        return false;
                    }
                    pi += 1;
                    ti += 1;
                }
            }
            c => {
                if ti >= txt.len() || txt[ti] != c {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == txt.len()
}

/// Regex atom compiled for `grep` (supports `.`, `^`, `$`, `*`, `+`, `?`, `[...]`, `|`, escapes).
#[derive(Debug, Clone)]
enum Atom {
    Any,
    Lit(char),
    Class { negate: bool, ranges: Vec<(char, char)> },
}

impl Atom {
    fn matches(&self, ch: char, ci: bool) -> bool {
        let c = if ci { ch.to_ascii_lowercase() } else { ch };
        match self {
            Atom::Any => true,
            Atom::Lit(x) => c == *x,
            Atom::Class { negate, ranges } => {
                let hit = ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi);
                if *negate { !hit } else { hit }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Quant {
    One,
    ZeroOrMore,
    OneOrMore,
    ZeroOrOne,
}

#[derive(Debug, Clone)]
struct Branch {
    anchor_start: bool,
    anchor_end: bool,
    tokens: Vec<(Atom, Quant)>,
}

/// Compiled `grep` pattern supporting fixed-string (`-F`) or regex (`-E`/basic) matching.
#[derive(Debug, Clone)]
pub struct GrepMatcher {
    fixed: Option<String>,
    branches: Vec<Branch>,
    case_insensitive: bool,
}

impl GrepMatcher {
    pub fn compile(pattern: &str, fixed_string: bool, extended: bool, case_insensitive: bool) -> Self {
        if fixed_string {
            let needle = if case_insensitive {
                pattern.to_ascii_lowercase()
            } else {
                String::from(pattern)
            };
            return Self {
                fixed: Some(needle),
                branches: Vec::new(),
                case_insensitive,
            };
        }
        let raw_branches = split_regex_branches(pattern, extended);
        let mut branches = Vec::with_capacity(raw_branches.len());
        for b in raw_branches {
            branches.push(compile_branch(&b, extended, case_insensitive));
        }
        Self {
            fixed: None,
            branches,
            case_insensitive,
        }
    }

    /// Return the first matching `(start_byte, end_byte)` span in `line`, if any.
    pub fn find_span(&self, line: &str) -> Option<(usize, usize)> {
        if let Some(ref needle) = self.fixed {
            if needle.is_empty() {
                return Some((0, 0));
            }
            if self.case_insensitive {
                let low = line.to_ascii_lowercase();
                let start = low.find(needle.as_str())?;
                return Some((start, start + needle.len()));
            }
            let start = line.find(needle.as_str())?;
            return Some((start, start + needle.len()));
        }
        let chars: Vec<(usize, char)> = line.char_indices().collect();
        let total_bytes = line.len();
        for br in &self.branches {
            let max_start = if br.anchor_start { 1 } else { chars.len() + 1 };
            for s in 0..max_start {
                if let Some(end_idx) = match_tokens(&br.tokens, &chars, s, self.case_insensitive, br.anchor_end, 0) {
                    let b_start = chars.get(s).map_or(total_bytes, |&(b, _)| b);
                    let b_end = chars.get(end_idx).map_or(total_bytes, |&(b, _)| b);
                    return Some((b_start, b_end));
                }
            }
        }
        None
    }

    pub fn is_match(&self, line: &str) -> bool {
        self.find_span(line).is_some()
    }
}

fn split_regex_branches(pat: &str, extended: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0usize;
    let mut in_bracket = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            if !extended && !in_bracket && chars[i + 1] == '|' {
                out.push(core::mem::take(&mut cur));
                i += 2;
                continue;
            }
            cur.push(c);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '[' && !in_bracket {
            in_bracket = true;
            cur.push(c);
        } else if c == ']' && in_bracket {
            in_bracket = false;
            cur.push(c);
        } else if c == '|' && extended && !in_bracket {
            out.push(core::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        i += 1;
    }
    out.push(cur);
    out
}

fn compile_branch(pat: &str, extended: bool, ci: bool) -> Branch {
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0usize;
    let anchor_start = chars.first() == Some(&'^');
    if anchor_start {
        i += 1;
    }
    let mut end_len = chars.len();
    let anchor_end = end_len > i && chars[end_len - 1] == '$' && (end_len < 2 || chars[end_len - 2] != '\\');
    if anchor_end {
        end_len -= 1;
    }
    let mut tokens = Vec::new();
    while i < end_len {
        let atom = match chars[i] {
            '.' => {
                i += 1;
                Atom::Any
            }
            '\\' if i + 1 < end_len => {
                let nc = chars[i + 1];
                i += 2;
                match nc {
                    'd' => Atom::Class { negate: false, ranges: alloc::vec![('0', '9')] },
                    's' => Atom::Class { negate: false, ranges: alloc::vec![(' ', ' '), ('\t', '\t')] },
                    'w' => Atom::Class {
                        negate: false,
                        ranges: alloc::vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')],
                    },
                    _ => Atom::Lit(if ci { nc.to_ascii_lowercase() } else { nc }),
                }
            }
            '[' => {
                let start = i + 1;
                let mut j = start;
                let negate = j < end_len && chars[j] == '^';
                if negate {
                    j += 1;
                }
                let mut ranges = Vec::new();
                let mut closed = false;
                let body_start = j;
                while j < end_len {
                    if chars[j] == ']' && j > body_start {
                        closed = true;
                        j += 1;
                        break;
                    }
                    if j + 2 < end_len && chars[j + 1] == '-' && chars[j + 2] != ']' {
                        let lo = if ci { chars[j].to_ascii_lowercase() } else { chars[j] };
                        let hi = if ci { chars[j + 2].to_ascii_lowercase() } else { chars[j + 2] };
                        ranges.push((lo, hi));
                        j += 3;
                    } else {
                        let ch = if ci { chars[j].to_ascii_lowercase() } else { chars[j] };
                        ranges.push((ch, ch));
                        j += 1;
                    }
                }
                if closed {
                    i = j;
                    Atom::Class { negate, ranges }
                } else {
                    i += 1;
                    Atom::Lit('[')
                }
            }
            c => {
                i += 1;
                Atom::Lit(if ci { c.to_ascii_lowercase() } else { c })
            }
        };
        let quant = if i < end_len {
            match chars[i] {
                '*' => {
                    i += 1;
                    Quant::ZeroOrMore
                }
                '+' if extended => {
                    i += 1;
                    Quant::OneOrMore
                }
                '?' if extended => {
                    i += 1;
                    Quant::ZeroOrOne
                }
                '\\' if !extended && i + 1 < end_len && (chars[i + 1] == '+' || chars[i + 1] == '?') => {
                    let q = if chars[i + 1] == '+' { Quant::OneOrMore } else { Quant::ZeroOrOne };
                    i += 2;
                    q
                }
                _ => Quant::One,
            }
        } else {
            Quant::One
        };
        tokens.push((atom, quant));
    }
    Branch {
        anchor_start,
        anchor_end,
        tokens,
    }
}

fn match_tokens(
    tokens: &[(Atom, Quant)],
    chars: &[(usize, char)],
    pos: usize,
    ci: bool,
    anchor_end: bool,
    depth: usize,
) -> Option<usize> {
    if depth > 256 {
        return None;
    }
    if tokens.is_empty() {
        return if !anchor_end || pos == chars.len() {
            Some(pos)
        } else {
            None
        };
    }
    let (ref atom, quant) = tokens[0];
    let rest = &tokens[1..];
    match quant {
        Quant::One => {
            if pos < chars.len() && atom.matches(chars[pos].1, ci) {
                match_tokens(rest, chars, pos + 1, ci, anchor_end, depth + 1)
            } else {
                None
            }
        }
        Quant::ZeroOrOne => {
            if pos < chars.len() && atom.matches(chars[pos].1, ci) {
                if let Some(e) = match_tokens(rest, chars, pos + 1, ci, anchor_end, depth + 1) {
                    return Some(e);
                }
            }
            match_tokens(rest, chars, pos, ci, anchor_end, depth + 1)
        }
        Quant::ZeroOrMore | Quant::OneOrMore => {
            let min_cnt = if matches!(quant, Quant::OneOrMore) { 1 } else { 0 };
            let mut max_pos = pos;
            while max_pos < chars.len() && atom.matches(chars[max_pos].1, ci) {
                max_pos += 1;
            }
            let mut cur = max_pos;
            while cur >= pos + min_cnt {
                if let Some(e) = match_tokens(rest, chars, cur, ci, anchor_end, depth + 1) {
                    return Some(e);
                }
                if cur == 0 {
                    break;
                }
                cur -= 1;
            }
            None
        }
    }
}

/// Format a byte slice into canonical `xxd` output lines (or plain continuous hex when `plain == true`).
pub fn format_xxd(
    data: &[u8],
    base_offset: u64,
    cols: usize,
    group: usize,
    plain: bool,
    uppercase: bool,
) -> String {
    let cols = cols.clamp(1, 256);
    let hex_digits: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::new();
    if plain {
        for (i, &b) in data.iter().enumerate() {
            out.push(hex_digits[(b >> 4) as usize] as char);
            out.push(hex_digits[(b & 0xF) as usize] as char);
            if (i + 1).is_multiple_of(30) || i + 1 == data.len() {
                out.push('\n');
            }
        }
        return out;
    }

    let grp = group.clamp(0, 64);
    for (row_idx, chunk) in data.chunks(cols).enumerate() {
        let addr = base_offset.saturating_add((row_idx * cols) as u64);
        out.push_str(&format!("{addr:08x}: "));
        for i in 0..cols {
            if i < chunk.len() {
                let b = chunk[i];
                out.push(hex_digits[(b >> 4) as usize] as char);
                out.push(hex_digits[(b & 0xF) as usize] as char);
            } else {
                out.push_str("  ");
            }
            if grp > 0 && (i + 1).is_multiple_of(grp) {
                out.push(' ');
            }
        }
        if grp == 0 || !cols.is_multiple_of(grp) {
            out.push(' ');
        }
        out.push(' ');
        for &b in chunk {
            if (0x20..=0x7E).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push('\n');
    }
    out
}

/// Reverse-decode `xxd` output (`plain == true` for `-r -p`, `false` for canonical `-r`) into raw bytes.
pub fn reverse_xxd(input: &str, plain: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if plain {
        let mut hi: Option<u8> = None;
        for b in input.bytes() {
            if let Some(nib) = (b as char).to_digit(16).map(|v| v as u8) {
                if let Some(h) = hi.take() {
                    out.push((h << 4) | nib);
                } else {
                    hi = Some(nib);
                }
            }
        }
        return out;
    }

    for line in input.lines() {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        let hex_part = rest.split("  ").next().unwrap_or(rest);
        let mut hi: Option<u8> = None;
        for b in hex_part.bytes() {
            if b == b' ' || b == b'\t' {
                continue;
            }
            if let Some(nib) = (b as char).to_digit(16).map(|v| v as u8) {
                if let Some(h) = hi.take() {
                    out.push((h << 4) | nib);
                } else {
                    hi = Some(nib);
                }
            } else {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_grep_and_xxd_roundtrip() {
        assert!(glob_match("*.rs", "main.rs", false));
        assert!(!glob_match("*.rs", "main.RS", false));
        assert!(glob_match("*.rs", "main.RS", true));
        assert!(glob_match("file_[0-9]?.txt", "file_4a.txt", false));
        assert!(!glob_match("file_[!0-9].txt", "file_5.txt", false));

        let g = GrepMatcher::compile("^err(or)?|warn[0-9]+$", false, true, true);
        assert!(g.is_match("WARN42"));
        assert!(!g.is_match("info"));
        let g2 = GrepMatcher::compile("foo+bar", false, true, false);
        assert_eq!(g2.find_span("xxfoooobarzz"), Some((2, 10)));
        let gf = GrepMatcher::compile("a.b", true, false, false);
        assert!(!gf.is_match("axb"));
        assert!(gf.is_match("a.b"));

        let raw = b"CorgOS xxd\x00\xfftest!";
        let canon = format_xxd(raw, 0, 16, 2, false, false);
        assert!(canon.contains("00000000: 436f 7267"));
        assert_eq!(reverse_xxd(&canon, false), raw);
        let plain = format_xxd(raw, 0, 16, 2, true, true);
        assert_eq!(reverse_xxd(&plain, true), raw);
    }
}
