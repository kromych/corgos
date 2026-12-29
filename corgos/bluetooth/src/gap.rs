//! Small read-only GAP database for the paired-link check. A peer can
//! discover the Device Name and Appearance. Neither is a unique identifier.
use super::*;
use alloc::vec;

// Attribute type, value. Rows start at handle 1. The characteristic
// declaration carries the Read property, value handle and type.
const GAP: [(u16, &[u8]); 5] = [
    (0x2800, &[0x00, 0x18]),
    (0x2803, &[2, 3, 0, 0, 0x2a]),
    (0x2a00, b"CorgOS"),
    (0x2803, &[2, 5, 0, 1, 0x2a]),
    (0x2a01, &[0, 0]),
];

fn error(op: u8, handle: u16, why: u8) -> Vec<u8> {
    let [lo, hi] = handle.to_le_bytes();
    vec![1, op, lo, hi, why]
}

fn reply(op: u8, body: &[u8]) -> Vec<u8> {
    if body.len() < 2 {
        return error(op, 0, 4);
    }
    let start = word(body);
    if start == 0 {
        return error(op, start, 1);
    }
    if op == 0x0a {
        if body.len() != 2 {
            return error(op, start, 4);
        }
        let Some((_, data)) = GAP.get(start as usize - 1) else {
            return error(op, start, 1);
        };
        let mut out = vec![0x0b];
        out.extend_from_slice(data);
        return out;
    }
    if !matches!(body.len(), 6 | 20) {
        return error(op, start, 4);
    }
    let end = word(&body[2..]);
    if start > end {
        return error(op, start, 1);
    }
    if op == 0x10 {
        if body[4..] != [0, 0x28] {
            return error(op, start, 0x10);
        }
        if start != 1 {
            return error(op, start, 0x0a);
        }
        return vec![0x11, 6, 1, 0, 5, 0, 0, 0x18];
    }
    let mut out = vec![9, 0];
    for (i, (kind, data)) in GAP.iter().enumerate() {
        let handle = i as u16 + 1;
        if (start..=end).contains(&handle) && body[4..] == kind.to_le_bytes() {
            out[1] = (data.len() + 2) as u8;
            out.extend_from_slice(&handle.to_le_bytes());
            out.extend_from_slice(data);
        }
    }
    if out.len() == 2 {
        return error(op, start, 0x0a);
    }
    out
}

impl Host {
    pub(super) fn gap_request(&mut self, now: u64, op: u8, body: &[u8]) -> Result<(), Error> {
        if self.pairing_status() != PairStatus::Authenticated {
            return self.reject_att(now, op, 0);
        }
        self.link.attribute_reply(now, &reply(op, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gap_discovery_and_bounds() {
        assert_eq!(
            reply(16, &[1, 0, 255, 255, 0, 40]),
            [17, 6, 1, 0, 5, 0, 0, 24]
        );
        assert_eq!(
            reply(8, &[2, 0, 5, 0, 3, 40]),
            [9, 7, 2, 0, 2, 3, 0, 0, 42, 4, 0, 2, 5, 0, 1, 42]
        );
        assert_eq!(reply(10, &[3, 0]), b"\x0bCorgOS");
        assert_eq!(reply(10, &[0, 0]), [1, 10, 0, 0, 1]);
        assert_eq!(reply(8, &[5, 0, 1, 0, 3, 40]), [1, 8, 5, 0, 1]);
        assert_eq!(reply(10, &[255]), [1, 10, 0, 0, 4]);
    }
}
