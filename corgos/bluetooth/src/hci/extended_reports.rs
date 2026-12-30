//! Core v7.0, Vol 4, Part E §7.7.65.13. Extended scanning also reports
//! legacy PDUs. Only those PDUs fit our 1M scanner and GAP inventory.

use super::{word, Address, Error, Host};

impl Host {
    pub(super) fn extended_reports(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let (&count, mut rest) = bytes.split_first().ok_or(Error::Malformed)?;
        // The subevent code consumes one of the 255 HCI parameter bytes.
        if !(1..=10).contains(&count) || bytes.len() > 254 {
            return Err(Error::Malformed);
        }
        // Validate the whole batch before publishing any part of it.
        let mut reports = [None; 10];
        for report in &mut reports[..count as usize] {
            let (header, tail) = rest.split_first_chunk::<24>().ok_or(Error::Malformed)?;
            let (data, next) = tail
                .split_at_checked(header[23] as usize)
                .ok_or(Error::Malformed)?;
            rest = next;

            // Table 7.1 lists exactly six complete legacy event types.
            // A non-legacy report marked complete may be the last fragment
            // of a chain. Never publish its tail as standalone AD fields.
            let kind = word(header);
            if !matches!(kind, 0x10 | 0x12 | 0x13 | 0x15 | 0x1a | 0x1b) {
                continue;
            }
            if data.len() > 31 {
                return Err(Error::Malformed);
            }
            // No identity resolution or anonymous peers. Legacy reports
            // must specify LE 1M on the primary PHY and no secondary PHY.
            if header[2] > 1 || header[9] != 1 || header[10] != 0 {
                continue;
            }
            let mut address = Address {
                random: header[2] == 1,
                ..Address::default()
            };
            address.bytes.copy_from_slice(&header[3..9]);
            *report = Some((address, header[13] as i8, kind, data));
        }
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        for (address, rssi, kind, data) in reports.into_iter().flatten() {
            self.report(address, rssi, kind & 1 != 0, kind & 8 != 0, data);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    fn report(kind: u16, peer: u8, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        bytes[..2].copy_from_slice(&kind.to_le_bytes());
        bytes[3] = peer;
        bytes[9] = 1;
        bytes[11] = 0xff;
        bytes[12] = 127;
        bytes[13] = 202;
        bytes[23] = data.len() as u8;
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn legacy_pdus_keep_advertisements_and_responses_separate() {
        let mut host = Host::new();
        let mut batch = vec![6];
        batch.extend(report(0x13, 1, &[2, 8, b'A']));
        batch.extend(report(0x12, 2, &[]));
        batch.extend(report(0x1b, 1, &[2, 9, b'B']));
        batch.extend(report(0x1a, 2, &[2, 9, b'C']));
        batch.extend(report(0x10, 3, &[0; 31]));
        let mut directed = report(0x15, 1, &[]);
        directed[2] = 1;
        directed[13] = 127;
        batch.extend(directed);
        host.extended_reports(&batch).unwrap();
        let peers = host.devices();
        assert_eq!(peers.len(), 4);
        assert!(peers[0].connectable && !peers[0].address.random);
        assert_eq!(peers[0].advertising, [2, 8, b'A']);
        assert_eq!(peers[0].name(), Some("B"));
        assert_eq!(peers[0].rssi, Some(-54));
        assert!(!peers[1].connectable && !peers[2].connectable);
        assert_eq!(peers[1].name(), Some("C"));
        assert!(peers[3].connectable && peers[3].address.random);
        assert_eq!(peers[3].rssi, None);
    }

    #[test]
    fn unsupported_reports_do_not_hide_the_next_legacy_peer() {
        let mut batch = vec![10];
        for kind in [0x21, 0x01, 0x33, 0x53, 0x113] {
            batch.extend(report(kind, 1, &[]));
        }
        for (index, value) in [(2, 2), (2, 0xff), (9, 3), (10, 2)] {
            let mut other = report(0x13, 1, &[]);
            other[index] = value;
            batch.extend(other);
        }
        batch.extend(report(0x13, 2, &[2, 9, b'D']));
        let mut host = Host::new();
        host.extended_reports(&batch).unwrap();
        assert_eq!(host.devices().len(), 1);
        assert_eq!(host.devices()[0].name(), Some("D"));
    }

    #[test]
    fn invalid_batch_never_publishes_a_prefix() {
        let mut host = Host::new();
        let mut batch = vec![2];
        batch.extend(report(0x13, 1, &[]));
        batch.extend(report(0x10, 2, &[2, 9, b'E']));
        for end in 0..batch.len() {
            assert_eq!(host.extended_reports(&batch[..end]), Err(Error::Malformed));
        }
        batch.push(0);
        for bad in [vec![0], vec![11], batch] {
            assert_eq!(host.extended_reports(&bad), Err(Error::Malformed));
        }
        let mut long = vec![1];
        long.extend(report(0x13, 1, &[0; 32]));
        assert_eq!(host.extended_reports(&long), Err(Error::Malformed));
        let mut maximum = vec![1];
        maximum.extend(report(0x01, 1, &[0; 229]));
        host.extended_reports(&maximum).unwrap();
        maximum[24] = 230;
        maximum.push(0);
        assert_eq!(host.extended_reports(&maximum), Err(Error::Malformed));
        assert!(host.devices().is_empty());
    }
}
