//! Bounded SMBIOS 2.x and 3.x parsing for boot diagnostics (DMTF DSP0134,
//! entry points and System Information, Type 1). No firmware pointers escape
//! the loader. Only printable make and model text reaches the boot record.

pub const NAME_BYTES: usize = 96;
const MAX_TABLE: usize = 1024 * 1024;
const MAX_RECORDS: usize = 4096;

pub struct Table {
    pub address: u64,
    pub length: usize,
    records: usize,
}

fn checksum(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) == 0
}

impl Table {
    /// Check the entire entry point, including the secondary DMI checksum on 2.x.
    pub fn parse(entry: &[u8]) -> Option<Self> {
        if !checksum(entry) {
            return None;
        }
        let (address, length, records) = match entry.len() {
            24 if entry.starts_with(b"_SM3_") && entry[6] == 24 && entry[7] >= 3 => (
                u64::from_le_bytes(entry[16..24].try_into().ok()?),
                u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize,
                MAX_RECORDS,
            ),
            31 if entry.starts_with(b"_SM_")
                && entry[5] == 31
                && entry[6] >= 2
                && &entry[16..21] == b"_DMI_"
                && checksum(&entry[16..]) =>
            {
                (
                    u32::from_le_bytes(entry[24..28].try_into().ok()?) as u64,
                    u16::from_le_bytes([entry[22], entry[23]]) as usize,
                    u16::from_le_bytes([entry[28], entry[29]]) as usize,
                )
            }
            _ => return None,
        };
        if address == 0 || !(10..=MAX_TABLE).contains(&length) || records == 0 {
            return None;
        }
        address.checked_add(length as u64)?;
        Some(Self {
            address,
            length,
            records: records.min(MAX_RECORDS),
        })
    }

    /// SMBIOS 3 supplies only an upper bound. Read one byte at a time up to
    /// the system record or end marker, without borrowing a maximum-size slice.
    pub fn system_name(&self, read: impl Fn(usize) -> Option<u8>) -> Option<[u8; NAME_BYTES]> {
        let byte = |i| if i < self.length { read(i) } else { None };
        let mut pos = 0;
        for _ in 0..self.records {
            let ty = byte(pos)?;
            let len = byte(pos + 1)? as usize;
            if ty == 127 || len < 4 {
                return None;
            }
            let strings = pos + len;
            if ty == 1 {
                if len < 8 {
                    return None;
                }
                // Skip the UUID and wake-up fields entirely. Serial and SKU
                // indexes are used only to reject aliases in malformed records.
                let indexes = [byte(pos + 4)?, byte(pos + 5)?, byte(pos + 6)?];
                let serial = byte(pos + 7)?;
                let sku = if len >= 26 { byte(pos + 25)? } else { 0 };
                // Room for the six Type 1 strings at 64 bytes each, plus
                // terminators and padding. Never allocate based on firmware.
                let mut text = [0; 512];
                for i in 0..text.len() {
                    text[i] = byte(strings + i)?;
                    if i != 0 && text[i - 1] == 0 && text[i] == 0 {
                        return name(&text[..i - 1], indexes, serial, sku);
                    }
                }
                return None;
            }
            pos = strings;
            while byte(pos)? != 0 || byte(pos + 1)? != 0 {
                pos += 1;
            }
            pos += 2;
        }
        None
    }
}

fn name(text: &[u8], indexes: [u8; 3], serial: u8, sku: u8) -> Option<[u8; NAME_BYTES]> {
    let raw = |index: u8| text.split(|&b| b == 0).nth(index.checked_sub(1)? as usize);
    let field = |index| {
        let bytes = raw(index)?;
        if index == serial
            || index == sku
            || bytes.len() > 64
            || !bytes.iter().all(|b| (b' '..=b'~').contains(b))
        {
            return None;
        }
        let value = clean(bytes)?;
        if raw(serial).is_some_and(|s| s.trim_ascii().eq_ignore_ascii_case(value)) {
            return None;
        }
        Some(value)
    };
    let vendor = field(indexes[0])?;
    let product = field(indexes[1])?;
    let mut out = [0; NAME_BYTES];
    let mut used = 0;
    let mut append = |part: &[u8]| {
        let start = used + usize::from(used != 0);
        if start + part.len() >= NAME_BYTES {
            return false;
        }
        if used != 0 {
            out[used] = b' ';
        }
        used = start + part.len();
        out[start..used].copy_from_slice(part);
        true
    };
    append(vendor);
    if !vendor.eq_ignore_ascii_case(product) && !append(product) {
        return None;
    }
    // Lenovo often puts a machine type in Product Name and the recognizable
    // ThinkPad name in Version. Avoid displaying arbitrary version strings.
    if vendor.eq_ignore_ascii_case(b"LENOVO") && product.iter().all(u8::is_ascii_alphanumeric) {
        if let Some(version) = field(indexes[2]).filter(|v| v.starts_with(b"ThinkPad ")) {
            append(version);
        }
    }
    Some(out)
}

fn clean(text: &[u8]) -> Option<&[u8]> {
    let text = text.trim_ascii();
    let placeholders: &[&[u8]] = &[
        b"Unknown",
        b"None",
        b"Default string",
        b"System Manufacturer",
        b"System Product Name",
        b"Not Specified",
        b"To Be Filled By O.E.M.",
    ];
    if text.is_empty() || placeholders.iter().any(|p| text.eq_ignore_ascii_case(p)) {
        return None;
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix_checksum(data: &mut [u8], index: usize) {
        data[index] = 0;
        data[index] = data.iter().fold(0u8, |sum, b| sum.wrapping_sub(*b));
    }

    fn entry3(address: u64, length: u32) -> [u8; 24] {
        let mut ep = [0; 24];
        ep[..5].copy_from_slice(b"_SM3_");
        ep[6] = 24;
        ep[7] = 3;
        ep[10] = 1;
        ep[12..16].copy_from_slice(&length.to_le_bytes());
        ep[16..24].copy_from_slice(&address.to_le_bytes());
        fix_checksum(&mut ep, 5);
        ep
    }

    fn entry2(length: u16, count: u16) -> [u8; 31] {
        let mut ep = [0; 31];
        ep[..4].copy_from_slice(b"_SM_");
        ep[5] = 31;
        ep[6] = 2;
        ep[16..21].copy_from_slice(b"_DMI_");
        ep[22..24].copy_from_slice(&length.to_le_bytes());
        ep[24..28].copy_from_slice(&4096u32.to_le_bytes());
        ep[28..30].copy_from_slice(&count.to_le_bytes());
        fix_checksum(&mut ep[16..], 5);
        fix_checksum(&mut ep, 4);
        ep
    }

    fn model(records: &[u8]) -> Option<[u8; NAME_BYTES]> {
        Table::parse(&entry3(4096, 65536))?.system_name(|i| records.get(i).copied())
    }

    const SYSTEM: &[u8] =
        b"\x01\x08\0\0\x02\x01\x03\x04XPS 13 9370\0 Dell Inc.  \0A05\0private\0\0";

    #[test]
    fn both_entry_points_reject_truncation_bad_checksums_and_invalid_extents() {
        for entry in [&entry3(4096, 1024)[..], &entry2(1024, 2)[..]] {
            let table = Table::parse(entry).unwrap();
            assert_eq!((table.address, table.length), (4096, 1024));
            for i in 0..entry.len() {
                assert!(Table::parse(&entry[..i]).is_none());
                let mut corrupt = entry.to_vec();
                corrupt[i] ^= 1;
                assert!(Table::parse(&corrupt).is_none());
            }
        }
        let mut dmi = entry2(1024, 2);
        dmi[22] ^= 1;
        fix_checksum(&mut dmi, 4);
        assert!(Table::parse(&dmi).is_none());
        assert!(Table::parse(&entry2(1024, 0)).is_none());
        for (address, length) in [(0, 128), (4096, 0), (4096, u32::MAX), (u64::MAX, 32)] {
            assert!(Table::parse(&entry3(address, length)).is_none());
        }
    }

    #[test]
    fn fields_use_one_based_indexes_without_copying_serial_or_firmware_version() {
        let mut records = b"\x00\x04\0\0BIOS\0\0".to_vec();
        records.extend_from_slice(SYSTEM);
        let name = model(&records).unwrap();
        let expected = b"Dell Inc. XPS 13 9370";
        assert_eq!(&name[..expected.len()], expected);
        assert!(name[expected.len()..].iter().all(|&b| b == 0));
        let entry = entry2(records.len() as u16, 1);
        assert!(Table::parse(&entry)
            .unwrap()
            .system_name(|i| records.get(i).copied())
            .is_none());
        let entry = entry2(records.len() as u16, 2);
        assert_eq!(
            Table::parse(&entry)
                .unwrap()
                .system_name(|i| records.get(i).copied()),
            Some(name)
        );
    }

    #[test]
    fn lenovo_keeps_the_model_name_and_skips_uuid_and_sku() {
        let mut info = [0; 27];
        info[..8].copy_from_slice(&[1, 27, 0, 0, 1, 2, 3, 4]);
        info[25] = 5;
        let mut data = info.to_vec();
        data.extend_from_slice(b"LENOVO\x0020KHCTO1WW\0ThinkPad X1 Carbon 6th\0serial\0sku\0\0");
        let table = Table::parse(&entry3(4096, 65536)).unwrap();
        let name = table
            .system_name(|i| {
                assert!(!(8..25).contains(&i));
                Some(data[i])
            })
            .unwrap();
        let expected = b"LENOVO 20KHCTO1WW ThinkPad X1 Carbon 6th";
        assert_eq!(&name[..expected.len()], expected);
        assert!(name[expected.len()..].iter().all(|&b| b == 0));
        data[5] = 5;
        assert!(model(&data).is_none());
    }

    #[test]
    fn length_caps_bound_every_read_even_without_terminators() {
        for length in 10..SYSTEM.len() {
            let table = Table::parse(&entry3(4096, length as u32)).unwrap();
            assert!(table
                .system_name(|i| {
                    assert!(i < length);
                    Some(SYSTEM[i])
                })
                .is_none());
        }
        let table = Table::parse(&entry3(4096, MAX_TABLE as u32)).unwrap();
        assert!(table
            .system_name(|i| {
                assert!(i < 8 + 512);
                Some(if i == 1 { 8 } else { 1 })
            })
            .is_none());
        assert!(table
            .system_name(|i| {
                assert!(i < MAX_RECORDS * 6);
                Some(if i % 6 == 1 { 4 } else { 0 })
            })
            .is_none());
    }

    #[test]
    fn malformed_or_private_fields_do_not_reach_the_log() {
        for n in 0..SYSTEM.len() {
            assert!(model(&SYSTEM[..n]).is_none());
        }
        for (offset, value) in [
            (1, 3),
            (1, 7),
            (1, 255),
            (4, 0),
            (4, 4),
            (5, 255),
            (9, 27),
            (9, 255),
        ] {
            let mut data = SYSTEM.to_vec();
            data[offset] = value;
            assert!(model(&data).is_none());
        }
        assert!(model(b"\x01\x08\0\0\x01\x02\0\x03Dell\0private\0Private\0\0").is_none());
        assert!(model(b"\x01\x08\0\0\x01\x02\0\0OEM\0System Product Name\0\0").is_none());
        let mut overlong = b"\x01\x08\0\0\x01\x02\0\0OEM\0".to_vec();
        overlong.extend_from_slice(&[b'a'; 65]);
        overlong.extend_from_slice(b"\0\0");
        assert!(model(&overlong).is_none());
        let mut stopped = b"\x7f\x04\0\0\0\0".to_vec();
        stopped.extend_from_slice(SYSTEM);
        assert!(model(&stopped).is_none());
    }
}
