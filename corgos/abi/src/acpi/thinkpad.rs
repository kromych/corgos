//! ThinkPad X1 Carbon Gen 6 (N23) BAT0. Scope the bank selector to the
//! firmware layout verified on this board. Other ThinkPads can use the
//! same port addresses for a different register map.

use super::{
    checksum_ok, is_aml_nameseg, parse_aml_pkg_len, parse_ecdt_table, read_u32_le,
    AcpiBatteryDiscovery, ACPI_GAS_SYSTEM_IO, BATTERY_KIND_THINKPAD_N23,
};

const STATUS: u8 = 0x38;
const POWER: u8 = 0x46;
pub const HIID: u8 = 0x81;
const REMAINING: u8 = 0xa0;
const FULL: u8 = 0xa2;
const VOLTAGE: u8 = 0xaa;

fn package(aml: &[u8]) -> Option<&[u8]> {
    let (len, header) = parse_aml_pkg_len(aml, 0)?;
    aml.get(header..len)
}

fn has(aml: &[u8], pattern: &[u8]) -> bool {
    aml.windows(pattern.len()).any(|w| w == pattern)
}

// The EC uses multiple Field declarations for overlapping banks. Require
// the verified offsets, widths and ByteAcc/NoLock/Preserve semantics.
fn fields_match(ec: &[u8]) -> Option<()> {
    const FIELDS: [(&[u8; 4], usize, usize); 7] = [
        (b"HB0S", STATUS as usize * 8, 7),
        (b"HB0A", STATUS as usize * 8 + 7, 1),
        (b"HPAC", POWER as usize * 8 + 4, 1),
        (b"HIID", HIID as usize * 8, 8),
        (b"SBRC", REMAINING as usize * 8, 16),
        (b"SBFC", FULL as usize * 8, 16),
        (b"SBVO", VOLTAGE as usize * 8, 16),
    ];
    let mut found = [false; FIELDS.len()];
    for (pos, _) in ec.windows(2).enumerate().filter(|(_, v)| *v == b"\x5b\x81") {
        let body = package(&ec[pos + 2..])?;
        let Some(mut fields) = body.strip_prefix(b"ECOR\x01") else {
            continue;
        };
        let mut bit = 0;
        while !fields.is_empty() {
            let name = if fields[0] == 0 {
                fields = &fields[1..];
                None
            } else if is_aml_nameseg(fields) {
                let (seg, rest) = fields.split_at(4);
                fields = rest;
                Some(seg)
            } else {
                return None;
            };
            let (width, used) = parse_aml_pkg_len(fields, 0)?;
            fields = &fields[used..];
            if width == 0 || width > 2048 - bit {
                return None;
            }
            if let Some(seg) = name {
                for (i, &(id, start, size)) in FIELDS.iter().enumerate() {
                    if seg == id {
                        if found[i] || (bit, width) != (start, size) {
                            return None;
                        }
                        found[i] = true;
                    }
                }
            }
            bit += width;
        }
    }
    found.iter().all(|&v| v).then_some(())
}

pub fn discover(dsdt: &[u8], ecdt: &[u8]) -> Option<AcpiBatteryDiscovery> {
    let info = parse_ecdt_table(ecdt)?;
    if ecdt.len() != read_u32_le(ecdt, 4) as usize
        || !checksum_ok(ecdt)
        || &ecdt[10..24] != b"LENOVOTP-N23  "
        || &ecdt[65..] != b"\\_SB.PCI0.LPCB.EC\0"
        || info.uid != 0
        || info.gpe_bit != 0x16
        || info.ec_control_space != ACPI_GAS_SYSTEM_IO
        || info.ec_control_addr != 0x66
        || info.ec_data_space != ACPI_GAS_SYSTEM_IO
        || info.ec_data_addr != 0x62
        || ecdt[37..39] != [8, 0]
        || ecdt[49..51] != [8, 0]
        || dsdt.len() < 36
        || !dsdt.starts_with(b"DSDT")
        || !checksum_ok(dsdt)
        || dsdt.len() != read_u32_le(dsdt, 4) as usize
        || &dsdt[10..24] != b"LENOVOSKL     "
    {
        return None;
    }

    // Device (EC) in the LPCB scope, EmbeddedControl region at 0 of size
    // 256, and BAT0._BST calling GBST with bank zero and status HB0S.
    let aml = &dsdt[36..];
    let ec = aml.windows(2).enumerate().find_map(|(pos, op)| {
        if op != b"\x5b\x82" || !aml[..pos].ends_with(b"\\/\x03_SB_PCI0LPCB") {
            return None;
        }
        package(&aml[pos + 2..])?
            .strip_prefix(b"EC__\x08_HID\x0c\x41\xd0\x0c\x09\x08_UID\x0a\x00\x08_GPE\x0a\x16")
    })?;
    if !has(ec, b"\x5b\x80ECOR\x03\x0a\x00\x0b\x00\x01")
        || !has(ec, b"BAT0\x08_HID\x0c\x41\xd0\x0c\x0a")
        || !has(ec, b"\xa4GBST\x0a\x00HB0S")
        || !has(ec, b"\x70\x68HIID\x70SBVO\x63")
    {
        return None;
    }
    fields_match(ec)?;
    Some(AcpiBatteryDiscovery {
        kind: BATTERY_KIND_THINKPAD_N23,
        data_port: info.ec_data_addr as u16,
        cmd_port: info.ec_control_addr as u16,
        ..Default::default()
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Battery {
    pub ac: bool,
    pub state: &'static str,
    pub percent: u8,
    pub voltage_mv: u16,
}

/// VFS serializes samples. All operations must share the same deadline.
/// Only the telemetry bank selector is writable. The reported capacity
/// ratio is independent of the pack's mAh vs 10 mWh mode.
pub fn sample(
    mut read: impl FnMut(u8) -> Option<u8>,
    select_bat0: impl FnOnce() -> Option<()>,
) -> Result<Option<Battery>, &'static str> {
    let status = read(STATUS).ok_or("EC status unavailable")?;
    if status & 0x80 == 0 {
        return Ok(None);
    }
    if status & 7 == 7 {
        return Err("battery initializing or unavailable");
    }
    let ac_bit = |byte: u8| (byte != 0xff).then_some(byte & 0x10 != 0);
    let ac = read(POWER)
        .and_then(ac_bit)
        .ok_or("AC status unavailable")?;
    select_bat0().ok_or("battery bank unavailable")?;
    let mut word = |addr| -> Option<u16> {
        let lo = read(addr)?;
        let hi = read(addr + 1)?;
        Some(u16::from_le_bytes([lo, hi]))
    };
    let remaining = word(REMAINING).ok_or("remaining capacity unavailable")?;
    let full = word(FULL).ok_or("full capacity unavailable")?;
    let voltage_mv = word(VOLTAGE).ok_or("voltage unavailable")?;
    if full == 0
        || full == u16::MAX
        || remaining > full
        || matches!(voltage_mv, 0 | u16::MAX)
        || read(STATUS) != Some(status)
        || read(POWER).and_then(ac_bit) != Some(ac)
    {
        return Err("invalid or changing battery sample");
    }
    let percent = ((u32::from(remaining) * 100 + u32::from(full) / 2) / u32::from(full)) as u8;
    let state = if status & 7 == 0 {
        "critical"
    } else if status & 0x20 != 0 {
        "charging"
    } else if status & 0x40 != 0 {
        "discharging"
    } else if ac && percent >= 99 {
        "full"
    } else {
        "idle"
    };
    Ok(Some(Battery {
        ac,
        state,
        percent,
        voltage_mv,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(bytes: &mut [u8]) {
        let size = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        bytes[9] = 0;
        bytes[9] = bytes.iter().fold(0u8, |sum, b| sum.wrapping_sub(*b));
    }

    #[test]
    fn discovery_requires_matching_controller_and_field_positions() {
        let mut ecdt = vec![0u8; 65];
        ecdt[..4].copy_from_slice(b"ECDT");
        ecdt[10..24].copy_from_slice(b"LENOVOTP-N23  ");
        ecdt[36..41].copy_from_slice(&[1, 8, 0, 0, 0x66]);
        ecdt[48..53].copy_from_slice(&[1, 8, 0, 0, 0x62]);
        ecdt[64] = 0x16;
        ecdt.extend_from_slice(b"\\_SB.PCI0.LPCB.EC\0");
        seal(&mut ecdt);
        let mut dsdt = vec![0u8; 36];
        dsdt[..4].copy_from_slice(b"DSDT");
        dsdt[10..24].copy_from_slice(b"LENOVOSKL     ");
        dsdt.extend_from_slice(b"\\/\x03_SB_PCI0LPCB\x5b\x82");
        let mut ec = b"EC__\x08_HID\x0c\x41\xd0\x0c\x09\x08_UID\x0a\x00\x08_GPE\x0a\x16".to_vec();
        ec.extend_from_slice(
            b"\x5b\x80ECOR\x03\x0a\x00\x0b\x00\x01BAT0\x08_HID\x0c\x41\xd0\x0c\x0a",
        );
        ec.extend_from_slice(b"\xa4GBST\x0a\x00HB0S\x70\x68HIID\x70SBVO\x63");
        fn length(n: usize) -> [u8; 2] {
            [0x40 | ((n & 15) as u8), (n >> 4) as u8]
        }
        for (start, name, width) in [
            (448, b"HB0S", 7),
            (455, b"HB0A", 1),
            (564, b"HPAC", 1),
            (1032, b"HIID", 8),
            (1280, b"SBRC", 16),
            (1296, b"SBFC", 16),
            (1360, b"SBVO", 16),
        ] {
            ec.extend_from_slice(b"\x5b\x81\x0eECOR\x01\x00");
            ec.extend_from_slice(&length(start));
            ec.extend_from_slice(name);
            ec.push(width);
        }
        dsdt.extend_from_slice(&length(ec.len() + 2));
        dsdt.extend_from_slice(&ec);
        seal(&mut dsdt);
        let descriptor = discover(&dsdt, &ecdt).unwrap();
        assert_eq!(
            (descriptor.kind, descriptor.cmd_port, descriptor.data_port),
            (BATTERY_KIND_THINKPAD_N23, 0x66, 0x62)
        );
        for i in [10, 19, 36, 37, 40, 52, 64, 68] {
            let mut other = ecdt.clone();
            other[i] ^= 1;
            seal(&mut other);
            assert!(discover(&dsdt, &other).is_none());
        }
        for i in [10, 36, dsdt.len() - 7, dsdt.len() - 1] {
            let mut other = dsdt.clone();
            other[i] ^= 1;
            seal(&mut other);
            assert!(discover(&other, &ecdt).is_none());
        }
        dsdt.pop();
        seal(&mut dsdt);
        assert!(discover(&dsdt, &ecdt).is_none());
    }

    fn registers() -> [u8; 256] {
        let mut r = [0; 256];
        r[0x38] = 0xa2;
        r[0x46] = 0x10;
        r[0xa0..0xa2].copy_from_slice(&2599u16.to_le_bytes());
        r[0xa2..0xa4].copy_from_slice(&5000u16.to_le_bytes());
        r[0xaa..0xac].copy_from_slice(&11420u16.to_le_bytes());
        r
    }

    #[test]
    fn bat0_is_selected_once_for_a_consistent_pack() {
        let mut r = registers();
        let mut selected = 0;
        assert_eq!(
            sample(
                |a| Some(r[a as usize]),
                || {
                    selected += 1;
                    Some(())
                }
            ),
            Ok(Some(Battery {
                ac: true,
                state: "charging",
                percent: 52,
                voltage_mv: 11420
            }))
        );
        assert_eq!(selected, 1);
        r[0x38] = 0xc1;
        r[0x46] = 0;
        assert_eq!(
            sample(|a| Some(r[a as usize]), || Some(()))
                .unwrap()
                .unwrap()
                .state,
            "discharging"
        );
        assert_eq!(sample(|_| Some(0), || panic!()), Ok(None));
        assert!(sample(|_| Some(0xff), || panic!()).is_err());
        assert!(sample(|_| None, || panic!()).is_err());
    }

    #[test]
    fn reject_mixed_or_unavailable_samples() {
        let r = registers();
        assert!(sample(|a| Some(r[a as usize]), || None).is_err());
        for missing in [0x38, 0x46, 0xa0, 0xa1, 0xa2, 0xa3, 0xaa, 0xab] {
            assert!(sample(|a| (a != missing).then_some(r[a as usize]), || Some(())).is_err());
        }
        for (at, value) in [
            (0xa0, 65535u16),
            (0xa2, 0),
            (0xa2, 65535),
            (0xaa, 0),
            (0xaa, 65535),
        ] {
            let mut invalid = r;
            invalid[at..at + 2].copy_from_slice(&value.to_le_bytes());
            assert!(sample(|a| Some(invalid[a as usize]), || Some(())).is_err());
        }
        for changed in [0x38, 0x46] {
            let mut unstable = r;
            assert!(sample(
                |a| {
                    let old = unstable[a as usize];
                    if a as usize == changed {
                        unstable[changed] = 0;
                    }
                    Some(old)
                },
                || Some(())
            )
            .is_err());
        }
    }
}
