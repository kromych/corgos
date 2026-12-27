//! Some USB cameras omit the default Huffman tables. zune-jpeg can infer
//! them during decode, but the saved file also needs to work on its own.
use super::{Result, INVALID};

// ITU-T T.81 Annex K, tables K.3–K.6. Counts for code lengths 1..16
// followed by symbols, as tabulated in RFC 2435 Appendix B. Checked against
// zune-jpeg 0.5.19's fill_default_mjpeg_tables. One DHT, length 418.
#[rustfmt::skip]
pub(super) const DHT: &[u8; 420] = &[
    0xff, 0xc4, 0x01, 0xa2,
    // luma DC
    0x00,
    0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    // chroma DC
    0x01,
    0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    // luma AC
    0x10,
    0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7d,
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
    // chroma AC
    0x11,
    0x00, 0x02, 0x01, 0x02, 0x04, 0x04, 0x03, 0x04, 0x07, 0x05, 0x04, 0x04, 0x00, 0x01, 0x02, 0x77,
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

// A partial table set must never be silently completed by the decoder.
fn supplied_tables(mut body: &[u8], tables: &mut [u8; 2]) -> Result<()> {
    if body.is_empty() {
        return Err(INVALID);
    }
    while !body.is_empty() {
        let prefix = body.get(..17).ok_or(INVALID)?;
        let (class, id) = (prefix[0] >> 4, prefix[0] & 15);
        let n: usize = prefix[1..].iter().map(|&b| usize::from(b)).sum();
        if class > 1 || id > 3 || !(1..=256).contains(&n) {
            return Err(INVALID);
        }
        tables[class as usize] |= 1 << id;
        body = body.get(17 + n..).ok_or(INVALID)?;
    }
    Ok(())
}

// Only a single baseline scan can receive inferred tables. A marker inside
// the entropy stream could introduce another scan or inter-scan tables.
fn single_scan(mut data: &[u8]) -> bool {
    let mut entropy = false;
    while let Some((&byte, rest)) = data.split_first() {
        data = rest;
        if byte != 0xff {
            entropy = true;
            continue;
        }
        while data.first() == Some(&0xff) {
            data = &data[1..];
        }
        let Some((&marker, rest)) = data.split_first() else {
            return false;
        };
        match marker {
            0 => entropy = true, // stuffed FF
            0xd0..=0xd7 => {}    // restart
            0xd9 => return entropy && rest.is_empty(),
            _ => return false,
        }
        data = rest;
    }
    false
}

// Walk marker lengths rather than searching for FF C4 in APP/COM data.
fn insertion(data: &[u8]) -> Result<Option<usize>> {
    let mut rest = data.strip_prefix(&[0xff, 0xd8]).ok_or(INVALID)?;
    let mut tables = [0; 2];
    let mut sof = None;
    loop {
        let offset = data.len() - rest.len();
        rest = rest.strip_prefix(&[0xff]).ok_or(INVALID)?;
        while rest.first() == Some(&0xff) {
            rest = &rest[1..];
        }
        let (&marker, segment) = rest.split_first().ok_or(INVALID)?;
        let size = u16::from_be_bytes(segment.first_chunk().copied().ok_or(INVALID)?) as usize;
        let body = segment.get(2..size).ok_or(INVALID)?;
        rest = &segment[size..];
        match marker {
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf if sof.is_none() => {
                let count = *body.get(5).ok_or(INVALID)?;
                sof = Some((marker, body[0], count));
            }
            0xc4 => supplied_tables(body, &mut tables)?,
            0xda => {
                if !matches!(sof, Some((0xc0, 8, _))) && tables != [0; 2] {
                    return Ok(None); // Other JPEG modes go straight to strict decode.
                }
                let count = *body.first().ok_or(INVALID)?;
                if body.len() != 4 + 2 * usize::from(count) {
                    return Err(INVALID);
                }
                let selectors = body[1..body.len() - 3].as_chunks::<2>().0;
                if tables != [0; 2] {
                    for &[_, selector] in selectors {
                        let (dc, ac) = (selector >> 4, selector & 15);
                        if dc > 3
                            || ac > 3
                            || tables[0] & (1 << dc) == 0
                            || tables[1] & (1 << ac) == 0
                        {
                            return Err(INVALID);
                        }
                    }
                    return Ok(None);
                }
                if !matches!(count, 1 | 3)
                    || sof != Some((0xc0, 8, count))
                    || !body.ends_with(&[0, 63, 0])
                    || !selectors.iter().all(|s| matches!(s[1], 0 | 0x11))
                    || !single_scan(rest)
                {
                    return Err(INVALID);
                }
                return Ok(Some(offset));
            }
            0xdb | 0xdd | 0xe0..=0xef | 0xfe => {}
            _ => return Err(INVALID),
        }
    }
}

pub(super) fn standalone(frame: &mut [u8], len: usize) -> Result<&[u8]> {
    let data = frame.get(..len).ok_or(INVALID)?;
    if !data.ends_with(&[0xff, 0xd9]) {
        return Err(INVALID);
    }
    let Some(at) = insertion(data)? else {
        return Ok(&frame[..len]);
    };
    let output = frame
        .get_mut(..len.checked_add(DHT.len()).ok_or(INVALID)?)
        .ok_or(INVALID)?;
    output.copy_within(at..len, at + DHT.len());
    output[at..at + DHT.len()].copy_from_slice(DHT);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::picture::Picture;
    use alloc::{vec, vec::Vec};

    fn abbreviated() -> (Vec<u8>, usize) {
        // APP1 body contains a false DHT marker. The single gray 8x8 block
        // codes zero DC (00), end-of-block (1010) and pad bits (11).
        let mut v = vec![
            0xff, 0xd8, 0xff, 0xe1, 0, 4, 0xff, 0xc4, 0xff, 0xdb, 0, 67, 0,
        ];
        v.extend_from_slice(&[1; 64]);
        v.extend_from_slice(&[0xff, 0xc0, 0, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
        let sos = v.len();
        v.extend_from_slice(&[0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0, 0x2b, 0xff, 0xd9]);
        (v, sos)
    }

    #[test]
    fn abbreviated_baseline_gets_one_dht_before_sos() {
        let (mut frame, sos) = abbreviated();
        let original = frame.clone();
        let n = frame.len();
        assert!(Picture::decode_camera_jpeg(&mut frame, n, 8, 8).is_err()); // no room
        frame.resize(n + Picture::CAMERA_JPEG_EXTRA, 0);
        let (picture, jpeg) = Picture::decode_camera_jpeg(&mut frame, n, 8, 8).unwrap();
        assert_eq!(jpeg.len(), n + 420);
        assert_eq!(&jpeg[..sos], &original[..sos]);
        assert_eq!(&jpeg[sos..sos + 420], DHT);
        assert_eq!(&jpeg[sos + 420..], &original[sos..]);
        assert_eq!(picture.pixels, [0xff808080; 64]);
        assert_eq!(Picture::decode(jpeg).unwrap().pixels, picture.pixels);
        let mut tables = [0; 2];
        supplied_tables(&DHT[4..], &mut tables).unwrap();
        assert_eq!(tables, [3, 3]);
        let standalone = frame.clone();
        assert_eq!(
            Picture::decode_camera_jpeg(&mut frame, n + 420, 8, 8)
                .unwrap()
                .1,
            standalone
        );
    }

    #[test]
    fn maximum_transfer_can_expand_without_enlarging_the_abi_window() {
        use corgos_abi::posix::BLK_PROC_MAX_BYTES;
        let (raw, _) = abbreviated();
        let mut frame = raw[..2].to_vec();
        for i in 0..4 {
            let n = (BLK_PROC_MAX_BYTES - raw.len() - frame.len() + 2) / (4 - i);
            frame.extend_from_slice(&[0xff, 0xfe]);
            frame.extend_from_slice(&((n - 2) as u16).to_be_bytes());
            frame.resize(frame.len() + n - 4, 0);
        }
        frame.extend_from_slice(&raw[2..]);
        assert_eq!(frame.len(), BLK_PROC_MAX_BYTES);
        frame.resize(BLK_PROC_MAX_BYTES + DHT.len(), 0);
        assert!(Picture::decode_camera_jpeg(&mut frame, BLK_PROC_MAX_BYTES + 1, 8, 8).is_err());
        let (_, jpeg) = Picture::decode_camera_jpeg(&mut frame, BLK_PROC_MAX_BYTES, 8, 8).unwrap();
        assert_eq!(jpeg.len(), BLK_PROC_MAX_BYTES + DHT.len());
    }

    #[test]
    fn invalid_or_ambiguous_frames_are_never_saved() {
        let (source, sos) = abbreviated();
        let reject = |mut v: Vec<u8>, width| {
            let n = v.len();
            v.resize(n + DHT.len(), 0);
            assert!(Picture::decode_camera_jpeg(&mut v, n, width, 8).is_err());
        };
        reject(source.clone(), 7);
        for (index, byte) in [
            (5, 1),           // invalid segment length
            (sos - 12, 0xc2), // progressive
            (sos + 6, 0x22),  // nonstandard table indices
            (sos + 7, 1),     // wrong spectral start
            (sos + 10, 0xff), // no entropy
        ] {
            let mut v = source.clone();
            v[index] = byte;
            reject(v, 8);
        }
        let mut v = source.clone();
        v.splice(
            sos..sos,
            [0xff, 0xc4, 0, 31]
                .into_iter()
                .chain(DHT[4..33].iter().copied()),
        );
        reject(v, 8); // DC but no AC
        for extra in [&DHT[..], &source[sos..], &[0xff, 0xd9][..]] {
            let mut v = source.clone();
            v.splice(sos + 11..sos + 11, extra.iter().copied());
            reject(v, 8);
        }
    }
}
