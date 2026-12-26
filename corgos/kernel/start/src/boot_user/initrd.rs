//! Bounded decoder for the raw DEFLATE payload of a single gzip initrd.

use alloc::boxed::Box;
use corgos_abi::crash::{crc32_finalize, crc32_update};
use miniz_oxide::inflate::core::{
    decompress, inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF, DecompressorOxide,
};
use miniz_oxide::inflate::TINFLStatus;

/// The caller supplies exactly ISIZE bytes. The initrd is contiguous, so it can serve
/// as the history window. Building a separate 32 KiB stream dictionary can overflow
/// the boot stack even when the destination of the constructor is a Box.
#[inline(never)]
pub(super) fn inflate_initrd(
    deflate: &[u8],
    output: &mut [u8],
    expected_crc: u32,
) -> Result<(), &'static str> {
    let mut state = Box::<DecompressorOxide>::default();
    let (status, consumed, written) = decompress(
        &mut state,
        deflate,
        output,
        0,
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    if status != TINFLStatus::Done {
        return Err("invalid or oversized initrd DEFLATE stream");
    }
    if consumed != deflate.len() {
        return Err("trailing data after initrd DEFLATE stream");
    }
    if written != output.len() {
        return Err("gzip initrd ISIZE mismatch");
    }
    if crc32_finalize(crc32_update(0xFFFF_FFFF, output)) != expected_crc {
        return Err("gzip initrd CRC32 mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use miniz_oxide::deflate::compress_to_vec;

    #[test]
    fn exact_page_and_long_history() {
        for size in [1, 4096, 65_537] {
            let data: Vec<u8> = (0..size).map(|i| (i % 241) as u8).collect();
            let crc = crc32_finalize(crc32_update(0xFFFF_FFFF, &data));
            for level in [0, 6] {
                let payload = compress_to_vec(&data, level);
                let mut out = vec![0xCC; size + 1];
                inflate_initrd(&payload, &mut out[..size], crc).unwrap();
                assert_eq!(out[..size], data);
                assert_eq!(out[size], 0xCC);
                assert!(inflate_initrd(&payload, &mut out[..size - 1], crc).is_err());
                assert!(inflate_initrd(&payload, &mut out, crc).is_err());
            }
        }
    }

    #[test]
    fn reject_corrupt_truncated_and_concatenated_payloads() {
        let data = b"0123456789";
        let crc = 0xA684_C7C6;
        let mut payload = compress_to_vec(data, 6);
        let mut out = [0; 10];
        inflate_initrd(&payload, &mut out, crc).unwrap();
        assert!(inflate_initrd(&payload, &mut out, crc ^ 1).is_err());
        for end in 0..payload.len() {
            assert!(inflate_initrd(&payload[..end], &mut out, crc).is_err());
        }
        payload.extend_from_within(..);
        assert!(inflate_initrd(&payload, &mut out, crc).is_err());
        payload.truncate(payload.len() / 2 + 1);
        assert!(inflate_initrd(&payload, &mut out, crc).is_err());
    }
}
