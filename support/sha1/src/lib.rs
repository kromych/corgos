//! SHA-1 (FIPS 180-4) for compatibility with Git and WPA2.

#![no_std]
#![forbid(unsafe_code)]

use sha1::{Digest, Sha1 as DigestState};

/// Keep the same interface for freestanding users. RustCrypto selects the
/// accelerated backend on supported CPUs and provides a portable fallback.
#[derive(Default)]
pub struct Sha1(DigestState);

impl Sha1 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 20] {
        self.0.finalize().into()
    }
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    DigestState::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrary_boundaries_and_empty_updates() {
        let input = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            sha1(input),
            [
                0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a, 0xa1, 0xf9, 0x51,
                0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1
            ]
        );
        let data = [0x5a; 257];
        for end in 0..=data.len() {
            let expected = sha1(&data[..end]);
            for step in [1, 7, 55, 56, 63, 64, 65, 129] {
                let mut s = Sha1::new();
                for part in data[..end].chunks(step) {
                    s.update(part);
                    s.update(&[]);
                }
                assert_eq!(s.finalize(), expected);
            }
        }
    }

    #[test]
    fn million_bytes() {
        let mut s = Sha1::new();
        for _ in 0..1000 {
            s.update(&[b'a'; 1000]);
        }
        assert_eq!(
            s.finalize(),
            [
                0x34, 0xaa, 0x97, 0x3c, 0xd4, 0xc4, 0xda, 0xa4, 0xf6, 0x1e, 0xeb, 0x2b, 0xdb, 0xad,
                0x27, 0x31, 0x65, 0x34, 0x01, 0x6f
            ]
        );
    }
}
