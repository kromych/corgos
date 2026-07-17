//! RFC 8439 ChaCha20-Poly1305 AEAD built on `chacha20 0.10` (`no_std`) and `subtle`.
//!
//! Poly1305 uses five 26-bit limbs (poly1305-donna layout) modulo `2^130 - 5`, keeping
//! intermediate products within 64-bit arithmetic without requiring 128-bit multiplication.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use subtle::ConstantTimeEq;

#[inline]
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// RFC 8439 §2.5 Poly1305 one-time authenticator modulo `2^130 - 5`.
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let t0 = le32(&key[0..4]);
        let t1 = le32(&key[4..8]);
        let t2 = le32(&key[8..12]);
        let t3 = le32(&key[12..16]);

        // Clamp r and split into five 26-bit limbs (RFC 8439 / poly1305-donna).
        let r = [
            t0 & 0x03FF_FFFF,
            ((t0 >> 26) | (t1 << 6)) & 0x03FF_FF03,
            ((t1 >> 20) | (t2 << 12)) & 0x03FF_C0FF,
            ((t2 >> 14) | (t3 << 18)) & 0x03F0_3FFF,
            (t3 >> 8) & 0x000F_FFFF,
        ];
        let s = [
            le32(&key[16..20]),
            le32(&key[20..24]),
            le32(&key[24..28]),
            le32(&key[28..32]),
        ];
        Self { r, s, h: [0; 5] }
    }

    pub fn update_block(&mut self, block: &[u8], full_block: bool) {
        if block.is_empty() {
            return;
        }
        let mut padded = [0u8; 16];
        let n = block.len().min(16);
        padded[..n].copy_from_slice(&block[..n]);
        let hibit = if full_block {
            1u32 << 24
        } else {
            if n < 16 {
                padded[n] = 1;
            }
            0u32
        };

        let t0 = le32(&padded[0..4]);
        let t1 = le32(&padded[4..8]);
        let t2 = le32(&padded[8..12]);
        let t3 = le32(&padded[12..16]);

        let h0 = self.h[0] + (t0 & 0x03FF_FFFF);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03FF_FFFF);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03FF_FFFF);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03FF_FFFF);
        let h4 = self.h[4] + (t3 >> 8) + hibit;

        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = (h0 as u64) * r0
            + (h1 as u64) * s4
            + (h2 as u64) * s3
            + (h3 as u64) * s2
            + (h4 as u64) * s1;
        let mut d1 = (h0 as u64) * r1
            + (h1 as u64) * r0
            + (h2 as u64) * s4
            + (h3 as u64) * s3
            + (h4 as u64) * s2;
        let mut d2 = (h0 as u64) * r2
            + (h1 as u64) * r1
            + (h2 as u64) * r0
            + (h3 as u64) * s4
            + (h4 as u64) * s3;
        let mut d3 = (h0 as u64) * r3
            + (h1 as u64) * r2
            + (h2 as u64) * r1
            + (h3 as u64) * r0
            + (h4 as u64) * s4;
        let mut d4 = (h0 as u64) * r4
            + (h1 as u64) * r3
            + (h2 as u64) * r2
            + (h3 as u64) * r1
            + (h4 as u64) * r0;

        let mut c = (d0 >> 26) as u32;
        let mut h0 = (d0 as u32) & 0x03FF_FFFF;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        let mut h1 = (d1 as u32) & 0x03FF_FFFF;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        let h2 = (d2 as u32) & 0x03FF_FFFF;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        let h3 = (d3 as u32) & 0x03FF_FFFF;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        let h4 = (d4 as u32) & 0x03FF_FFFF;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03FF_FFFF;
        h1 += c;

        self.h = [h0, h1, h2, h3, h4];
    }

    pub fn update_padded(&mut self, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            let chunk = (data.len() - off).min(16);
            if chunk == 16 {
                self.update_block(&data[off..off + 16], true);
            } else {
                let mut padded = [0u8; 16];
                padded[..chunk].copy_from_slice(&data[off..off + chunk]);
                self.update_block(&padded, true);
            }
            off += chunk;
        }
    }

    /// Feed raw unpadded bytes into Poly1305 (RFC 8439 §2.5 / OpenSSH `chacha20-poly1305@openssh.com`).
    pub fn update_raw(&mut self, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            let chunk = (data.len() - off).min(16);
            self.update_block(&data[off..off + chunk], chunk == 16);
            off += chunk;
        }
    }

    pub fn finish(self) -> [u8; 16] {
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03FF_FFFF;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03FF_FFFF;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03FF_FFFF;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03FF_FFFF;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03FF_FFFF;
        h1 += c;

        // Compute h + 5 - 2^130 to conditionally reduce mod (2^130 - 5).
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03FF_FFFF;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03FF_FFFF;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03FF_FFFF;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03FF_FFFF;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 31).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        let g4 = g4 & mask;
        let nmask = !mask;
        h0 = (h0 & nmask) | g0;
        h1 = (h1 & nmask) | g1;
        h2 = (h2 & nmask) | g2;
        h3 = (h3 & nmask) | g3;
        h4 = (h4 & nmask) | g4;

        let f0 = (h0 | (h1 << 26)) as u64 + self.s[0] as u64;
        let f1 = ((h1 >> 6) | (h2 << 20)) as u64 + self.s[1] as u64 + (f0 >> 32);
        let f2 = ((h2 >> 12) | (h3 << 14)) as u64 + self.s[2] as u64 + (f1 >> 32);
        let f3 = ((h3 >> 18) | (h4 << 8)) as u64 + self.s[3] as u64 + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn poly1305_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update_block(&lens, true);
    mac.finish()
}

/// Compute raw RFC 8439 §2.5 Poly1305 MAC over `msg` (OpenSSH `chacha20-poly1305@openssh.com`).
pub fn mac_raw(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update_raw(msg);
    mac.finish()
}

/// Constant-time 16-byte MAC comparison.
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Encrypt `buf` in-place with ChaCha20-Poly1305 (RFC 8439) and return the 16-byte tag.
pub fn seal_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    let mut otk = [0u8; 32];
    cipher.apply_keystream(&mut otk);
    cipher.seek(64u32);
    cipher.apply_keystream(buf);
    poly1305_tag(&otk, aad, buf)
}

/// Authenticate & decrypt `buf` in-place with ChaCha20-Poly1305 (RFC 8439).
pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    let mut otk = [0u8; 32];
    cipher.apply_keystream(&mut otk);
    let expected = poly1305_tag(&otk, aad, buf);
    if !bool::from(expected.ct_eq(tag)) {
        return false;
    }
    cipher.seek(64u32);
    cipher.apply_keystream(buf);
    true
}
