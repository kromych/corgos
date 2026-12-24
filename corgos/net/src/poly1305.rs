//! RFC 8439 ChaCha20-Poly1305 AEAD built on `chacha20 0.10` (`no_std`) and `subtle`.
//!
//! Poly1305 uses three 44/44/42-bit radix-2^44 limbs with 128-bit multiply-accumulate
//! (`poly1305-donna-64` layout) modulo `2^130 - 5`, requiring only 9 multiplications
//! per 16-byte block and processing aligned full-block slices directly without copies.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use subtle::ConstantTimeEq;

const MASK44: u64 = 0x0000_0FFF_FFFF_FFFF;
const MASK42: u64 = 0x0000_03FF_FFFF_FFFF;

#[inline]
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// RFC 8439 §2.5 Poly1305 one-time authenticator modulo `2^130 - 5`.
pub struct Poly1305 {
    r0: u64,
    r1: u64,
    r2: u64,
    s1: u64, // r1 * 20 (since 2^132 == 4 * 2^130 == 20 mod (2^130 - 5))
    s2: u64, // r2 * 20
    pad: u128,
    h0: u64,
    h1: u64,
    h2: u64,
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let t0 = le64(&key[0..8]) & 0x0FFF_FFFC_0FFF_FFFF;
        let t1 = le64(&key[8..16]) & 0x0FFF_FFFC_0FFF_FFFC;

        let r0 = t0 & MASK44;
        let r1 = ((t0 >> 44) | (t1 << 20)) & MASK44;
        let r2 = t1 >> 24;

        let p0 = le64(&key[16..24]) as u128;
        let p1 = le64(&key[24..32]) as u128;

        Self {
            r0,
            r1,
            r2,
            s1: r1 * 20,
            s2: r2 * 20,
            pad: p0 | (p1 << 64),
            h0: 0,
            h1: 0,
            h2: 0,
        }
    }

    #[inline(always)]
    fn absorb_words(&mut self, t0: u64, t1: u64, hibit: u64) {
        let h0 = self.h0 + (t0 & MASK44);
        let h1 = self.h1 + (((t0 >> 44) | (t1 << 20)) & MASK44);
        let h2 = self.h2 + (t1 >> 24) + hibit;

        let r0 = self.r0 as u128;
        let r1 = self.r1 as u128;
        let r2 = self.r2 as u128;
        let s1 = self.s1 as u128;
        let s2 = self.s2 as u128;

        let d0 = (h0 as u128) * r0 + (h1 as u128) * s2 + (h2 as u128) * s1;
        let mut d1 = (h0 as u128) * r1 + (h1 as u128) * r0 + (h2 as u128) * s2;
        let mut d2 = (h0 as u128) * r2 + (h1 as u128) * r1 + (h2 as u128) * r0;

        let mut c = (d0 >> 44) as u64;
        let mut out0 = (d0 as u64) & MASK44;
        d1 += c as u128;
        c = (d1 >> 44) as u64;
        let mut out1 = (d1 as u64) & MASK44;
        d2 += c as u128;
        c = (d2 >> 42) as u64;
        let out2 = (d2 as u64) & MASK42;

        out0 += c * 5;
        c = out0 >> 44;
        out0 &= MASK44;
        out1 += c;

        self.h0 = out0;
        self.h1 = out1;
        self.h2 = out2;
    }

    pub fn update_block(&mut self, block: &[u8], full_block: bool) {
        if block.is_empty() {
            return;
        }
        if full_block && block.len() >= 16 {
            self.absorb_words(le64(&block[0..8]), le64(&block[8..16]), 1u64 << 40);
            return;
        }
        let mut padded = [0u8; 16];
        let n = block.len().min(16);
        padded[..n].copy_from_slice(&block[..n]);
        let hibit = if full_block {
            1u64 << 40
        } else {
            if n < 16 {
                padded[n] = 1;
            }
            0u64
        };
        self.absorb_words(le64(&padded[0..8]), le64(&padded[8..16]), hibit);
    }

    pub fn update_padded(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for blk in chunks {
            self.absorb_words(le64(&blk[0..8]), le64(&blk[8..16]), 1u64 << 40);
        }
        if !rem.is_empty() {
            let mut padded = [0u8; 16];
            padded[..rem.len()].copy_from_slice(rem);
            self.absorb_words(le64(&padded[0..8]), le64(&padded[8..16]), 1u64 << 40);
        }
    }

    /// Feed raw unpadded bytes into Poly1305 (RFC 8439 §2.5 / OpenSSH `chacha20-poly1305@openssh.com`).
    pub fn update_raw(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for blk in chunks {
            self.absorb_words(le64(&blk[0..8]), le64(&blk[8..16]), 1u64 << 40);
        }
        if !rem.is_empty() {
            self.update_block(rem, false);
        }
    }

    pub fn finish(self) -> [u8; 16] {
        let mut h0 = self.h0;
        let mut h1 = self.h1;
        let mut h2 = self.h2;

        let mut c = h1 >> 44;
        h1 &= MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;
        c = h1 >> 44;
        h1 &= MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;

        // Compute g = h + 5 - 2^130 to conditionally reduce mod (2^130 - 5).
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 44;
        g0 &= MASK44;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 44;
        g1 &= MASK44;
        let g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);

        let mask = (g2 >> 63).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);

        let lo = h0 | (h1 << 44);
        let hi = (h1 >> 20) | (h2 << 24);
        let f = ((lo as u128) | ((hi as u128) << 64)).wrapping_add(self.pad);
        f.to_le_bytes()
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

/// Decrypt `buf` in-place with ChaCha20-Poly1305 (RFC 8439), verifying `tag` in constant time.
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
