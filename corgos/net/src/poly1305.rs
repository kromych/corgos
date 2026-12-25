//! RFC 8439 ChaCha20-Poly1305 AEAD built on `chacha20 0.10` (`no_std`) and `subtle`.
//!
//! Poly1305 uses radix-2^64 (`h0, h1: u64`, `h2 <= 4`) with 128-bit multiply-accumulate
//! modulo `2^130 - 5`, requiring only 4 full 64x64->128 multiplications per 16-byte block
//! with zero stack spills on x86-64 and ARM64.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use subtle::ConstantTimeEq;

#[inline(always)]
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// RFC 8439 §2.5 Poly1305 one-time authenticator modulo `2^130 - 5`.
pub struct Poly1305 {
    r0: u64,
    r1: u64,
    s1: u64, // (5/4) * r1 = r1 + (r1 >> 2); exact because clamped r1 has bits 0..1 clear
    pad: u128,
    h0: u64,
    h1: u64,
    h2: u64,
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let r0 = le64(&key[0..8]) & 0x0FFF_FFFC_0FFF_FFFF;
        let r1 = le64(&key[8..16]) & 0x0FFF_FFFC_0FFF_FFFC;
        let s1 = r1 + (r1 >> 2);

        let p0 = le64(&key[16..24]) as u128;
        let p1 = le64(&key[24..32]) as u128;

        Self {
            r0,
            r1,
            s1,
            pad: p0 | (p1 << 64),
            h0: 0,
            h1: 0,
            h2: 0,
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn absorb_block_inner(
        h0: &mut u64,
        h1: &mut u64,
        h2: &mut u64,
        r0: u64,
        r1: u64,
        s1: u64,
        m: u128,
        hibit: u64,
    ) {
        let h = (*h0 as u128) | ((*h1 as u128) << 64);
        let (a, carry) = h.overflowing_add(m);
        let a0 = a as u64;
        let a1 = (a >> 64) as u64;
        // Invariant: `*h2 <= 4`, `hibit <= 1`, `carry <= 1` => `a2 <= 6`.
        let a2 = *h2 + hibit + (carry as u64);

        // `r0 < 2^60`, `r1 < 2^60`, `s1 < 1.25 * 2^60`, `a2 <= 6`:
        // - `d0 < 2.25 * 2^124 < 2^126`
        // - `d1 < 2.01 * 2^124 < 2^126`
        // - `d2 < 8.01 * 2^60 < 2^64`
        // - `c5 = 5 * (d2 >> 2) < 10.02 * 2^60 < 2^64`
        let d0 = (a0 as u128) * (r0 as u128) + (a1 as u128) * (s1 as u128);
        let d1 = (a0 as u128) * (r1 as u128)
            + (a1 as u128) * (r0 as u128)
            + (a2.wrapping_mul(s1) as u128)
            + (d0 >> 64);
        let d2 = a2.wrapping_mul(r0) + (d1 >> 64) as u64;

        let c5 = (d2 & !3) + (d2 >> 2);
        let lo = (d0 as u64 as u128) | ((d1 as u64 as u128) << 64);
        let (out, k) = lo.overflowing_add(c5 as u128);
        *h0 = out as u64;
        *h1 = (out >> 64) as u64;
        *h2 = (d2 & 3) + (k as u64); // `<= 4`
    }

    pub fn update_block(&mut self, block: &[u8], full_block: bool) {
        if block.is_empty() {
            return;
        }
        if full_block && block.len() >= 16 {
            let m = u128::from_le_bytes(block[..16].try_into().unwrap_or([0; 16]));
            Self::absorb_block_inner(
                &mut self.h0,
                &mut self.h1,
                &mut self.h2,
                self.r0,
                self.r1,
                self.s1,
                m,
                1,
            );
            return;
        }
        let mut padded = [0u8; 16];
        let n = block.len().min(16);
        padded[..n].copy_from_slice(&block[..n]);
        let hibit = if full_block {
            1u64
        } else {
            if n < 16 {
                padded[n] = 1;
            }
            0u64
        };
        Self::absorb_block_inner(
            &mut self.h0,
            &mut self.h1,
            &mut self.h2,
            self.r0,
            self.r1,
            self.s1,
            u128::from_le_bytes(padded),
            hibit,
        );
    }

    pub fn update_padded(&mut self, data: &[u8]) {
        let (mut h0, mut h1, mut h2) = (self.h0, self.h1, self.h2);
        let (r0, r1, s1) = (self.r0, self.r1, self.s1);
        let (chunks, rem) = data.as_chunks::<16>();
        for blk in chunks {
            Self::absorb_block_inner(
                &mut h0,
                &mut h1,
                &mut h2,
                r0,
                r1,
                s1,
                u128::from_le_bytes(*blk),
                1,
            );
        }
        if !rem.is_empty() {
            let mut padded = [0u8; 16];
            padded[..rem.len()].copy_from_slice(rem);
            Self::absorb_block_inner(
                &mut h0,
                &mut h1,
                &mut h2,
                r0,
                r1,
                s1,
                u128::from_le_bytes(padded),
                1,
            );
        }
        self.h0 = h0;
        self.h1 = h1;
        self.h2 = h2;
    }

    /// Feed raw unpadded bytes into Poly1305 (RFC 8439 §2.5 / OpenSSH `chacha20-poly1305@openssh.com`).
    pub fn update_raw(&mut self, data: &[u8]) {
        let (mut h0, mut h1, mut h2) = (self.h0, self.h1, self.h2);
        let (r0, r1, s1) = (self.r0, self.r1, self.s1);
        let (chunks, rem) = data.as_chunks::<16>();
        for blk in chunks {
            Self::absorb_block_inner(
                &mut h0,
                &mut h1,
                &mut h2,
                r0,
                r1,
                s1,
                u128::from_le_bytes(*blk),
                1,
            );
        }
        self.h0 = h0;
        self.h1 = h1;
        self.h2 = h2;
        if !rem.is_empty() {
            self.update_block(rem, false);
        }
    }

    pub fn finish(self) -> [u8; 16] {
        // Carry fold `h2 <= 4` into `(h0, h1, h2)` so `h < 2^130 + 5`.
        let c5 = (self.h2 & !3) + (self.h2 >> 2);
        let lo = (self.h0 as u128) | ((self.h1 as u128) << 64);
        let (out, k) = lo.overflowing_add(c5 as u128);
        let h0 = out as u64;
        let h1 = (out >> 64) as u64;
        let h2 = (self.h2 & 3) + (k as u64);

        // Compute `g = h + 5 - 2^130`; select `g` in constant time iff `h >= 2^130 - 5`.
        let (g, c) = out.overflowing_add(5);
        let g2 = h2.wrapping_add(c as u64).wrapping_sub(4);
        let mask = (g2 >> 63).wrapping_sub(1);
        let nmask = !mask;
        let f0 = (h0 & nmask) | ((g as u64) & mask);
        let f1 = (h1 & nmask) | (((g >> 64) as u64) & mask);

        let f = ((f0 as u128) | ((f1 as u128) << 64)).wrapping_add(self.pad);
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
