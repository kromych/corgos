//! Cryptographic primitives for IEEE 802.11i / WPA2-PSK (AES-CCMP):
//! - SHA-1 (FIPS 180-4) and HMAC-SHA1 (RFC 2104)
//! - PBKDF2-HMAC-SHA1 (RFC 2898 / 4096 iterations for WPA2 PMK derivation)
//! - IEEE 802.11i PRF-384 (PTK = KCK || KEK || TK)
//! - AES-128 block cipher (FIPS 197)
//! - RFC 3394 AES-128 Key Unwrap (for GTK decryption in EAPOL-Key Message 3)
//! - IEEE 802.11i AES-128-CCMP data frame encryption and authenticated decryption

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// SHA-1 (FIPS 180-4) + HMAC-SHA1 (RFC 2104)
// ---------------------------------------------------------------------------

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..20].copy_from_slice(&sha1(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + data.len());
    for &b in &k_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(data);
    let inner = sha1(&ipad);

    let mut opad = [0u8; 64 + 20];
    for i in 0..64 {
        opad[i] = k_block[i] ^ 0x5C;
    }
    opad[64..84].copy_from_slice(&inner);
    sha1(&opad)
}

/// RFC 2898 PBKDF2-HMAC-SHA1 for WPA2-PSK (32-byte PMK, `iterations` = 4096).
pub fn pbkdf2_hmac_sha1(passphrase: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_idx = 1u32;
    let mut offset = 0usize;
    while offset < out.len() {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac_sha1(passphrase, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha1(passphrase, &u);
            for j in 0..20 {
                t[j] ^= u[j];
            }
        }
        let take = (out.len() - offset).min(20);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_idx += 1;
    }
}

/// Derive 32-byte WPA2-PSK Pairwise Master Key (`PMK`).
pub fn wpa2_derive_pmk(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(passphrase, ssid, 4096, &mut pmk);
    pmk
}

/// IEEE 802.11i PRF-384 (48 bytes = `KCK[0..16] || KEK[16..32] || TK[32..48]`).
pub fn prf_384(key: &[u8], label: &[u8], data: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut buf = Vec::with_capacity(label.len() + 1 + data.len() + 1);
    buf.extend_from_slice(label);
    buf.push(0);
    buf.extend_from_slice(data);
    buf.push(0);
    let last_idx = buf.len() - 1;

    for i in 0..3u8 {
        buf[last_idx] = i;
        let digest = hmac_sha1(key, &buf);
        let dst_off = (i as usize) * 20;
        let take = (48 - dst_off).min(20);
        out[dst_off..dst_off + take].copy_from_slice(&digest[..take]);
    }
    out
}

/// Derive 48-byte WPA2-CCMP PTK from `PMK`, AP BSSID (`aa`), STA MAC (`spa`), `anonce`, `snonce`.
pub fn wpa2_derive_ptk(
    pmk: &[u8; 32],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 48] {
    let mut ctx = [0u8; 76];
    if aa <= spa {
        ctx[0..6].copy_from_slice(aa);
        ctx[6..12].copy_from_slice(spa);
    } else {
        ctx[0..6].copy_from_slice(spa);
        ctx[6..12].copy_from_slice(aa);
    }
    if anonce <= snonce {
        ctx[12..44].copy_from_slice(anonce);
        ctx[44..76].copy_from_slice(snonce);
    } else {
        ctx[12..44].copy_from_slice(snonce);
        ctx[44..76].copy_from_slice(anonce);
    }
    prf_384(pmk, b"Pairwise key expansion", &ctx)
}

// ---------------------------------------------------------------------------
// AES-128 (FIPS 197) + RFC 3394 AES Key Unwrap + IEEE 802.11i AES-CCMP
// ---------------------------------------------------------------------------

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

const fn build_te0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let s = SBOX[i];
        let s2 = xtime(s);
        let s3 = s2 ^ s;
        t[i] = u32::from_be_bytes([s2, s, s, s3]);
        i += 1;
    }
    t
}

const fn build_te_rot(shift: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = TE0[i].rotate_right(shift);
        i += 1;
    }
    t
}

const TE0: [u32; 256] = build_te0();
const TE1: [u32; 256] = build_te_rot(8);
const TE2: [u32; 256] = build_te_rot(16);
const TE3: [u32; 256] = build_te_rot(24);

/// Pre-expanded AES-128 encryption key schedule using `u32` T-tables (FIPS 197).
#[derive(Clone, Copy)]
pub struct Aes128EncKey {
    rk: [[u32; 4]; 11],
}

impl Aes128EncKey {
    pub fn new(key: &[u8; 16]) -> Self {
        let raw = aes128_expand_key(key);
        let mut rk = [[0u32; 4]; 11];
        for (dst, src) in rk.iter_mut().zip(raw.iter()) {
            for (c, slot) in dst.iter_mut().enumerate() {
                let o = c * 4;
                *slot = u32::from_be_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
            }
        }
        Self { rk }
    }

    #[inline]
    pub fn encrypt_block(&self, input: [u8; 16]) -> [u8; 16] {
        let mut s0 = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) ^ self.rk[0][0];
        let mut s1 = u32::from_be_bytes([input[4], input[5], input[6], input[7]]) ^ self.rk[0][1];
        let mut s2 =
            u32::from_be_bytes([input[8], input[9], input[10], input[11]]) ^ self.rk[0][2];
        let mut s3 =
            u32::from_be_bytes([input[12], input[13], input[14], input[15]]) ^ self.rk[0][3];

        for round_key in &self.rk[1..10] {
            let t0 = TE0[(s0 >> 24) as usize]
                ^ TE1[((s1 >> 16) & 0xFF) as usize]
                ^ TE2[((s2 >> 8) & 0xFF) as usize]
                ^ TE3[(s3 & 0xFF) as usize]
                ^ round_key[0];
            let t1 = TE0[(s1 >> 24) as usize]
                ^ TE1[((s2 >> 16) & 0xFF) as usize]
                ^ TE2[((s3 >> 8) & 0xFF) as usize]
                ^ TE3[(s0 & 0xFF) as usize]
                ^ round_key[1];
            let t2 = TE0[(s2 >> 24) as usize]
                ^ TE1[((s3 >> 16) & 0xFF) as usize]
                ^ TE2[((s0 >> 8) & 0xFF) as usize]
                ^ TE3[(s1 & 0xFF) as usize]
                ^ round_key[2];
            let t3 = TE0[(s3 >> 24) as usize]
                ^ TE1[((s0 >> 16) & 0xFF) as usize]
                ^ TE2[((s1 >> 8) & 0xFF) as usize]
                ^ TE3[(s2 & 0xFF) as usize]
                ^ round_key[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }

        let o0 = u32::from_be_bytes([
            SBOX[(s0 >> 24) as usize],
            SBOX[((s1 >> 16) & 0xFF) as usize],
            SBOX[((s2 >> 8) & 0xFF) as usize],
            SBOX[(s3 & 0xFF) as usize],
        ]) ^ self.rk[10][0];
        let o1 = u32::from_be_bytes([
            SBOX[(s1 >> 24) as usize],
            SBOX[((s2 >> 16) & 0xFF) as usize],
            SBOX[((s3 >> 8) & 0xFF) as usize],
            SBOX[(s0 & 0xFF) as usize],
        ]) ^ self.rk[10][1];
        let o2 = u32::from_be_bytes([
            SBOX[(s2 >> 24) as usize],
            SBOX[((s3 >> 16) & 0xFF) as usize],
            SBOX[((s0 >> 8) & 0xFF) as usize],
            SBOX[(s1 & 0xFF) as usize],
        ]) ^ self.rk[10][2];
        let o3 = u32::from_be_bytes([
            SBOX[(s3 >> 24) as usize],
            SBOX[((s0 >> 16) & 0xFF) as usize],
            SBOX[((s1 >> 8) & 0xFF) as usize],
            SBOX[(s2 & 0xFF) as usize],
        ]) ^ self.rk[10][3];

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&o0.to_be_bytes());
        out[4..8].copy_from_slice(&o1.to_be_bytes());
        out[8..12].copy_from_slice(&o2.to_be_bytes());
        out[12..16].copy_from_slice(&o3.to_be_bytes());
        out
    }
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 1..=10 {
        let prev = rk[r - 1];
        let mut t = [
            SBOX[prev[13] as usize] ^ RCON[r - 1],
            SBOX[prev[14] as usize],
            SBOX[prev[15] as usize],
            SBOX[prev[12] as usize],
        ];
        for c in 0..4 {
            for i in 0..4 {
                t[i] ^= prev[c * 4 + i];
                rk[r][c * 4 + i] = t[i];
            }
        }
    }
    rk
}

pub fn aes128_encrypt_block(key: &[u8; 16], input: [u8; 16]) -> [u8; 16] {
    Aes128EncKey::new(key).encrypt_block(input)
}

pub fn aes128_decrypt_block(key: &[u8; 16], input: [u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    let mut s = input;
    for i in 0..16 {
        s[i] ^= rk[10][i];
    }
    for round in (0..10).rev() {
        // InvShiftRows
        let t = s;
        s[1] = t[13];
        s[5] = t[1];
        s[9] = t[5];
        s[13] = t[9];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[7];
        s[7] = t[11];
        s[11] = t[15];
        s[15] = t[3];
        for b in &mut s {
            *b = INV_SBOX[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
        if round > 0 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
                s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
                s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
                s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
            }
        }
    }
    s
}

/// RFC 3394 AES-128 Key Wrap (used in host unit tests and key-data verification).
pub fn aes_key_wrap(kek: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    if plain.len() < 16 || !plain.len().is_multiple_of(8) {
        return None;
    }
    let n = plain.len() / 8;
    let mut a = 0xA6A6_A6A6_A6A6_A6A6u64;
    let mut r: Vec<[u8; 8]> = plain.as_chunks::<8>().0.to_vec();

    for j in 0..6u64 {
        for (i, ri) in r.iter_mut().enumerate().take(n) {
            let mut blk = [0u8; 16];
            blk[0..8].copy_from_slice(&a.to_be_bytes());
            blk[8..16].copy_from_slice(ri);
            let b = aes128_encrypt_block(kek, blk);
            let t = (n as u64) * j + (i as u64) + 1;
            let mut a_bytes = [0u8; 8];
            a_bytes.copy_from_slice(&b[0..8]);
            a = u64::from_be_bytes(a_bytes) ^ t;
            ri.copy_from_slice(&b[8..16]);
        }
    }
    let mut out = Vec::with_capacity(8 + plain.len());
    out.extend_from_slice(&a.to_be_bytes());
    for chunk in r {
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

/// RFC 3394 AES-128 Key Unwrap (verifies default IV `0xA6A6A6A6A6A6A6A6`).
pub fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let n = (wrapped.len() / 8) - 1;
    let mut a_bytes = [0u8; 8];
    a_bytes.copy_from_slice(&wrapped[0..8]);
    let mut a = u64::from_be_bytes(a_bytes);
    let mut r: Vec<[u8; 8]> = wrapped[8..].as_chunks::<8>().0.to_vec();

    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + (i as u64) + 1;
            let mut blk = [0u8; 16];
            blk[0..8].copy_from_slice(&(a ^ t).to_be_bytes());
            blk[8..16].copy_from_slice(&r[i]);
            let b = aes128_decrypt_block(kek, blk);
            a_bytes.copy_from_slice(&b[0..8]);
            a = u64::from_be_bytes(a_bytes);
            r[i].copy_from_slice(&b[8..16]);
        }
    }
    if a != 0xA6A6_A6A6_A6A6_A6A6u64 {
        return None;
    }
    let mut out = Vec::with_capacity(n * 8);
    for chunk in r {
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

/// Construct IEEE 802.11i CCMP 13-byte nonce (`priority || A2 || PN5..PN0`) and stack AAD (22 or 24 bytes).
fn build_ccmp_nonce_and_aad(hdr: &[u8], pn: u64) -> Option<([u8; 13], [u8; 24], usize)> {
    if hdr.len() < 24 {
        return None;
    }
    let fc0 = hdr[0];
    let fc1 = hdr[1];
    let is_qos = (fc0 & 0x8C) == 0x88; // Data + QoS subtype
    let priority = if is_qos && hdr.len() >= 26 {
        hdr[24] & 0x0F
    } else {
        0
    };

    let mut nonce = [0u8; 13];
    nonce[0] = priority;
    nonce[1..7].copy_from_slice(&hdr[10..16]); // Address 2 (TA)
    nonce[7] = ((pn >> 40) & 0xFF) as u8;
    nonce[8] = ((pn >> 32) & 0xFF) as u8;
    nonce[9] = ((pn >> 24) & 0xFF) as u8;
    nonce[10] = ((pn >> 16) & 0xFF) as u8;
    nonce[11] = ((pn >> 8) & 0xFF) as u8;
    nonce[12] = (pn & 0xFF) as u8;

    // IEEE 802.11-2020 §12.5.3.3.3 AAD masking:
    // FC byte 0: mask subtype bits 4..6 for data frames (`& 0x8F`)
    // FC byte 1: mask Retry(3), PwrMgt(4), MoreData(5), force Protected(6)=1 -> `(fc1 & 0xC7) | 0x40`
    // Sequence Control: mask fragment number bits 15:4 -> `sc0 & 0x0F`, `0x00`
    let mut aad = [0u8; 24];
    aad[0] = fc0 & 0x8F;
    aad[1] = (fc1 & 0xC7) | 0x40;
    aad[2..20].copy_from_slice(&hdr[4..22]); // A1, A2, A3
    aad[20] = hdr[22] & 0x0F;
    aad[21] = 0;
    let aad_len = if is_qos && hdr.len() >= 26 {
        aad[22] = hdr[24] & 0x0F;
        aad[23] = 0;
        24
    } else {
        22
    };
    Some((nonce, aad, aad_len))
}

fn ccm_cbc_mac(key: &Aes128EncKey, nonce: &[u8; 13], aad: &[u8], plain: &[u8]) -> [u8; 8] {
    // B0: flags = Adata(64) | M'=((8-2)/2 << 3 = 24) | L'=(2-1 = 1) = 0x59
    let mut b0 = [0u8; 16];
    b0[0] = 0x59;
    b0[1..14].copy_from_slice(nonce);
    let plen = plain.len() as u16;
    b0[14] = (plen >> 8) as u8;
    b0[15] = (plen & 0xFF) as u8;
    let mut x = key.encrypt_block(b0);

    // AAD block(s) prefixed with 2-byte big-endian AAD length (2 + 22/24 = 24/26 <= 32 bytes).
    let mut aad_blocks = [0u8; 32];
    aad_blocks[0..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
    aad_blocks[2..2 + aad.len()].copy_from_slice(aad);
    for blk in [&aad_blocks[0..16], &aad_blocks[16..32]] {
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        x = key.encrypt_block(x);
    }

    // Plaintext blocks (zero-padded to 16 bytes).
    for chunk in plain.chunks(16) {
        for (i, &b) in chunk.iter().enumerate() {
            x[i] ^= b;
        }
        x = key.encrypt_block(x);
    }

    // Encrypt MIC with counter block A0 (`flags = 0x01`, counter = 0).
    let mut a0 = [0u8; 16];
    a0[0] = 0x01;
    a0[1..14].copy_from_slice(nonce);
    let s0 = key.encrypt_block(a0);
    let mut mic = [0u8; 8];
    for i in 0..8 {
        mic[i] = x[i] ^ s0[i];
    }
    mic
}

fn ccm_ctr_xor(key: &Aes128EncKey, nonce: &[u8; 13], data: &mut [u8]) {
    let mut ctr = 1u16;
    let mut ai = [0u8; 16];
    ai[0] = 0x01;
    ai[1..14].copy_from_slice(nonce);
    for chunk in data.chunks_mut(16) {
        ai[14] = (ctr >> 8) as u8;
        ai[15] = (ctr & 0xFF) as u8;
        let si = key.encrypt_block(ai);
        for (i, b) in chunk.iter_mut().enumerate() {
            *b ^= si[i];
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Encrypt an 802.11 payload using a pre-expanded [`Aes128EncKey`].
pub fn ccmp_encrypt_with_key(
    tk: &Aes128EncKey,
    hdr_80211: &[u8],
    key_id: u8,
    pn: u64,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let (nonce, aad, aad_len) = build_ccmp_nonce_and_aad(hdr_80211, pn)?;
    let mic = ccm_cbc_mac(tk, &nonce, &aad[..aad_len], plaintext);

    // 8-byte CCMP header: PN0, PN1, 0, ExtIV(0x20)|(KeyID<<6), PN2, PN3, PN4, PN5.
    let ccmp_hdr = [
        (pn & 0xFF) as u8,
        ((pn >> 8) & 0xFF) as u8,
        0,
        0x20 | ((key_id & 3) << 6),
        ((pn >> 16) & 0xFF) as u8,
        ((pn >> 24) & 0xFF) as u8,
        ((pn >> 32) & 0xFF) as u8,
        ((pn >> 40) & 0xFF) as u8,
    ];
    let mut out = Vec::with_capacity(8 + plaintext.len() + 8);
    out.extend_from_slice(&ccmp_hdr);
    out.extend_from_slice(plaintext);
    ccm_ctr_xor(tk, &nonce, &mut out[8..]);
    out.extend_from_slice(&mic);
    Some(out)
}

/// Encrypt an 802.11 payload into `[8-byte CCMP header || ciphertext || 8-byte MIC]`.
pub fn ccmp_encrypt(
    tk: &[u8; 16],
    hdr_80211: &[u8],
    key_id: u8,
    pn: u64,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let sched = Aes128EncKey::new(tk);
    ccmp_encrypt_with_key(&sched, hdr_80211, key_id, pn, plaintext)
}

/// Decrypt and authenticate an 802.11 protected body using a pre-expanded [`Aes128EncKey`].
pub fn ccmp_decrypt_with_key(
    tk: &Aes128EncKey,
    hdr_80211: &[u8],
    body: &[u8],
) -> Option<(Vec<u8>, u64)> {
    if body.len() < 16 || (body[3] & 0x20) == 0 {
        return None;
    }
    let pn = (body[0] as u64)
        | ((body[1] as u64) << 8)
        | ((body[4] as u64) << 16)
        | ((body[5] as u64) << 24)
        | ((body[6] as u64) << 32)
        | ((body[7] as u64) << 40);
    let (nonce, aad, aad_len) = build_ccmp_nonce_and_aad(hdr_80211, pn)?;
    let cipher_end = body.len() - 8;
    let mut plain = body[8..cipher_end].to_vec();
    ccm_ctr_xor(tk, &nonce, &mut plain);
    let expected_mic = ccm_cbc_mac(tk, &nonce, &aad[..aad_len], &plain);
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= expected_mic[i] ^ body[cipher_end + i];
    }
    if diff != 0 {
        return None;
    }
    Some((plain, pn))
}

/// Decrypt and authenticate an 802.11 protected body `[8-byte CCMP hdr || ciphertext || 8-byte MIC]`.
pub fn ccmp_decrypt(tk: &[u8; 16], hdr_80211: &[u8], body: &[u8]) -> Option<(Vec<u8>, u64)> {
    let sched = Aes128EncKey::new(tk);
    ccmp_decrypt_with_key(&sched, hdr_80211, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_and_pbkdf2_rfc6070_and_wpa2_pmk() {
        // FIPS 180-4 SHA-1("abc")
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
        // RFC 6070 PBKDF2-HMAC-SHA1 test vector: P="password", S="salt", c=4096, dkLen=20
        let mut dk = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 4096, &mut dk);
        assert_eq!(
            dk,
            [
                0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad,
                0x49, 0xd9, 0x26, 0xf7, 0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1,
            ]
        );
        // IEEE 802.11i Annex H test vector: passphrase="password", ssid="IEEE"
        let pmk = wpa2_derive_pmk(b"password", b"IEEE");
        assert_eq!(
            pmk,
            [
                0xf4, 0x2c, 0x6f, 0xc5, 0x2d, 0xf0, 0xeb, 0xef, 0x9e, 0xbb, 0x4b, 0x90, 0xb3,
                0x8a, 0x5f, 0x90, 0x2e, 0x83, 0xfe, 0x1b, 0x13, 0x5a, 0x70, 0xe2, 0x3a, 0xed,
                0x76, 0x2e, 0x97, 0x10, 0xa1, 0x2e,
            ]
        );
    }

    #[test]
    fn test_aes128_fips197_and_rfc3394_key_wrap() {
        // FIPS 197 Appendix B test vector
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let ct = aes128_encrypt_block(&key, pt);
        assert_eq!(
            ct,
            [
                0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19,
                0x6a, 0x0b, 0x32,
            ]
        );
        assert_eq!(aes128_decrypt_block(&key, ct), pt);

        // RFC 3394 Section 4.1 (128-bit KEK, 128-bit Key Data)
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ];
        let data = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let wrapped = aes_key_wrap(&kek, &data).expect("wrap");
        assert_eq!(
            wrapped,
            vec![
                0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8, 0xFB,
                0x5A, 0x7B, 0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5,
            ]
        );
        assert_eq!(aes_key_unwrap(&kek, &wrapped).expect("unwrap"), data);
    }

    #[test]
    fn test_ccmp_encrypt_decrypt_and_tamper_reject() {
        let tk = [0x42u8; 16];
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08; // Data frame
        hdr[1] = 0x41; // ToDS | Protected
        hdr[4..10].copy_from_slice(&[0x28, 0x94, 0x01, 0x3f, 0xcf, 0xfd]);
        hdr[10..16].copy_from_slice(&[0xf8, 0xe4, 0xe3, 0x51, 0x2d, 0xea]);
        hdr[16..22].copy_from_slice(&[0xff; 6]);
        let payload = b"\xaa\xaa\x03\x00\x00\x00\x08\x06hello-corgos-wifi";
        let mut enc = ccmp_encrypt(&tk, &hdr, 0, 7, payload).expect("ccmp enc");
        let (dec, pn) = ccmp_decrypt(&tk, &hdr, &enc).expect("ccmp dec");
        assert_eq!(pn, 7);
        assert_eq!(dec, payload);
        enc[10] ^= 0x01;
        assert!(ccmp_decrypt(&tk, &hdr, &enc).is_none());
    }
}
