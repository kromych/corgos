//! Bluetooth Core v7.0 Vol 3 Part H §§2.2.6–2.2.9.
//! Inputs follow the spec's most-significant-octet-first convention here.
//! SMP and HCI wire conversions belong at the protocol boundary.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use zeroize::Zeroizing;

pub(super) type Block = [u8; 16];
pub(super) type Secret = Zeroizing<Block>;
pub(super) type X = [u8; 32];
pub(super) type Addr = [u8; 7];

// RFC 4493 §§2.3–2.4. Use the existing RustCrypto AES implementation,
// including round-key zeroization. Branch only on public message lengths.
fn double(block: &mut Block) {
    let mut carry = 0;
    for byte in block.iter_mut().rev() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    block[15] ^= 0x87 & 0u8.wrapping_sub(carry);
}

fn xor(block: &mut Block, data: &[u8]) {
    for (a, b) in block.iter_mut().zip(data) {
        *a ^= b;
    }
}

pub(super) fn cmac(key: &Block, mut data: &[u8]) -> Secret {
    let aes = Aes128::new(key.into());
    let mut subkey = Secret::default();
    aes.encrypt_block((&mut *subkey).into());
    double(&mut subkey);

    let mut mac = Secret::default();
    while data.len() > 16 {
        xor(&mut mac, &data[..16]);
        aes.encrypt_block((&mut *mac).into());
        data = &data[16..];
    }
    xor(&mut mac, data);
    if data.len() < 16 {
        double(&mut subkey);
        mac[data.len()] ^= 0x80;
    }
    xor(&mut mac, &*subkey);
    aes.encrypt_block((&mut *mac).into());
    mac
}

pub(super) fn f4(u: &X, v: &X, x: &Block) -> Secret {
    // Z is always zero for Numeric Comparison.
    let mut msg = [0u8; 65];
    msg[..32].copy_from_slice(u);
    msg[32..64].copy_from_slice(v);
    cmac(x, &msg)
}

/// Keep the f5 extraction and context until both checks have passed.
/// Counter 0 produces MacKey. Do not compute counter 1 (LTK) early.
pub(super) struct F5 {
    t: Secret,
    msg: Zeroizing<[u8; 53]>,
}

impl F5 {
    pub(super) fn new(w: &[u8; 32], n1: &Block, n2: &Block, a1: &Addr, a2: &Addr) -> Self {
        const SALT: Block = 0x6c888391_aaf5a538_60370bdb_5a6083be_u128.to_be_bytes();
        let mut msg = Zeroizing::new([0u8; 53]);
        msg[1..5].copy_from_slice(b"btle");
        msg[5..21].copy_from_slice(n1);
        msg[21..37].copy_from_slice(n2);
        msg[37..44].copy_from_slice(a1);
        msg[44..51].copy_from_slice(a2);
        msg[51..].copy_from_slice(&256u16.to_be_bytes());
        Self {
            t: cmac(&SALT, w),
            msg,
        }
    }

    pub(super) fn mac_key(&self) -> Secret {
        cmac(&self.t, &*self.msg)
    }

    pub(super) fn ltk(mut self) -> Secret {
        self.msg[0] = 1;
        cmac(&self.t, &*self.msg)
    }
}

pub(super) fn f6(
    mac: &Block,
    n1: &Block,
    n2: &Block,
    r: &Block,
    io: &[u8; 3],
    a1: &Addr,
    a2: &Addr,
) -> Secret {
    let mut msg = Zeroizing::new([0u8; 65]);
    msg[..16].copy_from_slice(n1);
    msg[16..32].copy_from_slice(n2);
    msg[32..48].copy_from_slice(r);
    msg[48..51].copy_from_slice(io);
    msg[51..58].copy_from_slice(a1);
    msg[58..].copy_from_slice(a2);
    cmac(mac, &*msg)
}

pub(super) fn g2(u: &X, v: &X, x: &Block, y: &Block) -> u32 {
    let mut msg = Zeroizing::new([0u8; 80]);
    msg[..32].copy_from_slice(u);
    msg[32..64].copy_from_slice(v);
    msg[64..].copy_from_slice(y);
    let mac = cmac(x, &*msg);
    u32::from_be_bytes([mac[12], mac[13], mac[14], mac[15]])
}
