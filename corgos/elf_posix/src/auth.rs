//! User/group account database (`/etc/passwd`, `/etc/group`, `/etc/shadow`) and
//! salted PBKDF2-HMAC-SHA256 password authentication (`no_std + alloc`, zero `unsafe`).
//!
//! Password hashes use `$pbkdf2-sha256$<iterations>$<salt_hex>$<dk_hex>` with constant-time
//! byte comparison. Serializers validate every field to prevent delimiter or newline injection.

#![forbid(unsafe_code)]

pub mod install;
pub mod live;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::perm::{
    validate_gecos, validate_passwd_path, validate_username, UserResourceLimits,
};

pub const DEFAULT_PBKDF2_ITERS: u32 = 4096;
pub const MIN_PBKDF2_ITERS: u32 = 1000;
pub const MAX_PBKDF2_ITERS: u32 = 1_000_000;
pub const PBKDF2_SALT_LEN: usize = 16;
pub const PBKDF2_DK_LEN: usize = 32;
pub const MAX_PASSWORD_LEN: usize = 256;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    const fn new() -> Self {
        Self {
            h: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.h, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.h, &block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Compute FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut st = Sha256State::new();
    st.update(data);
    st.finalize()
}

/// Compute RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256State::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256State::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Compute RFC 2898 PBKDF2-HMAC-SHA256 (32-byte derived key, block index 1).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iters: u32) -> [u8; PBKDF2_DK_LEN] {
    let mut k_block = [0u8; 64];
    if password.len() > 64 {
        let kh = sha256(password);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..password.len()].copy_from_slice(password);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner_base = Sha256State::new();
    inner_base.update(&ipad);
    let mut outer_base = Sha256State::new();
    outer_base.update(&opad);

    // U_1 = HMAC(password, salt || INT_32_BE(1))
    let mut s1 = inner_base.clone();
    s1.update(salt);
    s1.update(&1u32.to_be_bytes());
    let h1 = s1.finalize();
    let mut o1 = outer_base.clone();
    o1.update(&h1);
    let mut u = o1.finalize();
    let mut dk = u;

    for _ in 1..iters.max(1) {
        let mut si = inner_base.clone();
        si.update(&u);
        let hi = si.finalize();
        let mut oi = outer_base.clone();
        oi.update(&hi);
        u = oi.finalize();
        for j in 0..PBKDF2_DK_LEN {
            dk[j] ^= u[j];
        }
    }
    dk
}

/// Constant-time equality over equal-length byte slices.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for chunk in b.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[inline]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Format a password into `$pbkdf2-sha256$<iters>$<salt_hex>$<dk_hex>`.
pub fn hash_password(password: &str, salt: &[u8; PBKDF2_SALT_LEN], iters: u32) -> String {
    let eff_iters = iters.clamp(MIN_PBKDF2_ITERS, MAX_PBKDF2_ITERS);
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), salt, eff_iters);
    format!(
        "$pbkdf2-sha256${}${}${}",
        eff_iters,
        encode_hex(salt),
        encode_hex(&dk)
    )
}

/// Verify `password` against an encoded shadow hash string in constant time.
/// Rejects NUL bytes (which HMAC zero-padding would otherwise equate with trailing NULs),
/// locked accounts (`!`, `*`, `!!`), empty hashes, and malformed records.
pub fn verify_password(password: &str, encoded: &str) -> bool {
    if password.len() > MAX_PASSWORD_LEN || password.as_bytes().contains(&0) {
        return false;
    }
    let Some(rest) = encoded.strip_prefix("$pbkdf2-sha256$") else {
        return false;
    };
    let mut parts = rest.split('$');
    let (Some(iters_s), Some(salt_s), Some(dk_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(iters) = iters_s.parse::<u32>() else {
        return false;
    };
    if !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iters) {
        return false;
    }
    let Some(salt) = decode_hex(salt_s) else {
        return false;
    };
    let Some(expected_dk) = decode_hex(dk_s) else {
        return false;
    };
    if salt.len() < 8 || salt.len() > 64 || expected_dk.len() != PBKDF2_DK_LEN {
        return false;
    }
    let actual_dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters);
    ct_eq_bytes(&actual_dk, &expected_dk)
}

/// Perform equivalent PBKDF2 work when a username is absent so login latency does not leak
/// whether an account exists.
pub fn dummy_verify_work(password: &str) -> [u8; PBKDF2_DK_LEN] {
    const DUMMY_SALT: [u8; PBKDF2_SALT_LEN] = [
        0x5A, 0xC3, 0x19, 0x8E, 0x42, 0xF1, 0x77, 0x04,
        0xB8, 0x2D, 0xE6, 0x91, 0x33, 0x6F, 0xA0, 0x12,
    ];
    let pw = if password.len() > MAX_PASSWORD_LEN {
        &password.as_bytes()[..MAX_PASSWORD_LEN]
    } else {
        password.as_bytes()
    };
    pbkdf2_hmac_sha256(pw, &DUMMY_SALT, DEFAULT_PBKDF2_ITERS)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowEntry {
    pub name: String,
    pub hash: String,
}

pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() != 7 {
            continue;
        }
        if !validate_username(cols[0])
            || !validate_gecos(cols[4])
            || !validate_passwd_path(cols[5])
            || !validate_passwd_path(cols[6])
        {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (cols[2].parse::<u32>(), cols[3].parse::<u32>()) else {
            continue;
        };
        if out.iter().any(|e: &PasswdEntry| e.name == cols[0]) {
            continue;
        }
        out.push(PasswdEntry {
            name: String::from(cols[0]),
            uid,
            gid,
            gecos: String::from(cols[4]),
            home: String::from(cols[5]),
            shell: String::from(cols[6]),
        });
    }
    out
}

pub fn format_passwd(entries: &[PasswdEntry]) -> Result<String, i32> {
    let mut out = String::new();
    for e in entries {
        if !validate_username(&e.name)
            || !validate_gecos(&e.gecos)
            || !validate_passwd_path(&e.home)
            || !validate_passwd_path(&e.shell)
        {
            return Err(-corgos_abi::posix::EINVAL);
        }
        out.push_str(&format!(
            "{}:x:{}:{}:{}:{}:{}\n",
            e.name, e.uid, e.gid, e.gecos, e.home, e.shell
        ));
    }
    Ok(out)
}

pub fn parse_group(text: &str) -> Vec<GroupEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() != 4 {
            continue;
        }
        if !validate_username(cols[0]) {
            continue;
        }
        let Ok(gid) = cols[2].parse::<u32>() else {
            continue;
        };
        let members: Vec<String> = cols[3]
            .split(',')
            .filter(|m| !m.is_empty() && validate_username(m))
            .map(String::from)
            .collect();
        if out.iter().any(|e: &GroupEntry| e.name == cols[0]) {
            continue;
        }
        out.push(GroupEntry {
            name: String::from(cols[0]),
            gid,
            members,
        });
    }
    out
}

pub fn format_group(entries: &[GroupEntry]) -> Result<String, i32> {
    let mut out = String::new();
    for e in entries {
        if !validate_username(&e.name) || e.members.iter().any(|m| !validate_username(m)) {
            return Err(-corgos_abi::posix::EINVAL);
        }
        let joined = e.members.join(",");
        out.push_str(&format!("{}:x:{}:{}\n", e.name, e.gid, joined));
    }
    Ok(out)
}

fn validate_shadow_hash_field(hash: &str) -> bool {
    !hash.is_empty()
        && hash.len() <= 256
        && hash
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b':')
}

pub fn parse_shadow(text: &str) -> Vec<ShadowEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() < 2 {
            continue;
        }
        if !validate_username(cols[0]) || !validate_shadow_hash_field(cols[1]) {
            continue;
        }
        if out.iter().any(|e: &ShadowEntry| e.name == cols[0]) {
            continue;
        }
        out.push(ShadowEntry {
            name: String::from(cols[0]),
            hash: String::from(cols[1]),
        });
    }
    out
}

pub fn format_shadow(entries: &[ShadowEntry]) -> Result<String, i32> {
    let mut out = String::new();
    for e in entries {
        if !validate_username(&e.name) || !validate_shadow_hash_field(&e.hash) {
            return Err(-corgos_abi::posix::EINVAL);
        }
        out.push_str(&format!("{}:{}:0:0:99999:7:::\n", e.name, e.hash));
    }
    Ok(out)
}

pub fn find_user_by_name<'a>(entries: &'a [PasswdEntry], name: &str) -> Option<&'a PasswdEntry> {
    entries.iter().find(|e| e.name == name)
}

pub fn find_user_by_uid(entries: &[PasswdEntry], uid: u32) -> Option<&PasswdEntry> {
    entries.iter().find(|e| e.uid == uid)
}

pub fn find_group_by_name<'a>(entries: &'a [GroupEntry], name: &str) -> Option<&'a GroupEntry> {
    entries.iter().find(|e| e.name == name)
}

/// Only explicit membership grants sudo. A primary GID, a duplicate UID, or
/// the private group created by `useradd sudo` must never grant it implicitly.
pub fn sudo_member<'a>(
    users: &'a [PasswdEntry],
    groups: &[GroupEntry],
    uid: u32,
) -> Option<&'a PasswdEntry> {
    let mut matching = users.iter().filter(|u| u.uid == uid);
    let user = matching.next()?;
    if uid == 0 || matching.next().is_some() || user.name == "sudo" {
        return None;
    }
    let group = find_group_by_name(groups, "sudo")?;
    group.members.contains(&user.name).then_some(user)
}

pub fn find_group_by_gid(entries: &[GroupEntry], gid: u32) -> Option<&GroupEntry> {
    entries.iter().find(|e| e.gid == gid)
}

/// Target selector for a `/etc/limits.conf` rule (`*` = default for non-root users).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitSubject {
    Wildcard,
    Uid(u32),
    User(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserLimitsEntry {
    pub subject: LimitSubject,
    pub limits: UserResourceLimits,
}

pub fn default_limits_conf_text() -> String {
    String::from(
        "# CorgOS per-user resource limits\n\
         # <user|uid|*> <max_procs> <max_open_files> <max_mem_mib> <max_file_mib> <max_cpu_ms>\n\
         * 64 128 256 64 0\n",
    )
}

/// Parse `/etc/limits.conf` lines (`<user|uid|*> <procs> <fds> <mem_mib> <fsize_mib> [cpu_ms]`).
pub fn parse_user_limits(text: &str) -> Vec<UserLimitsEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let subject = if cols[0] == "*" {
            LimitSubject::Wildcard
        } else if let Ok(uid) = cols[0].parse::<u32>() {
            LimitSubject::Uid(uid)
        } else if validate_username(cols[0]) {
            LimitSubject::User(String::from(cols[0]))
        } else {
            continue;
        };
        let Ok(max_procs) = cols[1].parse::<u32>() else { continue };
        let Ok(max_open_files) = cols[2].parse::<u32>() else { continue };
        let Ok(mem_mib) = cols[3].parse::<u64>() else { continue };
        let Ok(file_mib) = cols[4].parse::<u64>() else { continue };
        let max_cpu_ms = cols.get(5).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        out.push(UserLimitsEntry {
            subject,
            limits: UserResourceLimits {
                max_procs,
                max_open_files,
                max_mem_bytes: mem_mib.saturating_mul(1024 * 1024),
                max_file_bytes: file_mib.saturating_mul(1024 * 1024),
                max_cpu_ms,
            },
        });
    }
    out
}

pub fn format_user_limits(entries: &[UserLimitsEntry]) -> String {
    let mut out = String::from(
        "# CorgOS per-user resource limits\n\
         # <user|uid|*> <max_procs> <max_open_files> <max_mem_mib> <max_file_mib> <max_cpu_ms>\n",
    );
    for e in entries {
        let subj = match &e.subject {
            LimitSubject::Wildcard => String::from("*"),
            LimitSubject::Uid(u) => format!("{u}"),
            LimitSubject::User(name) => name.clone(),
        };
        let mem_mib = e.limits.max_mem_bytes / (1024 * 1024);
        let file_mib = e.limits.max_file_bytes / (1024 * 1024);
        out.push_str(&format!(
            "{subj} {} {} {mem_mib} {file_mib} {}\n",
            e.limits.max_procs, e.limits.max_open_files, e.limits.max_cpu_ms
        ));
    }
    out
}

/// Allocate the lowest unused UID starting at 1000.
pub fn next_free_uid(entries: &[PasswdEntry]) -> u32 {
    let mut cand = 1000u32;
    while entries.iter().any(|e| e.uid == cand) {
        cand = cand.saturating_add(1);
    }
    cand
}

/// Allocate the lowest unused GID starting at 1000.
pub fn next_free_gid(entries: &[GroupEntry]) -> u32 {
    let mut cand = 1000u32;
    while entries.iter().any(|e| e.gid == cand) {
        cand = cand.saturating_add(1);
    }
    cand
}

pub fn default_passwd_text() -> String {
    String::from("root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n")
}

pub fn default_group_text() -> String {
    String::from("root:x:0:root\nnogroup:x:65534:\n")
}

pub fn default_shadow_text(root_password: &str, root_salt: &[u8; PBKDF2_SALT_LEN]) -> String {
    let root_hash = hash_password(root_password, root_salt, DEFAULT_PBKDF2_ITERS);
    format!("root:{root_hash}:0:0:99999:7:::\nnobody:!:0:0:99999:7:::\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_requires_unambiguous_explicit_membership() {
        let mut users = parse_passwd(
            "alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:27::/home/bob:/bin/sh\n\
             sudo:x:1002:27::/home/sudo:/bin/sh\n",
        );
        let groups = parse_group("sudo:x:27:alice,sudo\n");
        assert_eq!(sudo_member(&users, &groups, 1000).unwrap().name, "alice");
        assert!(sudo_member(&users, &groups, 1001).is_none());
        assert!(sudo_member(&users, &groups, 1002).is_none());
        assert!(sudo_member(&users, &[], 1000).is_none());
        users[1].uid = 1000;
        assert!(sudo_member(&users, &groups, 1000).is_none());
    }

    #[test]
    fn sha256_and_hmac_rfc_vectors() {
        // NIST FIPS 180-4 SHA-256("abc")
        let digest = sha256(b"abc");
        assert_eq!(
            encode_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn pbkdf2_rfc6070_vector() {
        // PBKDF2-HMAC-SHA256("password", "salt", 1, 32)
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            encode_hex(&dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // PBKDF2-HMAC-SHA256("password", "salt", 2, 32)
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            encode_hex(&dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        // PBKDF2-HMAC-SHA256("password", "salt", 4096, 32)
        let dk4096 = pbkdf2_hmac_sha256(b"password", b"salt", 4096);
        assert_eq!(
            encode_hex(&dk4096),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn shadow_hash_verify_and_reject_locked_or_weak() {
        let salt = [0x11u8; PBKDF2_SALT_LEN];
        let enc = hash_password("corgos", &salt, DEFAULT_PBKDF2_ITERS);
        assert!(verify_password("corgos", &enc));
        assert!(!verify_password("wrong", &enc));
        assert!(!verify_password("", &enc));
        assert!(!verify_password("corgos", "!"));
        assert!(!verify_password("corgos", "*"));
        assert!(!verify_password("corgos", ""));
        // Reject weak iteration counts below MIN_PBKDF2_ITERS.
        assert!(!verify_password(
            "corgos",
            "$pbkdf2-sha256$1$1111111111111111$0000000000000000000000000000000000000000000000000000000000000000"
        ));
    }

    #[test]
    fn passwd_group_shadow_roundtrip_and_injection_rejection() {
        let pw = parse_passwd(&default_passwd_text());
        assert_eq!(pw.len(), 2);
        assert_eq!(find_user_by_name(&pw, "root").unwrap().uid, 0);
        assert_eq!(next_free_uid(&pw), 1000);

        let bad_entry = PasswdEntry {
            name: String::from("alice:x:0:0"),
            uid: 1000,
            gid: 1000,
            gecos: String::from("Alice"),
            home: String::from("/home/alice"),
            shell: String::from("/bin/sh"),
        };
        assert!(format_passwd(&[bad_entry]).is_err());

        let bad_gecos = PasswdEntry {
            name: String::from("alice"),
            uid: 1000,
            gid: 1000,
            gecos: String::from("Alice\nroot2:x:0:0::/root:/bin/sh"),
            home: String::from("/home/alice"),
            shell: String::from("/bin/sh"),
        };
        assert!(format_passwd(&[bad_gecos]).is_err());

        let bad_home = PasswdEntry {
            name: String::from("alice"),
            uid: 1000,
            gid: 1000,
            gecos: String::from("Alice"),
            home: String::from("/home/../root"),
            shell: String::from("/bin/sh"),
        };
        assert!(format_passwd(&[bad_home]).is_err());

        let gr = parse_group(&default_group_text());
        assert_eq!(find_group_by_gid(&gr, 0).unwrap().name, "root");
        assert!(format_group(&gr).is_ok());

        let salt = [0x42u8; PBKDF2_SALT_LEN];
        let sh_txt = default_shadow_text("secret123", &salt);
        let sh = parse_shadow(&sh_txt);
        assert_eq!(sh.len(), 2);
        assert!(verify_password("secret123", &sh[0].hash));
        assert!(!verify_password("anything", &sh[1].hash));
    }
}
