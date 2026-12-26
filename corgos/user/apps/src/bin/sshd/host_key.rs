//! Verify the host identity once, before listen(). Only a missing pair
//! permits generation. A read error must never rotate an existing key.
use super::posix;
use corgos_abi::posix::{
    PosixStat, EACCES, EINVAL, EIO, ENOENT, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, S_IFDIR, S_IFMT,
    S_IFREG,
};
use corgos_net::pki::format_openssh_p256_pubkey;
use corgos_net::ssh::parse_openssh_authorized_p256_line;
use corgos_net::tls::{self, P256TlsSigningKey};

const PRIVATE: &str = "/etc/ssh/ssh_host_ecdsa_key";
const PUBLIC: &str = "/etc/ssh/ssh_host_ecdsa_key.pub";

struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

fn root_owned(st: &PosixStat) -> bool {
    // Device 1 is the native root volume, as in posixd's boot_stat.
    st.st_dev == 1 && st.st_ino != 0 && st.st_uid == 0 && st.st_gid == 0
}

fn checked_file(path: &str, mode: u32) -> Result<PosixStat, i32> {
    let st = posix::lstat(path)?;
    if !root_owned(&st) || st.st_mode != S_IFREG | mode || st.st_nlink != 1 {
        return Err(-EACCES);
    }
    Ok(st)
}

fn create(path: &str, mode: u32, data: &[u8]) -> Result<(), i32> {
    // No chmod, truncation, rename over an existing name or fallback key.
    let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, mode);
    if fd < 0 {
        return Err(fd);
    }
    let result = (|| {
        let st = checked_file(path, mode)?;
        if st.st_size != 0 || posix::write(fd, data) != data.len() as isize || posix::fsync(fd) != 0
        {
            return Err(-EIO);
        }
        let after = checked_file(path, mode)?;
        if after.st_ino != st.st_ino || after.st_size != data.len() as i64 {
            return Err(-EIO);
        }
        Ok(())
    })();
    let close = posix::close(fd);
    result?;
    if close != 0 {
        return Err(close);
    }
    Ok(())
}

fn read(path: &str, mode: u32, buf: &mut [u8]) -> Result<usize, i32> {
    let st = checked_file(path, mode)?;
    if st.st_size <= 0 || st.st_size as usize >= buf.len() {
        return Err(-EINVAL);
    }
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let n = posix::read(fd, buf);
    let close = posix::close(fd);
    let after = checked_file(path, mode)?;
    if n != st.st_size as isize
        || close != 0
        || after.st_ino != st.st_ino
        || after.st_size != st.st_size
    {
        return Err(-EIO);
    }
    Ok(n as usize)
}

fn read_private() -> Result<P256TlsSigningKey, i32> {
    let mut data = Secret([0; 66]);
    let n = read(PRIVATE, 0o600, &mut data.0)?;
    if n != 64 && !(n == 65 && data.0[64] == b'\n') {
        return Err(-EINVAL);
    }
    let mut seed = Secret([0; 32]);
    for (byte, pair) in seed.0.iter_mut().zip(data.0.as_chunks::<2>().0) {
        let hi = (pair[0] as char).to_digit(16).ok_or(-EINVAL)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(-EINVAL)?;
        *byte = (hi << 4 | lo) as u8;
    }
    P256TlsSigningKey::from_raw_bytes(&seed.0).map_err(|_| -EINVAL)
}

fn generate() -> Result<P256TlsSigningKey, i32> {
    let mut seed = Secret([0; 32]);
    let key = loop {
        tls::fill_random(&mut seed.0);
        if let Ok(key) = P256TlsSigningKey::from_raw_bytes(&seed.0) {
            break key;
        }
    };
    let mut data = Secret([b'\n'; 65]);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (pair, byte) in data.0.as_chunks_mut::<2>().0.iter_mut().zip(seed.0.iter()) {
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 15) as usize];
    }
    create(PRIVATE, 0o600, &data.0)?;
    if read_private()?.verifying_key_sec1() != key.verifying_key_sec1() {
        return Err(-EIO);
    }
    Ok(key)
}

pub fn load() -> Result<P256TlsSigningKey, i32> {
    // posixd provisions /etc/ssh. Never follow an untrusted ancestor.
    for path in ["/", "/etc", "/etc/ssh"] {
        let st = posix::lstat(path)?;
        if !root_owned(&st)
            || st.st_mode & (S_IFMT | 0o7022) != S_IFDIR
            || (path == "/etc/ssh" && st.st_mode != S_IFDIR | 0o700)
        {
            return Err(-EACCES);
        }
    }
    let host = posix::gethostname();
    tls::mix_entropy(host.as_bytes());
    let key = match posix::lstat(PRIVATE) {
        Ok(_) => read_private()?,
        // ENOENT after a successful lookup (e.g. on open) is not first boot.
        Err(e) if e == -ENOENT => match posix::lstat(PUBLIC) {
            Err(e) if e == -ENOENT => generate()?,
            Err(e) => return Err(e),
            Ok(_) => return Err(-ENOENT),
        },
        Err(e) => return Err(e),
    };
    let public = key.verifying_key_sec1();
    match posix::lstat(PUBLIC) {
        Ok(_) => {}
        Err(e) if e == -ENOENT => {
            // A previous first boot may have stopped after flushing the private key.
            let line = format_openssh_p256_pubkey(&public, &alloc::format!("root@{host}"));
            create(PUBLIC, 0o644, line.as_bytes())?;
        }
        Err(e) => return Err(e),
    }
    let mut buf = [0; 1024];
    let n = read(PUBLIC, 0o644, &mut buf)?;
    let line = core::str::from_utf8(&buf[..n]).map_err(|_| -EINVAL)?;
    if parse_openssh_authorized_p256_line(line).as_ref() != Some(&public) {
        return Err(-EINVAL);
    }
    Ok(key)
}
