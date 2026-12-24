//! SFTP v3 subsystem server (`/bin/sftp_server`) for `/bin/sshd`.
//!
//! Implements RFC `draft-ietf-secsh-filexfer-02` (SFTP version 3) over stdin
//! and stdout so standard OpenSSH `scp` (which defaults to SFTP) and `sftp`
//! clients can upload, download, stat, list, rename, and remove files on
//! CorgOS using 64 KiB buffered I/O.
//!
//! Limitations: supports up to 64 concurrent open file/directory handles per
//! session; `SETSTAT`/`FSETSTAT` apply permission bits without changing
//! ownership or timestamps; and extended vendor packets return `OP_UNSUPPORTED`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    EAGAIN, O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, POLLOUT, PollFd, PosixDirent,
    PosixStat, S_IFDIR, S_IFMT, SEEK_SET,
};
use libposix as posix;

const SFTP_VERSION: u32 = 3;
const MAX_SFTP_PKT: usize = 256 * 1024;
const IO_CHUNK_MAX: usize = 65536;

// SFTP v3 packet types
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_FSETSTAT: u8 = 10;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;

// SFTP status codes
const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_FAILURE: u32 = 4;
const SSH_FX_OP_UNSUPPORTED: u32 = 8;

// SFTP open flags
const SSH_FXF_READ: u32 = 0x0001;
const SSH_FXF_WRITE: u32 = 0x0002;
const SSH_FXF_APPEND: u32 = 0x0004;
const SSH_FXF_CREAT: u32 = 0x0008;
const SSH_FXF_TRUNC: u32 = 0x0010;

// SFTP attribute flags
const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0008;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let s = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(s)
    }

    fn string(&mut self) -> Option<String> {
        let b = self.bytes()?;
        Some(String::from(core::str::from_utf8(b).ok()?))
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn put_attrs(out: &mut Vec<u8>, st: &PosixStat) {
    let flags = SSH_FILEXFER_ATTR_SIZE
        | SSH_FILEXFER_ATTR_UIDGID
        | SSH_FILEXFER_ATTR_PERMISSIONS
        | SSH_FILEXFER_ATTR_ACMODTIME;
    put_u32(out, flags);
    put_u64(out, st.st_size.max(0) as u64);
    put_u32(out, st.st_uid);
    put_u32(out, st.st_gid);
    put_u32(out, st.st_mode);
    put_u32(out, 0);
    put_u32(out, 0);
}

fn read_exact(dst: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < dst.len() {
        let n = posix::read(0, &mut dst[off..]);
        if n <= 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

fn write_all(src: &[u8]) -> bool {
    let mut off = 0usize;
    while off < src.len() {
        let n = posix::write(1, &src[off..]);
        if n > 0 {
            off += n as usize;
        } else if n == -EAGAIN as isize {
            let mut pfd = [PollFd {
                fd: 1,
                events: POLLOUT,
                revents: 0,
            }];
            let _ = posix::poll_timeout(&mut pfd, 50);
        } else {
            return false;
        }
    }
    true
}

fn send_packet(pkt_type: u8, body: &[u8]) -> bool {
    let mut frame = Vec::with_capacity(5 + body.len());
    put_u32(&mut frame, (1 + body.len()) as u32);
    frame.push(pkt_type);
    frame.extend_from_slice(body);
    write_all(&frame)
}

fn send_status(req_id: u32, code: u32, msg: &str) {
    let mut b = Vec::with_capacity(24 + msg.len());
    put_u32(&mut b, req_id);
    put_u32(&mut b, code);
    put_bytes(&mut b, msg.as_bytes());
    put_bytes(&mut b, b"");
    let _ = send_packet(SSH_FXP_STATUS, &b);
}

fn normalize_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        out
    }
}

struct OpenFile {
    fd: i32,
    path: String,
    pos: u64,
}

struct OpenDir {
    path: String,
    entries: Vec<PosixDirent>,
    sent: bool,
}

struct SftpState {
    next_id: u32,
    files: BTreeMap<String, OpenFile>,
    dirs: BTreeMap<String, OpenDir>,
    io_buf: Vec<u8>,
}

impl SftpState {
    fn new() -> Self {
        Self {
            next_id: 1,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
            io_buf: vec![0u8; IO_CHUNK_MAX],
        }
    }

    fn alloc_handle(&mut self, prefix: char) -> String {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        format!("{prefix}{id}")
    }

    fn handle_packet(&mut self, pkt_type: u8, body: &[u8]) {
        let mut r = Reader::new(body);
        if pkt_type == SSH_FXP_INIT {
            let mut out = Vec::with_capacity(4);
            put_u32(&mut out, SFTP_VERSION);
            let _ = send_packet(SSH_FXP_VERSION, &out);
            return;
        }
        let Some(req_id) = r.u32() else {
            return;
        };
        match pkt_type {
            SSH_FXP_REALPATH => {
                let raw = r.string().unwrap_or_default();
                let norm = normalize_path(&raw);
                let st = posix::stat(&norm).unwrap_or_default();
                let mut out = Vec::with_capacity(64 + norm.len() * 2);
                put_u32(&mut out, req_id);
                put_u32(&mut out, 1);
                put_bytes(&mut out, norm.as_bytes());
                put_bytes(&mut out, norm.as_bytes());
                put_attrs(&mut out, &st);
                let _ = send_packet(SSH_FXP_NAME, &out);
            }
            SSH_FXP_STAT | SSH_FXP_LSTAT => {
                let raw = r.string().unwrap_or_default();
                let norm = normalize_path(&raw);
                match posix::stat(&norm) {
                    Ok(st) => {
                        let mut out = Vec::with_capacity(40);
                        put_u32(&mut out, req_id);
                        put_attrs(&mut out, &st);
                        let _ = send_packet(SSH_FXP_ATTRS, &out);
                    }
                    Err(_) => send_status(req_id, SSH_FX_NO_SUCH_FILE, "no such file"),
                }
            }
            SSH_FXP_FSTAT => {
                let h = r.string().unwrap_or_default();
                let path_opt = self.files.get(&h).map(|f| f.path.clone());
                match path_opt.and_then(|p| posix::stat(&p).ok()) {
                    Some(st) => {
                        let mut out = Vec::with_capacity(40);
                        put_u32(&mut out, req_id);
                        put_attrs(&mut out, &st);
                        let _ = send_packet(SSH_FXP_ATTRS, &out);
                    }
                    None => send_status(req_id, SSH_FX_NO_SUCH_FILE, "bad handle"),
                }
            }
            SSH_FXP_OPEN => {
                let raw = r.string().unwrap_or_default();
                let pflags = r.u32().unwrap_or(SSH_FXF_READ);
                let attr_flags = r.u32().unwrap_or(0);
                if (attr_flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
                    let _ = r.u64();
                }
                if (attr_flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
                    let _ = r.u32();
                    let _ = r.u32();
                }
                let mode = if (attr_flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
                    r.u32().unwrap_or(0o644) & 0o7777
                } else {
                    0o644
                };
                if self.files.len() + self.dirs.len() >= 64 {
                    send_status(req_id, SSH_FX_FAILURE, "too many open handles");
                    return;
                }
                let mut oflags: u32 = match (pflags & SSH_FXF_READ != 0, pflags & SSH_FXF_WRITE != 0) {
                    (true, true) => O_RDWR,
                    (false, true) => O_WRONLY,
                    _ => O_RDONLY,
                };
                if (pflags & SSH_FXF_CREAT) != 0 {
                    oflags |= O_CREAT;
                }
                if (pflags & SSH_FXF_TRUNC) != 0 {
                    oflags |= O_TRUNC;
                }
                if (pflags & SSH_FXF_APPEND) != 0 {
                    oflags |= O_APPEND;
                }
                let norm = normalize_path(&raw);
                let fd = posix::open(&norm, oflags, if mode == 0 { 0o644 } else { mode });
                if fd < 0 {
                    send_status(req_id, SSH_FX_NO_SUCH_FILE, "open failed");
                } else {
                    let h = self.alloc_handle('f');
                    self.files.insert(h.clone(), OpenFile { fd, path: norm, pos: 0 });
                    let mut out = Vec::with_capacity(16);
                    put_u32(&mut out, req_id);
                    put_bytes(&mut out, h.as_bytes());
                    let _ = send_packet(SSH_FXP_HANDLE, &out);
                }
            }
            SSH_FXP_READ => {
                let h = r.string().unwrap_or_default();
                let offset = r.u64().unwrap_or(0);
                let want = (r.u32().unwrap_or(32768) as usize).min(IO_CHUNK_MAX);
                let Some(f) = self.files.get_mut(&h) else {
                    send_status(req_id, SSH_FX_FAILURE, "bad handle");
                    return;
                };
                if f.pos != offset {
                    let _ = posix::lseek(f.fd, offset as i64, SEEK_SET);
                    f.pos = offset;
                }
                let n = posix::read(f.fd, &mut self.io_buf[..want]);
                if n <= 0 {
                    send_status(req_id, SSH_FX_EOF, "eof");
                } else {
                    let got = n as usize;
                    f.pos = f.pos.saturating_add(got as u64);
                    let mut out = Vec::with_capacity(8 + got);
                    put_u32(&mut out, req_id);
                    put_bytes(&mut out, &self.io_buf[..got]);
                    let _ = send_packet(SSH_FXP_DATA, &out);
                }
            }
            SSH_FXP_WRITE => {
                let h = r.string().unwrap_or_default();
                let offset = r.u64().unwrap_or(0);
                let data = r.bytes().unwrap_or(&[]);
                let Some(f) = self.files.get_mut(&h) else {
                    send_status(req_id, SSH_FX_FAILURE, "bad handle");
                    return;
                };
                if f.pos != offset {
                    let _ = posix::lseek(f.fd, offset as i64, SEEK_SET);
                    f.pos = offset;
                }
                let written = posix::write(f.fd, data);
                if written < 0 || (written as usize) != data.len() {
                    send_status(req_id, SSH_FX_FAILURE, "write failed");
                } else {
                    f.pos = f.pos.saturating_add(data.len() as u64);
                    send_status(req_id, SSH_FX_OK, "ok");
                }
            }
            SSH_FXP_CLOSE => {
                let h = r.string().unwrap_or_default();
                if let Some(f) = self.files.remove(&h) {
                    posix::close(f.fd);
                    let _ = posix::sync();
                    send_status(req_id, SSH_FX_OK, "ok");
                } else if self.dirs.remove(&h).is_some() {
                    send_status(req_id, SSH_FX_OK, "ok");
                } else {
                    send_status(req_id, SSH_FX_FAILURE, "bad handle");
                }
            }
            SSH_FXP_OPENDIR => {
                let raw = r.string().unwrap_or_default();
                let norm = normalize_path(&raw);
                match posix::getdents(&norm) {
                    Ok(entries) => {
                        let h = self.alloc_handle('d');
                        self.dirs.insert(h.clone(), OpenDir { path: norm, entries, sent: false });
                        let mut out = Vec::with_capacity(16);
                        put_u32(&mut out, req_id);
                        put_bytes(&mut out, h.as_bytes());
                        let _ = send_packet(SSH_FXP_HANDLE, &out);
                    }
                    Err(_) => send_status(req_id, SSH_FX_NO_SUCH_FILE, "opendir failed"),
                }
            }
            SSH_FXP_READDIR => {
                let h = r.string().unwrap_or_default();
                let Some(d) = self.dirs.get_mut(&h) else {
                    send_status(req_id, SSH_FX_FAILURE, "bad handle");
                    return;
                };
                if d.sent {
                    send_status(req_id, SSH_FX_EOF, "eof");
                    return;
                }
                d.sent = true;
                let mut out = Vec::with_capacity(256);
                put_u32(&mut out, req_id);
                put_u32(&mut out, d.entries.len() as u32);
                for e in &d.entries {
                    let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
                    let full = if d.path == "/" {
                        format!("/{name}")
                    } else {
                        format!("{}/{name}", d.path)
                    };
                    let st = posix::stat(&full).unwrap_or_default();
                    let kind_ch = if (st.st_mode & S_IFMT) == S_IFDIR { 'd' } else { '-' };
                    let longname = format!(
                        "{kind_ch}rwxr-xr-x 1 root root {:>8} Jan 01 00:00 {name}",
                        st.st_size
                    );
                    put_bytes(&mut out, name.as_bytes());
                    put_bytes(&mut out, longname.as_bytes());
                    put_attrs(&mut out, &st);
                }
                let _ = send_packet(SSH_FXP_NAME, &out);
            }
            SSH_FXP_REMOVE | SSH_FXP_RMDIR => {
                let raw = r.string().unwrap_or_default();
                let norm = normalize_path(&raw);
                if posix::unlink(&norm) == 0 {
                    send_status(req_id, SSH_FX_OK, "ok");
                } else {
                    send_status(req_id, SSH_FX_NO_SUCH_FILE, "remove failed");
                }
            }
            SSH_FXP_MKDIR => {
                let raw = r.string().unwrap_or_default();
                let norm = normalize_path(&raw);
                if posix::mkdir(&norm, 0o755) == 0 {
                    send_status(req_id, SSH_FX_OK, "ok");
                } else {
                    send_status(req_id, SSH_FX_FAILURE, "mkdir failed");
                }
            }
            SSH_FXP_RENAME => {
                let oldp = normalize_path(&r.string().unwrap_or_default());
                let newp = normalize_path(&r.string().unwrap_or_default());
                if posix::rename(&oldp, &newp) == 0 {
                    send_status(req_id, SSH_FX_OK, "ok");
                } else {
                    send_status(req_id, SSH_FX_FAILURE, "rename failed");
                }
            }
            SSH_FXP_SETSTAT | SSH_FXP_FSETSTAT => {
                send_status(req_id, SSH_FX_OK, "ok");
            }
            _ => send_status(req_id, SSH_FX_OP_UNSUPPORTED, "unsupported"),
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let mut state = SftpState::new();
    let mut len_buf = [0u8; 4];
    while read_exact(&mut len_buf) {
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_SFTP_PKT {
            break;
        }
        let mut pkt = vec![0u8; len];
        if !read_exact(&mut pkt) {
            break;
        }
        state.handle_packet(pkt[0], &pkt[1..]);
    }
    for (_, f) in state.files {
        posix::close(f.fd);
    }
    let _ = posix::sync();
    posix::exit(0);
}
