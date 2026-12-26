//! Run the listener's actual key loader against a fault-injecting guest VFS.
#![cfg(feature = "tls")]

extern crate alloc;
use corgos_abi::posix::*;
use std::cell::RefCell;

#[path = "../../user/apps/src/bin/sshd/host_key.rs"]
mod host_key;

#[derive(Default)]
struct Disk {
    files: [Option<Vec<u8>>; 2],
    fault: &'static str,
    creates: usize,
    flushes: usize,
}

thread_local! {
    static DISK: RefCell<Disk> = RefCell::new(Disk::default());
}

mod posix {
    use super::*;

    pub fn gethostname() -> String {
        String::from("test")
    }

    fn index(path: &str) -> usize {
        match path {
            "/etc/ssh/ssh_host_ecdsa_key" => 0,
            "/etc/ssh/ssh_host_ecdsa_key.pub" => 1,
            _ => panic!("unexpected path"),
        }
    }

    pub fn lstat(path: &str) -> Result<PosixStat, i32> {
        DISK.with_borrow(|disk| {
            let mut st = PosixStat {
                st_dev: 1,
                st_ino: 2,
                st_nlink: 1,
                ..Default::default()
            };
            match path {
                "/" | "/etc" => st.st_mode = S_IFDIR | 0o755,
                "/etc/ssh" => st.st_mode = S_IFDIR | 0o700,
                _ => {
                    let i = index(path);
                    if i == 0 && disk.fault == "lookup" {
                        return Err(-EIO);
                    }
                    st.st_size = disk.files[i].as_ref().ok_or(-ENOENT)?.len() as i64;
                    st.st_ino = i as u64 + 10;
                    st.st_mode = S_IFREG | if i == 0 { 0o600 } else { 0o644 };
                    if i == 0 {
                        match disk.fault {
                            "owner" => st.st_uid = 1,
                            "mode" => st.st_mode |= 0o004,
                            "links" => st.st_nlink = 2,
                            "device" => st.st_dev = 2,
                            _ => {}
                        }
                    }
                }
            }
            if path == "/etc" && disk.fault == "ancestor" {
                st.st_mode = S_IFLNK | 0o755;
            }
            Ok(st)
        })
    }

    pub fn open(path: &str, flags: u32, mode: u32) -> i32 {
        DISK.with_borrow_mut(|disk| {
            let i = index(path);
            if flags == O_RDONLY {
                if disk.fault == "disappeared" {
                    return -ENOENT;
                }
            } else {
                assert_eq!(flags, O_WRONLY | O_CREAT | O_EXCL);
                assert_eq!(mode, if i == 0 { 0o600 } else { 0o644 });
                assert!(disk.files[i].is_none());
                disk.creates += 1;
                disk.files[i] = Some(Vec::new());
            }
            i as i32
        })
    }

    pub fn write(fd: i32, bytes: &[u8]) -> isize {
        DISK.with_borrow_mut(|disk| {
            if disk.fault == "write" {
                return -EIO as isize;
            }
            disk.files[fd as usize] = Some(bytes.to_vec());
            bytes.len() as isize
        })
    }

    pub fn read(fd: i32, out: &mut [u8]) -> isize {
        DISK.with_borrow(|disk| {
            let data = disk.files[fd as usize].as_ref().unwrap();
            out[..data.len()].copy_from_slice(data);
            match disk.fault {
                "read" => -EIO as isize,
                "short" => data.len() as isize - 1,
                _ => data.len() as isize,
            }
        })
    }

    pub fn fsync(_: i32) -> i32 {
        DISK.with_borrow_mut(|disk| {
            disk.flushes += 1;
            if disk.fault == "flush" {
                -EIO
            } else {
                0
            }
        })
    }

    pub fn close(_: i32) -> i32 {
        DISK.with_borrow(|disk| if disk.fault == "close" { -EIO } else { 0 })
    }
}

#[test]
fn first_boot_persists_one_identity_and_recovers_a_missing_public_copy() {
    let expected = host_key::load().unwrap().verifying_key_sec1();
    assert_eq!(host_key::load().unwrap().verifying_key_sec1(), expected);
    DISK.with_borrow_mut(|disk| {
        assert_eq!((disk.creates, disk.flushes), (2, 2));
        disk.files[1] = None;
    });
    assert_eq!(host_key::load().unwrap().verifying_key_sec1(), expected);
    DISK.with_borrow_mut(|disk| disk.files[0] = None);
    assert!(host_key::load().is_err(), "orphaned public key");
    DISK.with_borrow(|disk| assert_eq!(disk.creates, 3));
}

#[test]
fn legacy_host_key_accepts_changed_comments_but_rejects_a_different_public_key() {
    use corgos_net::pki::format_openssh_p256_pubkey;
    use corgos_net::tls::P256TlsSigningKey;

    let public = |byte| {
        P256TlsSigningKey::from_raw_bytes(&[byte; 32])
            .unwrap()
            .verifying_key_sec1()
    };
    let expected = public(0xab);
    DISK.with_borrow_mut(|disk| {
        // Previous CorgOS sshd wrote 64 lowercase hex digits and a newline.
        disk.files[0] = Some(format!("{}\n", "ab".repeat(32)).into_bytes());
    });
    for comment in ["root@old-host", "a previous host name", ""] {
        let line = format_openssh_p256_pubkey(&expected, comment);
        DISK.with_borrow_mut(|disk| disk.files[1] = Some(line.into_bytes()));
        assert_eq!(host_key::load().unwrap().verifying_key_sec1(), expected);
    }
    let other = format_openssh_p256_pubkey(&public(0x23), "root@test");
    DISK.with_borrow_mut(|disk| disk.files[1] = Some(other.into_bytes()));
    assert!(host_key::load().is_err());
    DISK.with_borrow(|disk| assert_eq!((disk.creates, disk.flushes), (0, 0)));
}

#[test]
fn refuses_generation_on_lookup_error_or_failed_persistence() {
    for fault in ["lookup", "ancestor", "write", "flush", "close", "short"] {
        DISK.replace(Disk {
            fault,
            ..Default::default()
        });
        assert!(host_key::load().is_err(), "{fault}");
        if matches!(fault, "lookup" | "ancestor") {
            DISK.with_borrow(|disk| assert_eq!(disk.creates, 0));
        }
    }
}

#[test]
fn no_replacement_on_storage_metadata_or_parse_errors() {
    host_key::load().unwrap();
    for fault in [
        "lookup",
        "disappeared",
        "read",
        "short",
        "close",
        "owner",
        "mode",
        "links",
        "device",
    ] {
        DISK.with_borrow_mut(|d| d.fault = fault);
        assert!(host_key::load().is_err(), "{fault}");
    }
    DISK.with_borrow_mut(|disk| {
        disk.fault = "";
        disk.files[0] = Some(vec![b'x'; 64]);
    });
    assert!(host_key::load().is_err());
    DISK.with_borrow(|disk| assert_eq!(disk.creates, 2));
}
