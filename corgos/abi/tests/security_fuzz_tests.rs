//! Round 1 adversarial fuzz tests for `corgos_abi` (TAR, ACPI WDAT, DiskCrashRecord, VtSet, sysctl).

use corgos_abi::acpi::parse_wdat_table;
use corgos_abi::crash::{DiskCrashRecord, DISK_CRASH_BYTES};
use corgos_abi::fbcon::FbTextGrid;
use corgos_abi::sysctl::SysctlStore;
use corgos_abi::tar::TarIter;

#[test]
fn test_abi_parsers_and_vt_fuzz_500_hostile_inputs() {
    let mut x = 0xAB10_5AFE_4321_9988u64;
    let mut vts = Box::new(FbTextGrid::const_empty());
    vts.reset(80, 25);
    let mut sysctl = SysctlStore::new("corgos");
    let mut disk_crash_buf = [0u8; DISK_CRASH_BYTES];

    for _ in 0..500 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x as usize % 600) + 1;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }

        // TAR iterator must terminate without overflow or panic.
        for entry in TarIter::new(&buf) {
            let _ = entry.name.len();
        }
        // ACPI WDAT parser must never panic on corrupt headers/entry counts.
        let _ = parse_wdat_table(&buf);
        // DiskCrashRecord CRC/length validation must reject tampered/random buffers.
        let copy_n = buf.len().min(DISK_CRASH_BYTES);
        disk_crash_buf[..copy_n].copy_from_slice(&buf[..copy_n]);
        assert!(DiskCrashRecord::decode(&disk_crash_buf).is_none());
        // Terminal escape/UTF-8 parser must never panic on arbitrary CSI/OSC/UTF-8 bytes.
        vts.write_bytes(&buf, false);
        if let Ok(s) = core::str::from_utf8(&buf) {
            let _ = sysctl.set_assignment(s);
        }
    }

    // Crafted TAR header with octal size overflow (`77777777777`) must return None without wrapping.
    let mut bad_tar = vec![0u8; 1024];
    bad_tar[0..4].copy_from_slice(b"evil");
    bad_tar[124..135].copy_from_slice(b"77777777777");
    assert_eq!(TarIter::new(&bad_tar).count(), 0);
}

#[test]
fn test_round2_permissions_and_sysctl_security_invariants() {
    use corgos_abi::perm::{
        check_bind_port_allowed, check_chmod_allowed, check_chown_allowed, check_inode_access,
        check_kill_allowed, check_sticky_delete, validate_passwd_path, validate_username,
        Credentials, S_ISVTX,
    };
    use corgos_abi::posix::{EPERM, S_IFDIR, S_IFREG};

    let mut store = SysctlStore::new("corgos");
    // Every `security.*` policy must remain immutable against any write attempt.
    for key in [
        "security.wx_enforce",
        "security.stack_guard",
        "security.jail_isolate",
        "security.vfs_perms",
    ] {
        for val in ["0", "1", "off", "false", ""] {
            let assign = format!("{key}={val}");
            assert_eq!(
                store.set_assignment(&assign),
                Err(-EPERM),
                "security sysctl '{key}' must reject write '{val}'"
            );
        }
    }

    // Exhaustive non-root permission safety invariants over 500 pseudo-random credential/mode tuples.
    let mut x = 0xDACE_2026_9999_1111u64;
    for _ in 0..500 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let uid = 1000 + ((x & 0xFF) as u32);
        let gid = 1000 + (((x >> 8) & 0xFF) as u32);
        let caller = Credentials::user(uid, gid);

        // Non-root can never read/write 0o600 root:root (`/etc/shadow`) or traverse 0o700 root:root (`/etc/ssh`).
        assert!(!check_inode_access(0, 0, S_IFREG | 0o600, caller, true, false, false));
        assert!(!check_inode_access(0, 0, S_IFREG | 0o600, caller, false, true, false));
        assert!(!check_inode_access(0, 0, S_IFDIR | 0o700, caller, false, false, true));
        // Non-root can never delete another user's entry inside sticky `/tmp`.
        let other_uid = uid + 1;
        assert!(!check_sticky_delete(0, S_IFDIR | S_ISVTX | 0o777, other_uid, caller));
        assert!(!check_sticky_delete(0, S_IFDIR | S_ISVTX | 0o777, 0, caller));
        // Non-root can never chmod or chown root-owned files or escalate ownership to uid 0.
        assert!(!check_chmod_allowed(0, caller));
        assert!(!check_chown_allowed(uid, Some(0), None, caller));
        assert!(!check_chown_allowed(0, Some(uid), None, caller));
        // Non-root can never kill root processes or bind privileged ports < 1024.
        assert!(!check_kill_allowed(caller, 0, 0, 0, 0));
        let priv_port = 1 + ((x >> 16) as u16 % 1023);
        assert!(!check_bind_port_allowed(priv_port, caller));
    }

    // Username and passwd path validators must reject traversal and delimiter payloads.
    for bad in ["", "root:x:0", "a/b", "..", "../etc", "user\nroot", "a\0b", "-flag", "Root"] {
        assert!(!validate_username(bad));
    }
    for bad_path in ["", "relative/path", "/home/../root", "/bin/sh:0", "/home/a\nb"] {
        assert!(!validate_passwd_path(bad_path));
    }
}
