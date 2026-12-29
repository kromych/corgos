//! Zero-allocation UNIX credentials, permission bit evaluation, and account validation.
//!
//! Shared between `posixd`, `vfsd`, `libposix`, and CLI tools. Evaluates POSIX owner/group/other
//! mode bits, root bypass rules, sticky-bit directory deletion restrictions (`S_ISVTX`),
//! `chmod`/`chown`/`kill` authorization, and username validation without heap allocation.

#![forbid(unsafe_code)]

use crate::posix::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFSOCK};

/// Host /bin programs installed as root:root 0700. Also used by the root audit.
pub const ROOT_ONLY_APPS: &[&str] = &[
    "acpi", "dmesg", "e2fsck", "efivar", "perf", "screenshot", "sshd", "tcpdump",
];

/// Sensitive procfs snapshots, including raw firmware, GPU registers and disk identity.
pub fn root_only_proc(name: &str) -> bool {
    matches!(
        name,
        "dmesg" | "previous_boot" | "last_crash" | "e2fsck" | "stacks" | "perf" | "profile"
            | "acpi" | "efi" | "uefi" | "nvme" | "gfx" | "jails"
    )
}

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;
pub const S_IRUSR: u32 = 0o0400;
pub const S_IWUSR: u32 = 0o0200;
pub const S_IXUSR: u32 = 0o0100;
pub const S_IRGRP: u32 = 0o0040;
pub const S_IWGRP: u32 = 0o0020;
pub const S_IXGRP: u32 = 0o0010;
pub const S_IROTH: u32 = 0o0004;
pub const S_IWOTH: u32 = 0o0002;
pub const S_IXOTH: u32 = 0o0001;

pub const F_OK: u32 = 0;
pub const X_OK: u32 = 1;
pub const W_OK: u32 = 2;
pub const R_OK: u32 = 4;

/// Sentinel value passed to `PosixOp::Chown` meaning "leave uid/gid unchanged".
pub const CHOWN_NO_CHANGE: u32 = u32::MAX;

/// Sub-operation selectors for `PosixOp::Auth`.
pub const AUTH_OP_VERIFY: u64 = 1;
pub const AUTH_OP_LOGIN: u64 = 2;
pub const AUTH_OP_PASSWD: u64 = 3;
pub const AUTH_OP_USERADD: u64 = 4;
pub const AUTH_OP_CONSOLE_STATUS: u64 = 5;
pub const AUTH_OP_CONSOLE_LOGIN: u64 = 6;
pub const AUTH_OP_SUDO: u64 = 7;
pub const AUTH_OP_SSH_AUDIT: u64 = 8;
pub const AUTH_OP_LOGIN_LOG: u64 = 9;
pub const AUTH_OP_EXEC_LOG: u64 = 10;
/// Prompt hint only. AUTH_OP_SUDO must independently authorize every execution.
pub const AUTH_OP_SUDO_STATUS: u64 = 11;
pub const AUTH_OP_LIMIT_LOG: u64 = 12;
/// Maximum total byte length of an Auth IPC payload including separators.
pub const AUTH_PAYLOAD_MAX: usize = 64 * 1024;

/// Authoritative per-process UNIX identity tracked inside `posixd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Credentials {
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
}

impl Credentials {
    pub const fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
        }
    }

    pub const fn user(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            euid: uid,
            egid: gid,
        }
    }

    #[inline]
    pub const fn is_root(self) -> bool {
        self.euid == 0
    }
}

/// Evaluate UNIX discretionary access control bits for an inode against `creds`.
///
/// Root (`euid == 0`) always has read/write access and directory search access; executing
/// a non-directory still requires at least one execute bit (`0o111`) per POSIX semantics.
pub const fn check_inode_access(
    inode_uid: u32,
    inode_gid: u32,
    inode_mode: u32,
    creds: Credentials,
    want_r: bool,
    want_w: bool,
    want_x: bool,
) -> bool {
    if creds.euid == 0 {
        if want_x && (inode_mode & S_IFMT) != S_IFDIR {
            return (inode_mode & 0o111) != 0;
        }
        return true;
    }
    let bits = if creds.euid == inode_uid {
        (inode_mode >> 6) & 0o7
    } else if creds.egid == inode_gid {
        (inode_mode >> 3) & 0o7
    } else {
        inode_mode & 0o7
    };
    (!want_r || (bits & 0o4) != 0)
        && (!want_w || (bits & 0o2) != 0)
        && (!want_x || (bits & 0o1) != 0)
}

/// Enforce the sticky bit (`S_ISVTX`, `0o1000`, e.g. `/tmp`) for `unlink`, `rmdir`, and `rename`.
///
/// When `S_ISVTX` is set on the parent directory, only root, the directory owner, or the
/// entry owner may remove or rename the entry.
pub const fn check_sticky_delete(
    dir_uid: u32,
    dir_mode: u32,
    entry_uid: u32,
    creds: Credentials,
) -> bool {
    if creds.euid == 0 || (dir_mode & S_ISVTX) == 0 {
        return true;
    }
    creds.euid == dir_uid || creds.euid == entry_uid
}

/// Only root or the inode owner may invoke `chmod`.
pub const fn check_chmod_allowed(inode_uid: u32, creds: Credentials) -> bool {
    creds.euid == 0 || creds.euid == inode_uid
}

/// Authorize `chown(uid, gid)` per POSIX rules:
/// - Root (`euid == 0`) may change any owner or group.
/// - Non-root cannot change owner (`new_uid` must be `None` or already equal to `inode_uid`),
///   and may only change group to their own `egid` on files they own.
pub const fn check_chown_allowed(
    inode_uid: u32,
    new_uid: Option<u32>,
    new_gid: Option<u32>,
    creds: Credentials,
) -> bool {
    if creds.euid == 0 {
        return true;
    }
    if creds.euid != inode_uid {
        return false;
    }
    if let Some(u) = new_uid {
        if u != inode_uid {
            return false;
        }
    }
    if let Some(g) = new_gid {
        if g != creds.egid {
            return false;
        }
    }
    true
}

/// Authorize POSIX `kill(target_pid, sig)` across jail and user boundaries.
pub const fn check_kill_allowed(
    caller: Credentials,
    caller_jail: u32,
    target_uid: u32,
    target_euid: u32,
    target_jail: u32,
) -> bool {
    if caller_jail != 0 && target_jail != caller_jail {
        return false;
    }
    if caller.euid == 0 {
        return true;
    }
    caller.uid == target_uid
        || caller.euid == target_uid
        || caller.uid == target_euid
        || caller.euid == target_euid
}

/// Authorize binding a local TCP/UDP port: ports `1..1024` require `euid == 0`.
pub const fn check_bind_port_allowed(port: u16, creds: Credentials) -> bool {
    if port == 0 || port >= 1024 {
        return true;
    }
    creds.euid == 0
}

/// Validate a POSIX username (`[a-z_][a-z0-9_-]{0,31}`).
///
/// Rejects delimiters (`:`, `/`, whitespace, NUL, newlines) and path traversal tokens.
pub fn validate_username(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0] == b'_') {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// Validate a `/etc/passwd` GECOS comment field (no `:`, newlines, or control bytes).
pub fn validate_gecos(gecos: &str) -> bool {
    gecos.len() <= 128
        && gecos
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b':')
}

/// Sub-operations for `PosixOp::UserLimits`.
pub const USER_LIMIT_OP_GET: u64 = 0;
pub const USER_LIMIT_OP_SET: u64 = 1;

/// Per-user resource limits (`0` = unlimited).
///
/// Enforced across all processes owned by a UID in `posixd` (`Fork`, `Open`/`Pipe`/`Socket`,
/// `Write`/`Truncate`, `Mmap`). Root (`uid == 0`) defaults to unlimited unless explicitly
/// configured in `/etc/limits.conf`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserResourceLimits {
    pub max_procs: u32,
    pub max_open_files: u32,
    pub max_mem_bytes: u64,
    pub max_file_bytes: u64,
    pub max_cpu_ms: u64,
}

impl UserResourceLimits {
    pub const fn unlimited() -> Self {
        Self {
            max_procs: 0,
            max_open_files: 0,
            max_mem_bytes: 0,
            max_file_bytes: 0,
            max_cpu_ms: 0,
        }
    }

    pub const fn default_non_root() -> Self {
        Self {
            max_procs: 64,
            max_open_files: 128,
            max_mem_bytes: 256 * 1024 * 1024,
            max_file_bytes: 64 * 1024 * 1024,
            max_cpu_ms: 0,
        }
    }
}

/// Detect whether a user's `home` directory lies inside a jail root.
///
/// Checks `registered_roots` (selecting the longest matching non-`/` prefix) as well as the
/// built-in `/linux` and `/jails/<name>` jail hierarchies. Returns the matching jail root
/// slice (never `"/"`), or `None` if `home` is on the host filesystem.
pub fn detect_jail_root_for_home<'a>(
    home: &'a str,
    registered_roots: &[&'a str],
) -> Option<&'a str> {
    let trimmed = home.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return None;
    }
    let mut best: Option<&'a str> = None;
    for &raw_root in registered_roots {
        let root = raw_root.trim_end_matches('/');
        if root.is_empty() || root == "/" {
            continue;
        }
        let matches = trimmed == root
            || (trimmed.starts_with(root)
                && trimmed.as_bytes().get(root.len()) == Some(&b'/'));
        if matches && best.is_none_or(|b| root.len() > b.len()) {
            best = Some(root);
        }
    }
    if best.is_some() {
        return best;
    }
    if trimmed == "/linux" || trimmed.starts_with("/linux/") {
        return Some("/linux");
    }
    if let Some(rest) = trimmed.strip_prefix("/jails/") {
        let seg_len = rest.find('/').unwrap_or(rest.len());
        if seg_len > 0 {
            let root_len = "/jails/".len() + seg_len;
            return Some(&trimmed[..root_len]);
        }
    }
    None
}

/// Validate an absolute home or shell path stored in `/etc/passwd`.
pub fn validate_passwd_path(path: &str) -> bool {
    let b = path.as_bytes();
    if b.is_empty() || b.len() > 128 || b[0] != b'/' {
        return false;
    }
    if !b.iter().all(|&c| (0x21..=0x7E).contains(&c) && c != b':') {
        return false;
    }
    !path.split('/').any(|seg| seg == "..")
}

/// Format a `PosixStat::st_mode` word into a 10-byte UNIX mode string (e.g. `drwxrwxrwt`).
pub const fn format_mode_string(mode: u32) -> [u8; 10] {
    let ftype = match mode & S_IFMT {
        S_IFDIR => b'd',
        S_IFLNK => b'l',
        S_IFCHR => b'c',
        S_IFBLK => b'b',
        S_IFIFO => b'p',
        S_IFSOCK => b's',
        _ => b'-',
    };
    let u_r = if (mode & S_IRUSR) != 0 { b'r' } else { b'-' };
    let u_w = if (mode & S_IWUSR) != 0 { b'w' } else { b'-' };
    let u_x = match ((mode & S_IXUSR) != 0, (mode & S_ISUID) != 0) {
        (true, true) => b's',
        (false, true) => b'S',
        (true, false) => b'x',
        (false, false) => b'-',
    };
    let g_r = if (mode & S_IRGRP) != 0 { b'r' } else { b'-' };
    let g_w = if (mode & S_IWGRP) != 0 { b'w' } else { b'-' };
    let g_x = match ((mode & S_IXGRP) != 0, (mode & S_ISGID) != 0) {
        (true, true) => b's',
        (false, true) => b'S',
        (true, false) => b'x',
        (false, false) => b'-',
    };
    let o_r = if (mode & S_IROTH) != 0 { b'r' } else { b'-' };
    let o_w = if (mode & S_IWOTH) != 0 { b'w' } else { b'-' };
    let o_x = match ((mode & S_IXOTH) != 0, (mode & S_ISVTX) != 0) {
        (true, true) => b't',
        (false, true) => b'T',
        (true, false) => b'x',
        (false, false) => b'-',
    };
    [ftype, u_r, u_w, u_x, g_r, g_w, g_x, o_r, o_w, o_x]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posix::S_IFREG;

    #[test]
    fn owner_group_other_and_root_dac() {
        let root = Credentials::root();
        let alice = Credentials::user(1000, 1000);
        let teammate = Credentials::user(1001, 1000);
        let bob = Credentials::user(2000, 2000);

        // 0o640 owned by alice:1000
        let mode = S_IFREG | 0o640;
        assert!(check_inode_access(1000, 1000, mode, alice, true, true, false));
        assert!(!check_inode_access(1000, 1000, mode, alice, false, false, true));
        assert!(check_inode_access(1000, 1000, mode, teammate, true, false, false));
        assert!(!check_inode_access(1000, 1000, mode, teammate, false, true, false));
        assert!(!check_inode_access(1000, 1000, mode, bob, true, false, false));
        assert!(check_inode_access(1000, 1000, mode, root, true, true, false));
        // Root still cannot execute a regular file with zero execute bits.
        assert!(!check_inode_access(1000, 1000, mode, root, false, false, true));
        assert!(check_inode_access(1000, 1000, S_IFREG | 0o641, root, false, false, true));
        // Root can always traverse a 0o000 directory.
        assert!(check_inode_access(1000, 1000, S_IFDIR, root, true, true, true));

        // Owner bits override broader group/other bits (POSIX rule: mode 0o077 denies owner).
        assert!(!check_inode_access(1000, 1000, S_IFREG | 0o077, alice, true, false, false));
        assert!(check_inode_access(1000, 1000, S_IFREG | 0o077, bob, true, true, true));
    }

    #[test]
    fn sticky_bit_and_chown_chmod_rules() {
        let root = Credentials::root();
        let alice = Credentials::user(1000, 1000);
        let bob = Credentials::user(2000, 2000);

        // /tmp (0o1777 root:root) containing alice's file: bob cannot delete, alice and root can.
        assert!(!check_sticky_delete(0, S_IFDIR | 0o1777, 1000, bob));
        assert!(check_sticky_delete(0, S_IFDIR | 0o1777, 1000, alice));
        assert!(check_sticky_delete(0, S_IFDIR | 0o1777, 1000, root));
        // Non-sticky 0o777 dir allows bob to delete.
        assert!(check_sticky_delete(0, S_IFDIR | 0o777, 1000, bob));

        assert!(check_chmod_allowed(1000, alice));
        assert!(!check_chmod_allowed(1000, bob));
        assert!(check_chmod_allowed(1000, root));

        assert!(!check_chown_allowed(1000, Some(2000), None, alice));
        assert!(!check_chown_allowed(1000, Some(0), None, alice));
        assert!(check_chown_allowed(1000, None, Some(1000), alice));
        assert!(!check_chown_allowed(1000, None, Some(0), alice));
        assert!(check_chown_allowed(1000, Some(2000), Some(2000), root));
    }

    #[test]
    fn jail_home_detection() {
        assert_eq!(detect_jail_root_for_home("/home/alice", &[]), None);
        assert_eq!(detect_jail_root_for_home("/root", &[]), None);
        assert_eq!(detect_jail_root_for_home("/linux/home/bob", &[]), Some("/linux"));
        assert_eq!(detect_jail_root_for_home("/linux", &[]), Some("/linux"));
        assert_eq!(detect_jail_root_for_home("/linux2/home/bob", &[]), None);
        assert_eq!(
            detect_jail_root_for_home("/jails/web/home/eve", &[]),
            Some("/jails/web")
        );
        assert_eq!(detect_jail_root_for_home("/jails", &[]), None);
        assert_eq!(
            detect_jail_root_for_home("/srv/box/users/u1", &["/srv/box"]),
            Some("/srv/box")
        );
        assert_eq!(
            detect_jail_root_for_home("/srv/box2/users/u1", &["/srv/box"]),
            None
        );
    }

    #[test]
    fn kill_and_privileged_port_and_username_validation() {
        let root = Credentials::root();
        let alice = Credentials::user(1000, 1000);
        assert!(check_kill_allowed(root, 0, 1000, 1000, 0));
        assert!(!check_kill_allowed(alice, 0, 0, 0, 0));
        assert!(!check_kill_allowed(alice, 0, 2000, 2000, 0));
        assert!(check_kill_allowed(alice, 0, 1000, 1000, 0));
        assert!(!check_kill_allowed(root, 2, 0, 0, 0));

        assert!(check_bind_port_allowed(22, root));
        assert!(!check_bind_port_allowed(22, alice));
        assert!(check_bind_port_allowed(2222, alice));
        assert!(check_bind_port_allowed(0, alice));

        assert!(validate_username("root"));
        assert!(validate_username("alice_01"));
        assert!(validate_username("build-bot"));
        assert!(!validate_username(""));
        assert!(!validate_username("Root"));
        assert!(!validate_username("1user"));
        assert!(!validate_username("a:b"));
        assert!(!validate_username("a\nb"));
        assert!(!validate_username("../root"));
        assert!(!validate_username("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

        assert_eq!(&format_mode_string(S_IFDIR | 0o1777), b"drwxrwxrwt");
        assert_eq!(&format_mode_string(S_IFREG | 0o600), b"-rw-------");
        assert_eq!(&format_mode_string(S_IFREG | 0o4755), b"-rwsr-xr-x");
    }
}
