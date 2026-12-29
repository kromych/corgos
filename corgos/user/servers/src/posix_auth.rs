//! Authoritative UNIX credential tracking, DAC permission enforcement, boot-time
//! filesystem hardening, and central authentication RPCs (`verify`, `login`, `passwd`,
//! `useradd`) for `posixd`.
//!
//! Unprivileged processes never receive direct read/write access to `/etc/shadow`;
//! authentication and password changes execute inside `posixd` with constant-time
//! PBKDF2-HMAC-SHA256 verification and timing-equalized failure paths.

#![forbid(unsafe_code)]

use crate::posix_state::{ControllingTty, FdKind, PosixState};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CAP_AUDIO_ENDPOINT, CAP_PERF_READER};
use corgos_abi::jail::JailRlimits;
use corgos_abi::perm::{
    check_chmod_allowed, check_chown_allowed, check_inode_access, check_sticky_delete,
    detect_jail_root_for_home, validate_passwd_path, validate_username, Credentials,
    UserResourceLimits, AUTH_OP_CONSOLE_LOGIN, AUTH_OP_CONSOLE_STATUS, AUTH_OP_LOGIN,
    AUTH_OP_PASSWD, AUTH_OP_SUDO, AUTH_OP_SUDO_STATUS, AUTH_OP_USERADD, AUTH_OP_VERIFY,
    CHOWN_NO_CHANGE, R_OK, S_ISGID, S_ISUID, USER_LIMIT_OP_GET, USER_LIMIT_OP_SET, W_OK, X_OK,
};
use corgos_abi::posix::*;
use corgos_elf_posix::limit_log::{Denial, Resource};
use corgos_elf_posix::auth::{
    default_group_text, default_limits_conf_text, default_passwd_text, default_shadow_text,
    dummy_verify_work, find_group_by_name, find_user_by_name, find_user_by_uid, format_group,
    format_passwd, format_shadow, format_user_limits, hash_password, live, next_free_gid, next_free_uid,
    parse_group, parse_passwd, parse_shadow, parse_user_limits, sudo_member, verify_password,
    GroupEntry, LimitSubject, PasswdEntry, ShadowEntry, UserLimitsEntry, DEFAULT_PBKDF2_ITERS,
    MAX_PASSWORD_LEN, PBKDF2_SALT_LEN,
};
use corgos_elf_posix::jail::{is_confined_to_jail, resolve_in_jail};
use corgos_elf_posix::login_log::Origin;
use libcorgo::sys;

const BOOT_PAYLOAD_DIR: &str = "/usr/share/corgos-boot";

pub fn host_private(path: &str) -> bool {
    path.strip_prefix("/proc/").is_some_and(corgos_abi::perm::root_only_proc)
        || matches!(path, "/etc/kernel.syms" | "/etc/shadow" | live::MARKER | "/.corgos-boot" | "/.sh_history"
        | "/dev/vda" | "/dev/sda" | "/dev/nvme0n1" | "/dev/ram0")
        || path.starts_with("/dev/usb")
        || path.starts_with("/dev/install-")
        || path.starts_with("/var/log/corgos-crash.log")
        || path.strip_prefix("/bin/").is_some_and(|name| corgos_abi::perm::ROOT_ONLY_APPS.contains(&name))
        || ["/var/cores", "/etc/syms", "/etc/ssh", "/etc/ssl/private", "/etc/pki/tls/private",
            BOOT_PAYLOAD_DIR]
            .iter().any(|base| path.strip_prefix(base).is_some_and(|s| s.is_empty() || s.starts_with('/')))
}

/// Pack `(uid, gid)` into one 64-bit IPC word for `vfsd` creator metadata.
#[inline]
pub const fn pack_owner(creds: Credentials) -> u64 {
    (creds.euid as u64) | ((creds.egid as u64) << 32)
}

fn split_parent_dir(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return ("/", "");
    }
    match trimmed.rfind('/') {
        Some(0) => ("/", &trimmed[1..]),
        Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
        None => ("/", trimmed),
    }
}

fn normalize_absolute(base_dir: &str, target: &str) -> String {
    let joined = if target.starts_with('/') {
        String::from(target)
    } else if base_dir == "/" {
        format!("/{target}")
    } else {
        format!("{base_dir}/{target}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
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

impl PosixState {
    /// Return authoritative UNIX credentials for `pid`.
    /// `pid == 0` represents `init`/system calls (root); unknown PIDs fail closed to `nobody`.
    pub fn proc_creds(&self, pid: u32) -> Credentials {
        if pid == 0 {
            return Credentials::root();
        }
        self.procs
            .get(&pid)
            .map_or(Credentials::user(65534, 65534), |p| p.creds())
    }

    /// True if `pid` is root (`euid == 0`) on the host (not inside a jail).
    pub fn is_host_root(&self, pid: u32) -> bool {
        if pid == 0 {
            return true;
        }
        self.procs
            .get(&pid)
            .is_some_and(|p| p.euid == 0 && p.jail_id == 0)
    }

    /// Root-only grants cannot be passed on by applications or retained
    /// through fork, a credential drop, or entering a jail.
    pub fn sync_client_caps(&self, aspace: CapId, enabled: bool) -> Result<(), i32> {
        for (src, dst) in [
            (CAP_PERF_READER, CAP_PERF_READER),
            (crate::SLOT_AUDIO_EP, CAP_AUDIO_ENDPOINT),
        ] {
            let source = if enabled { src } else { CAP_PERF_READER };
            let result = sys::client_cap(source, aspace, dst, enabled);
            if (!enabled || dst == CAP_PERF_READER) && result.is_err() {
                return Err(-EPERM);
            }
        }
        Ok(())
    }

    pub fn close_private_fds(&mut self, pid: u32) {
        self.release_display(pid);
        let mut closed = Vec::new();
        if let Some(p) = self.procs.get_mut(&pid) {
            Self::stop_captures(core::mem::take(&mut p.cap_ids));
            for (i, slot) in p.fds.iter_mut().enumerate() {
                if let Some(FdKind::VfsFile(fid)) = slot {
                    if self.open_files.get(fid).is_some_and(|f| f.private || host_private(&f.path)) {
                        closed.push(slot.take().unwrap());
                        p.fd_cloexec[i] = false;
                        p.fd_nonblock[i] = false;
                    }
                }
            }
        }
        for kind in closed {
            self.close_fd_kind(kind);
        }
    }

    fn next_auth_salt(&mut self) -> [u8; PBKDF2_SALT_LEN] {
        let mut salt = [0; PBKDF2_SALT_LEN];
        sys::random_bytes(&mut salt);
        salt
    }

    fn vfs_read_text_internal(&self, path: &str, max_bytes: usize) -> Option<String> {
        let cap = max_bytes.min(crate::posix_state::IPC_SHM_MAX);
        let rep = self.vfs_call(PosixOp::Read, path, 0, cap as u64).ok()?;
        let n = rep.words[0] as i64;
        if n < 0 {
            return None;
        }
        let bytes = self.read_shm_data((n as usize).min(cap));
        core::str::from_utf8(bytes).ok().map(String::from)
    }

    fn vfs_write_file_internal(&self, path: &str, mode: u32, data: &[u8]) -> Result<(), i32> {
        self.write_account_file(path, mode, data, O_TRUNC)
    }

    fn write_account_file(&self, path: &str, mode: u32, data: &[u8], flags: u32) -> Result<(), i32> {
        let open_flags = (O_WRONLY | O_CREAT | flags) as u64;
        let rep = self.vfs_call_owned(PosixOp::Open, path, open_flags, mode as u64, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let _ = self.vfs_call(PosixOp::Chmod, path, mode as u64, 0);
        let _ = self.vfs_call_owned(PosixOp::Chown, path, 0, 0, 0);
        let result = self.write_account_data(path, data);
        if result.is_err() && flags & O_EXCL != 0 {
            // Only remove a temporary file after our own successful exclusive open.
            let _ = self.vfs_call(PosixOp::Unlink, path, 0, 0);
        }
        result
    }

    fn write_account_data(&self, path: &str, data: &[u8]) -> Result<(), i32> {
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(crate::posix_state::IPC_SHM_MAX);
            let n = self.write_shm_data(&data[off..off + chunk]);
            let wrep = self.vfs_call(PosixOp::Write, path, off as u64, n as u64)?;
            let w = wrep.words[0] as i64;
            if w <= 0 || w as usize > n {
                return Err(if w < 0 { w as i32 } else { -EIO });
            }
            off += w as usize;
        }
        Ok(())
    }

    // Keep an interrupted first boot retryable. No default passwd/group
    // entries are committed until the complete shadow file has been installed.
    fn provision_account_file(&mut self, path: &str, mode: u32, text: &str) -> Result<(), i32> {
        let tmp = format!("/etc/.account-init-{}", sys::clock_ns());
        self.write_account_file(&tmp, mode, text.as_bytes(), O_EXCL)?;
        let rc = (|| {
            if self.vfs_read_text_internal(&tmp, text.len() + 1).as_deref() != Some(text) {
                return Err(-EIO);
            }
            let rep = self.vfs_call_two_paths(PosixOp::Rename, &tmp, path)?;
            let rc = rep.words[0] as i32;
            if rc < 0 { Err(rc) } else { Ok(()) }
        })();
        if rc.is_err() {
            let _ = self.vfs_call(PosixOp::Unlink, &tmp, 0, 0);
        }
        rc
    }

    // A startup adjustment must never follow a symlink into another file
    // or chmod an unrelated alias. Check ancestors before using the child.
    fn boot_stat(&self, path: &str) -> Result<PosixStat, i32> {
        for end in path.match_indices('/').skip(1).map(|(i, _)| i).chain([path.len()]) {
            let current = &path[..end];
            let rc = self.vfs_call(PosixOp::Lstat, current, 0, 0)?.words[0] as i64;
            if rc < 0 {
                return Err(if current == path { rc as i32 } else { -EACCES });
            }
            let st = self.read_shm_stat();
            let dir = st.st_mode & S_IFMT == S_IFDIR;
            if st.st_dev != 1 || !(dir || current == path && st.st_mode & S_IFMT == S_IFREG && st.st_nlink == 1) {
                return Err(-EACCES);
            }
            if current == path {
                return Ok(st);
            }
        }
        Err(-EINVAL)
    }

    fn set_boot_metadata(&self, path: &str, mode: u32, directory: bool) {
        let Ok(st) = self.boot_stat(path) else { return };
        if directory != (st.st_mode & S_IFMT == S_IFDIR) {
            return;
        }
        if st.st_mode & 0o7777 != mode {
            let _ = self.vfs_call(PosixOp::Chmod, path, mode as u64, 0);
        }
        if st.st_uid != 0 || st.st_gid != 0 {
            let _ = self.vfs_call_owned(PosixOp::Chown, path, 0, 0, 0);
        }
    }

    fn live_marker(&self) -> bool {
        let Ok(st) = self.trusted_auth_file(live::MARKER) else { return false };
        self.vfs_read_text_internal(live::MARKER, live::CONTENT.len())
            .is_some_and(|text| live::valid_marker(&st, &text))
    }

    fn provision_live_home(&self) -> bool {
        if self.boot_stat(live::HOME).is_err_and(|e| e == -ENOENT) {
            let owner = pack_owner(Credentials::user(live::UID, live::GID));
            let _ = self.vfs_call_owned(PosixOp::Mkdir, live::HOME, 0o700, 0, owner);
        }
        // Never take over an existing directory or follow a link here.
        self.boot_stat(live::HOME).is_ok_and(|st| {
            st.st_mode == S_IFDIR | 0o700 && st.st_uid == live::UID && st.st_gid == live::GID
        })
    }

    /// Initialize `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/limits.conf`, PKI directories,
    /// and enforce strict permissions on sensitive host files and directories at `posixd` boot.
    pub fn init_security_layout(&mut self) {
        for (dir, mode) in [
            ("/", 0o755u32),
            ("/bin", 0o755),
            ("/etc", 0o755),
            ("/root", 0o700),
            ("/home", 0o755),
            ("/etc/ssh", 0o700),
            ("/etc/ssl", 0o755),
            ("/etc/ssl/certs", 0o755),
            ("/etc/ssl/private", 0o700),
            ("/etc/pki", 0o755),
            ("/etc/pki/tls", 0o755),
            ("/etc/pki/tls/certs", 0o755),
            ("/etc/pki/tls/private", 0o700),
            ("/var", 0o755),
            ("/var/cores", 0o700),
            ("/etc/syms", 0o700),
        ] {
            if dir != "/" && self.boot_stat(dir).is_err_and(|e| e == -ENOENT) {
                let _ = self.vfs_call_owned(PosixOp::Mkdir, dir, mode as u64, 0, 0);
            }
            self.set_boot_metadata(dir, mode, true);
        }

        // Older installations copied the Live boot payload with public modes.
        // The kernel file contains debug symbols. Leave absent payloads absent.
        if self.boot_stat(BOOT_PAYLOAD_DIR).is_ok() {
            self.set_boot_metadata(BOOT_PAYLOAD_DIR, 0o700, true);
            for name in ["corgos", "BOOTX64.EFI", "BOOTAA64.EFI",
                "corgos-boot-x86_64.ini", "corgos-boot-aarch64.ini"] {
                self.set_boot_metadata(&format!("{BOOT_PAYLOAD_DIR}/{name}"), 0o600, false);
            }
        }

        // Only a confirmed absent entry permits provisioning. Neither a
        // transient VFS failure nor a dangling symlink means a new account.
        let missing = |path| self.boot_stat(path).is_err_and(|e| e == -ENOENT);
        let new_users = missing("/etc/passwd");
        let new_groups = missing("/etc/group");
        let fresh = new_users && new_groups;
        // Publish groups before passwd. Resume only the original group file
        // after interruption. Never add sudo membership to an existing group.
        let live_account = new_users && self.live_marker()
            && (new_groups || self.account_text("/etc/group").is_ok_and(|s| s == default_group_text() + live::GROUP))
            && self.provision_live_home();
        if missing("/etc/shadow") {
            let legacy = "/etc/ssh/password";
            let password = match self.boot_stat(legacy) {
                Ok(st) if st.st_mode & S_IFMT == S_IFREG && st.st_uid == 0 && st.st_size <= 256 => {
                    self.vfs_read_text_internal(legacy, 256)
                        .filter(|s| s.len() == st.st_size as usize && !s.trim().is_empty())
                }
                Err(e) if e == -ENOENT && fresh => Some(String::from("corgos")),
                _ => None,
            };
            if let Some(password) = password {
                let salt = self.next_auth_salt();
                let mut text = default_shadow_text(password.trim(), &salt);
                if live_account {
                    text.push_str(live::SHADOW);
                }
                if let Err(e) = self.provision_account_file("/etc/shadow", 0o600, &text) {
                    libcorgo::uprintln!("[posixd] Could not provision shadow (err={e})");
                }
            } else {
                libcorgo::uprintln!("[posixd] Missing shadow file on existing system, skipping default password setup");
            }
        }
        let provision = self.boot_stat("/etc/shadow").is_ok_and(|st| {
            st.st_mode & S_IFMT == S_IFREG && st.st_size > 0 && st.st_uid == 0
        });
        let mut groups_ready = !new_groups;
        if provision && new_groups {
            let mut text = default_group_text();
            if live_account {
                text.push_str(live::GROUP);
            }
            match self.provision_account_file("/etc/group", 0o644, &text) {
                Ok(()) => groups_ready = true,
                Err(e) => libcorgo::uprintln!("[posixd] Could not provision group (err={e})"),
            }
        }
        if provision && new_users && groups_ready {
            let mut text = default_passwd_text();
            if live_account {
                text.push_str(live::PASSWD);
            }
            if let Err(e) = self.provision_account_file("/etc/passwd", 0o644, &text) {
                libcorgo::uprintln!("[posixd] Could not provision passwd (err={e})");
            }
        }
        if self.boot_stat("/etc/limits.conf").is_err_and(|e| e == -ENOENT) {
            let text = default_limits_conf_text();
            let _ = self.vfs_write_file_internal("/etc/limits.conf", 0o644, text.as_bytes());
        }
        self.reload_user_limits();

        for (path, mode) in [
            ("/etc/passwd", 0o644),
            ("/etc/group", 0o644),
            ("/etc/shadow", 0o600),
            ("/etc/limits.conf", 0o644),
            ("/etc/ssh/password", 0o600),
            ("/etc/ssh/authorized_keys", 0o600),
            ("/etc/ssh/id_ecdsa", 0o600),
            ("/etc/ssh/ssh_host_ecdsa_key", 0o600),
            ("/etc/ssh/ssh_host_ecdsa_key.pub", 0o644),
            ("/etc/ssl/certs/ca-certificates.crt", 0o644),
            ("/etc/ssl/local-roots.pem", 0o644),
            ("/etc/wifi.conf", 0o600),
            ("/etc/wifi.ini", 0o600),
            ("/etc/ddns.conf", 0o600),
            ("/etc/host_secret", 0o600),
            ("/etc/kernel.syms", 0o600),
            ("/var/log/corgos-crash.log", 0o600),
            ("/var/log/corgos-crash.log.1", 0o600),
            ("/.corgos-boot", 0o600),
            ("/.sh_history", 0o600),
        ] {
            self.set_boot_metadata(path, mode, false);
        }
        for app in corgos_abi::perm::ROOT_ONLY_APPS {
            self.set_boot_metadata(&format!("/bin/{app}"), 0o700, false);
        }
        let _ = self.vfs_call(PosixOp::Sync, "/", 0, 0);
    }

    pub fn reload_user_limits(&mut self) {
        self.user_limits.clear();
        self.default_user_limits = UserResourceLimits::default_non_root();
        let Some(lim_text) = self.vfs_read_text_internal("/etc/limits.conf", 32768) else {
            return;
        };
        let pw_text = self
            .vfs_read_text_internal("/etc/passwd", 65536)
            .unwrap_or_else(default_passwd_text);
        let users = parse_passwd(&pw_text);
        for ent in parse_user_limits(&lim_text) {
            match ent.subject {
                LimitSubject::Wildcard => self.default_user_limits = ent.limits,
                LimitSubject::Uid(u) => {
                    self.user_limits.insert(u, ent.limits);
                }
                LimitSubject::User(name) => {
                    if let Some(u) = find_user_by_name(&users, &name) {
                        self.user_limits.insert(u.uid, ent.limits);
                    }
                }
            }
        }
    }

    pub fn effective_user_limits(&self, uid: u32) -> UserResourceLimits {
        if let Some(&lim) = self.user_limits.get(&uid) {
            return lim;
        }
        if uid == 0 {
            UserResourceLimits::unlimited()
        } else {
            self.default_user_limits
        }
    }

    fn record_denial(&self, pid: u32, uid: u32, resource: Resource, limit: u64, requested: u64) {
        let exe = self.procs.get(&pid).map_or("", |p| p.exe_path.as_str());
        self.limit_log.borrow_mut().record(
            sys::clock_ns() / 1_000_000,
            Denial { uid, resource, limit, requested, pid },
            exe,
        );
    }

    pub fn check_user_proc_limit(&self, pid: u32) -> Result<(), i32> {
        let uid = self.proc_creds(pid).uid;
        let lim = self.effective_user_limits(uid);
        if lim.max_procs == 0 {
            return Ok(());
        }
        let count = self
            .procs
            .values()
            .filter(|p| !p.exited && p.uid == uid)
            .count() as u32;
        if count >= lim.max_procs {
            self.record_denial(pid, uid, Resource::Processes, lim.max_procs.into(), u64::from(count) + 1);
            Err(-EAGAIN)
        } else {
            Ok(())
        }
    }

    pub fn check_user_fd_limit(&self, pid: u32, add_fds: u32) -> Result<(), i32> {
        let uid = self.proc_creds(pid).uid;
        let lim = self.effective_user_limits(uid);
        if lim.max_open_files == 0 {
            return Ok(());
        }
        let open_count: u32 = self
            .procs
            .values()
            .filter(|p| !p.exited && p.uid == uid)
            .map(|p| p.fds.iter().filter(|s| s.is_some()).count() as u32)
            .sum();
        let requested = open_count.saturating_add(add_fds);
        if requested > lim.max_open_files {
            self.record_denial(pid, uid, Resource::OpenFiles, lim.max_open_files.into(), requested.into());
            Err(-EMFILE)
        } else {
            Ok(())
        }
    }

    pub fn check_user_file_size_limit(&self, pid: u32, new_end: u64) -> Result<(), i32> {
        let uid = self.proc_creds(pid).euid;
        let lim = self.effective_user_limits(uid);
        if lim.max_file_bytes > 0 && new_end > lim.max_file_bytes {
            self.record_denial(pid, uid, Resource::FileBytes, lim.max_file_bytes, new_end);
            return Err(-EDQUOT);
        }
        Ok(())
    }

    pub fn handle_user_limits_op(
        &mut self,
        pid: u32,
        subop: u64,
        target_uid: u32,
        lim: UserResourceLimits,
    ) -> Result<UserResourceLimits, i32> {
        let caller = self.proc_creds(pid);
        match subop {
            USER_LIMIT_OP_GET => {
                if !self.is_host_root(pid) && caller.euid != target_uid && caller.uid != target_uid {
                    return Err(-EPERM);
                }
                Ok(self.effective_user_limits(target_uid))
            }
            USER_LIMIT_OP_SET => {
                if !self.is_host_root(pid) {
                    return Err(-EPERM);
                }
                self.user_limits.insert(target_uid, lim);
                let existing_text = self
                    .vfs_read_text_internal("/etc/limits.conf", 32768)
                    .unwrap_or_else(default_limits_conf_text);
                let mut entries = parse_user_limits(&existing_text);
                entries.retain(|e| !matches!(e.subject, LimitSubject::Uid(u) if u == target_uid));
                entries.push(UserLimitsEntry {
                    subject: LimitSubject::Uid(target_uid),
                    limits: lim,
                });
                let serialized = format_user_limits(&entries);
                self.vfs_write_file_internal("/etc/limits.conf", 0o644, serialized.as_bytes())?;
                let _ = self.vfs_call(PosixOp::Sync, "/", 0, 0);
                Ok(lim)
            }
            _ => Err(-EINVAL),
        }
    }

    /// Confine `pid` into a jail if `home` lies inside a registered jail root, `/linux`, or `/jails/<name>`.
    /// Once confined, `pid` and its descendants can never access paths outside `jroot`.
    pub fn maybe_confine_proc_for_home(&mut self, pid: u32, home: &str) {
        let registered = self.jails.registered_roots();
        let reg_refs: Vec<&str> = registered.iter().map(|(_, r)| r.as_str()).collect();
        let Some(jroot_slice) = detect_jail_root_for_home(home, &reg_refs) else {
            return;
        };
        let jroot = String::from(jroot_slice);
        let jid = if let Some((existing_id, _)) = registered.iter().find(|(_, r)| r == &jroot) {
            *existing_id
        } else {
            let jname = jroot
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("ujail");
            let now = sys::clock_ns();
            self.jails
                .create(jname, &jroot, JailRlimits::default(), 0, now)
                .unwrap_or(1)
        };
        let virt_home = home
            .trim_end_matches('/')
            .strip_prefix(&jroot)
            .map(|s| if s.is_empty() { String::from("/") } else { String::from(s) })
            .unwrap_or_else(|| String::from("/"));
        let mut attach_aspace = None;
        if let Some(p) = self.procs.get_mut(&pid) {
            let prev_jid = p.jail_id;
            p.jail_id = jid;
            p.jail_root = Some(jroot);
            p.cwd = virt_home.clone();
            p.envp.retain(|e| !e.starts_with("HOME="));
            p.envp.push(format!("HOME={virt_home}"));
            if prev_jid == 0 {
                attach_aspace = p.aspace_cap;
            }
        }
        if let Some(aspace) = attach_aspace {
            let _ = sys::aspace_set_jail(aspace, crate::SLOT_JAIL_CTRL, jid);
            let _ = self.jails.inc_proc(jid);
        }
    }

    fn proc_jail_root(&self, pid: u32) -> Option<String> {
        self.procs.get(&pid).and_then(|p| p.jail_root.clone())
    }

    /// Resolve a path component-by-component while verifying directory search (`X_OK`)
    /// on every traversed ancestor and following symlinks up to 16 hops so symlinks cannot
    /// bypass `0o700` parent directories or escape a process's jail root.
    fn resolve_and_check_parents(
        &self,
        creds: Credentials,
        jail_root: Option<&str>,
        norm_path: &str,
        follow_final: bool,
        depth: usize,
    ) -> Result<String, i32> {
        if creds.is_root() && jail_root.is_none() {
            return Ok(String::from(norm_path));
        }
        self.walk_checked_path(creds, jail_root, norm_path, follow_final, depth, false)
    }

    // Exec also needs the resolved image name for the kernel-facing process
    // identity and audit records, even when root can skip permission checks.
    fn walk_checked_path(
        &self,
        creds: Credentials,
        jail_root: Option<&str>,
        norm_path: &str,
        follow_final: bool,
        depth: usize,
        reject_links: bool,
    ) -> Result<String, i32> {
        if depth > 16 {
            return Err(-ELOOP);
        }
        if let Some(jr) = jail_root {
            if !is_confined_to_jail(jr, norm_path) {
                return Err(-EACCES);
            }
        }
        let (root, relative) = match jail_root {
            Some(jr) => (jr, norm_path.strip_prefix(jr).unwrap_or("")),
            None => ("/", norm_path),
        };
        let mut comps = relative
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .peekable();
        if comps.peek().is_none() {
            return Ok(String::from(root));
        }

        // Resolve the starting directory once per walk, including after a
        // symlink restart. Each non-link Lstat below supplies the next
        // directory's metadata. Keep a copy, never a reference into VFS SHM.
        let dir_rep = self.vfs_call(PosixOp::Stat, root, 0, 0)?;
        let drc = dir_rep.words[0] as i32;
        if drc < 0 {
            return Err(drc);
        }
        let mut dir_st = self.read_shm_stat();
        let mut cur = String::with_capacity(norm_path.len());
        cur.push_str(root);
        while let Some(comp) = comps.next() {
            // Require search on every directory, including mount roots.
            if (dir_st.st_mode & S_IFMT) != S_IFDIR {
                return Err(-ENOTDIR);
            }
            if !check_inode_access(
                dir_st.st_uid,
                dir_st.st_gid,
                dir_st.st_mode,
                creds,
                false,
                false,
                true,
            ) {
                return Err(-EACCES);
            }

            let parent_len = cur.len();
            if cur != "/" {
                cur.push('/');
            }
            cur.push_str(comp);
            let is_last = comps.peek().is_none();

            let lrep = self.vfs_call(PosixOp::Lstat, &cur, 0, 0)?;
            let lrc = lrep.words[0] as i64 as i32;
            if lrc < 0 {
                // Only a missing final name can be created. Preserve other lookup errors.
                if is_last && lrc == -ENOENT {
                    return Ok(cur);
                }
                return Err(lrc);
            }
            dir_st = self.read_shm_stat();
            if reject_links && dir_st.st_mode & S_IFMT == S_IFLNK {
                return Err(-ELOOP);
            }
            if (dir_st.st_mode & S_IFMT) == S_IFLNK && (!is_last || follow_final) {
                let rrep = self.vfs_call(PosixOp::ReadLink, &cur, 0, 0)?;
                let rlen = rrep.words[0] as i64;
                if rlen <= 0 {
                    return Err(if rlen < 0 { rlen as i32 } else { -ENOENT });
                }
                let target = String::from(
                    core::str::from_utf8(self.read_shm_data((rlen as usize).min(4096)))
                        .unwrap_or(""),
                );
                let parent = &cur[..parent_len];
                let resolved = if let Some(jr) = jail_root {
                    let virt_cur = parent
                        .strip_prefix(jr)
                        .map(|s| if s.is_empty() { "/" } else { s })
                        .unwrap_or("/");
                    let (host_res, _) = resolve_in_jail(jr, virt_cur, &target);
                    host_res
                } else {
                    normalize_absolute(parent, &target)
                };
                let mut rebuilt = resolved;
                for rem in comps {
                    if rebuilt == "/" {
                        rebuilt.push_str(rem);
                    } else {
                        rebuilt.push('/');
                        rebuilt.push_str(rem);
                    }
                }
                return self.walk_checked_path(
                    creds,
                    jail_root,
                    &rebuilt,
                    follow_final,
                    depth + 1,
                    reject_links,
                );
            }
        }
        if let Some(jr) = jail_root {
            if !is_confined_to_jail(jr, &cur) {
                return Err(-EACCES);
            }
        }
        Ok(cur)
    }

    /// Search each parent using the caller's namespace, leaving the final
    /// entry for vfsd to check and read atomically. Its exact owner and mode
    /// checks also require read permission, even for root.
    pub fn read_private(&self, pid: u32, path_len: usize, shm: CapId) -> Result<usize, i32> {
        let caller = self.procs.get(&pid).filter(|p| !p.exited).ok_or(-ESRCH)?;
        if !(1..=4095).contains(&path_len) {
            return Err(-EINVAL);
        }
        let raw = self.read_client_bytes(shm, path_len);
        let path = core::str::from_utf8(&raw).map_err(|_| -EINVAL)?;
        if path.contains('\0') || path.ends_with('/') {
            return Err(-EINVAL);
        }
        let norm = self.normalize_path(pid, path);
        if norm.len() > 4095 {
            return Err(-ENAMETOOLONG);
        }
        let eff = self.walk_checked_path(caller.creds(), caller.jail_root.as_deref(), &norm, false, 0, false)?;
        if eff.len() > 4095 || eff.contains('\0') {
            return Err(-EINVAL);
        }
        if !self.is_host_root(pid) && host_private(&eff) {
            return Err(-EACCES);
        }
        let result = self.vfs_call(PosixOp::ReadPrivate, &eff, caller.euid as u64, 0)
            .and_then(|reply| {
                let n = reply.words[0] as i64;
                if n < 0 {
                    return Err(n as i32);
                }
                let n = n as usize;
                if !(1..=PRIVATE_FILE_MAX).contains(&n)
                    || self.write_client_bytes(shm, self.read_shm_data(n)) != n
                {
                    return Err(-EIO);
                }
                Ok(n)
            });
        self.write_shm_data(&[0; PRIVATE_FILE_MAX]);
        result
    }

    pub fn check_stat_perm(&self, pid: u32, norm_path: &str, follow_final: bool) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, follow_final, 0)?;
        Ok(())
    }

    /// Enforce `fs.protected_hardlinks = 1`: non-root callers may only hardlink regular files
    /// they own (`st_uid == euid`), blocking hardlink-to-`/etc/shadow` privilege attacks.
    pub fn check_hardlink_perm(&self, pid: u32, old_path: &str, new_path: &str) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff_old = self.resolve_and_check_parents(creds, jr.as_deref(), old_path, false, 0)?;
        let rep = self.vfs_call(PosixOp::Lstat, &eff_old, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if !creds.is_root() && ((st.st_mode & S_IFMT) != S_IFREG || st.st_uid != creds.euid) {
            return Err(-EPERM);
        }
        self.check_create_perm(pid, new_path)
    }

    pub fn check_open_perm(&self, pid: u32, norm_path: &str, flags: u32) -> Result<String, i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let acc = flags & 3;
        let want_r = acc == O_RDONLY || acc == O_RDWR;
        let want_w = acc == O_WRONLY || acc == O_RDWR || (flags & O_TRUNC) != 0;

        let exclusive = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
        // No other native request can mutate the namespace between this
        // walk and the descriptor allocation in the same posixd dispatch.
        let regular = flags & O_REGULAR_NOLINKS != 0;
        let eff_path = if regular {
            self.walk_checked_path(creds, jr.as_deref(), norm_path, false, 0, true)?
        } else {
            self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, !exclusive, 0)?
        };
        if !self.is_host_root(pid) && host_private(&eff_path) {
            return Err(-EACCES);
        }
        let op = if exclusive { PosixOp::Lstat } else { PosixOp::Stat };
        let st_rep = self.vfs_call(op, &eff_path, 0, 0)?;
        let rc = st_rep.words[0] as i64 as i32;
        if rc >= 0 {
            if exclusive {
                return Err(-EEXIST);
            }
            let st = self.read_shm_stat();
            if regular && st.st_mode & S_IFMT != S_IFREG {
                return Err(-EINVAL);
            }
            if want_w && (st.st_mode & S_IFMT) == S_IFDIR {
                return Err(-EISDIR);
            }
            if !check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, want_r, want_w, false) {
                return Err(-EACCES);
            }
            Ok(eff_path)
        } else if rc == -ENOENT && (flags & O_CREAT) != 0 {
            let (parent, _) = split_parent_dir(&eff_path);
            let prep = self.vfs_call(PosixOp::Stat, parent, 0, 0)?;
            let prc = prep.words[0] as i64 as i32;
            if prc < 0 {
                return Err(prc);
            }
            let pst = self.read_shm_stat();
            if (pst.st_mode & S_IFMT) != S_IFDIR {
                return Err(-ENOTDIR);
            }
            if !check_inode_access(pst.st_uid, pst.st_gid, pst.st_mode, creds, false, true, true) {
                return Err(-EACCES);
            }
            Ok(eff_path)
        } else {
            Err(rc)
        }
    }

    pub fn check_dir_read_perm(&self, pid: u32, norm_path: &str) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, true, 0)?;
        if !self.is_host_root(pid) && host_private(&eff) {
            return Err(-EACCES);
        }
        let rep = self.vfs_call(PosixOp::Stat, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if (st.st_mode & S_IFMT) != S_IFDIR {
            return Err(-ENOTDIR);
        }
        if !check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, true, false, true) {
            return Err(-EACCES);
        }
        Ok(())
    }

    pub fn check_chdir_perm(&self, pid: u32, norm_path: &str) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, true, 0)?;
        let rep = self.vfs_call(PosixOp::Stat, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if (st.st_mode & S_IFMT) != S_IFDIR {
            return Err(-ENOTDIR);
        }
        if !check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, false, false, true) {
            return Err(-EACCES);
        }
        Ok(())
    }

    pub fn check_exec_perm(&self, pid: u32, norm_path: &str) -> Result<String, i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.walk_checked_path(creds, jr.as_deref(), norm_path, true, 0, false)?;
        if !self.is_host_root(pid) && host_private(&eff) {
            return Err(-EACCES);
        }
        let rep = self.vfs_call(PosixOp::Stat, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if (st.st_mode & S_IFMT) != S_IFREG {
            return Err(-EACCES);
        }
        if !check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, false, false, true) {
            return Err(-EACCES);
        }
        Ok(eff)
    }

    pub fn check_create_perm(&self, pid: u32, norm_path: &str) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, false, 0)?;
        let (parent, _) = split_parent_dir(&eff);
        let rep = self.vfs_call(PosixOp::Stat, parent, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let pst = self.read_shm_stat();
        if (pst.st_mode & S_IFMT) != S_IFDIR {
            return Err(-ENOTDIR);
        }
        if !check_inode_access(pst.st_uid, pst.st_gid, pst.st_mode, creds, false, true, true) {
            return Err(-EACCES);
        }
        Ok(())
    }

    pub fn check_delete_perm(&self, pid: u32, norm_path: &str) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, false, 0)?;
        let (parent, name) = split_parent_dir(&eff);
        if name.is_empty() {
            return Err(-EBUSY);
        }
        let prep = self.vfs_call(PosixOp::Stat, parent, 0, 0)?;
        let prc = prep.words[0] as i64 as i32;
        if prc < 0 {
            return Err(prc);
        }
        let pst = self.read_shm_stat();
        if !check_inode_access(pst.st_uid, pst.st_gid, pst.st_mode, creds, false, true, true) {
            return Err(-EACCES);
        }
        let trep = self.vfs_call(PosixOp::Lstat, &eff, 0, 0)?;
        let trc = trep.words[0] as i64 as i32;
        if trc < 0 {
            return Err(trc);
        }
        let tst = self.read_shm_stat();
        if !check_sticky_delete(pst.st_uid, pst.st_mode, tst.st_uid, creds) {
            return Err(-EPERM);
        }
        Ok(())
    }

    pub fn check_rename_perm(&self, pid: u32, old_path: &str, new_path: &str) -> Result<(), i32> {
        self.check_delete_perm(pid, old_path)?;
        self.check_create_perm(pid, new_path)?;
        // If destination already exists in a sticky directory, also enforce sticky ownership.
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff_new = self.resolve_and_check_parents(creds, jr.as_deref(), new_path, false, 0)?;
        if let Ok(trep) = self.vfs_call(PosixOp::Lstat, &eff_new, 0, 0) {
            if (trep.words[0] as i64) >= 0 {
                let tst = self.read_shm_stat();
                let (parent, _) = split_parent_dir(&eff_new);
                if let Ok(prep) = self.vfs_call(PosixOp::Stat, parent, 0, 0) {
                    if (prep.words[0] as i64) >= 0 {
                        let pst = self.read_shm_stat();
                        if !check_sticky_delete(pst.st_uid, pst.st_mode, tst.st_uid, creds) {
                            return Err(-EPERM);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn check_chmod_perm(&self, pid: u32, norm_path: &str, req_mode: u32) -> Result<u32, i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, true, 0)?;
        let rep = self.vfs_call(PosixOp::Stat, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if !check_chmod_allowed(st.st_uid, creds) {
            return Err(-EPERM);
        }
        // Strip SUID/SGID for non-root callers so unprivileged users cannot create privileged bits.
        let sanitized = if creds.is_root() {
            req_mode & 0o7777
        } else {
            req_mode & !(S_ISUID | S_ISGID) & 0o1777
        };
        Ok(sanitized)
    }

    pub fn check_chown_perm(
        &self,
        pid: u32,
        norm_path: &str,
        raw_uid: u32,
        raw_gid: u32,
        nofollow: bool,
    ) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, !nofollow, 0)?;
        let op = if nofollow { PosixOp::Lstat } else { PosixOp::Stat };
        let rep = self.vfs_call(op, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        let uid_opt = if raw_uid == CHOWN_NO_CHANGE {
            None
        } else {
            Some(raw_uid)
        };
        let gid_opt = if raw_gid == CHOWN_NO_CHANGE {
            None
        } else {
            Some(raw_gid)
        };
        if !check_chown_allowed(st.st_uid, uid_opt, gid_opt, creds) {
            return Err(-EPERM);
        }
        Ok(())
    }

    pub fn check_truncate_perm(&self, pid: u32, norm_path: &str) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, true, 0)?;
        let rep = self.vfs_call(PosixOp::Stat, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if (st.st_mode & S_IFMT) == S_IFDIR {
            return Err(-EISDIR);
        }
        if !check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, false, true, false) {
            return Err(-EACCES);
        }
        Ok(())
    }

    pub fn check_utimens_perm(&self, pid: u32, norm_path: &str, nofollow: bool, both_now: bool) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, !nofollow, 0)?;
        let op = if nofollow { PosixOp::Lstat } else { PosixOp::Stat };
        let rep = self.vfs_call(op, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        if creds.is_root() || creds.euid == st.st_uid {
            return Ok(());
        }
        if both_now && check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, false, true, false) {
            return Ok(());
        }
        Err(-EPERM)
    }

    pub fn check_access_perm(&self, pid: u32, norm_path: &str, amode: u32) -> Result<(), i32> {
        let creds = self.proc_creds(pid);
        let jr = self.proc_jail_root(pid);
        let eff = self.resolve_and_check_parents(creds, jr.as_deref(), norm_path, true, 0)?;
        if !self.is_host_root(pid) && host_private(&eff) {
            return Err(-EACCES);
        }
        let rep = self.vfs_call(PosixOp::Stat, &eff, 0, 0)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        let st = self.read_shm_stat();
        let want_r = (amode & R_OK) != 0;
        let want_w = (amode & W_OK) != 0;
        let want_x = (amode & X_OK) != 0;
        if !check_inode_access(st.st_uid, st.st_gid, st.st_mode, creds, want_r, want_w, want_x) {
            return Err(-EACCES);
        }
        Ok(())
    }

    pub fn set_proc_uid(&mut self, pid: u32, target_uid: u32) -> i32 {
        let Some(p) = self.procs.get(&pid) else {
            return -ESRCH;
        };
        if p.euid == 0 && target_uid != 0 {
            if let Some(aspace) = p.aspace_cap {
                if self.sync_client_caps(aspace, false).is_err() { return -EPERM; }
            }
            self.close_private_fds(pid);
        }
        let Some(p) = self.procs.get_mut(&pid) else { return -ESRCH };
        if p.euid == 0 {
            if p.exe_path == "/bin/sshd" {
                p.origin_uid = target_uid;
            }
            p.uid = target_uid;
            p.euid = target_uid;
        } else if target_uid == p.uid || target_uid == p.euid {
            p.euid = target_uid;
        } else {
            return -EPERM;
        }
        // Automatically confine the process if the target user's home directory lies inside a jail.
        if target_uid != 0 {
            let pw_text = self
                .vfs_read_text_internal("/etc/passwd", 65536)
                .unwrap_or_else(default_passwd_text);
            let users = parse_passwd(&pw_text);
            if let Some(u) = find_user_by_uid(&users, target_uid) {
                let home = u.home.clone();
                self.maybe_confine_proc_for_home(pid, &home);
            }
        }
        0
    }

    pub fn set_proc_gid(&mut self, pid: u32, target_gid: u32) -> i32 {
        let Some(p) = self.procs.get_mut(&pid) else {
            return -ESRCH;
        };
        if p.euid == 0 {
            p.gid = target_gid;
            p.egid = target_gid;
        } else if target_gid == p.gid || target_gid == p.egid {
            p.egid = target_gid;
        } else {
            return -EPERM;
        }
        0
    }

    /// Sensitive inputs are single-link host files under a root-owned, non-writable
    /// directory. Never fall back to a synthetic account when the disk read fails.
    fn trusted_auth_file(&self, path: &str) -> Result<PosixStat, i32> {
        for dir in ["/", split_parent_dir(path).0] {
            let st = self.boot_stat(dir)?;
            if st.st_uid != 0 || st.st_mode & (S_IFMT | 0o022) != S_IFDIR {
                return Err(-EACCES);
            }
        }
        let st = self.boot_stat(path)?;
        let forbidden = if path == "/etc/shadow" { 0o077 } else { 0o022 };
        if st.st_uid != 0 || st.st_mode & (S_IFMT | forbidden) != S_IFREG {
            return Err(-EACCES);
        }
        Ok(st)
    }

    fn account_text(&self, path: &str) -> Result<String, i32> {
        let st = self.trusted_auth_file(path)?;
        self.vfs_read_text_internal(path, 65536)
            .filter(|s| s.len() == st.st_size as usize)
            .ok_or(-EIO)
    }

    fn verify_user_password(&self, username: &str, password: &str) -> Result<(u32, u32, String), i32> {
        if !validate_username(username) || password.len() > MAX_PASSWORD_LEN {
            let _ = dummy_verify_work(password);
            return Err(-EACCES);
        }
        let pw_text = self.account_text("/etc/passwd")?;
        let users = parse_passwd(&pw_text);
        let Some(user) = find_user_by_name(&users, username) else {
            let _ = dummy_verify_work(password);
            return Err(-EACCES);
        };
        self.verify_account_password(user, password)?;
        Ok((user.uid, user.gid, user.home.clone()))
    }

    fn verify_account_password(&self, user: &PasswdEntry, password: &str) -> Result<(), i32> {
        let sh_text = self.account_text("/etc/shadow")?;
        let shadows = parse_shadow(&sh_text);
        let Some(sh) = shadows.iter().find(|s| s.name == user.name) else {
            let _ = dummy_verify_work(password);
            return Err(-EACCES);
        };
        if verify_password(password, &sh.hash) {
            Ok(())
        } else {
            Err(-EACCES)
        }
    }

    /// Re-check the original login against the current account files. Unlock
    /// neither grants credentials nor takes the password-free root/sudo paths.
    pub(crate) fn verify_unlock(&mut self, uid: u32, name: &str, password: Option<&str>) -> bool {
        let key = (2u64 << 32) | u64::from(uid);
        if self.check_auth_rate_limit(key).is_err() {
            return false;
        }
        let ok = password.is_some_and(|pw| {
            !pw.is_empty() && self.verify_user_password(name, pw).is_ok_and(|(id, _, _)| id == uid)
        });
        self.record_auth_outcome(key, ok);
        ok
    }

    fn check_auth_rate_limit(&self, key: u64) -> Result<(), i32> {
        const WINDOW_NS: u64 = 10_000_000_000; // 10 seconds
        const MAX_FAILS_PER_WINDOW: u32 = 10;
        let now = sys::clock_ns();
        if let Some(&(start_ns, fails)) = self.auth_fails.get(&key) {
            if now.saturating_sub(start_ns) < WINDOW_NS && fails >= MAX_FAILS_PER_WINDOW {
                return Err(-EAGAIN);
            }
        }
        Ok(())
    }

    fn record_auth_outcome(&mut self, key: u64, ok: bool) {
        const WINDOW_NS: u64 = 10_000_000_000;
        if ok {
            self.auth_fails.remove(&key);
            return;
        }
        let now = sys::clock_ns();
        if self.auth_fails.len() >= 256 && !self.auth_fails.contains_key(&key) {
            self.auth_fails
                .retain(|_, (start_ns, _)| now.saturating_sub(*start_ns) < WINDOW_NS);
        }
        let entry = self.auth_fails.entry(key).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= WINDOW_NS {
            *entry = (now, 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    // The Live exception is tied to a registered local console. A detached
    // service, SSH PTY, jail or pre-login script cannot acquire it by UID.
    fn live_console_user(&self, pid: u32, sudo: bool) -> bool {
        let Some(p) = self.procs.get(&pid) else { return false };
        let leader = if sudo { p.console_session } else { pid };
        if leader == 0 || p.exited || p.jail_id != 0 {
            return false;
        }
        let Some(vt) = self.vt_shell_pids.iter().position(|&id| id == leader) else {
            return false;
        };
        let tty = crate::tty_for_vt(vt as u8);
        if !matches!(p.controlling_tty, Some(ControllingTty::Serial(t)) if t == tty)
            || !matches!(p.fds.first(), Some(Some(FdKind::SerialTty(t))) if *t == tty)
        {
            return false;
        }
        if sudo {
            if p.exe_path != "/bin/sudo" || p.uid != live::UID || p.gid != live::GID
                || p.origin_uid != live::UID || p.euid != p.uid || p.egid != p.gid
                || !self.procs.get(&leader).is_some_and(|login| {
                    !login.exited && login.console_session == leader && login.origin_uid == live::UID
                })
            {
                return false;
            }
        } else if p.console_session != 0 {
            return false;
        }
        if !self.live_marker() {
            return false;
        }
        let Ok(passwd) = self.account_text("/etc/passwd") else { return false };
        let Ok(shadow) = self.account_text("/etc/shadow") else { return false };
        if !live::single_record(&passwd, live::NAME) || !live::single_record(&shadow, live::NAME) {
            return false;
        }
        let users = parse_passwd(&passwd);
        if !live::locked_account(&users, &parse_shadow(&shadow)) {
            return false;
        }
        !sudo || self.account_text("/etc/group").is_ok_and(|text| {
            live::single_record(&text, "sudo")
                && sudo_member(&users, &parse_group(&text), live::UID).is_some()
        })
    }

    fn sudo_exec(&mut self, pid: u32, fields: &[&str]) -> Result<(u32, u32), i32> {
        let [password, cmd, ..] = fields else { return Err(-EINVAL) };
        if cmd.is_empty() || cmd.len() >= 4096 || password.len() > MAX_PASSWORD_LEN {
            return Err(-EINVAL);
        }
        let p = self.procs.get(&pid).ok_or(-ESRCH)?;
        let creds = p.creds();
        if p.exited || p.jail_id != 0 || p.exe_path != "/bin/sudo"
            || creds.uid != creds.euid || creds.gid != creds.egid
        {
            return Err(-EPERM);
        }
        self.trusted_auth_file("/bin/sudo")?;
        if creds.uid != 0 {
            // A sudo process normally lives for one attempt. Account for failed
            // attempts across invocations, independently of process lifetime.
            let key = (1u64 << 32) | u64::from(creds.uid);
            self.check_auth_rate_limit(key)?;
            let result = if password.is_empty() && self.live_console_user(pid, true) {
                Ok(())
            } else {
                let users = parse_passwd(&self.account_text("/etc/passwd")?);
                let groups = parse_group(&self.account_text("/etc/group")?);
                let member = sudo_member(&users, &groups, creds.uid).ok_or(-EPERM)?;
                self.verify_account_password(member, password)
            };
            self.record_auth_outcome(key, result.is_ok());
            result?;
        }
        let path = if cmd.starts_with('/') {
            self.normalize_path(pid, cmd)
        } else if cmd.contains('/') || matches!(*cmd, "." | "..") || cmd.len() + 5 >= 4096 {
            return Err(-EINVAL);
        } else {
            format!("/bin/{cmd}")
        };
        let args: Vec<String> = fields[1..].iter().map(|s| String::from(*s)).collect();
        let env = [
            String::from("PATH=/bin"), String::from("HOME=/root"),
            String::from("USER=root"), String::from("LOGNAME=root"),
            String::from("TERM=vt100"), String::from("LANG=C"),
        ];
        // posixd serializes requests. Change credentials for the loader only,
        // restore them on every error, and never return an elevation token.
        let p = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
        let cloexec = p.fd_cloexec.clone();
        let umask = p.umask;
        p.fd_cloexec[3..].fill(true);
        p.umask |= 0o022;
        p.uid = 0;
        p.gid = 0;
        p.euid = 0;
        p.egid = 0;
        if let Err(e) = self.spawn_elf_process_with_env(pid, &path, &args, &env) {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.uid = creds.uid;
                p.gid = creds.gid;
                p.euid = creds.euid;
                p.egid = creds.egid;
                p.fd_cloexec = cloexec;
                p.umask = umask;
            }
            return Err(e);
        }
        Ok((0, 0))
    }

    /// Handle central authentication and account management RPCs (`PosixOp::Auth`).
    pub fn handle_auth_op(
        &mut self,
        pid: u32,
        subop: u64,
        payload: &[u8],
    ) -> Result<(u32, u32), i32> {
        // Attribute events to the caller before sudo replaces its image or
        // login changes its credentials. A process cannot impersonate a tty.
        let Some(p) = self.procs.get(&pid) else { return Err(-ESRCH) };
        let uid = p.uid;
        let origin = match subop {
            AUTH_OP_CONSOLE_LOGIN if p.console_session == 0
                && (self.vt_shell_pids.contains(&pid) || self.secondary_shell_pid == pid) => Origin::Console(pid),
            AUTH_OP_LOGIN => Origin::Su(uid),
            AUTH_OP_SUDO if p.exe_path == "/bin/sudo" => Origin::Sudo(uid),
            _ => return self.auth_request(pid, subop, payload),
        };
        let result = self.auth_request(pid, subop, payload);
        // Never interpret the sudo payload as an account: its first field
        // contains the caller's password, followed by arbitrary arguments.
        let user = if subop == AUTH_OP_SUDO {
            "root"
        } else {
            core::str::from_utf8(payload.split(|b| *b == 0).next().unwrap_or_default()).unwrap_or("")
        };
        self.login_log.record(sys::clock_realtime_ns() / 1_000_000_000, origin, user, result.is_ok());
        result
    }

    fn auth_request(&mut self, pid: u32, subop: u64, payload: &[u8]) -> Result<(u32, u32), i32> {
        let registered = pid != 0 && (self.vt_shell_pids.contains(&pid) || self.secondary_shell_pid == pid);
        let login_required = registered && self.procs.get(&pid).ok_or(-ESRCH)?.console_session == 0;
        if subop == AUTH_OP_CONSOLE_STATUS {
            let proc = self.procs.get(&pid).ok_or(-ESRCH)?;
            // Report the actual input console, independent of shell arguments.
            let tty = match proc.fds.first() {
                Some(Some(FdKind::SerialTty(tty))) => u32::from(*tty),
                _ if login_required => return Err(-ENOTTY),
                _ => 0,
            };
            return Ok((u32::from(login_required), tty));
        }
        if pid != 0 && self.procs.get(&pid).is_some_and(|p| p.jail_id != 0) {
            return Err(-EPERM);
        }
        let fields: Vec<&str> = payload
            .split(|&b| b == 0)
            .take(258)
            .map(core::str::from_utf8)
            .collect::<Result<_, _>>()
            .map_err(|_| -EINVAL)?;
        if fields.len() > 257 {
            return Err(-EINVAL);
        }
        match subop {
            corgos_abi::perm::AUTH_OP_SSH_AUDIT => {
                let p = self.procs.get(&pid).ok_or(-ESRCH)?;
                if !self.is_host_root(pid) || p.exe_path != "/bin/sshd" {
                    return Err(-EPERM);
                }
                let [fd, method, account, status] = fields.as_slice() else { return Err(-EINVAL) };
                let fd: usize = fd.parse().map_err(|_| -EINVAL)?;
                let Some(Some(FdKind::Socket(sid))) = p.fds.get(fd) else { return Err(-EINVAL) };
                let peer = self.socket_meta.get(sid).ok_or(-EINVAL)?;
                let method = match *method {
                    "publickey" => "publickey",
                    "key-offer" if *status == "failure" => "key-offer",
                    "password" => "password",
                    _ => "other",
                };
                let source = Origin::Ssh { ip: peer.peer_ip, port: peer.peer_port, method };
                self.login_log.record(sys::clock_realtime_ns() / 1_000_000_000, source, account, *status == "success");
                Ok((0, 0))
            }
            AUTH_OP_SUDO_STATUS if payload.is_empty() => Ok((u32::from(self.live_console_user(pid, true)), 0)),
            AUTH_OP_SUDO => self.sudo_exec(pid, &fields),
            AUTH_OP_VERIFY => {
                if fields.len() < 2 {
                    return Err(-EINVAL);
                }
                self.check_auth_rate_limit(u64::from(pid))?;
                let res = self.verify_user_password(fields[0], fields[1]);
                self.record_auth_outcome(u64::from(pid), res.is_ok());
                let (uid, gid, _) = res?;
                Ok((uid, gid))
            }
            AUTH_OP_LOGIN | AUTH_OP_CONSOLE_LOGIN => {
                if fields.len() != 2 {
                    return Err(-EINVAL);
                }
                let console = subop == AUTH_OP_CONSOLE_LOGIN;
                if console != login_required {
                    return Err(-EPERM);
                }
                let username = fields[0];
                let password = fields[1];
                let caller_root = !console && self.is_host_root(pid);
                let mut passwordless_live = false;
                let (uid, gid, home) = if caller_root {
                    if !validate_username(username) {
                        return Err(-EINVAL);
                    }
                    let pw_text = self.account_text("/etc/passwd")?;
                    let users = parse_passwd(&pw_text);
                    let user = find_user_by_name(&users, username).ok_or(-ENOENT)?;
                    (user.uid, user.gid, user.home.clone())
                } else {
                    self.check_auth_rate_limit(u64::from(pid))?;
                    let res = if console && username == live::NAME && password.is_empty()
                        && self.live_console_user(pid, false)
                    {
                        passwordless_live = true;
                        Ok((live::UID, live::GID, String::from(live::HOME)))
                    } else {
                        self.verify_user_password(username, password)
                    };
                    self.record_auth_outcome(u64::from(pid), res.is_ok());
                    res?
                };
                if let Some(aspace) = self.procs.get(&pid).and_then(|p| p.aspace_cap) {
                    self.sync_client_caps(aspace, false)?;
                }
                if console {
                    self.register_console_lock(pid, uid, username, passwordless_live)?;
                }
                self.close_private_fds(pid);
                if let Some(p) = self.procs.get_mut(&pid) {
                    p.uid = uid;
                    p.gid = gid;
                    p.euid = uid;
                    p.egid = gid;
                    if console {
                        p.console_session = pid;
                        p.origin_uid = uid;
                    }
                    p.envp.retain(|e| !e.starts_with("HOME=") && !e.starts_with("USER=") && !e.starts_with("LOGNAME="));
                    p.envp.push(format!("HOME={home}"));
                    p.envp.push(format!("USER={username}"));
                    p.envp.push(format!("LOGNAME={username}"));
                } else {
                    return Err(-ESRCH);
                }
                self.maybe_confine_proc_for_home(pid, &home);
                // The authenticated shell receives grants in its fresh address space.
                Ok((uid, gid))
            }
            AUTH_OP_PASSWD => {
                if fields.len() < 3 {
                    return Err(-EINVAL);
                }
                let target_user = fields[0];
                let old_pw = fields[1];
                let new_pw = fields[2];
                if !validate_username(target_user)
                    || new_pw.is_empty()
                    || new_pw.len() > MAX_PASSWORD_LEN
                {
                    return Err(-EINVAL);
                }
                let pw_text = self
                    .vfs_read_text_internal("/etc/passwd", 65536)
                    .unwrap_or_else(default_passwd_text);
                let users = parse_passwd(&pw_text);
                let target = find_user_by_name(&users, target_user).ok_or(-ENOENT)?;
                let caller_creds = self.proc_creds(pid);
                if !caller_creds.is_root() {
                    let caller_ent = find_user_by_uid(&users, caller_creds.euid).ok_or(-EPERM)?;
                    if caller_ent.name != target.name {
                        return Err(-EPERM);
                    }
                    self.check_auth_rate_limit(u64::from(pid))?;
                    let res = self.verify_user_password(target_user, old_pw);
                    self.record_auth_outcome(u64::from(pid), res.is_ok());
                    res?;
                }
                let sh_text = self
                    .vfs_read_text_internal("/etc/shadow", 65536)
                    .unwrap_or_default();
                let mut shadows = parse_shadow(&sh_text);
                let salt = self.next_auth_salt();
                let new_hash = hash_password(new_pw, &salt, DEFAULT_PBKDF2_ITERS);
                if let Some(slot) = shadows.iter_mut().find(|s| s.name == target_user) {
                    slot.hash = new_hash;
                } else {
                    shadows.push(ShadowEntry {
                        name: String::from(target_user),
                        hash: new_hash,
                    });
                }
                let serialized = format_shadow(&shadows)?;
                self.vfs_write_file_internal("/etc/shadow", 0o600, serialized.as_bytes())?;
                if target_user == "root" {
                    let _ = self.vfs_call(PosixOp::Unlink, "/etc/ssh/password", 0, 0);
                }
                let _ = self.vfs_call(PosixOp::Sync, "/", 0, 0);
                Ok((target.uid, target.gid))
            }
            AUTH_OP_USERADD => {
                if !self.is_host_root(pid) {
                    return Err(-EPERM);
                }
                if fields.len() < 6 {
                    return Err(-EINVAL);
                }
                let username = fields[0];
                let uid_str = fields[1];
                let gid_str = fields[2];
                let home_arg = fields[3];
                let shell_arg = fields[4];
                let password = fields[5];
                if !validate_username(username) || password.len() > MAX_PASSWORD_LEN {
                    return Err(-EINVAL);
                }
                let home = if home_arg.is_empty() {
                    format!("/home/{username}")
                } else {
                    String::from(home_arg)
                };
                let shell = if shell_arg.is_empty() {
                    String::from("/bin/sh")
                } else {
                    String::from(shell_arg)
                };
                if !validate_passwd_path(&home) || !validate_passwd_path(&shell) {
                    return Err(-EINVAL);
                }

                let pw_text = self
                    .vfs_read_text_internal("/etc/passwd", 65536)
                    .unwrap_or_else(default_passwd_text);
                let mut users = parse_passwd(&pw_text);
                if find_user_by_name(&users, username).is_some() {
                    return Err(-EEXIST);
                }
                let uid = if uid_str.is_empty() {
                    next_free_uid(&users)
                } else {
                    uid_str.parse::<u32>().map_err(|_| -EINVAL)?
                };
                if uid == 0 || users.iter().any(|u| u.uid == uid) {
                    return Err(-EEXIST);
                }

                let gr_text = self
                    .vfs_read_text_internal("/etc/group", 65536)
                    .unwrap_or_else(default_group_text);
                let mut groups = parse_group(&gr_text);
                let gid = if gid_str.is_empty() {
                    if let Some(g) = find_group_by_name(&groups, username) {
                        g.gid
                    } else {
                        next_free_gid(&groups)
                    }
                } else {
                    gid_str.parse::<u32>().map_err(|_| -EINVAL)?
                };
                if !groups.iter().any(|g| g.gid == gid) && find_group_by_name(&groups, username).is_none() {
                    groups.push(GroupEntry {
                        name: String::from(username),
                        gid,
                        members: alloc::vec![String::from(username)],
                    });
                }

                let sh_text = self
                    .vfs_read_text_internal("/etc/shadow", 65536)
                    .unwrap_or_default();
                let mut shadows = parse_shadow(&sh_text);
                let pw_hash = if password.is_empty() {
                    String::from("!")
                } else {
                    let salt = self.next_auth_salt();
                    hash_password(password, &salt, DEFAULT_PBKDF2_ITERS)
                };
                shadows.retain(|s| s.name != username);
                shadows.push(ShadowEntry {
                    name: String::from(username),
                    hash: pw_hash,
                });

                users.push(PasswdEntry {
                    name: String::from(username),
                    uid,
                    gid,
                    gecos: String::from(username),
                    home: home.clone(),
                    shell,
                });

                let pw_out = format_passwd(&users)?;
                let gr_out = format_group(&groups)?;
                let sh_out = format_shadow(&shadows)?;

                self.vfs_write_file_internal("/etc/passwd", 0o644, pw_out.as_bytes())?;
                self.vfs_write_file_internal("/etc/group", 0o644, gr_out.as_bytes())?;
                self.vfs_write_file_internal("/etc/shadow", 0o600, sh_out.as_bytes())?;

                // Ensure ancestor directories and the new user's private home exist (`0o700 uid:gid`).
                let mut cur = String::new();
                let comps: Vec<&str> = home.split('/').filter(|s| !s.is_empty()).collect();
                for &comp in comps.iter().take(comps.len().saturating_sub(1)) {
                    cur.push('/');
                    cur.push_str(comp);
                    let _ = self.vfs_call_owned(PosixOp::Mkdir, &cur, 0o755, 0, 0);
                }
                let owner_word = pack_owner(Credentials::user(uid, gid));
                let _ = self.vfs_call_owned(PosixOp::Mkdir, &home, 0o700, 0, owner_word);
                let _ = self.vfs_call(PosixOp::Chmod, &home, 0o700, 0);
                let _ = self.vfs_call_owned(PosixOp::Chown, &home, uid as u64, gid as u64, 0);
                let _ = self.vfs_call(PosixOp::Sync, "/", 0, 0);
                Ok((uid, gid))
            }
            _ => Err(-EINVAL),
        }
    }
}
