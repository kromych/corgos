//! Audit the host root before posixd provisions accounts or changes permissions.
//! Work only from the scanned directory entries and raw inode metadata.

use super::*;
use corgos_abi::perm::ROOT_ONLY_APPS;

const DIR: u32 = S_IFDIR | 0o755;
const PRIVATE_DIR: u32 = S_IFDIR | 0o700;
const FILE: u32 = S_IFREG | 0o644;
const SECRET: u32 = S_IFREG | 0o600;
const PROGRAM: u32 = S_IFREG | 0o755;

// Keep the ancestors here too. A secure leaf under a writable parent can be
// replaced. Modes are ceilings, so e.g. a read-only 0400 host key is fine.
const PATHS: &[(&str, u32)] = &[
    ("/", DIR),
    ("/.sh_history", SECRET),
    ("/.corgos-boot", SECRET),
    ("/bin", DIR),
    ("/bin/sh", PROGRAM),
    ("/etc", DIR),
    ("/etc/passwd", FILE),
    ("/etc/group", FILE),
    ("/etc/shadow", SECRET),
    ("/etc/limits.conf", FILE),
    ("/etc/rc.sh", FILE),
    ("/etc/hostname", FILE),
    ("/etc/ssh", PRIVATE_DIR),
    ("/etc/ssh/password", SECRET),
    ("/etc/ssh/authorized_keys", SECRET),
    ("/etc/ssh/id_ecdsa", SECRET),
    ("/etc/ssh/ssh_host_ecdsa_key", SECRET),
    ("/etc/ssh/ssh_host_ecdsa_key.pub", FILE),
    ("/etc/ssl", DIR),
    ("/etc/ssl/certs", DIR),
    ("/etc/ssl/certs/ca-certificates.crt", FILE),
    ("/etc/ssl/local-roots.pem", FILE),
    ("/etc/ssl/crl.pem", FILE),
    ("/etc/ssl/crls.pem", FILE),
    ("/etc/ssl/private", PRIVATE_DIR),
    ("/etc/pki", DIR),
    ("/etc/pki/tls", DIR),
    ("/etc/pki/tls/certs", DIR),
    ("/etc/pki/tls/certs/ca-bundle.crt", FILE),
    ("/etc/pki/tls/crl.pem", FILE),
    ("/etc/pki/tls/private", PRIVATE_DIR),
    ("/etc/wifi.conf", SECRET),
    ("/etc/corgi-live", SECRET),
    ("/etc/wifi.ini", SECRET),
    ("/etc/ddns.conf", SECRET),
    ("/etc/host_secret", SECRET),
    ("/etc/kernel.syms", SECRET),
    ("/etc/syms", PRIVATE_DIR),
    ("/root", PRIVATE_DIR),
    ("/root/.sh_history", SECRET),
    ("/root/.ssh", PRIVATE_DIR),
    ("/root/.ssh/authorized_keys", SECRET),
    ("/root/.ssh/id_ecdsa", SECRET),
    ("/home", DIR),
    ("/var", DIR),
    ("/var/log", DIR),
    ("/var/log/corgos-crash.log", SECRET),
    ("/var/log/corgos-crash.log.1", SECRET),
    ("/var/run", DIR),
    ("/var/cores", PRIVATE_DIR),
    ("/usr", DIR),
    ("/usr/share", DIR),
    ("/usr/share/corgos-boot", PRIVATE_DIR),
    ("/lib", DIR),
    ("/lib/firmware", DIR),
    ("/lib/firmware/iwlwifi-7265D-29.ucode", FILE),
    ("/lib/firmware/iwlwifi-8265-36.ucode", FILE),
    ("/lib/firmware/LICENCE.iwlwifi_firmware", FILE),
    ("/lib/firmware/LICENSE.r8169", FILE),
    ("/lib/firmware/rtl_nic", DIR),
    ("/lib/firmware/LICENSE.QualcommAtheros_ath10k", FILE),
    ("/lib/firmware/ath10k", DIR),
    ("/lib/firmware/ath10k/QCA6174", DIR),
    ("/lib/firmware/ath10k/QCA6174/hw3.0", DIR),
    ("/lib/firmware/ath10k/QCA9377", DIR),
    ("/lib/firmware/ath10k/QCA9377/hw1.0", DIR),
];

fn lookup(tree: &Tree, path: &str) -> Option<u32> {
    let mut ino = EXT_ROOT_INO;
    for name in path.split('/').filter(|s| !s.is_empty()) {
        if tree.inode(ino)?.mode as u32 & S_IFMT != S_IFDIR {
            return None;
        }
        ino = tree.entry(ino, name.as_bytes())?;
    }
    Some(ino)
}

fn inspect(
    tree: &Tree,
    report: &mut Report,
    ino: u32,
    path: core::fmt::Arguments<'_>,
    expected: u32,
) {
    report.paths += 1;
    let Some(node) = tree.inode(ino) else {
        report.permission_error(format_args!("permissions {path} missing inode {ino}"));
        return;
    };
    let mode = node.mode as u32;
    let file = expected & S_IFMT == S_IFREG;
    let required = if expected & 0o100 != 0 { 0o500 } else { 0o400 };
    let extra = mode & 0o7777 & !expected;
    let wrong_type = mode & S_IFMT != expected & S_IFMT;
    let alias = file && node.links_count != 1;
    if wrong_type || alias || node.uid != 0 || extra != 0 || mode & required != required {
        report.permission_error(format_args!(
            "permissions {path} inode {ino} uid={} gid={} mode={:06o} links={} expected root:root {:06o}{}",
            node.uid, node.gid, mode, node.links_count, expected, if file { " single link" } else { "" }
        ));
    } else if node.gid != 0 {
        report.warn(format_args!("permissions {path} inode {ino} gid={} expected 0", node.gid));
    }
}

pub(super) fn check(tree: &Tree, report: &mut Report) -> Result<(), i32> {
    // A fresh image contains no account database. A partially missing one
    // must be reported before posixd creates any default files.
    let accounts = ["/etc/passwd", "/etc/group", "/etc/shadow"];
    let provisioned = accounts.iter().any(|path| lookup(tree, path).is_some());
    for &(path, expected) in PATHS {
        let Some(ino) = lookup(tree, path) else {
            if matches!(path, "/bin" | "/bin/sh" | "/etc") || (provisioned && accounts.contains(&path)) {
                report.permission_error(format_args!("permissions missing required path {path}"));
            }
            continue;
        };
        // The shell reads rc.sh as text. An executable script is also valid.
        let expected = if path == "/etc/rc.sh" && tree.inode(ino).is_some_and(|n| n.mode & 0o100 != 0) {
            PROGRAM
        } else {
            expected
        };
        inspect(tree, report, ino, format_args!("{path}"), expected);
        let child_mode = match path {
            "/bin" => PROGRAM,
            "/etc/syms" | "/etc/ssl/private" | "/etc/pki/tls/private" | "/var/cores"
                | "/usr/share/corgos-boot" => SECRET,
            "/lib/firmware/rtl_nic" | "/lib/firmware/ath10k/QCA6174/hw3.0"
                | "/lib/firmware/ath10k/QCA9377/hw1.0" => FILE,
            _ => continue,
        };
        for i in tree.children(ino) {
            if i.is_multiple_of(4096) {
                report.check_time()?;
            }
            let entry = tree.entries[i];
            let child = entry.ino;
            let name = entry.name(&tree.names);
            if matches!(name, b"." | b"..") || (path == "/bin" && name == b"sh") {
                continue;
            }
            // Never put control sequences or non-UTF-8 bytes in dmesg or /proc.
            let label = core::str::from_utf8(name)
                .ok()
                .filter(|s| s.bytes().all(|b| b.is_ascii_graphic() && b != b'/'))
                .unwrap_or("<entry>");
            let mode = if path == "/bin" && ROOT_ONLY_APPS.contains(&label) {
                S_IFREG | 0o700
            } else {
                child_mode
            };
            inspect(tree, report, child, format_args!("{path}/{label}"), mode);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(tree: &mut Tree, parent: u32, name: &[u8], mode: u32) -> u32 {
        let ino = EXT_ROOT_INO + tree.nodes.len() as u32;
        tree.nodes.push(Node {
            ino,
            mode: mode as u16,
            links_count: if mode & S_IFMT == S_IFDIR { 2 } else { 1 },
            ..Node::default()
        });
        if parent != 0 {
            tree.append(parent, ino, name, 0, &mut Report::default()).unwrap();
            // Test fixtures add children to earlier directories out of order.
            let names = &tree.names;
            tree.entries.sort_unstable_by(|a, b| {
                (a.dir, a.name(names)).cmp(&(b.dir, b.name(names)))
            });
        }
        ino
    }

    fn fresh() -> (Tree, u32, u32) {
        let mut tree = Tree::default();
        let root = add(&mut tree, 0, b"", DIR);
        let bin = add(&mut tree, root, b"bin", DIR);
        add(&mut tree, bin, b"sh", PROGRAM);
        add(&mut tree, bin, b"sshd", S_IFREG | 0o700);
        let etc = add(&mut tree, root, b"etc", DIR);
        (tree, bin, etc)
    }

    fn audit(tree: &Tree) -> Report {
        let mut report = Report::default();
        check(tree, &mut report).unwrap();
        report
    }

    #[test]
    fn fresh_and_restrictive_layouts_are_clean() {
        let (mut tree, _, etc) = fresh();
        let report = audit(&tree);
        assert_eq!((report.errors, report.warnings, report.paths), (0, 0, 5));
        add(&mut tree, etc, b"passwd", FILE);
        add(&mut tree, etc, b"group", FILE);
        add(&mut tree, etc, b"shadow", S_IFREG | 0o400);
        add(&mut tree, etc, b"rc.sh", PROGRAM);
        let ssh = add(&mut tree, etc, b"ssh", PRIVATE_DIR);
        add(&mut tree, ssh, b"ssh_host_ecdsa_key", SECRET);
        let report = audit(&tree);
        assert_eq!((report.errors, report.warnings, report.paths), (0, 0, 11));
    }

    #[test]
    fn sensitive_programs_and_symbol_maps_are_private() {
        let (mut tree, bin, etc) = fresh();
        let syms = add(&mut tree, etc, b"syms", PRIVATE_DIR);
        let map = add(&mut tree, syms, b"posixd.syms", SECRET);
        add(&mut tree, bin, b"sudo", PROGRAM);
        for &name in ROOT_ONLY_APPS {
            if name != "sshd" {
                add(&mut tree, bin, name.as_bytes(), S_IFREG | 0o700);
            }
        }
        assert_eq!(audit(&tree).errors, 0);
        for &name in ROOT_ONLY_APPS {
            let ino = tree.entry(bin, name.as_bytes()).unwrap();
            tree.inode_mut(ino).unwrap().mode |= 0o055;
        }
        tree.inode_mut(syms).unwrap().mode |= 0o055;
        tree.inode_mut(map).unwrap().mode |= 0o044;
        let report = audit(&tree);
        assert_eq!(report.errors as usize, ROOT_ONLY_APPS.len() + 2);
        assert!(report.details.contains("/bin/perf"));
        assert!(report.details.contains("/etc/syms/posixd.syms"));
    }

    #[test]
    fn installer_payload_must_be_private_when_present() {
        let (mut tree, _, _) = fresh();
        let usr = add(&mut tree, EXT_ROOT_INO, b"usr", DIR);
        let share = add(&mut tree, usr, b"share", DIR);
        let boot = add(&mut tree, share, b"corgos-boot", PRIVATE_DIR);
        let kernel = add(&mut tree, boot, b"corgos", SECRET);
        add(&mut tree, boot, b"BOOTAA64.EFI", S_IFREG | 0o400);
        assert_eq!(audit(&tree).errors, 0);
        tree.inode_mut(boot).unwrap().mode |= 0o055;
        tree.inode_mut(kernel).unwrap().mode |= 0o044;
        let report = audit(&tree);
        assert_eq!(report.errors, 2);
        assert!(report.details.contains("/usr/share/corgos-boot/corgos"));
    }

    #[test]
    fn raw_metadata_flags_aliases_writable_parents_and_partial_accounts() {
        let (mut tree, bin, etc) = fresh();
        tree.inode_mut(bin).unwrap().mode |= 0o020;
        let passwd = add(&mut tree, etc, b"passwd", FILE);
        tree.inode_mut(passwd).unwrap().gid = 12;
        let group = add(&mut tree, etc, b"group", FILE);
        tree.inode_mut(group).unwrap().links_count = 2;
        let rc = add(&mut tree, etc, b"rc.sh", FILE);
        tree.inode_mut(rc).unwrap().uid = 65536;
        let report = audit(&tree);
        assert_eq!((report.errors, report.warnings), (4, 1));
        for path in ["/bin", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/rc.sh"] {
            assert!(report.details.contains(path), "missing {path}");
        }
    }

    #[test]
    fn wifi_payloads_are_optional_and_must_be_protected() {
        let (mut tree, _, _) = fresh();
        let lib = add(&mut tree, EXT_ROOT_INO, b"lib", DIR);
        let fw = add(&mut tree, lib, b"firmware", DIR);
        add(&mut tree, fw, b"iwlwifi-8265-36.ucode", FILE | 0o022);
        add(&mut tree, fw, b"LICENCE.iwlwifi_firmware", S_IFLNK | 0o777);
        add(&mut tree, fw, b"LICENSE.QualcommAtheros_ath10k", FILE | 0o002);
        let report = audit(&tree);
        assert_eq!(report.errors, 3);
        assert!(report.details.contains("/lib/firmware/iwlwifi-8265-36.ucode"));
        assert!(report.details.contains("/lib/firmware/LICENCE.iwlwifi_firmware"));
    }

    #[test]
    fn realtek_and_qca9377_firmware_and_parents_must_be_protected() {
        let (mut tree, _, _) = fresh();
        let lib = add(&mut tree, EXT_ROOT_INO, b"lib", DIR);
        let fw = add(&mut tree, lib, b"firmware", DIR);
        let license = add(&mut tree, fw, b"LICENSE.r8169", FILE);
        let rtl = add(&mut tree, fw, b"rtl_nic", DIR);
        let phy = add(&mut tree, rtl, b"rtl8168f-1.fw", FILE);
        let ath = add(&mut tree, fw, b"ath10k", DIR);
        let qca = add(&mut tree, ath, b"QCA9377", DIR);
        let hw = add(&mut tree, qca, b"hw1.0", DIR);
        let board = add(&mut tree, hw, b"board-2.bin", FILE);
        let image = add(&mut tree, hw, b"firmware-6.bin", FILE);
        let notice = add(&mut tree, hw, b"notice_ath10k_firmware-6.txt", FILE);
        assert_eq!(audit(&tree).errors, 0);
        for dir in [rtl, ath, qca, hw] {
            tree.inode_mut(dir).unwrap().mode |= 0o020;
        }
        tree.inode_mut(license).unwrap().mode = (S_IFLNK | 0o777) as u16;
        tree.inode_mut(phy).unwrap().uid = 1000;
        tree.inode_mut(board).unwrap().links_count = 2;
        tree.inode_mut(image).unwrap().mode |= 0o100;
        tree.inode_mut(notice).unwrap().mode |= 0o002;
        let report = audit(&tree);
        assert_eq!(report.errors, 9);
        for path in [
            "/lib/firmware/LICENSE.r8169",
            "/lib/firmware/rtl_nic/rtl8168f-1.fw",
            "/lib/firmware/ath10k/QCA9377/hw1.0/board-2.bin",
            "/lib/firmware/ath10k/QCA9377/hw1.0/firmware-6.bin",
            "/lib/firmware/ath10k/QCA9377/hw1.0/notice_ath10k_firmware-6.txt",
        ] {
            assert!(report.details.contains(path), "missing {path}");
        }
    }

    #[test]
    fn never_follow_links_or_log_control_characters_in_names() {
        let (mut tree, bin, etc) = fresh();
        let ssh = add(&mut tree, etc, b"ssh", S_IFLNK | 0o777);
        add(&mut tree, ssh, b"authorized_keys", FILE);
        add(&mut tree, bin, b"bad\nname", PROGRAM | 0o4000);
        add(&mut tree, etc, b"wifi.conf", FILE);
        let report = audit(&tree);
        assert_eq!(report.errors, 3);
        assert!(report.details.contains("/etc/ssh"));
        assert!(!report.details.contains("authorized_keys"));
        assert!(report.details.contains("/etc/wifi.conf"));
        assert!(report.details.contains("/bin/<entry>"));
        assert!(!report.details.contains("bad\nname"));
    }
}
