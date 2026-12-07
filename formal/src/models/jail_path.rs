//! Verification of the Linux personality chroot/jail path canonicalizer
//! (`corgos_elf_posix::jail`), exercising the production functions used by `posixd`.
//!
//! Checks combinations of bounded 3-token paths (absolute, relative, `..`, `.`, empty,
//! prefix-collision names like `linux2`, and hostile symlink chains including cycles):
//! 1. Confinement: resolved host path always satisfies `is_confined_to_jail(jail_root, host)`.
//! 2. No escape: no sequence of `..` or symlinks references `/etc`, `/bin`, `/linux2`, etc.
//! 3. Cycle termination: symlink cycles terminate with `-ELOOP` (`-40`).

use corgos_elf_posix::jail::{
    is_confined_to_jail, resolve_in_jail, resolve_in_jail_with_symlinks, strip_jail_prefix, ELOOP,
};

pub fn verify_jail_path_confinement() {
    let jail_roots = ["/linux", "/linux/", "/jails/alpine", "/jails/alpine//"];
    let cwds = ["/", "/bin", "/a/b/c", "/etc/../../tmp", ""];
    let tokens = ["", ".", "..", "etc", "bin", "linux2", "passwd"];

    for &jr in &jail_roots {
        for &cwd in &cwds {
            for &leading_slash in &[false, true] {
                for &t0 in &tokens {
                    for &t1 in &tokens {
                        for &t2 in &tokens {
                            let raw = if leading_slash {
                                format!("/{t0}/{t1}/{t2}")
                            } else {
                                format!("{t0}/{t1}/{t2}")
                            };
                            let (host, virt) = resolve_in_jail(jr, cwd, &raw);
                            assert!(
                                is_confined_to_jail(jr, &host),
                                "JAIL ESCAPE DETECTED: jail={jr}, cwd={cwd}, raw={raw} -> host={host}"
                            );
                            assert!(virt.starts_with('/'));
                            assert!(!virt.split('/').any(|s| s == ".." || s == "."));
                            assert_eq!(strip_jail_prefix(jr, &host).as_deref(), Some(virt.as_str()));
                        }
                    }
                }
            }
        }
    }

    assert!(!is_confined_to_jail("/linux", "/linux2"));
    assert!(!is_confined_to_jail("/linux", "/linux2/etc/passwd"));
    assert!(!is_confined_to_jail("/linux", "/etc/host_secret"));
    assert!(!is_confined_to_jail("/linux", "/linux/../etc/host_secret"));
    assert!(is_confined_to_jail("/linux", "/linux"));
    assert!(is_confined_to_jail("/linux", "/linux/etc/motd"));
}

pub fn verify_jail_symlink_confinement() {
    let lookup = |host_p: &str| -> Option<String> {
        match host_p {
            "/linux/escape_rel" => Some(String::from("../../../../../etc/host_secret")),
            "/linux/escape_abs" => Some(String::from("/etc/motd")),
            "/linux/dir_link" => Some(String::from("../../etc")),
            "/linux/loop_a" => Some(String::from("/loop_b")),
            "/linux/loop_b" => Some(String::from("loop_a")),
            _ => None,
        }
    };

    let (h1, v1) = resolve_in_jail_with_symlinks("/linux", "/tmp", "/escape_rel", lookup).unwrap();
    assert_eq!(h1, "/linux/etc/host_secret");
    assert_eq!(v1, "/etc/host_secret");
    assert!(is_confined_to_jail("/linux", &h1));

    let (h2, v2) = resolve_in_jail_with_symlinks("/linux", "/", "escape_abs", lookup).unwrap();
    assert_eq!(h2, "/linux/etc/motd");
    assert_eq!(v2, "/etc/motd");
    assert!(is_confined_to_jail("/linux", &h2));

    let (h3, v3) = resolve_in_jail_with_symlinks("/linux", "/bin", "../dir_link/passwd", lookup).unwrap();
    assert_eq!(h3, "/linux/etc/passwd");
    assert_eq!(v3, "/etc/passwd");
    assert!(is_confined_to_jail("/linux", &h3));

    assert_eq!(
        resolve_in_jail_with_symlinks("/linux", "/", "/loop_a", lookup),
        Err(-ELOOP)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_jail_exhaustive_path_confinement() {
        verify_jail_path_confinement();
    }

    #[test]
    fn formal_jail_symlink_confinement_and_loop_termination() {
        verify_jail_symlink_confinement();
    }
}
