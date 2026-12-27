//! The disposable image account stays locked to ordinary password verification.
//! Only posixd can establish an authenticated local console session.

use super::{PasswdEntry, ShadowEntry};
use corgos_abi::posix::{PosixStat, S_IFREG};

pub const MARKER: &str = "/etc/corgi-live";
pub const CONTENT: &str = "corgos-live-test-v1\n";
pub const NAME: &str = "corgi";
pub const UID: u32 = 1000;
pub const GID: u32 = 1000;
pub const HOME: &str = "/home/corgi";
pub const PASSWD: &str = "corgi:x:1000:1000:corgi:/home/corgi:/bin/sh\n";
pub const GROUP: &str = "corgi:x:1000:corgi\nsudo:x:27:corgi\n";
pub const SHADOW: &str = "corgi:!:0:0:99999:7:::\n";

/// The caller also checks the directory chain using lstat.
pub fn valid_marker(st: &PosixStat, text: &str) -> bool {
    st.st_dev == 1
        && st.st_uid == 0
        && st.st_gid == 0
        && st.st_nlink == 1
        && st.st_mode == S_IFREG | 0o600
        && st.st_size == CONTENT.len() as i64
        && text == CONTENT
}

/// The normal account readers keep the first record for a name. Require a
/// single record before granting the Live image exception.
pub fn single_record(text: &str, name: &str) -> bool {
    text.lines().filter(|line| line.trim().split(':').next() == Some(name)).count() == 1
}

pub fn locked_account(users: &[PasswdEntry], shadows: &[ShadowEntry]) -> bool {
    let mut matching = users.iter().filter(|u| u.name == NAME || u.uid == UID);
    matching.next().is_some_and(|u| {
        u.name == NAME && u.uid == UID && u.gid == GID && u.home == HOME && u.shell == "/bin/sh"
    }) && matching.next().is_none()
        && shadows.iter().any(|s| s.name == NAME && s.hash == "!")
}

#[cfg(test)]
mod tests {
    use super::super::{
        default_group_text, default_passwd_text, next_free_uid, parse_group, parse_passwd,
        parse_shadow, sudo_member, verify_password,
    };
    use super::*;

    #[test]
    fn marker_is_exact_and_private() {
        let st = PosixStat {
            st_dev: 1,
            st_mode: S_IFREG | 0o600,
            st_nlink: 1,
            st_size: CONTENT.len() as i64,
            ..Default::default()
        };
        assert!(valid_marker(&st, CONTENT));
        assert!(!valid_marker(&st, CONTENT.trim()));
        for bad in [
            PosixStat { st_dev: 2, ..st },
            PosixStat { st_uid: UID, ..st },
            PosixStat { st_gid: GID, ..st },
            PosixStat { st_nlink: 2, ..st },
            PosixStat {
                st_mode: S_IFREG | 0o644,
                ..st
            },
            PosixStat {
                st_mode: 0o600,
                ..st
            },
            PosixStat {
                st_size: st.st_size + 1,
                ..st
            },
        ] {
            assert!(!valid_marker(&bad, CONTENT));
        }
    }

    #[test]
    fn account_is_ordinary_unique_and_locked_for_password_login() {
        let mut users = parse_passwd(&(default_passwd_text() + PASSWD));
        let groups = parse_group(&(default_group_text() + GROUP));
        let shadows = parse_shadow(SHADOW);
        assert!(locked_account(&users, &shadows));
        assert_eq!(next_free_uid(&users), UID + 1);
        assert_eq!(sudo_member(&users, &groups, UID).unwrap().name, NAME);
        assert!(!verify_password("", &shadows[0].hash));
        assert!(!verify_password(NAME, &shadows[0].hash));
        assert!(!locked_account(&users, &[]));
        assert!(!locked_account(&users, &parse_shadow("corgi:changed\n")));
        assert!(single_record(SHADOW, NAME));
        assert!(!single_record(&SHADOW.repeat(2), NAME));
        assert!(!single_record(&PASSWD.repeat(2), NAME));
        assert!(!single_record(&GROUP.repeat(2), "sudo"));
        users.extend(parse_passwd("other:x:1000:1000::/tmp:/bin/sh\n"));
        assert!(!locked_account(&users, &shadows));
    }
}
