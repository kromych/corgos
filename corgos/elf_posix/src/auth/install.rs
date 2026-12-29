//! Fresh account files for an installation target. No access to the running
//! system's users, passwords, keys, or Live session policy.

use super::{
    default_group_text, default_passwd_text, format_group, format_passwd, format_shadow,
    hash_password, next_free_gid, next_free_uid, parse_group, parse_passwd, GroupEntry,
    PasswdEntry, ShadowEntry, DEFAULT_PBKDF2_ITERS, MAX_PASSWORD_LEN, PBKDF2_SALT_LEN,
};
use alloc::{format, string::String, vec, vec::Vec};
use corgos_abi::perm::validate_username;

/// Write the three files as root, modes 0644, 0644 and 0600 respectively.
/// Give the optional administrator a private (0700) home owned by their uid:gid.
pub struct Accounts {
    pub passwd: String,
    pub group: String,
    pub shadow: String,
    pub administrator: Option<PasswdEntry>,
}

/// The primary group defaults to the login name. Neither field may replace
/// a built-in principal or the separate group used for sudo authorization.
pub fn validate_names(user: &str, group: &str) -> Result<(), &'static str> {
    let valid = |name: &str| {
        validate_username(name) && !matches!(name, "root" | "nobody" | "nogroup" | "sudo")
    };
    if !valid(user) {
        return Err("invalid or reserved username");
    }
    if !group.is_empty() && !valid(group) {
        return Err("invalid or reserved primary group");
    }
    Ok(())
}

/// Only a validated hash survives one terminal prompt + confirmation.
pub struct PasswordHash(String);

pub fn password_hash(
    password: &str,
    salt: &[u8; PBKDF2_SALT_LEN],
) -> Result<PasswordHash, &'static str> {
    if password.len() > MAX_PASSWORD_LEN
        || password.trim().is_empty()
        || password.chars().any(char::is_control)
    {
        return Err(
            "password must contain 1 to 256 bytes, no control characters and some non-space text",
        );
    }
    if *salt == [0; PBKDF2_SALT_LEN] {
        return Err("missing password salt");
    }
    Ok(PasswordHash(hash_password(
        password,
        salt,
        DEFAULT_PBKDF2_ITERS,
    )))
}

/// Root always has an installer-supplied password. The optional administrator
/// uses their own password with sudo. All other built-ins stay locked.
pub fn create_accounts(
    root: PasswordHash,
    admin: Option<(&str, &str, PasswordHash)>,
) -> Result<Accounts, &'static str> {
    let mut users = parse_passwd(&default_passwd_text());
    let mut groups = parse_group(&default_group_text());
    let mut shadows: Vec<_> = users
        .iter()
        .map(|entry| ShadowEntry {
            name: entry.name.clone(),
            hash: String::from("!"),
        })
        .collect();
    shadows
        .iter_mut()
        .find(|s| s.name == "root")
        .ok_or("missing root account")?
        .hash = root.0;
    let administrator = if let Some((user, group, password)) = admin {
        validate_names(user, group)?;
        let entry = PasswdEntry {
            name: String::from(user),
            uid: next_free_uid(&users),
            gid: next_free_gid(&groups),
            gecos: String::from(user),
            home: format!("/home/{user}"),
            shell: String::from("/bin/sh"),
        };
        users.push(entry.clone());
        groups.push(GroupEntry {
            name: String::from(if group.is_empty() { user } else { group }),
            gid: entry.gid,
            members: vec![String::from(user)],
        });
        groups.push(GroupEntry {
            name: String::from("sudo"),
            gid: 27,
            members: vec![String::from(user)],
        });
        shadows.push(ShadowEntry {
            name: String::from(user),
            hash: password.0,
        });
        Some(entry)
    } else {
        None
    };
    Ok(Accounts {
        passwd: format_passwd(&users).map_err(|_| "could not format passwd")?,
        group: format_group(&groups).map_err(|_| "could not format group")?,
        shadow: format_shadow(&shadows).map_err(|_| "could not format shadow")?,
        administrator,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        find_group_by_gid, find_user_by_uid, parse_shadow, sudo_member, verify_password,
    };

    fn root_hash() -> PasswordHash {
        password_hash("root secret", &[8; 16]).unwrap()
    }

    #[test]
    fn root_only_provisions_a_password_without_a_live_or_sudo_user() {
        let files = create_accounts(root_hash(), None).unwrap();
        assert!(files.administrator.is_none());
        assert_eq!(files.passwd, default_passwd_text());
        assert_eq!(files.group, default_group_text());
        let shadows = parse_shadow(&files.shadow);
        assert_eq!(shadows.len(), 2);
        assert_eq!(shadows[0].name, "root");
        assert!(verify_password("root secret", &shadows[0].hash));
        assert!(!verify_password("corgos", &shadows[0].hash));
        assert_eq!(shadows[1].name, "nobody");
        assert_eq!(shadows[1].hash, "!");
        assert!(!files.shadow.contains("root secret"));
    }

    #[test]
    fn fresh_admin_has_a_private_home_and_separate_sudo_membership() {
        let admin = password_hash("initial secret", &[7; 16]).unwrap();
        let files = create_accounts(root_hash(), Some(("corgi", "developers", admin))).unwrap();
        let home = files.administrator.unwrap();
        assert_eq!((home.uid, home.gid), (1000, 1000));
        assert_eq!(home.home, "/home/corgi");
        let users = parse_passwd(&files.passwd);
        let groups = parse_group(&files.group);
        let shadows = parse_shadow(&files.shadow);
        assert_eq!((users.len(), groups.len(), shadows.len()), (3, 4, 3));
        assert!(!crate::auth::live::locked_account(&users, &shadows));
        let user = find_user_by_uid(&users, home.uid).unwrap();
        assert_eq!(user.name, "corgi");
        assert_eq!(user.shell, "/bin/sh");
        assert_eq!(user, &home);
        assert_eq!(
            find_group_by_gid(&groups, user.gid).unwrap().name,
            "developers"
        );
        assert_eq!(sudo_member(&users, &groups, user.uid), Some(user));
        assert!(sudo_member(&users, &groups, 65534).is_none());
        assert!(sudo_member(&users, &groups, 0).is_none());
        for entry in &shadows {
            if entry.name == user.name {
                assert!(verify_password("initial secret", &entry.hash));
                assert!(!verify_password("", &entry.hash));
                assert!(!verify_password("root secret", &entry.hash));
            } else if entry.name == "root" {
                assert!(verify_password("root secret", &entry.hash));
                assert!(!verify_password("initial secret", &entry.hash));
            } else {
                assert_eq!(entry.name, "nobody");
                assert_eq!(entry.hash, "!");
            }
            assert!(!verify_password("corgos", &entry.hash));
        }
        for text in [&files.passwd, &files.group, &files.shadow] {
            assert!(!text.contains("initial secret"));
            assert!(!text.contains("root secret"));
        }
    }

    #[test]
    fn default_group_is_private_and_repeated_installs_use_distinct_salts() {
        let first = password_hash(" test ", &[1; 16]).unwrap();
        let second = password_hash(" test ", &[2; 16]).unwrap();
        let first = create_accounts(root_hash(), Some(("alice", "", first))).unwrap();
        let second = create_accounts(root_hash(), Some(("alice", "alice", second))).unwrap();
        assert_eq!(first.group, second.group);
        assert_eq!(
            find_group_by_gid(&parse_group(&first.group), first.administrator.unwrap().gid)
                .unwrap()
                .name,
            "alice"
        );
        assert_ne!(first.shadow, second.shadow);
        let shadow = parse_shadow(&first.shadow);
        let entry = shadow.iter().find(|e| e.name == "alice").unwrap();
        assert!(verify_password(" test ", &entry.hash));
        assert!(!verify_password("test", &entry.hash));
    }

    #[test]
    fn reject_reserved_names_in_both_fields_and_unusable_credentials() {
        for name in [
            "root",
            "nobody",
            "nogroup",
            "sudo",
            "../tmp",
            "0",
            "Root",
            "a:b",
            "a,b",
            "a\nb",
            "a\0b",
            &"a".repeat(33),
        ] {
            assert!(validate_names(name, "").is_err());
            assert!(validate_names("alice", name).is_err());
        }
        assert!(validate_names("", "group").is_err());
        assert!(validate_names(&"a".repeat(32), "_staff-01").is_ok());
        assert!(create_accounts(root_hash(), Some(("alice", "sudo", root_hash()))).is_err());
        assert!(password_hash("secret", &[0; 16]).is_err());
        for password in [
            "",
            "   ",
            "abc\0",
            "abc\r",
            "abc\n",
            "\u{7f}",
            &"a".repeat(MAX_PASSWORD_LEN + 1),
        ] {
            assert!(password_hash(password, &[1; 16]).is_err());
        }
    }

    #[test]
    fn password_limit_matches_the_login_buffer_in_bytes() {
        let password = "é".repeat(MAX_PASSWORD_LEN / 2);
        let admin = password_hash(&password, &[3; 16]).unwrap();
        let files = create_accounts(root_hash(), Some(("alice", "", admin))).unwrap();
        let shadows = parse_shadow(&files.shadow);
        let entry = shadows.iter().find(|entry| entry.name == "alice").unwrap();
        assert!(verify_password(&password, &entry.hash));
        assert!(password_hash(&(password + "x"), &[3; 16]).is_err());
    }
}
