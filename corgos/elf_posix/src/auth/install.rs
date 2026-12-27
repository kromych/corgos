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
/// Create `home` as a private directory (0700) owned by `uid:gid`.
pub struct Accounts {
    pub passwd: String,
    pub group: String,
    pub shadow: String,
    pub home: String,
    pub uid: u32,
    pub gid: u32,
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

/// The installer supplies a fresh random salt. All built-in password logins
/// are locked. The first administrator uses their own password with sudo.
pub fn create_accounts(
    user: &str,
    group: &str,
    password: &str,
    salt: &[u8; PBKDF2_SALT_LEN],
) -> Result<Accounts, &'static str> {
    validate_names(user, group)?;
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

    let mut users = parse_passwd(&default_passwd_text());
    let mut groups = parse_group(&default_group_text());
    let mut shadows: Vec<_> = users
        .iter()
        .map(|entry| ShadowEntry {
            name: entry.name.clone(),
            hash: String::from("!"),
        })
        .collect();
    let uid = next_free_uid(&users);
    let gid = next_free_gid(&groups);
    let home = format!("/home/{user}");
    users.push(PasswdEntry {
        name: String::from(user),
        uid,
        gid,
        gecos: String::from(user),
        home: home.clone(),
        shell: String::from("/bin/sh"),
    });
    groups.push(GroupEntry {
        name: String::from(if group.is_empty() { user } else { group }),
        gid,
        members: vec![String::from(user)],
    });
    groups.push(GroupEntry {
        name: String::from("sudo"),
        gid: 27,
        members: vec![String::from(user)],
    });
    shadows.push(ShadowEntry {
        name: String::from(user),
        hash: hash_password(password, salt, DEFAULT_PBKDF2_ITERS),
    });
    Ok(Accounts {
        passwd: format_passwd(&users).map_err(|_| "could not format passwd")?,
        group: format_group(&groups).map_err(|_| "could not format group")?,
        shadow: format_shadow(&shadows).map_err(|_| "could not format shadow")?,
        home,
        uid,
        gid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        find_group_by_gid, find_user_by_uid, parse_shadow, sudo_member, verify_password,
    };

    #[test]
    fn fresh_admin_has_a_private_home_and_separate_sudo_membership() {
        let files = create_accounts("corgi", "developers", "initial secret", &[7; 16]).unwrap();
        assert_eq!((files.uid, files.gid), (1000, 1000));
        assert_eq!(files.home, "/home/corgi");
        let users = parse_passwd(&files.passwd);
        let groups = parse_group(&files.group);
        let shadows = parse_shadow(&files.shadow);
        assert_eq!((users.len(), groups.len(), shadows.len()), (3, 4, 3));
        assert!(!crate::auth::live::locked_account(&users, &shadows));
        let user = find_user_by_uid(&users, files.uid).unwrap();
        assert_eq!(user.name, "corgi");
        assert_eq!(user.shell, "/bin/sh");
        assert_eq!(user.home, files.home);
        assert_eq!(user.gid, files.gid);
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
                assert!(!verify_password("corgos", &entry.hash));
            } else {
                assert!(matches!(entry.name.as_str(), "root" | "nobody"));
                assert_eq!(entry.hash, "!");
                assert!(!verify_password("corgos", &entry.hash));
            }
        }
        for text in [&files.passwd, &files.group, &files.shadow] {
            assert!(!text.contains("initial secret"));
        }
    }

    #[test]
    fn default_group_is_private_and_repeated_installs_use_distinct_salts() {
        let first = create_accounts("alice", "", " test ", &[1; 16]).unwrap();
        let second = create_accounts("alice", "alice", " test ", &[2; 16]).unwrap();
        assert_eq!(first.group, second.group);
        assert_eq!(
            find_group_by_gid(&parse_group(&first.group), first.gid)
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
        assert!(create_accounts("alice", "sudo", "secret", &[1; 16]).is_err());
        assert!(create_accounts("alice", "", "secret", &[0; 16]).is_err());
        for password in [
            "",
            "   ",
            "abc\0",
            "abc\r",
            "abc\n",
            "\u{7f}",
            &"a".repeat(MAX_PASSWORD_LEN + 1),
        ] {
            assert!(create_accounts("alice", "", password, &[1; 16]).is_err());
        }
    }

    #[test]
    fn password_limit_matches_the_login_buffer_in_bytes() {
        let password = "é".repeat(MAX_PASSWORD_LEN / 2);
        let files = create_accounts("alice", "", &password, &[3; 16]).unwrap();
        let shadows = parse_shadow(&files.shadow);
        let entry = shadows.iter().find(|entry| entry.name == "alice").unwrap();
        assert!(verify_password(&password, &entry.hash));
        assert!(create_accounts("alice", "", &(password + "x"), &[3; 16]).is_err());
    }
}
