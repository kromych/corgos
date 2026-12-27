//! Common launch diagnostics for the shell and desktop command runner.

use corgos_abi::perm::ROOT_ONLY_APPS;
use corgos_abi::posix::{
    EACCES, EAGAIN, EINVAL, EIO, EISDIR, ELOOP, ENAMETOOLONG, ENOENT, ENOMEM, ENOTDIR, EPERM,
};

/// Classify the actual negative return value. Only a missing command gets
/// status 127. Do not use a basename alone to infer a privilege requirement.
pub fn classify(path: &str, rc: i32) -> (i32, &'static str) {
    let reason = match rc.wrapping_neg() {
        ENOENT | ENOTDIR => return (127, "command not found"),
        EACCES | EPERM if path.strip_prefix("/bin/").is_some_and(|name| ROOT_ONLY_APPS.contains(&name)) => {
            "operation not permitted (root required)"
        }
        EACCES | EPERM => "permission denied",
        EISDIR => "is a directory",
        EINVAL => "invalid executable or arguments",
        ELOOP => "too many symbolic links",
        ENAMETOOLONG => "path too long",
        ENOMEM => "out of memory",
        EAGAIN => "resource temporarily unavailable",
        EIO => "I/O error",
        _ => "cannot execute command",
    };
    (126, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_hint_requires_a_denied_system_command() {
        for name in ROOT_ONLY_APPS {
            let path = format!("/bin/{name}");
            for rc in [-EACCES, -EPERM] {
                assert_eq!(classify(&path, rc), (126, "operation not permitted (root required)"));
                assert_eq!(classify(&format!("./{name}"), rc), (126, "permission denied"));
            }
            assert_eq!(classify(&path, -ENOENT), (127, "command not found"));
            assert_eq!(classify(&path, -ENOMEM), (126, "out of memory"));
        }
        assert_eq!(classify("/bin/sh", -EACCES), (126, "permission denied"));
        assert_eq!(classify("/bin/sh", -EIO), (126, "I/O error"));
        assert_eq!(classify("/bin/sh", i32::MIN), (126, "cannot execute command"));
    }
}
