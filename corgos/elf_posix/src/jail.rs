//! Chroot/jail path canonicalizer for the Linux personality (`posixd`).
//!
//! Ensures any guest path (absolute, relative, `..`, `.`, repeated `/`, prefix
//! collisions such as `/linux2`, embedded NUL bytes, or chained symlinks) resolves
//! to a host VFS path confined inside `jail_root`. Symlink resolution stops with
//! `-ELOOP` after `MAX_JAIL_SYMLINK_HOPS` redirects. Verified in `formal/src/models/jail_path.rs`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const DEFAULT_LINUX_JAIL_ROOT: &str = "/linux";
pub const MAX_JAIL_SYMLINK_HOPS: usize = 32;
pub const ELOOP: i32 = 40;

/// Normalize a jail root string (must start with `/`, no trailing `/` unless `"/"`, no `..`).
pub fn canonicalize_jail_root(raw: &str) -> String {
    let raw = raw.split('\0').next().unwrap_or("");
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg.contains('\0') {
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

/// Core chroot/jail path resolver:
/// Given `jail_root` (e.g. `"/linux"`), the jailed process's virtual `virt_cwd` (e.g. `"/bin"`),
/// and an untrusted `raw_path` from the guest process, returns `(host_vfs_path, virt_path)`.
///
/// Confinement invariant (verified in `formal/src/models/jail_path.rs`):
/// - `virt_path` starts with `'/'`, never contains `..` or `.` segments, and has no trailing `/`
///   (unless `"/"`).
/// - `is_confined_to_jail(&canonicalize_jail_root(jail_root), &host_vfs_path)` is always `true`.
pub fn resolve_in_jail(jail_root: &str, virt_cwd: &str, raw_path: &str) -> (String, String) {
    let root = canonicalize_jail_root(jail_root);
    // Truncate at embedded NUL just like POSIX/Linux C strings.
    let raw = raw_path.split('\0').next().unwrap_or("");
    let cwd = virt_cwd.split('\0').next().unwrap_or("/");

    let mut stack: Vec<&str> = Vec::new();
    if !raw.starts_with('/') {
        for seg in cwd.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                stack.pop();
            } else {
                stack.push(seg);
            }
        }
    }

    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            // At jail root (`stack.is_empty()`), `..` is a no-op so traversal cannot escape.
            stack.pop();
        } else {
            stack.push(seg);
        }
    }

    let virt_path = if stack.is_empty() {
        String::from("/")
    } else {
        let mut v = String::new();
        for s in &stack {
            v.push('/');
            v.push_str(s);
        }
        v
    };

    let host_path = if root == "/" {
        virt_path.clone()
    } else if virt_path == "/" {
        root
    } else {
        format!("{root}{virt_path}")
    };

    (host_path, virt_path)
}

/// Resolve a path inside `jail_root` while following symlinks component-by-component.
/// When `follow_final` is `false`, parent directory symlinks are followed inside the
/// jail while the final component is not followed (for `lstat`/`readlinkat`/`unlink`).
/// Every symlink target (absolute or relative) is re-canonicalized inside `jail_root`
/// so symlinks cannot escape the jail.
pub fn resolve_in_jail_with_symlinks_opt<F>(
    jail_root: &str,
    virt_cwd: &str,
    raw_path: &str,
    follow_final: bool,
    mut readlink_host: F,
) -> Result<(String, String), i32>
where
    F: FnMut(&str) -> Option<String>,
{
    let root = canonicalize_jail_root(jail_root);
    let mut cur_cwd = String::from(virt_cwd);
    let mut pending = String::from(raw_path.split('\0').next().unwrap_or(""));

    for _hop in 0..=MAX_JAIL_SYMLINK_HOPS {
        let (host, virt) = resolve_in_jail(&root, &cur_cwd, &pending);
        let mut walked = String::from("/");
        let comps: Vec<&str> = virt.split('/').filter(|s| !s.is_empty()).collect();
        let check_limit = if follow_final {
            comps.len()
        } else {
            comps.len().saturating_sub(1)
        };
        let mut redirected = false;

        for (idx, comp) in comps.iter().enumerate().take(check_limit) {
            if walked == "/" {
                walked = format!("/{comp}");
            } else {
                walked = format!("{walked}/{comp}");
            }
            let prefix_host = if root == "/" {
                walked.clone()
            } else {
                format!("{root}{walked}")
            };
            if let Some(target) = readlink_host(&prefix_host) {
                let parent_virt = if idx == 0 {
                    String::from("/")
                } else {
                    let mut p = String::new();
                    for c in &comps[..idx] {
                        p.push('/');
                        p.push_str(c);
                    }
                    p
                };
                let rest = if idx + 1 < comps.len() {
                    let mut r = String::new();
                    for c in &comps[idx + 1..] {
                        r.push('/');
                        r.push_str(c);
                    }
                    r
                } else {
                    String::new()
                };
                cur_cwd = parent_virt;
                pending = if rest.is_empty() {
                    target
                } else {
                    format!("{target}{rest}")
                };
                redirected = true;
                break;
            }
        }

        if !redirected {
            return Ok((host, virt));
        }
    }

    Err(-ELOOP)
}

/// Resolve a path inside `jail_root`, following all symlinks including the final component.
pub fn resolve_in_jail_with_symlinks<F>(
    jail_root: &str,
    virt_cwd: &str,
    raw_path: &str,
    readlink_host: F,
) -> Result<(String, String), i32>
where
    F: FnMut(&str) -> Option<String>,
{
    resolve_in_jail_with_symlinks_opt(jail_root, virt_cwd, raw_path, true, readlink_host)
}

/// Formal confinement predicate: `host_path` is strictly inside `jail_root` (no prefix trick, no `..`).
pub fn is_confined_to_jail(jail_root: &str, host_path: &str) -> bool {
    let root = canonicalize_jail_root(jail_root);
    if !host_path.starts_with('/') {
        return false;
    }
    if host_path.split('/').any(|s| s == ".." || s == ".") {
        return false;
    }
    if root == "/" {
        return true;
    }
    if host_path == root {
        return true;
    }
    match host_path.strip_prefix(root.as_str()) {
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// Compute the virtual jail path from a host path known to lie inside `jail_root`.
pub fn strip_jail_prefix(jail_root: &str, host_path: &str) -> Option<String> {
    let root = canonicalize_jail_root(jail_root);
    if !is_confined_to_jail(&root, host_path) {
        return None;
    }
    if root == "/" {
        return Some(String::from(host_path));
    }
    if host_path == root {
        return Some(String::from("/"));
    }
    host_path.strip_prefix(root.as_str()).map(String::from)
}
