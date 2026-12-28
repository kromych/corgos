//! Use the host Git as an independent reader and writer. No network,
//! inherited Git directory, hook environment, identity or user config.
use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

#[path = "interop/color.rs"]
mod color;
#[path = "interop/conflict.rs"]
mod conflict;
#[path = "interop/history_view.rs"]
mod history_view;
#[path = "interop/recovery.rs"]
mod recovery;
#[path = "interop/recurse.rs"]
mod recurse;
#[path = "interop/staging.rs"]
mod staging;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = env::temp_dir().join(format!(
            "corgit-tests-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn command(&self, binary: &str, args: &[&str]) -> Output {
        Command::new(binary)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", &self.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn expect(&self, binary: &str, args: &[&str]) -> Vec<u8> {
        let out = self.command(binary, args);
        assert!(
            out.status.success(),
            "{binary} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        self.expect("git", args)
    }

    fn corgit(&self, args: &[&str]) -> Vec<u8> {
        self.expect(env!("CARGO_BIN_EXE_corgit"), args)
    }

    fn reject(&self, args: &[&str]) {
        let out = self.command(env!("CARGO_BIN_EXE_corgit"), args);
        assert_eq!(out.status.code(), Some(1), "corgit {args:?}: {out:?}");
    }

    fn same(&self, args: &[&str]) {
        assert_eq!(self.corgit(args), self.git(args), "corgit {args:?}");
    }

    fn commit(&self) {
        fs::write(self.0.join("hello.txt"), b"hello\n").unwrap();
        self.git(&["add", "hello.txt"]);
        self.git(&["commit", "-m", "first"]);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn smart_http_discovery_matches_native_git_and_rejects_incomplete_replies() {
    use corgos_git::advertise::{advertised_refs, discovery_url, MAX_ADVERTISEMENT};
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    let advertisement = || {
        let mut wire = b"001e# service=git-upload-pack\n0000".to_vec();
        wire.extend(repo.git(&["upload-pack", "--stateless-rpc", "--advertise-refs", "."]));
        wire
    };
    assert!(advertised_refs(&advertisement()).unwrap().is_empty());
    repo.commit();
    repo.git(&["tag", "-a", "release", "-m", "fixture"]);
    let mut wire = advertisement();
    let mut output = String::new();
    for (name, oid) in advertised_refs(&wire).unwrap() {
        output.push_str(&format!("{oid}\t{name}\n"));
    }
    assert_eq!(output.as_bytes(), repo.git(&["ls-remote", "."]));
    for end in 0..wire.len() {
        assert!(advertised_refs(&wire[..end]).is_err(), "prefix {end}");
    }
    wire.extend(b"0000");
    assert!(advertised_refs(&wire).is_err());
    assert!(advertised_refs(&vec![0; MAX_ADVERTISEMENT + 1]).is_err());
    for bad in [
        "http://host/repo",
        "https://name@host/repo",
        "https://host/repo?x",
        "https://host/foo\r\nbar",
        "https://host",
        "https://host/../repo",
    ] {
        assert!(discovery_url(bad).is_err(), "{bad}");
    }
    assert_eq!(
        discovery_url("https://host:443/repo.git/").unwrap(),
        "https://host:443/repo.git/info/refs?service=git-upload-pack"
    );
}

#[test]
fn loose_objects_and_new_refs_are_readable_in_both_directions() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.reject(&["init"]);
    repo.commit();
    for args in [
        &["rev-parse", "HEAD"][..],
        &["cat-file", "-p", "HEAD"],
        &["cat-file", "-s", "main"],
        &["cat-file", "-t", "refs/heads/main"],
        &["branch"],
    ] {
        repo.same(args);
    }
    let tree = String::from_utf8(repo.git(&["rev-parse", "HEAD^{tree}"])).unwrap();
    repo.same(&["cat-file", "-p", tree.trim()]);
    repo.corgit(&["branch", "work/first"]);
    repo.corgit(&["tag", "v1", "work/first"]);
    repo.git(&["pack-refs", "--all"]);
    repo.reject(&["branch", "work"]);
    repo.reject(&["branch", "main/conflict"]);
    assert!(!repo.0.join(".git/refs/heads/main").exists());
    repo.reject(&["tag", "v1"]);
    repo.corgit(&["branch", "topic", "v1"]);
    for cmd in ["show-ref", "branch", "tag"] {
        repo.same(&[cmd]);
    }
    repo.same(&["rev-parse", "work/first"]);
    repo.git(&["fsck", "--strict"]);
    repo.git(&["checkout", "--detach", "HEAD"]);
    repo.same(&["rev-parse", "HEAD"]);
}

#[test]
fn verbose_remote_listing_matches_git() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.same(&["remote", "-v"]);
    repo.corgit(&["remote", "add", "upstream", "../shared repo"]);
    repo.git(&["remote", "add", "origin", "https://example.test/repo.git"]);
    repo.git(&[
        "config",
        "remote.origin.pushurl",
        "git@example.test:repo.git",
    ]);
    repo.same(&["remote"]);
    repo.same(&["remote", "-v"]);
    repo.git(&["config", "--add", "remote.origin.pushurl", "../mirror"]);
    repo.git(&["config", "--add", "remote.upstream.url", "../extra"]);
    repo.same(&["remote", "--verbose"]);
}

#[test]
fn tracking_branch_listing_matches_git() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.same(&["branch", "-a"]);
    repo.commit();
    repo.git(&["branch", "work/local"]);
    repo.git(&["tag", "release"]);
    for name in ["upstream/topic/nested", "origin/main"] {
        repo.git(&["update-ref", &format!("refs/remotes/{name}"), "HEAD"]);
    }
    repo.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    repo.same(&["branch", "-a"]);
    repo.same(&["branch", "-r"]);
    repo.git(&["pack-refs", "--all"]);
    repo.git(&["commit", "--allow-empty", "-m", "advance"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["update-ref", "refs/remotes/origin/new", "HEAD"]);
    repo.same(&["branch"]);
    repo.same(&["branch", "--all"]);
    repo.same(&["branch", "--remotes"]);
    repo.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/missing",
    ]);
    repo.same(&["branch", "-a"]);
}

#[test]
fn blobs_round_trip_and_reject_trailing_data_and_wrong_checksums() {
    let repo = Scratch::new();
    repo.corgit(&["init", "--bare", "store"]);
    let path = repo.0.join("in");
    for data in [vec![], vec![0, 255, 128, 0], vec![42; 1024 * 1024]] {
        fs::write(&path, &data).unwrap();
        let git = repo.git(&["hash-object", "in"]);
        assert_eq!(repo.corgit(&["hash-object", "in"]), git);
        for _ in 0..2 {
            assert_eq!(
                repo.corgit(&["-C", "store", "hash-object", "-w", "../in"]),
                git
            );
        }
        let id = std::str::from_utf8(&git).unwrap().trim();
        let cat = ["-C", "store", "cat-file", "-p", id];
        assert_eq!(repo.corgit(&cat), data);
        assert_eq!(repo.git(&cat), data);
        let loose = repo.0.join("store/objects").join(&id[..2]).join(&id[2..]);
        let mut compressed = fs::read(&loose).unwrap();
        compressed.push(0);
        fs::write(&loose, compressed).unwrap();
        repo.reject(&cat);
        repo.reject(&["-C", "store", "hash-object", "-w", "../in"]);
        fs::write(
            &loose,
            miniz_oxide::deflate::compress_to_vec_zlib(b"blob 1\0a", 1),
        )
        .unwrap();
        repo.reject(&cat);
    }
}

#[test]
fn invalid_refs_and_existing_locks_do_not_touch_destination() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    repo.commit();
    let heads = repo.0.join(".git/refs/heads");
    fs::write(heads.join("busy.lock"), "another writer").unwrap();
    for name in [
        "busy",
        "../outside",
        "main",
        "hidden/.bad",
        "/tmp",
        "a//b",
        "a.lock",
        "a\nb",
        "topic..bad",
        "foo@{x",
    ] {
        repo.reject(&["branch", name]);
    }
    assert_eq!(
        fs::read(heads.join("busy.lock")).unwrap(),
        b"another writer"
    );
    assert!(!heads.join("busy").exists());
    assert!(!repo.0.join(".git/refs/outside").exists());
    let blob = String::from_utf8(repo.git(&["rev-parse", "HEAD:hello.txt"])).unwrap();
    repo.reject(&["branch", "bad", blob.trim()]);
    repo.corgit(&["tag", "blob", blob.trim()]);
    repo.same(&["cat-file", "-p", "blob"]);
    repo.corgit(&["tag", "main"]);
    repo.reject(&["rev-parse", "main"]);
    repo.same(&["rev-parse", "refs/heads/main"]);
}

#[test]
#[cfg(unix)]
fn rejected_metadata_links_cannot_redirect_a_write() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    std::os::unix::fs::symlink(&repo.0, repo.0.join(".git/refs/heads/link")).unwrap();
    repo.reject(&["branch", "link/file"]);
    assert!(!repo.0.join("file").exists());
}

#[test]
fn repacked_deltas_match_git_and_bad_pack_or_index_is_rejected() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    let mut data = vec![b'a'; 16_384];
    let mut ids = Vec::new();
    for n in 0..6 {
        data[n * 100] = b'b';
        fs::write(repo.0.join("data"), &data).unwrap();
        repo.git(&["add", "data"]);
        repo.git(&["commit", "-m", "change"]);
        ids.push(String::from_utf8(repo.git(&["rev-parse", "HEAD:data"])).unwrap());
    }
    for offset_delta in ["true", "false"] {
        repo.git(&[
            "-c",
            &format!("repack.useDeltaBaseOffset={offset_delta}"),
            "repack",
            "-a",
            "-d",
            "-f",
        ]);
        repo.git(&["prune-packed"]);
        let dir = repo.0.join(".git/objects/pack");
        let idx = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().unwrap() == "idx")
            .unwrap();
        let verify = repo.git(&["verify-pack", "-v", idx.to_str().unwrap()]);
        let data = fs::read(idx.with_extension("pack")).unwrap();
        let delta_kind = if offset_delta == "true" { 6 } else { 7 };
        // Read the actual packed type at an offset Git marked as a delta.
        assert!(std::str::from_utf8(&verify).unwrap().lines().any(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.len() == 7
                && fields[1] == "blob"
                && (data[fields[4].parse::<usize>().unwrap()] >> 4) & 7 == delta_kind
        }));
        for id in &ids {
            repo.same(&["cat-file", "-p", id.trim()]);
        }
        repo.same(&["cat-file", "-p", "HEAD"]);
        for path in [idx.with_extension("pack"), idx] {
            let mut bytes = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            bytes[13] ^= 1;
            fs::write(&path, &bytes).unwrap();
            repo.reject(&["cat-file", "-p", "HEAD"]);
            bytes[13] ^= 1;
            fs::write(&path, bytes).unwrap();
        }
    }
    repo.corgit(&["branch", "also-packed"]);
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn clone_checks_out_packed_history_and_supplies_git_index_v2() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "trunk"]);
    repo.commit();
    repo.git(&["tag", "-a", "v1", "-m", "release"]);
    repo.git(&["branch", "topic/one"]);
    fs::create_dir(repo.0.join("src")).unwrap();
    fs::write(repo.0.join("src/run me"), b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(repo.0.join("src/xyz"), [0, 7, 0, 9, 255]).unwrap();
    fs::write(repo.0.join("src.dat"), b"data").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["update-index", "--chmod=+x", "src/run me"]);
    let first = String::from_utf8(repo.git(&["rev-parse", "HEAD"])).unwrap();
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "160000",
        first.trim(),
        "dependency",
    ]);
    repo.git(&["commit", "-m", "second"]);
    repo.git(&["gc", "--quiet"]);
    fs::write(repo.0.join("hello.txt"), b"dirty").unwrap();
    fs::write(repo.0.join(".git/hooks/post-checkout"), b"do not copy").unwrap();
    repo.corgit(&["clone", ".", "copy"]);
    repo.reject(&["clone", ".", "copy"]);
    repo.corgit(&["clone", "--bare", ".", "bare"]);
    for to in ["bare", "copy"] {
        assert_eq!(
            repo.git(&["-C", to, "show-ref", "--heads", "--tags"]),
            repo.git(&["show-ref"])
        );
        repo.git(&["-C", to, "fsck", "--strict"]);
        repo.same(&["-C", to, "rev-parse", "HEAD"]);
    }
    for branch in ["trunk", "topic/one"] {
        assert_eq!(
            repo.git(&[
                "-C",
                "copy",
                "rev-parse",
                &format!("refs/remotes/origin/{branch}")
            ]),
            repo.git(&["rev-parse", &format!("refs/heads/{branch}")])
        );
    }
    assert_eq!(
        repo.git(&["-C", "copy", "rev-parse", "@{upstream}"]),
        repo.git(&["rev-parse", "HEAD"])
    );
    assert!(repo.git(&["-C", "bare", "remote"]).is_empty());
    assert!(!repo.0.join("copy/.git/hooks/post-checkout").exists());
    assert_eq!(
        repo.git(&["-C", "copy", "ls-files", "--stage"]),
        repo.git(&["ls-files", "--stage"])
    );
    assert!(repo
        .git(&["-C", "copy", "status", "--porcelain"])
        .is_empty());
    assert_eq!(fs::read(repo.0.join("copy/hello.txt")).unwrap(), b"hello\n");
    assert!(repo.0.join("copy/dependency").is_dir());
    repo.git(&["update-ref", "--no-deref", "HEAD", first.trim()]);
    repo.corgit(&["clone", ".", "detached"]);
    assert_eq!(
        repo.git(&["-C", "detached", "rev-parse", "HEAD"]),
        first.as_bytes()
    );
    assert!(!repo.0.join("detached/src").exists());
}

#[test]
fn empty_clone_existing_destination_and_missing_reachable_object() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "trunk"]);
    repo.corgit(&["clone", ".", "empty"]);
    assert_eq!(
        repo.git(&["-C", "empty", "symbolic-ref", "HEAD"]),
        b"refs/heads/trunk\n"
    );
    repo.commit();
    let blob = String::from_utf8(repo.git(&["rev-parse", "HEAD:hello.txt"])).unwrap();
    let id = blob.trim();
    let loose = repo.0.join(".git/objects").join(&id[..2]).join(&id[2..]);
    fs::remove_file(loose).unwrap();
    repo.reject(&["clone", ".", "empty"]);
    repo.reject(&["clone", ".", "broken"]);
    assert!(!repo.0.join("broken/.git/HEAD").exists());
    assert!(!repo.0.join("broken/.git/refs/heads/trunk").exists());
}

#[test]
#[cfg(unix)]
fn bare_clone_preserves_links_but_checkout_refuses_escaping_targets() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    std::os::unix::fs::symlink("../../outside", repo.0.join("link")).unwrap();
    repo.git(&["add", "link"]);
    repo.git(&["commit", "-m", "symlink"]);
    repo.reject(&["clone", ".", "copy"]);
    assert!(repo.0.join("copy/link").symlink_metadata().is_err());
    assert!(!repo.0.join("copy/.git/HEAD").exists());
    repo.corgit(&["clone", "--bare", ".", "bare"]);
    repo.git(&["-C", "bare", "fsck", "--strict"]);
}

#[test]
#[cfg(unix)]
fn checkout_preserves_relative_file_and_directory_links_and_protects_local_edits() {
    use std::os::unix::fs::symlink;
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    fs::create_dir_all(repo.0.join("scripts/dtc/include-prefixes")).unwrap();
    fs::create_dir_all(repo.0.join("include/dt-bindings")).unwrap();
    fs::write(repo.0.join("include/dt-bindings/input.h"), "codes").unwrap();
    fs::write(repo.0.join("scripts/table"), "regular").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "regular files"]);
    repo.git(&["tag", "-a", "v1", "-m", "before links"]);
    fs::remove_file(repo.0.join("scripts/table")).unwrap();
    let dir = "scripts/dtc/include-prefixes/dt-bindings";
    let file = "scripts/table";
    let target = ".././include/dt-bindings/input.h";
    symlink("../../../include/dt-bindings", repo.0.join(dir)).unwrap();
    symlink(target, repo.0.join(file)).unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "link files and directories"]);
    repo.corgit(&["clone", ".", "copy"]);
    let copy = repo.0.join("copy");
    let link = copy.join(file);
    assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from(target));
    assert_eq!(fs::read(copy.join(dir).join("input.h")).unwrap(), b"codes");
    assert!(repo
        .git(&["-C", "copy", "status", "--porcelain"])
        .is_empty());
    for as_file in [false, true] {
        fs::remove_file(&link).unwrap();
        if as_file {
            // Even a matching blob hash must not hide a different file type.
            fs::write(&link, target).unwrap();
        } else {
            symlink("../elsewhere", &link).unwrap();
        }
        repo.reject(&["-C", "copy", "checkout", "v1"]);
        assert!(copy.join(dir).is_symlink());
        assert_eq!(
            repo.git(&["-C", "copy", "branch", "--show-current"]),
            b"main\n"
        );
    }
    fs::remove_file(&link).unwrap();
    symlink(target, &link).unwrap();
    repo.corgit(&["-C", "copy", "checkout", "v1"]);
    assert_eq!(fs::read(&link).unwrap(), b"regular");
    assert!(!copy.join(dir).is_symlink());

    // An unchanged tracked directory was replaced locally by a symlink.
    fs::rename(copy.join("include"), copy.join("saved")).unwrap();
    symlink("../include", copy.join("include")).unwrap();
    repo.reject(&["-C", "copy", "switch", "main"]);
    assert_eq!(fs::read(&link).unwrap(), b"regular");
    fs::remove_file(copy.join("include")).unwrap();
    fs::rename(copy.join("saved"), copy.join("include")).unwrap();
    repo.corgit(&["-C", "copy", "switch", "main"]);
    assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from(target));
    assert!(repo
        .git(&["-C", "copy", "status", "--porcelain"])
        .is_empty());
}

#[test]
fn push_requires_bare_and_advances_only_a_fast_forward_branch() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    repo.commit();
    repo.git(&["init", "--bare", "-b", "main", "server"]);
    repo.corgit(&["push", "server", "main"]);
    repo.git(&["-C", "server", "gc", "--quiet"]);
    repo.corgit(&["clone", "server", "peer"]);
    repo.reject(&["push", "peer", "main"]);
    repo.reject(&["push", "peer/.git", "main"]);
    repo.reject(&["push", "server", "../main"]);

    fs::write(repo.0.join("hello.txt"), b"second\n").unwrap();
    repo.git(&["commit", "-am", "second"]);
    repo.corgit(&["push", "server", "main"]);
    let tip = repo.git(&["rev-parse", "HEAD"]);
    let remote = ["-C", "server", "rev-parse", "HEAD"];
    assert_eq!(repo.git(&remote), tip);
    repo.corgit(&["push", "server", "main"]);
    repo.reject(&["-C", "peer", "push", "../server", "main"]);
    fs::write(repo.0.join("peer/hello.txt"), b"independent\n").unwrap();
    repo.git(&["-C", "peer", "commit", "-am", "different change"]);
    repo.reject(&["-C", "peer", "push", "../server", "main"]);
    assert_eq!(repo.git(&remote), tip);
    repo.corgit(&["-C", "peer", "branch", "topic/test"]);
    repo.corgit(&["-C", "peer", "push", "../server", "topic/test"]);
    assert_eq!(
        repo.git(&["-C", "server", "rev-parse", "topic/test"]),
        repo.git(&["-C", "peer", "rev-parse", "HEAD"])
    );
    repo.git(&["-C", "server", "fsck", "--strict"]);
}

#[path = "../src/host.rs"]
mod host;

mod faults {
    use super::{host::Host, Scratch};
    use corgos_git::{Entry, Error, Fs, Repository, Result};
    use std::fs;

    /// An independent writer changes the ref after the initial read, just
    /// before we acquire its lock. Or the filesystem refuses publication.
    pub(super) struct Inject {
        pub(super) target: String,
        pub(super) replace: Option<Vec<u8>>,
    }

    impl Fs for Inject {
        fn executable(&self, path: &str) -> Result<bool> {
            Host.executable(path)
        }
        fn unix_seconds(&self) -> Result<u64> {
            Ok(1_700_000_000)
        }
        fn kind(&self, path: &str) -> Result<Option<Entry>> {
            Host.kind(path)
        }
        fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
            Host.read(path, limit)
        }
        fn list(&self, path: &str) -> Result<Vec<String>> {
            Host.list(path)
        }
        fn mkdir(&self, path: &str) -> Result<()> {
            Host.mkdir(path)
        }
        fn symlink(&self, target: &str, path: &str) -> Result<()> {
            Host.symlink(target, path)
        }
        fn read_link(&self, path: &str) -> Result<String> {
            Host.read_link(path)
        }
        fn checkout_files<T>(
            &self,
            anchor: &str,
            populate: impl FnOnce(&mut corgos_git::CheckoutWriter<'_>) -> Result<T>,
        ) -> Result<T> {
            let value = Host.checkout_files(anchor, populate)?;
            if anchor == format!("{}/config", self.target) || anchor == self.target {
                return Err(Error::Io);
            }
            Ok(value)
        }
        fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()> {
            if let Some(other) = &self.replace {
                if path == format!("{}.lock", self.target) {
                    fs::write(&self.target, other).unwrap();
                }
            }
            Host.create(path, data, executable)
        }
        fn rename(&self, from: &str, to: &str) -> Result<()> {
            if self.replace.is_none() && to == self.target && !from.contains("/.corgit-old-") {
                return Err(Error::Unsupported("atomic rename"));
            }
            Host.rename(from, to)
        }
        fn remove_file(&self, path: &str) -> Result<()> {
            Host.remove_file(path)
        }
    }

    #[test]
    fn failed_staging_index_publication_rolls_back_renames_and_deletes() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        let root = repo.0.to_str().unwrap();
        let index = repo.0.join(".git/index");
        let before = fs::read(&index).unwrap();
        let inject = Inject {
            target: index.to_str().unwrap().into(),
            replace: None,
        };
        for args in [
            &["-C", root, "mv", "hello.txt", "moved"][..],
            &["-C", root, "rm", "hello.txt"],
        ] {
            assert_eq!(
                corgos_git::run(&inject, args, &mut |_| Ok(())),
                Err(Error::Unsupported("atomic rename"))
            );
            assert_eq!(fs::read(&index).unwrap(), before);
            assert_eq!(fs::read(repo.0.join("hello.txt")).unwrap(), b"hello\n");
            for name in [
                ".git/index.lock",
                "moved",
                ".corgit-old-hello.txt",
                ".corgit-new-moved",
            ] {
                assert!(!repo.0.join(name).exists(), "{name}");
            }
        }
    }

    #[test]
    fn failed_checkout_barrier_leaves_index_and_refs_unpublished() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        let dest = repo.0.join("new");
        let git = dest.join(".git");
        let inject = Inject {
            target: git.to_str().unwrap().into(),
            replace: None,
        };
        let source = Repository::open(&inject, repo.0.to_str().unwrap()).unwrap();
        assert_eq!(
            source.clone_local(dest.to_str().unwrap(), false),
            Err(Error::Io)
        );
        assert_eq!(fs::read(dest.join("hello.txt")).unwrap(), b"hello\n");
        for name in ["index", "index.lock", "refs/heads/main", "HEAD"] {
            assert!(!git.join(name).exists(), "{name}");
        }
    }

    #[test]
    fn checked_out_files_are_flushed_before_publication_and_failed_rename_restores_original() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        repo.corgit(&["branch", "first"]);
        let contents = vec![127; 2 * 1024 * 1024 + 9];
        let path = repo.0.join("hello.txt");
        fs::write(&path, &contents).unwrap();
        repo.git(&["commit", "-am", "large"]);
        repo.corgit(&["checkout", "first"]);
        for name in [".corgit-new-hello.txt", ".corgit-old-hello.txt"] {
            let sibling = repo.0.join(name);
            fs::write(&sibling, b"other").unwrap();
            repo.reject(&["checkout", "main"]);
            assert_eq!(fs::read(&sibling).unwrap(), b"other");
            assert_eq!(fs::read(&path).unwrap(), b"hello\n");
            fs::remove_file(&sibling).unwrap();
        }
        let root = repo.0.to_str().unwrap();
        let inject = Inject {
            target: path.to_str().unwrap().into(),
            replace: None,
        };
        assert_eq!(
            Repository::open(&inject, root)
                .unwrap()
                .switch(root, Some("main"), false, None),
            Err(Error::Unsupported("atomic rename"))
        );
        assert_eq!(fs::read(&path).unwrap(), b"hello\n");
        assert_eq!(repo.git(&["branch", "--show-current"]), b"first\n");
        assert!(repo.git(&["status", "--porcelain"]).is_empty());
        repo.corgit(&["checkout", "main"]);
        assert_eq!(fs::read(&path).unwrap(), contents);
        assert!(repo.git(&["status", "--porcelain"]).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn failed_switch_flush_or_head_rename_restores_symlinks_and_files() {
        use std::os::unix::fs::symlink;
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        let link = repo.0.join("link");
        symlink("hello.txt", &link).unwrap();
        repo.git(&["add", "link"]);
        repo.git(&["commit", "-m", "link"]);
        repo.git(&["branch", "linked"]);
        fs::remove_file(&link).unwrap();
        fs::write(&link, "ordinary").unwrap();
        fs::write(repo.0.join("hello.txt"), "changed").unwrap();
        repo.git(&["commit", "-am", "replacement"]);
        repo.corgit(&["switch", "linked"]);
        let root = repo.0.to_str().unwrap();
        let index = fs::read(repo.0.join(".git/index")).unwrap();
        for (target, error) in [
            ("index.lock", Error::Io),
            ("HEAD", Error::Unsupported("atomic rename")),
        ] {
            let fs = Inject {
                target: format!("{root}/.git/{target}"),
                replace: None,
            };
            assert_eq!(
                Repository::open(&fs, root)
                    .unwrap()
                    .switch(root, Some("main"), false, None),
                Err(error)
            );
            assert_eq!(
                fs::read_link(&link).unwrap(),
                std::path::Path::new("hello.txt")
            );
            assert_eq!(fs::read(&link).unwrap(), b"hello\n");
            assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), index);
            assert_eq!(repo.git(&["branch", "--show-current"]), b"linked\n");
            assert!(repo
                .git(&["--no-optional-locks", "status", "--porcelain"])
                .is_empty());
        }
    }

    #[test]
    fn unborn_branch_must_publish_with_its_initial_checkout() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        repo.corgit(&["init", "work"]);
        repo.corgit(&["-C", "work", "fetch", "..", "main"]);
        let work = repo.0.join("work");
        for name in ["main", "MAIN", "main/blocked"] {
            repo.reject(&["-C", "work", "branch", name, "FETCH_HEAD"]);
            assert!(!work.join(".git/refs/heads/main").exists());
            assert!(!work.join(".git/index").exists());
            assert!(!work.join("hello.txt").exists());
        }
        repo.corgit(&["-C", "work", "branch", "topic", "FETCH_HEAD"]);
        let root = work.to_str().unwrap();
        let checkout = |target: &str| {
            let fs = Inject {
                target: format!("{root}/.git/{target}"),
                replace: None,
            };
            Repository::open(&fs, root).unwrap().switch(
                root,
                Some("main"),
                true,
                Some("FETCH_HEAD"),
            )
        };
        assert_eq!(
            checkout("refs/heads/main"),
            Err(Error::Unsupported("atomic rename"))
        );
        assert!(!work.join("hello.txt").exists());
        assert!(!work.join(".git/index").exists());
        // HEAD already points at main. Only the branch and index need publishing.
        let id = checkout("HEAD").unwrap();
        assert_eq!(
            format!("{id}\n").as_bytes(),
            repo.git(&["rev-parse", "HEAD"])
        );
        assert_eq!(fs::read(work.join("hello.txt")).unwrap(), b"hello\n");
        assert!(repo
            .git(&["-C", "work", "status", "--porcelain"])
            .is_empty());
        repo.git(&["-C", "work", "fsck", "--strict"]);

        // A bare repository has no accompanying checkout to update.
        repo.corgit(&["init", "--bare", "sink"]);
        repo.corgit(&["-C", "sink", "fetch", ".."]);
        repo.corgit(&["-C", "sink", "branch", "main", "FETCH_HEAD"]);
        assert_eq!(
            repo.git(&["-C", "sink", "rev-parse", "HEAD"]),
            repo.git(&["rev-parse", "HEAD"])
        );
    }

    #[test]
    fn failed_head_publication_restores_removed_and_changed_files() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        repo.corgit(&["checkout", "-b", "next"]);
        fs::write(repo.0.join("hello.txt"), "changed").unwrap();
        fs::write(repo.0.join("extra"), "another").unwrap();
        repo.corgit(&[
            "commit",
            "--author",
            super::AUTHOR,
            "-m",
            "more",
            "hello.txt",
            "extra",
        ]);
        let dir = repo.0.to_str().unwrap();
        let fault = Inject {
            target: format!("{dir}/.git/HEAD"),
            replace: None,
        };
        let before = fs::read(repo.0.join(".git/index")).unwrap();
        assert_eq!(
            Repository::open(&fault, dir)
                .unwrap()
                .switch(dir, Some("main"), false, None),
            Err(Error::Unsupported("atomic rename"))
        );
        assert_eq!(fs::read(repo.0.join("hello.txt")).unwrap(), b"changed");
        assert_eq!(fs::read(repo.0.join("extra")).unwrap(), b"another");
        assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), before);
        assert_eq!(repo.git(&["branch", "--show-current"]), b"next\n");
        assert!(repo.git(&["status", "--porcelain"]).is_empty());
        for name in ["HEAD.lock", "index.lock", "refs/heads/main.lock"] {
            assert!(!repo.0.join(".git").join(name).exists());
        }
    }

    #[test]
    fn local_fetch_preserves_a_concurrent_fetch_head_update() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        repo.corgit(&["init", "peer"]);
        let dir = repo.0.to_str().unwrap();
        let root = format!("{dir}/peer");
        let marker = format!("{root}/.git/FETCH_HEAD");
        let competing = b"other fetch".to_vec();
        let fs = Inject {
            target: marker.clone(),
            replace: Some(competing.clone()),
        };
        let peer = Repository::open(&fs, &root).unwrap();
        assert_eq!(
            peer.fetch_local(dir, "main"),
            Err(Error::Invalid("concurrent FETCH_HEAD change"))
        );
        assert_eq!(std::fs::read(&marker).unwrap(), competing);
        assert!(!std::path::Path::new(&format!("{marker}.lock")).exists());
    }

    #[test]
    fn competing_writer_refusal_and_missing_atomic_rename_preserve_old_tips() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        let initial = repo.git(&["rev-parse", "HEAD"]);
        repo.git(&["commit", "--allow-empty", "-m", "second"]);
        repo.corgit(&["clone", "--bare", ".", "server"]);
        let second = repo.git(&["rev-parse", "HEAD"]);
        repo.git(&["commit", "--allow-empty", "-m", "third"]);
        let source = repo.0.to_str().unwrap();
        let dest = format!("{source}/server");
        let target = format!("{dest}/refs/heads/main");
        let lock = format!("{target}.lock");
        fs::write(&lock, b"other writer").unwrap();
        repo.reject(&["push", "server", "main"]);
        assert_eq!(fs::read(&lock).unwrap(), b"other writer");
        fs::remove_file(&lock).unwrap();
        let mut fs = Inject {
            target: target.clone(),
            replace: None,
        };
        assert_eq!(
            Repository::open(&fs, source)
                .unwrap()
                .push_local(&dest, "main"),
            Err(Error::Unsupported("atomic rename"))
        );
        assert_eq!(fs::read(&target).unwrap(), second);
        assert!(!std::path::Path::new(&lock).exists());

        fs.replace = Some(initial.clone());
        assert_eq!(
            Repository::open(&fs, source)
                .unwrap()
                .push_local(&dest, "main"),
            Err(Error::Invalid("expected reference value"))
        );
        assert_eq!(fs::read(&target).unwrap(), initial);
        assert!(!std::path::Path::new(&lock).exists());
        repo.corgit(&["push", "server", "main"]);
        repo.git(&["-C", "server", "fsck", "--strict"]);
    }

    #[test]
    fn commit_preserves_concurrent_index_and_retains_pending_index_after_ref_publication() {
        let repo = Scratch::new();
        repo.corgit(&["init"]);
        repo.commit();
        let root = repo.0.to_str().unwrap();
        let index = format!("{root}/.git/index");
        let lock = repo.0.join(".git/index.lock");
        let head_lock = repo.0.join(".git/HEAD.lock");
        let saved = fs::read(&index).unwrap();
        let old = repo.git(&["rev-parse", "HEAD"]);
        fs::write(repo.0.join("hello.txt"), "next").unwrap();
        let call = |fs: &Inject| {
            Repository::open(fs, root).unwrap().commit(
                root,
                super::AUTHOR,
                "second",
                &["hello.txt"],
            )
        };
        let mut inject = Inject {
            target: index.clone(),
            replace: Some(b"new index".to_vec()),
        };
        assert_eq!(
            call(&inject),
            Err(Error::Invalid("HEAD or index changed during commit"))
        );
        assert_eq!(fs::read(&index).unwrap(), b"new index");
        assert_eq!(repo.git(&["rev-parse", "HEAD"]), old);
        assert!(!lock.exists() && !head_lock.exists());
        fs::write(&index, &saved).unwrap();
        inject.replace = None;
        fs::write(&head_lock, b"another owner").unwrap();
        assert_eq!(call(&inject), Err(Error::Exists));
        assert_eq!(fs::read(&head_lock).unwrap(), b"another owner");
        assert!(!lock.exists());
        fs::remove_file(&head_lock).unwrap();
        let Err(Error::IndexPending(tip)) = call(&inject) else {
            panic!("pending index expected")
        };
        assert_eq!(fs::read(&index).unwrap(), saved);
        assert!(!head_lock.exists());
        assert_eq!(
            repo.git(&["rev-parse", "HEAD"]),
            format!("{tip}\n").as_bytes()
        );
        fs::rename(&lock, &index).unwrap();
        repo.git(&["fsck", "--strict"]);
        assert!(repo.git(&["status", "--porcelain"]).is_empty());
    }
}

const AUTHOR: &str = "Corgi Test <corgi@example.invalid>";

#[test]
fn named_commits_make_a_pushable_history_without_sweeping_the_worktree() {
    let repo = Scratch::new();
    repo.corgit(&["init", "work"]);
    let work = repo.0.join("work");
    fs::create_dir_all(work.join("src/bin")).unwrap();
    for name in ["src/bin/app", "src/data", "src.txt", "src/bin.txt", "src0"] {
        fs::write(work.join(name), name).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(work.join("src/bin/app"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let first = repo.corgit(&[
        "-C",
        "work",
        "commit",
        "--author",
        AUTHOR,
        "-m",
        "first",
        "src.txt",
        "src/bin.txt",
        "src0",
        "src/bin/app",
        "src/data",
    ]);
    assert_eq!(first, repo.git(&["-C", "work", "rev-parse", "HEAD"]));
    assert!(repo
        .git(&["-C", "work", "status", "--porcelain"])
        .is_empty());
    assert_eq!(
        repo.git(&["-C", "work", "log", "-1", "--format=%an <%ae>/%cn <%ce> %s"]),
        format!("{AUTHOR}/{AUTHOR} first\n").as_bytes()
    );
    repo.corgit(&["clone", "--bare", "work", "server"]);
    repo.git(&["-C", "work", "gc", "--quiet"]);

    fs::write(work.join("src/data"), [0u8, 255, 20]).unwrap();
    fs::write(work.join("src/untracked"), b"private").unwrap();
    fs::write(work.join("src.txt"), b"not selected").unwrap();
    fs::write(work.join("added"), b"new").unwrap();
    let second = repo.corgit(&[
        "-C", "work", "commit", "--author", AUTHOR, "-m", "second", "src/data", "added",
    ]);
    assert_eq!(repo.git(&["-C", "work", "rev-parse", "HEAD^"]), first);
    assert_eq!(
        repo.git(&["-C", "work", "status", "--porcelain"]),
        b" M src.txt\n?? src/untracked\n"
    );
    assert_eq!(
        repo.git(&["-C", "work", "show", "HEAD:src.txt"]),
        b"src.txt"
    );
    assert_eq!(
        repo.git(&["-C", "work", "show", "HEAD:src/data"]),
        [0u8, 255, 20]
    );
    repo.reject(&[
        "-C", "work", "commit", "--author", AUTHOR, "-m", "empty", "added",
    ]);
    repo.corgit(&["-C", "work", "push", "../server", "main"]);
    assert_eq!(repo.git(&["-C", "server", "rev-parse", "HEAD"]), second);
    repo.corgit(&["clone", "server", "peer"]);
    assert!(repo
        .git(&["-C", "peer", "status", "--porcelain"])
        .is_empty());
    assert!(!repo.0.join("peer/src/untracked").exists());
    for path in ["work", "server", "peer"] {
        repo.git(&["-C", path, "fsck", "--strict"]);
    }
}

#[test]
fn commit_refuses_unsupported_states_or_bad_arguments() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    repo.commit();
    let old = repo.git(&["rev-parse", "HEAD"]);
    let index = repo.0.join(".git/index");
    fs::write(repo.0.join("hello.txt"), "modified").unwrap();
    fs::write(repo.0.join("other"), "other").unwrap();
    let commit = ["commit", "--author", AUTHOR, "-m", "change", "hello.txt"];
    repo.git(&["add", "other"]);
    repo.reject(&["switch", "-c", "with-staged-changes"]);
    repo.git(&["restore", "--staged", "other"]);
    repo.git(&["update-index", "--assume-unchanged", "hello.txt"]);
    repo.reject(&commit);
    repo.git(&["update-index", "--no-assume-unchanged", "hello.txt"]);
    let good = fs::read(&index).unwrap();
    let mut bad = good.clone();
    bad[24] ^= 1;
    fs::write(&index, &bad).unwrap();
    repo.reject(&commit);
    assert_eq!(fs::read(&index).unwrap(), bad);
    fs::write(&index, &good).unwrap();
    for path in [
        "../outside",
        "/absolute",
        ".git/HEAD",
        ".GIT/name",
        "./hello.txt",
        ".",
        "hello.txt/../x",
    ] {
        repo.reject(&["commit", "--author", AUTHOR, "-m", "bad", path]);
    }
    for author in [
        "no email",
        "A <x@y>\ncommitter Z <x@y>",
        " <a@b>",
        "name <x>",
    ] {
        repo.reject(&["commit", "--author", author, "-m", "bad", "hello.txt"]);
    }
    for marker in [
        "MERGE_HEAD",
        "index.lock",
        "HEAD.lock",
        "refs/heads/main.lock",
    ] {
        let path = repo.0.join(".git").join(marker);
        fs::write(&path, b"existing").unwrap();
        repo.reject(&commit);
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(path).unwrap();
    }
    assert_eq!(old, repo.git(&["rev-parse", "HEAD"]));
    assert_eq!(good, fs::read(&index).unwrap());
    repo.corgit(&commit);
    repo.git(&["fsck", "--strict"]);
    repo.git(&["checkout", "--detach", "HEAD"]);
    fs::write(repo.0.join("hello.txt"), "detached").unwrap();
    repo.reject(&commit);
}

#[cfg(unix)]
#[test]
fn named_commit_preserves_unselected_gitlinks_and_symlinks() {
    let repo = Scratch::new();
    repo.git(&["init", "-b", "main"]);
    repo.commit();
    std::os::unix::fs::symlink(".git", repo.0.join("pointer")).unwrap();
    repo.git(&["add", "pointer"]);
    let id = String::from_utf8(repo.git(&["rev-parse", "HEAD"])).unwrap();
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "160000",
        id.trim(),
        "sub",
    ]);
    repo.git(&["commit", "-m", "special entries"]);
    repo.reject(&["commit", "--author", AUTHOR, "-m", "bad", "pointer"]);
    repo.reject(&["commit", "--author", AUTHOR, "-m", "bad", "pointer/HEAD"]);
    fs::write(repo.0.join("hello.txt"), "updated").unwrap();
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "regular", "hello.txt"]);
    assert_eq!(
        repo.git(&["diff", "--name-only", "HEAD^", "HEAD"]),
        b"hello.txt\n"
    );
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn explicit_force_and_exact_leases_support_branches_and_tags() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    let first = String::from_utf8(repo.git(&["rev-parse", "HEAD"])).unwrap();
    let lease = format!("--force-with-lease={}", first.trim());
    repo.git(&["tag", "-a", "v1", "-m", "release"]);
    repo.corgit(&["init", "--bare", "server"]);
    let push = |policy: &str, name: &str| repo.corgit(&["push", policy, "server", name]);
    repo.reject(&["push", &lease, "server", "main"]);
    push("--force-with-lease=", "main");
    repo.corgit(&["push", "server", "v1"]);
    assert_eq!(
        repo.git(&["-C", "server", "rev-parse", "v1"]),
        repo.git(&["rev-parse", "v1"])
    );
    repo.git(&["commit", "--allow-empty", "-m", "second"]);
    let second = repo.git(&["rev-parse", "HEAD"]);
    repo.reject(&["push", "--force-with-lease=", "server", "main"]);
    push(&lease, "main");
    repo.git(&["tag", "-f", "v1"]);
    repo.reject(&["push", "server", "v1"]);
    repo.corgit(&["branch", "v1"]);
    repo.reject(&["push", "--force", "server", "v1"]);
    push("--force", "refs/tags/v1");
    assert_eq!(repo.git(&["-C", "server", "rev-parse", "v1"]), second);
    repo.git(&["update-ref", "refs/heads/main", first.trim()]);
    repo.reject(&["push", &lease, "server", "main"]);
    repo.reject(&["push", "--force-with-lease=bad", "server", "main"]);
    repo.reject(&["push", "server", "main"]);
    assert_eq!(repo.git(&["-C", "server", "rev-parse", "main"]), second);
    push("--force", "main");
    assert_eq!(
        repo.git(&["-C", "server", "rev-parse", "main"]),
        first.as_bytes()
    );
    repo.git(&["-C", "server", "fsck", "--strict"]);
}

#[test]
fn annotated_tags_safe_branch_deletion_and_packed_ref_cleanup() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["tag", "-a", "v1", "--author", AUTHOR, "-m", "first release"]);
    repo.same(&["cat-file", "-p", "v1"]);
    assert_eq!(repo.git(&["cat-file", "-t", "v1"]), b"tag\n");
    repo.corgit(&["branch", "feature/topic", "v1"]);
    repo.git(&["tag", "keep"]);
    repo.git(&["pack-refs", "--all"]);
    repo.reject(&["branch", "-D", "main"]);
    repo.corgit(&["branch", "-d", "feature/topic"]);
    repo.reject(&["rev-parse", "feature/topic"]);
    repo.git(&["commit", "--allow-empty", "-m", "second"]);
    repo.git(&["tag", "-f", "v1"]);
    repo.corgit(&["tag", "-d", "v1"]);
    assert_eq!(repo.git(&["tag"]), b"keep\n");
    repo.git(&["fsck", "--strict"]);
    repo.git(&["branch", "future"]);
    repo.git(&["reset", "--soft", "HEAD^"]);
    repo.reject(&["branch", "-d", "future"]);
    repo.corgit(&["branch", "-D", "future"]);
    repo.same(&["show-ref"]);
}

#[test]
fn fetch_writes_only_objects_and_fetch_head_even_from_packed_bare() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["clone", ".", "peer"]);
    repo.git(&["commit", "--allow-empty", "-m", "second"]);
    repo.corgit(&["clone", "--bare", ".", "remote"]);
    repo.git(&["-C", "remote", "gc", "--quiet"]);
    let before = repo.git(&["-C", "peer", "rev-parse", "HEAD"]);
    repo.corgit(&["-C", "peer", "fetch", "../remote"]);
    assert_eq!(repo.git(&["-C", "peer", "rev-parse", "HEAD"]), before);
    repo.same(&["-C", "peer", "rev-parse", "FETCH_HEAD"]);
    assert_eq!(
        repo.git(&["-C", "peer", "rev-parse", "FETCH_HEAD"]),
        repo.git(&["rev-parse", "HEAD"])
    );
    repo.git(&["-C", "peer", "fsck", "--strict"]);
}

#[test]
fn switch_branches_and_detach_tags_without_sweeping_local_files() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["tag", "-a", "v1", "--author", AUTHOR, "-m", "first"]);
    repo.corgit(&["checkout", "-b", "work/topic"]);
    assert_eq!(repo.git(&["branch", "--show-current"]), b"work/topic\n");
    fs::create_dir(repo.0.join("src")).unwrap();
    fs::write(repo.0.join("src/nested"), "line").unwrap();
    fs::write(repo.0.join("hello.txt"), "new version").unwrap();
    repo.corgit(&[
        "commit",
        "--author",
        AUTHOR,
        "-m",
        "change",
        "src/nested",
        "hello.txt",
    ]);
    let next = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["pack-refs", "--all"]);
    repo.corgit(&["checkout", "main"]);
    assert!(!repo.0.join("src/nested").exists());
    assert_eq!(fs::read(repo.0.join("hello.txt")).unwrap(), b"hello\n");
    assert!(repo.git(&["status", "--porcelain"]).is_empty());

    let other = repo.0.join("src/nested");
    fs::write(&other, "untracked").unwrap();
    repo.reject(&["checkout", "work/topic"]);
    assert_eq!(fs::read(&other).unwrap(), b"untracked");
    assert_eq!(fs::read(repo.0.join("hello.txt")).unwrap(), b"hello\n");
    fs::remove_file(other).unwrap();
    fs::write(repo.0.join("hello.txt"), "do not lose").unwrap();
    for args in [
        &["checkout", "work/topic"][..],
        &["merge", "--ff-only", "work/topic"],
    ] {
        repo.reject(args);
    }
    repo.git(&["add", "hello.txt"]);
    let index = fs::read(repo.0.join(".git/index")).unwrap();
    repo.reject(&["switch", "work/topic"]);
    repo.reject(&["merge", "--ff-only", "work/topic"]);
    assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), index);
    assert_eq!(fs::read(repo.0.join("hello.txt")).unwrap(), b"do not lose");
    repo.git(&["restore", "--staged", "--worktree", "hello.txt"]);
    repo.corgit(&["merge", "--ff-only", "work/topic"]);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), next);
    repo.corgit(&["checkout", "--detach", "v1"]);
    assert_eq!(
        repo.git(&["rev-parse", "HEAD"]),
        repo.git(&["rev-parse", "v1^{}"])
    );
    assert!(repo.git(&["branch", "--show-current"]).is_empty());
    repo.corgit(&["switch", "main"]);
    assert!(repo.git(&["status", "--porcelain"]).is_empty());
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn local_pull_advances_a_branch_and_keeps_unrelated_edits() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["clone", ".", "peer"]);
    fs::write(repo.0.join("next.txt"), "next").unwrap();
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "next", "next.txt"]);
    fs::write(repo.0.join("peer/hello.txt"), "keep this").unwrap();
    repo.corgit(&["-C", "peer", "pull", "..", "main"]);
    assert_eq!(
        fs::read(repo.0.join("peer/hello.txt")).unwrap(),
        b"keep this"
    );
    assert_eq!(fs::read(repo.0.join("peer/next.txt")).unwrap(), b"next");
    assert_eq!(
        repo.git(&["-C", "peer", "status", "--porcelain"]),
        b" M hello.txt\n"
    );
}

fn diverged() -> Scratch {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    let path = repo.0.join("lines");
    fs::write(&path, b"one\ntwo\nthree\nfour\nfive\n").unwrap();
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "base", "lines"]);
    repo.corgit(&["checkout", "-b", "topic"]);
    fs::write(&path, b"one\ntwo\nthree\nfour\nFIVE\n").unwrap();
    repo.git(&["commit", "-am", "last line"]);
    fs::write(repo.0.join("topic-only"), "unique").unwrap();
    repo.corgit(&[
        "commit",
        "--author",
        AUTHOR,
        "-m",
        "add topic file",
        "topic-only",
    ]);
    repo.corgit(&["switch", "main"]);
    fs::write(path, b"ONE\ntwo\nthree\nfour\nfive\n").unwrap();
    repo.git(&["commit", "-am", "first line"]);
    repo.git(&["gc", "--quiet"]);
    repo
}

#[test]
fn three_way_merge_and_linear_rebase_are_interoperable_and_protect_local_edits() {
    for rebase in [false, true] {
        let repo = diverged();
        let main = repo.git(&["rev-parse", "main"]);
        let topic = repo.git(&["rev-parse", "topic"]);
        let args = if rebase {
            repo.corgit(&["checkout", "topic"]);
            vec!["rebase", "--author", AUTHOR, "main"]
        } else {
            repo.reject(&["merge", "--ff-only", "topic"]);
            vec!["merge", "--author", AUTHOR, "-m", "both sides", "topic"]
        };
        let original = repo.git(&["rev-parse", "HEAD"]);
        let path = repo.0.join("lines");
        fs::write(&path, b"keep this").unwrap();
        repo.reject(&args);
        assert_eq!(fs::read(&path).unwrap(), b"keep this");
        repo.git(&["add", "lines"]);
        let before = fs::read(repo.0.join(".git/index")).unwrap();
        repo.reject(&args);
        assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), before);
        assert_eq!(repo.git(&["rev-parse", "HEAD"]), original);
        repo.git(&["restore", "--staged", "--worktree", "lines"]);
        repo.corgit(&args);
        assert_eq!(fs::read(path).unwrap(), b"ONE\ntwo\nthree\nfour\nFIVE\n");
        assert_eq!(fs::read(repo.0.join("topic-only")).unwrap(), b"unique");
        assert_eq!(repo.git(&["rev-parse", "ORIG_HEAD"]), original);
        if rebase {
            assert_eq!(repo.git(&["rev-parse", "HEAD~2"]), main);
            assert_eq!(
                repo.git(&["log", "-2", "--format=%s"]),
                b"add topic file\nlast line\n"
            );
            assert_eq!(
                repo.git(&["log", "-1", "--format=%an (%ae) - %cn", "HEAD^"]),
                b"Test (test@example.invalid) - Corgi Test\n"
            );
            assert_ne!(repo.git(&["rev-parse", "HEAD"]), topic);
        } else {
            assert_eq!(repo.git(&["rev-parse", "HEAD^1"]), main);
            assert_eq!(repo.git(&["rev-parse", "HEAD^2"]), topic);
            assert_eq!(repo.git(&["log", "-1", "--format=%s"]), b"both sides\n");
        }
        assert!(repo.git(&["status", "--porcelain"]).is_empty());
        repo.git(&["fsck", "--strict"]);
    }
}

#[test]
fn conflicts_stop_before_any_ref_or_index_changes_even_late_in_rebase() {
    let repo = diverged();
    fs::write(repo.0.join("topic-only"), "independent").unwrap();
    repo.corgit(&[
        "commit",
        "--author",
        AUTHOR,
        "-m",
        "same name",
        "topic-only",
    ]);
    for rebase in [false, true] {
        let args = if rebase {
            repo.corgit(&["switch", "topic"]);
            vec!["rebase", "--author", AUTHOR, "main"]
        } else {
            vec!["merge", "--author", AUTHOR, "-m", "both", "topic"]
        };
        let tip = repo.git(&["rev-parse", "HEAD"]);
        let before = fs::read(repo.0.join(".git/index")).unwrap();
        let out = repo.command(env!("CARGO_BIN_EXE_corgit"), &args);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("conflict at topic-only"));
        assert_eq!(tip, repo.git(&["rev-parse", "HEAD"]));
        assert_eq!(before, fs::read(repo.0.join(".git/index")).unwrap());
        assert!(!repo.0.join(".git/ORIG_HEAD").exists());
        assert!(repo.git(&["status", "--porcelain"]).is_empty());
    }
}

#[test]
fn explicit_no_ff_creates_two_parents_and_rebase_refuses_to_flatten_a_merge() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["branch", "independent"]);
    repo.corgit(&["switch", "-c", "topic"]);
    repo.git(&["commit", "--allow-empty", "-m", "new"]);
    repo.corgit(&["checkout", "main"]);
    repo.corgit(&[
        "merge", "--no-ff", "--author", AUTHOR, "-m", "merge", "topic",
    ]);
    let merged = repo.git(&["rev-parse", "HEAD"]);
    assert_eq!(
        repo.git(&["rev-parse", "HEAD^2"]),
        repo.git(&["rev-parse", "topic"])
    );
    repo.corgit(&["switch", "independent"]);
    repo.git(&["commit", "--allow-empty", "-m", "new base"]);
    repo.corgit(&["switch", "main"]);
    repo.reject(&["rebase", "--author", AUTHOR, "independent"]);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), merged);
    repo.git(&["fsck", "--strict"]);
}

#[path = "interop/packed.rs"]
mod packed;
