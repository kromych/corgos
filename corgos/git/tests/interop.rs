//! Use the host Git as an independent reader and writer. No network,
//! inherited Git directory, hook environment, identity or user config.
use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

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
        assert_eq!(repo.git(&["-C", to, "show-ref"]), repo.git(&["show-ref"]));
        repo.git(&["-C", to, "fsck", "--strict"]);
        repo.same(&["-C", to, "rev-parse", "HEAD"]);
    }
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
fn bare_clone_preserves_links_but_checkout_refuses_them() {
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
    struct Inject {
        target: String,
        replace: Option<Vec<u8>>,
    }

    impl Fs for Inject {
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
        fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()> {
            if let Some(other) = &self.replace {
                if path == format!("{}.lock", self.target) {
                    fs::write(&self.target, other).unwrap();
                }
            }
            Host.create(path, data, executable)
        }
        fn rename(&self, from: &str, to: &str) -> Result<()> {
            if self.replace.is_none() && to == self.target {
                return Err(Error::Unsupported("atomic rename"));
            }
            Host.rename(from, to)
        }
        fn remove_file(&self, path: &str) -> Result<()> {
            Host.remove_file(path)
        }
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
}
