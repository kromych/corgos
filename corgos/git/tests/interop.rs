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
