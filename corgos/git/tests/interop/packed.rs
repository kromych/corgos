use super::{fs, Scratch};

fn source() -> Scratch {
    let src = Scratch::new();
    src.git(&["init", "-b", "main"]);
    src.commit();
    src.git(&["tag", "-a", "old", "-m", "first"]);
    src.git(&["branch", "topic/old"]);
    fs::write(src.0.join("hello.txt"), b"updated\n").unwrap();
    src.git(&["commit", "-am", "change"]);
    src.git(&["gc", "--prune=now"]);
    src
}

#[test]
fn independent_packed_clone_includes_history_and_switches_tags() {
    let src = source();
    src.corgit(&["clone", "--packed", ".", "copy"]);
    src.reject(&["clone", "--packed", ".", "copy"]);
    src.corgit(&["clone", "--packed", "--bare", ".", "bare"]);
    assert!(!src.0.join("bare/hello.txt").exists());
    let refs = src.git(&["show-ref"]);
    let first = src.git(&["rev-parse", "old^{}"]);
    let tip = src.git(&["rev-parse", "HEAD"]);
    // Deleting the source cannot invalidate either clone.
    fs::remove_dir_all(src.0.join(".git")).unwrap();
    for path in ["copy", "bare"] {
        src.git(&["-C", path, "fsck", "--strict"]);
        assert_eq!(
            src.git(&["-C", path, "show-ref", "--heads", "--tags"]),
            refs
        );
        assert_eq!(src.git(&["-C", path, "rev-parse", "HEAD"]), tip);
    }
    assert_eq!(src.git(&["-C", "copy", "rev-parse", "@{upstream}"]), tip);
    assert_eq!(
        src.git(&["-C", "copy", "rev-parse", "refs/remotes/origin/topic/old"]),
        first
    );
    assert!(src.git(&["-C", "bare", "remote"]).is_empty());
    src.corgit(&["-C", "copy", "checkout", "--detach", "old"]);
    assert_eq!(src.git(&["-C", "copy", "rev-parse", "HEAD"]), first);
    assert_eq!(fs::read(src.0.join("copy/hello.txt")).unwrap(), b"hello\n");
    src.corgit(&["-C", "copy", "switch", "main"]);
    assert_eq!(src.git(&["-C", "copy", "rev-parse", "HEAD"]), tip);
    assert_eq!(
        fs::read(src.0.join("copy/hello.txt")).unwrap(),
        b"updated\n"
    );
    assert!(src.git(&["-C", "copy", "status", "--porcelain"]).is_empty());
}

#[test]
fn packed_copy_rejects_incomplete_sources_before_publishing_head() {
    let src = source();
    for name in [
        "shallow",
        "objects/info/alternates",
        "objects/pack/test.promisor",
    ] {
        let file = src.0.join(".git").join(name);
        fs::write(&file, b"").unwrap();
        src.reject(&["clone", "--packed", ".", "incomplete"]);
        fs::remove_file(file).unwrap();
        assert!(!src.0.join("incomplete").exists());
    }
    let dir = src.0.join(".git/objects/pack");
    for ext in ["idx", "pack"] {
        let path = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|s| s == ext))
            .unwrap();
        let original = fs::read(&path).unwrap();
        let mut corrupt = original.clone();
        let pos = if ext == "idx" { 1032 } else { 14 };
        corrupt[pos] ^= 1;
        fs::remove_file(&path).unwrap();
        fs::write(&path, corrupt).unwrap();
        src.reject(&["clone", "--packed", ".", ext]);
        let dst = src.0.join(ext).join(".git");
        assert!(!dst.join("HEAD").exists());
        assert!(!dst.join("packed-refs").exists());
        assert!(!dst
            .join("objects/pack")
            .join(path.file_name().unwrap())
            .exists());
        fs::write(path, original).unwrap();
    }
    src.git(&["hash-object", "-w", "hello.txt"]);
    fs::write(src.0.join("loose"), b"loose object").unwrap();
    src.git(&["hash-object", "-w", "loose"]);
    src.reject(&["clone", "--packed", ".", "loose-copy"]);
    assert!(!src.0.join("loose-copy").exists());
}
