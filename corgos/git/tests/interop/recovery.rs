use super::{fs, Scratch};

#[test]
fn self_host_identity_index_reflog_and_recovery() {
    let r = Scratch::new();
    r.corgit(&["init"]);
    r.corgit(&["config", "user.name", "First"]);
    r.corgit(&["config", "user.name", "Developer Name"]);
    r.corgit(&["config", "user.email", "developer@example.invalid"]);
    r.same(&["config", "user.name"]);
    r.same(&["config", "user.email"]);
    r.reject(&["config", "user.name", "Name\n[core]"]);
    r.reject(&[
        "remote",
        "add",
        "test",
        "https://user:pass@example.test/project",
    ]);
    let file = r.0.join("a.txt");
    fs::write(&file, "one\n").unwrap();
    r.corgit(&["add", "."]);
    let first = r.corgit(&["commit", "-m", "one"]);
    r.corgit(&["tag", "-a", "release", "-m", "tag"]);
    r.same(&["rev-parse", "release^{}"]);
    r.corgit(&["switch", "-c", "next"]);
    r.same(&["rev-parse", "HEAD@{1}"]);
    fs::write(&file, "two\n").unwrap();
    r.corgit(&["add", "a.txt"]);
    let second = r.corgit(&["commit", "-m", "two"]);
    assert_eq!(r.corgit(&["rev-parse", "next@{1}"]), first);
    assert_eq!(r.git(&["rev-parse", "HEAD@{1}"]), first);
    assert_eq!(
        r.git(&["log", "-1", "--format=%an <%ae>"]),
        b"Developer Name <developer@example.invalid>\n"
    );
    let entries = String::from_utf8(r.corgit(&["reflog"])).unwrap();
    assert!(entries.contains("HEAD@{0}: commit: two"), "{entries}");
    assert!(entries.contains("HEAD@{1}: checkout: moving from main to next"));
    r.corgit(&["reset", "--soft", "HEAD^"]);
    assert_eq!(r.git(&["rev-parse", "next@{1}"]), second);
    assert_eq!(r.corgit(&["rev-parse", "@{1}"]), second);
    r.same(&["status", "--porcelain"]);
    r.corgit(&["reset", "--mixed", "HEAD@{1}"]);
    assert_eq!(r.git(&["rev-parse", "HEAD"]), second);
    r.corgit(&["switch", "main"]);
    r.corgit(&["branch", "-D", "next"]);
    assert!(!r.0.join(".git/logs/refs/heads/next").exists());
    r.same(&["rev-parse", "HEAD@{1}"]);
    r.git(&["fsck", "--strict"]);
}

#[test]
fn busy_head_log_leaves_no_phantom_commit_or_branch_log() {
    let r = Scratch::new();
    r.corgit(&["init"]);
    fs::write(r.0.join("file"), "contents").unwrap();
    r.corgit(&["add", "file"]);
    fs::create_dir_all(r.0.join(".git/logs")).unwrap();
    let lock = r.0.join(".git/logs/HEAD.lock");
    fs::write(&lock, "other writer").unwrap();
    r.reject(&["commit", "--author", "A <a@example.invalid>", "-m", "busy"]);
    assert_eq!(fs::read(lock).unwrap(), b"other writer");
    for rel in [
        "HEAD.lock",
        "index.lock",
        "logs/HEAD",
        "refs/heads/main",
        "logs/refs/heads/main",
        "logs/refs/heads/main.lock",
    ] {
        assert!(!r.0.join(".git").join(rel).exists(), "{rel}");
    }
    r.same(&["status", "--porcelain"]);
}

#[test]
fn batch_objects_match_git_with_binary_data_and_unterminated_input() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let r = Scratch::new();
    r.corgit(&["init"]);
    fs::write(r.0.join("file"), [0u8, 255, b'\n', 0]).unwrap();
    r.corgit(&[
        "commit",
        "--author",
        "Test <test@example.invalid>",
        "-m",
        "binary",
        "file",
    ]);
    for flag in ["--batch", "--batch-check"] {
        let read = |program: &str| {
            let mut p = Command::new(program)
                .current_dir(&r.0)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .env("HOME", &r.0)
                .args(["cat-file", flag, "--buffer"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            p.stdin
                .take()
                .unwrap()
                .write_all(b"HEAD\nHEAD:file\nmissing-blob\nHEAD^{tree}")
                .unwrap();
            let result = p.wait_with_output().unwrap();
            assert!(result.status.success());
            result.stdout
        };
        assert_eq!(read(env!("CARGO_BIN_EXE_corgit")), read("git"));
    }
}

#[test]
fn remote_overrides_and_existing_upstream_fail_before_push() {
    let r = Scratch::new();
    r.corgit(&["init"]);
    r.commit();
    r.corgit(&["init", "--bare", "sink"]);
    r.corgit(&["remote", "add", "other", "sink"]);
    r.git(&["config", "remote.other.pushurl", "alternate"]);
    r.reject(&["push", "other", "main"]);
    r.git(&["config", "--unset", "remote.other.pushurl"]);
    r.git(&["config", "branch.main.remote", "different"]);
    r.reject(&["push", "-u", "other", "main"]);
    assert!(!r.0.join("sink/refs/heads/main").exists());
}
