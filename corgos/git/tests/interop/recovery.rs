use super::{fs, Scratch};

#[test]
fn file_size_diagnostic_requires_a_known_limit_and_a_crossing_write() {
    use super::host::err;
    use corgos_git::Error;
    use std::io::ErrorKind;

    let limit = 64 * 1024 * 1024;
    let offset = limit as i64 - 1;
    assert_eq!(Error::write_quota(offset, 1, limit), Error::Quota);
    assert_eq!(Error::write_quota(offset, 2, 0), Error::Quota);
    assert_eq!(Error::write_quota(-1, 2, limit), Error::Quota);
    let crossed = Error::write_quota(offset, 2, limit);
    assert_eq!(crossed, Error::FileSizeLimit(limit));
    assert!(crossed.to_string().contains("64 MiB"));
    assert_eq!(err(ErrorKind::QuotaExceeded.into()), Error::Quota);
    assert_eq!(err(ErrorKind::StorageFull.into()), Error::NoSpace);
    assert_eq!(err(ErrorKind::OutOfMemory.into()), Error::OutOfMemory);
}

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
fn buffered_reads_preserve_order_and_stop_on_corrupt_loose_overrides() {
    use super::host::Host;
    use corgos_git::{Error, Fs, Kind, Object, Repository};
    use std::{io::Write, process::Command};

    let r = Scratch::new();
    r.corgit(&["init"]);
    r.commit();
    r.git(&["repack", "-ad"]);
    let input = r.0.join("requests");
    let run = |program: &str, args: &[&str]| {
        Command::new(program)
            .current_dir(&r.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &r.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .stdin(fs::File::open(&input).unwrap())
            .output()
            .unwrap()
    };
    // Cross the 100k-object threshold with a real, compact file-backed
    // pack next to the small in-memory pack containing HEAD.
    let big = Object {
        kind: Kind::Blob,
        data: vec![0xff; 1024 * 1024 + 1],
    };
    let mut stream = Vec::new();
    for i in 0..100_001 {
        writeln!(stream, "blob\ndata 6\n{i:06}").unwrap();
    }
    writeln!(stream, "blob\ndata {}", big.data.len()).unwrap();
    stream.extend_from_slice(&big.data);
    stream.push(b'\n');
    fs::write(&input, stream).unwrap();
    assert!(run("git", &["fast-import", "--quiet"]).status.success());

    let id = |data: &[u8]| {
        Object {
            kind: Kind::Blob,
            data: data.to_vec(),
        }
        .id()
        .unwrap()
    };
    let first = id(b"000001");
    let last = id(b"100000");
    let large = big.id().unwrap();
    let warm = format!("{first}\n").repeat(650);
    let mut requests = warm.clone();
    requests.push_str(&format!("{large}\n{large}\nHEAD\nHEAD:hello.txt\n"));
    requests.push_str(&format!("{last}\n{first}\n{}\n", "A".repeat(40)).repeat(98));
    requests.push_str(&last.to_string().to_uppercase());
    fs::write(&input, &requests).unwrap();
    let corgit = env!("CARGO_BIN_EXE_corgit");
    for flag in ["--batch", "--batch-check"] {
        let args = ["cat-file", flag, "--buffer"];
        let git = run("git", &args);
        let ours = run(corgit, &args);
        assert!(git.status.success() && ours.status.success());
        assert_eq!(git.stdout.len(), ours.stdout.len());
        assert!(git.stdout == ours.stdout);
    }

    // Abort while multiple workers may be waiting to hand off large bodies.
    if cfg!(unix) && std::thread::available_parallelism().is_ok_and(|n| n.get() > 1) {
        let repo = Repository::open(&Host, r.0.to_str().unwrap()).unwrap();
        for _ in 0..128 {
            repo.object(first).unwrap();
        }
        let mut reader = Host.batch_reader(&repo).unwrap();
        assert_eq!(
            reader.read(&[large; 16], &mut |_| Err(Error::Quota)),
            Err(Error::Quota)
        );
        assert_eq!(reader.read(&[first], &mut |_| Ok(())), Err(Error::Io));
    }

    let corrupt = last.to_string();
    let dir = r.0.join(".git/objects").join(&corrupt[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&corrupt[2..]), b"broken").unwrap();
    fs::write(&input, format!("{warm}{last}\n{first}\n")).unwrap();
    let failed = run(corgit, &["cat-file", "--batch-check", "--buffer"]);
    assert!(!failed.status.success());
    assert_eq!(
        failed.stdout,
        format!("{first} blob 6\n").repeat(650).as_bytes()
    );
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
