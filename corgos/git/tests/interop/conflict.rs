use super::{faults::Inject, fs, Scratch, AUTHOR};
use corgos_git::Error;
use std::{env, process::Command};

const PRIVATE: &str = ".git/CORGIT_RESOLVE";
const MERGE: &[&str] = &[
    "merge",
    "--resolve",
    "--author",
    AUTHOR,
    "-m",
    "combine\n\ndetails",
    "topic",
];

fn put(repo: &Scratch, name: &str, data: impl AsRef<[u8]>) {
    fs::write(repo.0.join(name), data).unwrap();
}

fn read(repo: &Scratch, name: &str) -> Vec<u8> {
    fs::read(repo.0.join(name)).unwrap()
}

fn snapshot(repo: &Scratch) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        repo.git(&["rev-parse", "HEAD"]),
        read(repo, ".git/index"),
        read(repo, "shared"),
    )
}

fn divergent() -> Scratch {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    put(&repo, "shared", "base\n");
    put(&repo, "unrelated", "untouched\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "base"]);
    repo.git(&["checkout", "-b", "topic"]);
    put(&repo, "shared", "topic\n");
    put(&repo, "additional", "auto\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "remote"]);
    repo.git(&["checkout", "main"]);
    put(&repo, "shared", "main\n");
    repo.git(&["commit", "-am", "local"]);
    repo
}

// Native Git as an independent reader of Corgit's private v2 index.
// No working files, metadata, configuration or hooks outside the fixture.
fn alternate(repo: &Scratch, args: &[&str]) -> Vec<u8> {
    let result = Command::new("git")
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap())
        .env("HOME", &repo.0)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_INDEX_FILE", repo.0.join(PRIVATE))
        .env("GIT_OPTIONAL_LOCKS", "0")
        .current_dir(&repo.0)
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    result.stdout
}

#[test]
fn merge_conflict_stages_match_git_and_continue_publishes_only_chosen_contents() {
    let r = divergent();
    assert!(!r
        .command("git", &["merge", "--no-commit", "topic"])
        .status
        .success());
    let stages = r.git(&["ls-files", "-s"]);
    let unresolved = r.git(&["ls-files", "-u"]);
    r.git(&["merge", "--abort"]);
    r.git(&["gc", "--quiet"]);
    put(&r, "unrelated", "local work\n");
    let before = snapshot(&r);
    r.reject(&["merge", "--author", AUTHOR, "-m", "combine", "topic"]);
    assert_eq!(snapshot(&r), before);
    assert!(!r.0.join(PRIVATE).exists());

    r.reject(MERGE);
    assert_eq!(snapshot(&r), before);
    assert!(!r.0.join("additional").exists());
    assert_eq!(r.corgit(&["status", "--porcelain"]), b"UU shared\n");
    assert_eq!(r.corgit(&["ls-files", "--unmerged"]), unresolved);
    assert_eq!(alternate(&r, &["ls-files", "-u"]), unresolved);
    assert_eq!(r.corgit(&["ls-files", "-s"]), stages);
    assert_eq!(alternate(&r, &["ls-files", "-s"]), stages);
    assert!(r.git(&["ls-files", "-u"]).is_empty());

    for args in [
        &["merge", "--continue"][..],
        &["rebase", "--abort"],
        &["add", "shared"],
        &["commit", "--author", AUTHOR, "-m", "wrong", "unrelated"],
        &["switch", "topic"],
        &["reset", "--mixed", "HEAD"],
        &["restore", "shared"],
        &["resolve", "--file", "../outside", "shared"],
        &["resolve", "--ours", ".git/config"],
        &["resolve", "--file", ".git/HEAD", "shared"],
        &["resolve", "--ours", "additional"],
    ] {
        r.reject(args);
    }
    assert_eq!(r.corgit(&["resolve", "--show-base", "shared"]), b"base\n");
    assert_eq!(r.corgit(&["resolve", "--show-ours", "shared"]), b"main\n");
    assert_eq!(
        r.corgit(&["resolve", "--show-theirs", "shared"]),
        b"topic\n"
    );
    let marked = r.corgit(&["resolve", "--markers", "shared"]);
    assert_eq!(
        marked,
        b"<<<<<<< ours\nmain\n||||||| base\nbase\n=======\ntopic\n>>>>>>> theirs\n"
    );
    put(&r, "scratch", &marked);
    r.reject(&["resolve", "--file", "scratch", "shared"]);
    put(&r, "scratch", "combined\n");
    r.corgit(&["resolve", "--file", "scratch", "shared"]);
    assert!(r.corgit(&["ls-files", "-u"]).is_empty());
    assert!(alternate(&r, &["ls-files", "-u"]).is_empty());
    assert_eq!(snapshot(&r), before);
    put(&r, "scratch", "after resolution\n");
    r.corgit(&["merge", "--continue"]);
    assert!(!r.0.join(PRIVATE).exists());
    assert_eq!(read(&r, "shared"), b"combined\n");
    assert_eq!(read(&r, "additional"), b"auto\n");
    assert_eq!(read(&r, "unrelated"), b"local work\n");
    assert_eq!(read(&r, "scratch"), b"after resolution\n");
    assert_eq!(r.git(&["rev-parse", "HEAD^1"]), before.0);
    assert_eq!(
        r.git(&["rev-parse", "HEAD^2"]),
        r.git(&["rev-parse", "topic"])
    );
    assert_eq!(r.git(&["rev-parse", "ORIG_HEAD"]), before.0);
    assert_eq!(
        r.git(&["show", "-s", "--format=%B"]),
        b"combine\n\ndetails\n\n"
    );
    r.same(&["status", "--porcelain"]);
    r.git(&["fsck", "--strict"]);
}

#[test]
fn multiple_add_delete_and_binary_conflicts_round_trip_with_native_index() {
    let r = Scratch::new();
    r.corgit(&["init"]);
    r.git(&["config", "user.name", "Developer"]);
    r.git(&["config", "user.email", "dev@example.invalid"]);
    put(&r, "deleted local", "gone here");
    put(&r, "deleted-away", "gone there");
    put(&r, "binary", b"\0base");
    r.git(&["add", "."]);
    r.git(&["commit", "-m", "base"]);
    r.git(&["checkout", "-b", "topic"]);
    r.git(&["rm", "deleted-away"]);
    put(&r, "deleted local", "survives in topic");
    put(&r, "added", "brand new in topic\n");
    put(&r, "binary", b"\0topic");
    r.git(&["add", "-A"]);
    r.git(&["commit", "-m", "topic"]);
    r.git(&["checkout", "main"]);
    r.git(&["rm", "deleted local"]);
    put(&r, "deleted-away", "survives in main");
    put(&r, "added", "brand new in main\n");
    put(&r, "binary", b"\0main");
    r.git(&["add", "-A"]);
    r.git(&["commit", "-m", "main"]);
    assert!(!r
        .command(
            "git",
            &["-c", "merge.renames=false", "merge", "--no-commit", "topic"]
        )
        .status
        .success());
    let stages = r.git(&["ls-files", "-u", "-z"]);
    let status = r.git(&["status", "--porcelain"]);
    r.git(&["merge", "--abort"]);
    r.reject(&["merge", "--resolve", "-m", "combined", "topic"]);
    assert_eq!(r.corgit(&["ls-files", "-u", "-z"]), stages);
    assert_eq!(alternate(&r, &["ls-files", "-u", "-z"]), stages);
    assert_eq!(r.corgit(&["status", "--porcelain"]), status);
    r.reject(&["resolve", "--markers", "binary"]);
    r.reject(&["resolve", "--show-base", "added"]);
    r.reject(&["resolve", "--ours", "deleted local"]);
    r.reject(&["resolve", "--theirs", "deleted-away"]);
    assert_eq!(
        r.corgit(&["resolve", "--show-theirs", "binary"]),
        b"\0topic"
    );
    r.corgit(&["resolve", "--ours", "added"]);
    r.corgit(&["resolve", "--theirs", "binary"]);
    r.corgit(&["resolve", "--delete", "deleted-away"]);
    r.reject(&["merge", "--continue"]);
    r.corgit(&["resolve", "--theirs", "deleted local"]);
    let final_index = alternate(&r, &["ls-files", "-s"]);
    r.corgit(&["merge", "--continue"]);
    assert_eq!(r.git(&["ls-files", "-s"]), final_index);
    assert_eq!(read(&r, "added"), b"brand new in main\n");
    assert_eq!(read(&r, "deleted local"), b"survives in topic");
    assert_eq!(read(&r, "binary"), b"\0topic");
    assert!(!r.0.join("deleted-away").exists());
    assert!(r.git(&["status", "--porcelain"]).is_empty());
    r.git(&["fsck", "--strict"]);
}

fn replay() -> Scratch {
    let r = Scratch::new();
    r.corgit(&["init"]);
    for name in ["shared", "other"] {
        put(&r, name, "initial\n");
    }
    r.git(&["add", "."]);
    r.git(&["commit", "-m", "base"]);
    r.git(&["checkout", "-b", "topic"]);
    for (name, data) in [
        ("early", "early"),
        ("shared", "topic 1"),
        ("other", "topic 2"),
        ("late", "late"),
    ] {
        put(&r, name, format!("{data}\n"));
        r.git(&["add", name]);
        r.git(&["commit", "-m", data]);
    }
    r.git(&["checkout", "main"]);
    put(&r, "shared", "upstream 1\n");
    put(&r, "other", "upstream 2\n");
    r.git(&["commit", "-am", "upstream"]);
    r.git(&["checkout", "topic"]);
    r
}

#[test]
fn rebase_can_stop_twice_with_native_stage_order_and_no_intermediate_checkout() {
    let r = replay();
    assert!(!r.command("git", &["rebase", "main"]).status.success());
    let expected = r.git(&["ls-files", "-u"]);
    r.git(&["rebase", "--abort"]);
    let before = snapshot(&r);
    r.reject(&["rebase", "--author", AUTHOR, "main"]);
    assert!(!r.0.join(PRIVATE).exists());
    r.reject(&["rebase", "--resolve", "--author", AUTHOR, "main"]);
    assert_eq!(r.corgit(&["ls-files", "-u"]), expected);
    assert_eq!(
        r.corgit(&["resolve", "--show-ours", "shared"]),
        b"upstream 1\n"
    );
    assert_eq!(
        r.corgit(&["resolve", "--show-theirs", "shared"]),
        b"topic 1\n"
    );
    assert_eq!(snapshot(&r), before);
    r.corgit(&["resolve", "--theirs", "shared"]);
    r.reject(&["rebase", "--continue"]);
    assert_eq!(snapshot(&r), before);
    assert_eq!(r.corgit(&["status", "--porcelain"]), b"UU other\n");
    assert_eq!(
        r.corgit(&["resolve", "--show-ours", "other"]),
        b"upstream 2\n"
    );
    assert_eq!(
        r.corgit(&["resolve", "--show-theirs", "other"]),
        b"topic 2\n"
    );
    r.corgit(&["resolve", "--ours", "other"]);
    r.corgit(&["rebase", "--continue"]);
    assert_eq!(r.git(&["rev-parse", "ORIG_HEAD"]), before.0);
    assert_eq!(
        r.git(&["merge-base", "topic", "main"]),
        r.git(&["rev-parse", "main"])
    );
    assert_eq!(
        r.git(&["log", "--reverse", "--format=%s", "main..HEAD"]),
        b"early\ntopic 1\nlate\n"
    );
    assert_eq!(
        r.git(&["show", "-s", "--format=%an %ae %at", "HEAD^"]),
        r.git(&["show", "-s", "--format=%an %ae %at", "ORIG_HEAD~2"])
    );
    assert_eq!(read(&r, "shared"), b"topic 1\n");
    assert_eq!(read(&r, "other"), b"upstream 2\n");
    assert!(r.git(&["status", "--porcelain"]).is_empty());
    r.git(&["fsck", "--strict"]);
}

fn fail(r: &Scratch, target: &str, replace: Option<Vec<u8>>, command: &[&str]) -> Error {
    let fs = Inject {
        target: r.0.join(target).to_str().unwrap().into(),
        replace,
    };
    let mut args = vec!["-C", r.0.to_str().unwrap()];
    args.extend_from_slice(command);
    corgos_git::run(&fs, &args, &mut |_| Ok(())).unwrap_err()
}

const CONTINUE: &[&str] = &["merge", "--continue"];
const THEIRS: &[&str] = &["resolve", "--theirs", "shared"];

#[test]
fn failed_private_index_updates_and_checkout_are_retryable() {
    let r = divergent();
    let original = snapshot(&r);
    assert_eq!(
        fail(&r, PRIVATE, None, MERGE),
        Error::Unsupported("atomic rename")
    );
    assert_eq!(snapshot(&r), original);
    assert!(!r.0.join(PRIVATE).exists());
    r.reject(MERGE);
    let paused = read(&r, PRIVATE);
    assert_eq!(
        fail(&r, PRIVATE, None, THEIRS),
        Error::Unsupported("atomic rename")
    );
    assert_eq!(read(&r, PRIVATE), paused);
    r.corgit(THEIRS);
    let chosen = read(&r, PRIVATE);
    // Simulate another writer choosing theirs just before ours takes its lock.
    put(&r, PRIVATE, paused);
    assert_eq!(
        fail(
            &r,
            PRIVATE,
            Some(chosen.clone()),
            &["resolve", "--ours", "shared"]
        ),
        Error::Invalid("resolution changed during operation")
    );
    assert_eq!(read(&r, PRIVATE), chosen);
    for (name, err) in [
        (".git/index.lock", Error::Io),
        ("shared", Error::Unsupported("atomic rename")),
        (".git/refs/heads/main", Error::Unsupported("atomic rename")),
    ] {
        assert_eq!(fail(&r, name, None, CONTINUE), err);
        assert_eq!(snapshot(&r), original);
        assert_eq!(read(&r, PRIVATE), chosen);
        for path in [
            "additional",
            ".corgit-old-shared",
            ".corgit-new-shared",
            ".git/index.lock",
            ".git/HEAD.lock",
            ".git/CORGIT_RESOLVE.lock",
            ".git/refs/heads/main.lock",
        ] {
            assert!(!r.0.join(path).exists(), "{path}");
        }
    }
    r.corgit(CONTINUE);
    assert_eq!(read(&r, "shared"), b"topic\n");
    assert!(!r.0.join(PRIVATE).exists());
    r.git(&["fsck", "--strict"]);
}

#[test]
fn post_publication_index_failure_keeps_recovery_lock_and_never_replays() {
    let r = divergent();
    let original = snapshot(&r);
    r.reject(MERGE);
    r.corgit(THEIRS);
    let new_index = alternate(&r, &["ls-files", "-s"]);
    let Error::IndexPending(id) = fail(&r, ".git/index", None, CONTINUE) else {
        panic!("failed to retain final index");
    };
    assert_eq!(r.git(&["rev-parse", "HEAD"]), format!("{id}\n").as_bytes());
    assert_eq!(r.git(&["rev-parse", "HEAD^"]), original.0);
    assert_eq!(read(&r, ".git/index"), original.1);
    assert_eq!(read(&r, "shared"), b"topic\n");
    let recovery = read(&r, ".git/index.lock");
    r.reject(CONTINUE);
    r.corgit(&["merge", "--abort"]);
    assert_eq!(read(&r, ".git/index.lock"), recovery);
    assert_eq!(r.git(&["rev-parse", "HEAD"]), format!("{id}\n").as_bytes());
    fs::rename(r.0.join(".git/index.lock"), r.0.join(".git/index")).unwrap();
    assert_eq!(r.git(&["ls-files", "-s"]), new_index);
    assert!(r.git(&["status", "--porcelain"]).is_empty());
}

#[test]
fn continuation_checks_branch_name_tip_index_worktree_and_untracked_obstructions() {
    let r = divergent();
    r.git(&["branch", "alias"]);
    let original = snapshot(&r);
    for path in ["additional", "shared"] {
        put(&r, path, "my work\n");
        r.reject(MERGE);
        assert!(!r.0.join(PRIVATE).exists());
        assert_eq!(read(&r, path), b"my work\n");
        if path == "additional" {
            fs::remove_file(r.0.join(path)).unwrap();
        } else {
            put(&r, path, &original.2);
        }
    }
    r.reject(MERGE);
    r.corgit(&["resolve", "--ours", "shared"]);
    let chosen = read(&r, PRIVATE);
    r.git(&["symbolic-ref", "HEAD", "refs/heads/alias"]);
    r.reject(CONTINUE);
    r.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
    r.git(&["commit", "--allow-empty", "-m", "competing writer"]);
    r.reject(CONTINUE);
    r.git(&["update-ref", "refs/heads/main", "alias"]);
    put(&r, "unrelated", "newly staged\n");
    r.git(&["add", "unrelated"]);
    let staged = snapshot(&r);
    r.reject(CONTINUE);
    assert_eq!(snapshot(&r), staged);
    r.git(&["restore", "--staged", "unrelated"]);
    put(&r, "additional", "untracked\n");
    r.reject(CONTINUE);
    assert_eq!(read(&r, "additional"), b"untracked\n");
    fs::remove_file(r.0.join("additional")).unwrap();
    // Even choosing the original version requires rechecking this path.
    put(&r, "shared", "post-selection edits\n");
    r.reject(CONTINUE);
    assert_eq!(read(&r, PRIVATE), chosen);
    assert_eq!(read(&r, "shared"), b"post-selection edits\n");
    assert_eq!(read(&r, "unrelated"), b"newly staged\n");
    put(&r, "shared", &original.2);
    r.corgit(CONTINUE);
    assert_eq!(read(&r, "shared"), original.2);
    assert_eq!(read(&r, "unrelated"), b"newly staged\n");
    assert_eq!(r.git(&["rev-parse", "HEAD^1"]), original.0);
}

#[test]
fn rebase_abort_preserves_changed_branch_index_and_edits_after_second_pause() {
    let r = replay();
    r.reject(&["rebase", "--resolve", "--author", AUTHOR, "main"]);
    r.corgit(THEIRS);
    r.reject(&["rebase", "--continue"]);
    let status = String::from_utf8(r.corgit(&["status"])).unwrap();
    assert!(status.contains("Ours is upstream"));
    assert!(status.contains("UU other"));
    assert!(status.contains("rebase --abort"));
    r.git(&["checkout", "-b", "different"]);
    put(&r, "shared", "staged edit\n");
    r.git(&["add", "shared"]);
    put(&r, "other", "unstaged edit\n");
    let staged = snapshot(&r);
    let paused = read(&r, PRIVATE);
    r.reject(&["resolve", "--ours", "other"]);
    r.reject(&["merge", "--abort"]);
    assert_eq!(read(&r, PRIVATE), paused);
    r.corgit(&["rebase", "--abort"]);
    r.reject(&["rebase", "--abort"]);
    assert!(!r.0.join(PRIVATE).exists());
    assert_eq!(snapshot(&r), staged);
    assert_eq!(read(&r, "other"), b"unstaged edit\n");
    assert_eq!(r.git(&["branch", "--show-current"]), b"different\n");
    r.same(&["status", "--porcelain"]);
}

#[test]
fn invalid_or_locked_state_and_symlink_sources_fail_closed() {
    let r = divergent();
    let original = snapshot(&r);
    r.reject(MERGE);
    let paused = read(&r, PRIVATE);
    let mut invalid = paused.clone();
    invalid[12] ^= 1;
    put(&r, PRIVATE, &invalid);
    r.reject(&["status"]);
    r.reject(&["merge", "--abort"]);
    r.reject(&["commit", "--author", AUTHOR, "-m", "oops"]);
    assert_eq!(read(&r, PRIVATE), invalid);
    put(&r, PRIVATE, &paused);
    let lock = ".git/CORGIT_RESOLVE.lock";
    put(&r, lock, "another writer");
    r.reject(THEIRS);
    r.reject(&["merge", "--abort"]);
    assert_eq!(read(&r, lock), b"another writer");
    fs::remove_file(r.0.join(lock)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(".git", r.0.join("link")).unwrap();
        r.reject(&["resolve", "--file", "link/HEAD", "shared"]);
        symlink(".git/HEAD", r.0.join("source")).unwrap();
        r.reject(&["resolve", "--file", "source", "shared"]);
        fs::rename(r.0.join(PRIVATE), r.0.join("paused")).unwrap();
        symlink("../paused", r.0.join(PRIVATE)).unwrap();
        r.reject(&["status"]);
        r.reject(THEIRS);
        r.reject(&["merge", "--abort"]);
        fs::rename(r.0.join("paused"), r.0.join(PRIVATE)).unwrap();
    }
    assert_eq!(read(&r, PRIVATE), paused);
    assert_eq!(snapshot(&r), original);
    r.corgit(&["merge", "--abort"]);
    assert_eq!(snapshot(&r), original);
}

#[test]
fn diff3_template_matches_git_and_keeps_clean_edits_and_final_newline_state() {
    let r = Scratch::new();
    r.corgit(&["init"]);
    let base = "top\na\nb\nfirst\nc\nd\nsecond\ne\nf\nbottom";
    let ours = "ours top\na\nb\nours 1\nc\nd\nours 2\ne\nf\nbottom";
    let theirs = "top\na\nb\ntheirs 1\nc\nd\ntheirs 2\ne\nf\ntheirs bottom";
    put(&r, "shared", base);
    r.git(&["add", "."]);
    r.git(&["commit", "-m", "base"]);
    r.git(&["checkout", "-b", "topic"]);
    put(&r, "shared", theirs);
    r.git(&["commit", "-am", "theirs"]);
    r.git(&["checkout", "main"]);
    put(&r, "shared", ours);
    r.git(&["commit", "-am", "ours"]);
    r.reject(MERGE);
    for (name, data) in [("base", base), ("ours", ours), ("theirs", theirs)] {
        put(&r, name, data);
    }
    let native = r.command(
        "git",
        &["merge-file", "-p", "--diff3", "ours", "base", "theirs"],
    );
    assert_eq!(native.status.code(), Some(2));
    let template = r.corgit(&["resolve", "--markers", "shared"]);
    assert_eq!(template, native.stdout);
    let crlf = String::from_utf8(template).unwrap().replace('\n', "\r\n");
    put(&r, "scratch", crlf);
    r.reject(&["resolve", "--file", "scratch", "shared"]);
    assert_eq!(read(&r, "shared"), ours.as_bytes());
}

#[test]
fn resolving_an_executable_uses_the_selected_mode_and_content() {
    let r = divergent();
    r.reject(MERGE);
    put(&r, "script", "#!/bin/sh\nexit 0\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(r.0.join("script"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    r.corgit(&["resolve", "--file", "script", "shared"]);
    let status = String::from_utf8(r.corgit(&["status"])).unwrap();
    assert!(status.contains("All conflicts resolved"));
    assert!(status.contains("merge --continue"));
    r.corgit(CONTINUE);
    let listing = r.git(&["ls-files", "-s", "shared"]);
    #[cfg(unix)]
    assert!(listing.starts_with(b"100755 "));
    #[cfg(not(unix))]
    assert!(listing.starts_with(b"100644 "));
    assert_eq!(read(&r, "shared"), read(&r, "script"));
}

#[test]
fn no_pause_on_clean_integrations_or_unsupported_directory_conflicts() {
    let r = super::diverged();
    r.corgit(&[
        "merge",
        "--resolve",
        "--no-ff",
        "--author",
        AUTHOR,
        "-m",
        "clean",
        "topic",
    ]);
    assert!(!r.0.join(PRIVATE).exists());
    assert_eq!(read(&r, "lines"), b"ONE\ntwo\nthree\nfour\nFIVE\n");
    assert!(r.corgit(&["ls-files", "-u"]).is_empty());
    r.reject(CONTINUE);
    r.reject(&["merge", "--abort"]);
    let r = divergent();
    // 'shared' is resolvable but 'additional' is a file on topic and a
    // directory on main. There must be no partially accepted operation.
    fs::create_dir(r.0.join("additional")).unwrap();
    put(&r, "additional/item", "directory content");
    r.git(&["add", "."]);
    r.git(&["commit", "-m", "directory"]);
    let original = snapshot(&r);
    r.reject(MERGE);
    assert_eq!(snapshot(&r), original);
    assert!(!r.0.join(PRIVATE).exists());
    assert_eq!(read(&r, "additional/item"), b"directory content");
}

#[test]
fn new_missing_objects_or_native_operations_block_continuation_without_advancing() {
    let r = divergent();
    let original = snapshot(&r);
    r.reject(MERGE);
    put(&r, "scratch", "unique resolution");
    r.corgit(&["resolve", "--file", "scratch", "shared"]);
    let chosen = read(&r, PRIVATE);
    put(&r, ".git/MERGE_HEAD", r.git(&["rev-parse", "topic"]));
    r.reject(CONTINUE);
    fs::remove_file(r.0.join(".git/MERGE_HEAD")).unwrap();
    // Native pruning or object storage errors must never result in a
    // published commit pointing to a missing selected blob.
    let id = String::from_utf8(r.git(&["hash-object", "scratch"])).unwrap();
    let id = id.trim();
    let blob = r.0.join(".git/objects").join(&id[..2]).join(&id[2..]);
    let held = r.0.join("held");
    fs::rename(&blob, &held).unwrap();
    r.reject(CONTINUE);
    assert_eq!(snapshot(&r), original);
    assert_eq!(read(&r, PRIVATE), chosen);
    fs::rename(held, blob).unwrap();
    r.corgit(CONTINUE);
    assert_eq!(read(&r, "shared"), b"unique resolution");
    r.git(&["fsck", "--strict"]);
}
