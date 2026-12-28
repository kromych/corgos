use super::{fs, Scratch, AUTHOR};

#[test]
fn untracked_status_respects_path_depth_and_last_option() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    fs::create_dir_all(repo.0.join("src/deep")).unwrap();
    fs::write(repo.0.join("src/deep/new"), "new").unwrap();
    for path in [".", "src", "src/deep", "src/deep/new"] {
        repo.same(&["status", "--porcelain", "--", path]);
    }
    repo.same(&["status", "--porcelain", "-uno", "-uall"]);
    repo.same(&["status", "--porcelain", "-uall", "-uno"]);
}

#[test]
fn ignore_bom_and_escaped_spaces_match_native_git() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    fs::write(repo.0.join(".gitignore"), "\u{feff}first\nspace\\   \nplain   \n").unwrap();
    for name in ["first", "space", "space ", "plain", "plain "] {
        fs::write(repo.0.join(name), "file").unwrap();
    }
    repo.same(&["status", "--porcelain"]);
    repo.corgit(&["add", "."]);
    assert_eq!(repo.git(&["ls-files"]), b".gitignore\nplain \nspace\n");
}

#[test]
fn stage_then_edit_commits_the_index_and_keeps_the_worktree() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    let file = repo.0.join("hello.txt");
    fs::write(&file, "line 1\nline 2\n").unwrap();
    repo.corgit(&["add", "hello.txt"]);
    fs::write(&file, "line 1\nline 3\n").unwrap();
    repo.same(&["status", "--porcelain"]);
    repo.same(&["ls-files", "--stage"]);
    repo.same(&["diff", "--cached"]);
    repo.same(&["diff"]);
    repo.same(&["write-tree"]);
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "first"]);
    assert_eq!(repo.git(&["show", "HEAD:hello.txt"]), b"line 1\nline 2\n");
    assert_eq!(fs::read(&file).unwrap(), b"line 1\nline 3\n");
    repo.same(&["status", "--porcelain"]);
    repo.same(&["diff", "--name-only"]);
    repo.same(&["diff", "--cached"]);
    repo.reject(&["commit", "--author", AUTHOR, "-m", "no staged work"]);
    repo.corgit(&["restore", "--", "hello.txt"]);
    assert_eq!(fs::read(&file).unwrap(), b"line 1\nline 2\n");
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn explicit_files_commit_and_soft_and_mixed_reset_preserve_unrelated_work() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    fs::write(repo.0.join("other"), "staged").unwrap();
    repo.git(&["add", "other"]);
    fs::write(repo.0.join("hello.txt"), "edited").unwrap();
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "select", "hello.txt"]);
    assert_eq!(repo.git(&["show", "HEAD:hello.txt"]), b"edited");
    assert_eq!(repo.git(&["diff", "--cached", "--name-only"]), b"other\n");
    repo.same(&["status", "--porcelain"]);
    repo.corgit(&["restore", "--staged", "other"]);
    repo.same(&["status", "--porcelain"]);
    let tip = String::from_utf8(repo.git(&["rev-parse", "HEAD^"])).unwrap();
    let old = fs::read(repo.0.join(".git/index")).unwrap();
    repo.corgit(&["reset", "--soft", tip.trim()]);
    assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), old);
    repo.same(&["status", "--porcelain"]);
    repo.corgit(&["reset", "--mixed", "HEAD"]);
    repo.same(&["status", "--porcelain"]);
    assert_eq!(fs::read(repo.0.join("hello.txt")).unwrap(), b"edited");
    repo.corgit(&["add", "-u"]);
    assert_eq!(
        repo.git(&["diff", "--cached", "--name-only"]),
        b"hello.txt\n"
    );
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn directory_add_ignore_and_update_match_native_git() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    fs::create_dir_all(repo.0.join("src/deep")).unwrap();
    fs::create_dir_all(repo.0.join("target")).unwrap();
    for (name, data) in [
        (".gitignore", "/target/\n**/*.o\n!keep.o\n"),
        ("target/temporary", "ignored"),
        ("src/.gitignore", "*.bin\n!named.bin\n"),
        ("src/keep.o", "keep"),
        ("src/deep/file.o", "skip"),
        ("src/a", "hello"),
        ("src/skip.bin", "ignored"),
        ("src/named.bin", "keep"),
        ("unselected", "other"),
    ] {
        fs::write(repo.0.join(name), data).unwrap();
    }
    repo.same(&["status", "--porcelain", "-uall"]);
    repo.same(&["status", "--porcelain"]);
    repo.reject(&["add", "src/a", "src/skip.bin"]);
    assert!(!repo.0.join(".git/index").exists());
    repo.corgit(&["add", "src/"]);
    assert_eq!(
        repo.git(&["ls-files"]),
        b"src/.gitignore\nsrc/a\nsrc/keep.o\nsrc/named.bin\n"
    );
    repo.corgit(&["add", "-A"]);
    let staged = repo.corgit(&["write-tree"]);
    repo.git(&["add", "-A"]);
    assert_eq!(repo.git(&["write-tree"]), staged);
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "directory"]);
    fs::remove_file(repo.0.join("src/a")).unwrap();
    fs::write(repo.0.join("src/named.bin"), "updated").unwrap();
    fs::write(repo.0.join("src/new"), "untracked").unwrap();
    repo.corgit(&["add", "-u", "src"]);
    repo.same(&["diff", "--cached", "--name-status"]);
    repo.same(&["status", "--porcelain"]);
    assert_eq!(
        repo.git(&["diff", "--cached", "--name-status"]),
        b"D\tsrc/a\nM\tsrc/named.bin\n"
    );
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn move_remove_and_restore_preserve_local_edits_and_respect_locks() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    let file = repo.0.join("hello.txt");
    fs::write(&file, "edited").unwrap();
    repo.reject(&["rm", "hello.txt"]);
    repo.reject(&["mv", "hello.txt", "out"]);
    assert_eq!(fs::read(&file).unwrap(), b"edited");
    let lock = repo.0.join(".git/index.lock");
    fs::write(&lock, b"busy").unwrap();
    repo.reject(&["restore", "hello.txt"]);
    repo.reject(&["add", "hello.txt"]);
    assert_eq!(fs::read(&file).unwrap(), b"edited");
    assert_eq!(fs::read(&lock).unwrap(), b"busy");
    fs::remove_file(lock).unwrap();
    repo.corgit(&["restore", "hello.txt"]);
    fs::write(repo.0.join("existing"), b"reserved").unwrap();
    repo.reject(&["mv", "hello.txt", "existing"]);
    repo.corgit(&["mv", "hello.txt", "moved"]);
    assert!(!file.exists());
    assert_eq!(fs::read(repo.0.join("moved")).unwrap(), b"hello\n");
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "move"]);
    repo.corgit(&["rm", "--cached", "moved"]);
    assert_eq!(repo.git(&["ls-files"]), b"");
    repo.corgit(&["restore", "--staged", "moved"]);
    repo.corgit(&["rm", "moved"]);
    assert!(!repo.0.join("moved").exists());
    repo.corgit(&["read-tree", "HEAD"]);
    repo.corgit(&["restore", "moved"]);
    assert_eq!(fs::read(repo.0.join("moved")).unwrap(), b"hello\n");
    assert_eq!(fs::read(repo.0.join("existing")).unwrap(), b"reserved");
    repo.git(&["fsck", "--strict"]);
}

#[cfg(unix)]
#[test]
fn working_scans_never_follow_a_replaced_parent_for_later_siblings() {
    use std::os::unix::fs::symlink;
    let repo = Scratch::new();
    let outside = Scratch::new();
    repo.corgit(&["init"]);
    let src = repo.0.join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    for path in ["before", "nested/a", "nested/b", "next"] {
        fs::write(src.join(path), "tracked\n").unwrap();
    }
    repo.git(&["add", "src"]);
    repo.git(&["commit", "-m", "nested files"]);
    // Zero the stat hints so the host takes the CorgOS content-check path.
    fs::remove_file(repo.0.join(".git/index")).unwrap();
    repo.git(&["read-tree", "HEAD"]);
    let target = outside.0.join("moved");
    fs::rename(src.join("nested"), &target).unwrap();
    symlink(&target, src.join("nested")).unwrap();
    fs::write(src.join("next"), "changed\n").unwrap();
    assert_eq!(
        repo.corgit(&["status", "--porcelain", "-uno"]),
        b" D src/nested/a\n D src/nested/b\n M src/next\n"
    );
    assert_eq!(
        repo.corgit(&["diff", "--name-status"]),
        b"D\tsrc/nested/a\nD\tsrc/nested/b\nM\tsrc/next\n"
    );
}

#[cfg(unix)]
#[test]
fn stage_relative_links_and_never_recurse_through_them() {
    use std::os::unix::fs::symlink;
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    fs::write(repo.0.join("file"), "contents").unwrap();
    symlink("file", repo.0.join("link")).unwrap();
    symlink(".git", repo.0.join("redirect")).unwrap();
    repo.reject(&["add", "redirect/HEAD"]);
    repo.reject(&["add", "-A"]);
    assert!(!repo.0.join(".git/index").exists());
    repo.corgit(&["add", "link"]);
    repo.reject(&["commit", "--author", AUTHOR, "-m", "not yet tracked"]);
    repo.corgit(&["add", "link", "file"]);
    repo.same(&["ls-files", "--stage"]);
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "link"]);
    assert_eq!(repo.git(&["show", "HEAD:link"]), b"file");
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn missing_blob_in_foreign_index_never_publishes_a_commit() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    let old = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100644",
        "a000000000000000000000000000000000000000",
        "missing",
    ]);
    let staged = fs::read(repo.0.join(".git/index")).unwrap();
    repo.reject(&["commit", "--author", AUTHOR, "-m", "missing"]);
    repo.reject(&["write-tree"]);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), old);
    assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), staged);
}

#[test]
fn diff_round_trips_multihunk_missing_final_newline_and_binary_changes() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    let original = (0..30).map(|n| format!("{n}\n")).collect::<String>();
    let path = repo.0.join("lines");
    fs::write(&path, &original).unwrap();
    fs::write(repo.0.join("binary"), b"\0binary").unwrap();
    repo.corgit(&["add", "."]);
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "initial"]);
    let changed = original
        .replacen("1\n", "first\nnext\n", 1)
        .replace("22\n", "")
        .replace("29\n", "last");
    fs::write(&path, &changed).unwrap();
    fs::write(repo.0.join("binary"), b"\0different").unwrap();
    let patch = repo.corgit(&["diff", "--", "lines"]);
    assert_eq!(String::from_utf8_lossy(&patch).matches("@@ -").count(), 2);
    fs::write(repo.0.join("patch"), &patch).unwrap();
    fs::write(&path, &original).unwrap();
    repo.git(&["apply", "patch"]);
    assert_eq!(fs::read_to_string(&path).unwrap(), changed);
    repo.same(&["diff", "--", "binary"]);
    repo.same(&["diff", "--name-status"]);
    repo.corgit(&["add", "-u"]);
    repo.same(&["diff", "--cached", "--name-only"]);
}

#[test]
fn tree_plumbing_leaves_head_and_worktree_untouched() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    let old = repo.git(&["rev-parse", "HEAD"]);
    let blob = String::from_utf8(repo.git(&["rev-parse", "HEAD:hello.txt"])).unwrap();
    repo.corgit(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100755",
        blob.trim(),
        "other",
    ]);
    repo.same(&["ls-files", "--stage"]);
    let tree = String::from_utf8(repo.corgit(&["write-tree"])).unwrap();
    let commit = String::from_utf8(repo.corgit(&[
        "commit-tree",
        tree.trim(),
        "-p",
        "HEAD",
        "--author",
        AUTHOR,
        "-m",
        "side",
    ]))
    .unwrap();
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), old);
    assert_eq!(
        repo.git(&["rev-parse", &format!("{}^", commit.trim())]),
        old
    );
    assert_eq!(
        repo.git(&["show", &format!("{}:other", commit.trim())]),
        b"hello\n"
    );
    repo.corgit(&["update-index", "--force-remove", "other"]);
    assert_eq!(repo.git(&["ls-files"]), b"hello.txt\n");
    repo.corgit(&["read-tree", tree.trim()]);
    assert_eq!(repo.git(&["ls-files"]), b"hello.txt\nother\n");
    assert!(!repo.0.join("other").exists());
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn amend_retains_original_author_and_parent() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.git(&["config", "user.name", "Editor"]);
    repo.git(&["config", "user.email", "editor@example.invalid"]);
    let old = repo.git(&["show", "-s", "--format=%an %ae %at %P"]);
    let path = repo.0.join("hello.txt");
    fs::write(&path, "second").unwrap();
    repo.corgit(&["add", "hello.txt"]);
    fs::write(&path, "third").unwrap();
    repo.corgit(&["commit", "--amend", "-m", "edited"]);
    assert_eq!(repo.git(&["show", "-s", "--format=%an %ae %at %P"]), old);
    assert_eq!(repo.git(&["show", "-s", "--format=%cn"]), b"Editor\n");
    assert_eq!(repo.git(&["show", "HEAD:hello.txt"]), b"second");
    assert_eq!(fs::read(path).unwrap(), b"third");
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn stat_refresh_preserves_the_index_when_a_same_size_file_is_dirty() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["read-tree", "HEAD"]);
    repo.corgit(&["update-index", "--refresh"]);
    repo.same(&["status", "--porcelain"]);
    let index = repo.0.join(".git/index");
    let old = fs::read(&index).unwrap();
    let path = repo.0.join("hello.txt");
    let mtime = fs::metadata(&path).unwrap().modified().unwrap();
    fs::write(&path, b"world\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    repo.reject(&["update-index", "--refresh"]);
    assert_eq!(fs::read(index).unwrap(), old);
    assert_eq!(repo.corgit(&["status", "--porcelain"]), b" M hello.txt\n");
    assert_eq!(repo.corgit(&["diff", "--name-only"]), b"hello.txt\n");
    repo.corgit(&["add", "-u"]);
    repo.corgit(&["commit", "--author", AUTHOR, "-m", "next"]);
    assert_eq!(repo.git(&["show", "HEAD:hello.txt"]), b"world\n");
    repo.same(&["status", "--porcelain"]);
}

#[test]
fn porcelain_quotes_spaces_and_exact_renames_in_both_record_formats() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.corgit(&["mv", "hello.txt", "new name"]);
    fs::write(repo.0.join("extra file"), "extra").unwrap();
    repo.same(&["status", "--porcelain"]);
    repo.same(&["status", "--porcelain", "-z"]);
    repo.same(&["status", "--porcelain", "--no-renames"]);
}

#[cfg(unix)]
#[test]
fn checkout_and_switch_cache_regular_files_without_blessing_local_changes() {
    use super::host::Host;
    use corgos_git::Fs;
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    fs::create_dir(repo.0.join("dir")).unwrap();
    for i in 0..20 {
        fs::write(repo.0.join(format!("dir/{i:02}")), b"base\n").unwrap();
    }
    repo.git(&["add", "dir"]);
    repo.git(&["commit", "-m", "base"]);
    repo.git(&["branch", "base"]);
    fs::write(repo.0.join("dir/00"), b"main\n").unwrap();
    repo.git(&["commit", "-am", "main"]);
    repo.corgit(&["clone", ".", "copy"]);
    let copy = repo.0.join("copy");
    let cached = |name: &str| {
        let raw = fs::read(copy.join(".git/index")).unwrap();
        let count = u32::from_be_bytes(raw[8..12].try_into().unwrap());
        let mut at = 12;
        for _ in 0..count {
            let n = u16::from_be_bytes(raw[at + 60..at + 62].try_into().unwrap()) as usize;
            if &raw[at + 62..at + 62 + n] == name.as_bytes() {
                let words: [u32; 10] = core::array::from_fn(|i| {
                    u32::from_be_bytes(raw[at + 4 * i..at + 4 * i + 4].try_into().unwrap())
                });
                return words;
            }
            at += (63 + n).next_multiple_of(8);
        }
        panic!("missing path {name}");
    };
    let check_stamp = |name: &str| {
        if let Some(actual) = Host.index_stat(copy.join(name).to_str().unwrap()).unwrap() {
            assert_eq!(cached(name), actual, "{name}");
        }
    };
    for i in 0..20 {
        check_stamp(&format!("dir/{i:02}"));
    }
    assert_eq!(repo.corgit(&["-C", "copy", "status", "--porcelain"]), b"");
    let unrelated = copy.join("dir/01");
    fs::write(&unrelated, b"edit\n").unwrap();
    let stamp = Host
        .index_stat(copy.join(".git/index").to_str().unwrap())
        .unwrap();
    if stamp.is_some() {
        let stale = copy.join(".git/index.lock.lock");
        fs::write(&stale, b"busy").unwrap();
        repo.reject(&["-C", "copy", "switch", "base"]);
        assert_eq!(fs::read(copy.join("dir/00")).unwrap(), b"main\n");
        assert_eq!(fs::read(&stale).unwrap(), b"busy");
        assert!(!copy.join(".git/index.lock").exists());
        fs::remove_file(stale).unwrap();
    }
    repo.corgit(&["-C", "copy", "switch", "base"]);
    if stamp.is_some() {
        check_stamp("dir/00");
    }
    assert_eq!(
        repo.corgit(&["-C", "copy", "status", "--porcelain"]),
        b" M dir/01\n"
    );
    fs::write(copy.join("dir/00"), b"test\n").unwrap();
    repo.corgit(&[
        "-C", "copy", "commit", "--author", AUTHOR, "-m", "change", "dir/00",
    ]);
    assert_eq!(
        repo.corgit(&["-C", "copy", "status", "--porcelain"]),
        b" M dir/01\n"
    );
    repo.corgit(&["-C", "copy", "reset", "--mixed", "HEAD^"]);
    assert_eq!(
        repo.corgit(&["-C", "copy", "status", "--porcelain"]),
        b" M dir/00\n M dir/01\n"
    );
    assert_eq!(fs::read(unrelated).unwrap(), b"edit\n");
    repo.git(&["-C", "copy", "fsck", "--strict"]);
}

#[test]
fn status_enumerates_untracked_children_after_file_becomes_directory() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    fs::remove_file(repo.0.join("hello.txt")).unwrap();
    fs::create_dir_all(repo.0.join("hello.txt/nested")).unwrap();
    fs::write(repo.0.join("hello.txt/nested/another"), b"hello").unwrap();
    repo.same(&["status", "--porcelain", "-uall"]);
    repo.corgit(&["add", "hello.txt"]);
    repo.same(&["status", "--porcelain", "-uall"]);
    repo.same(&["write-tree"]);
}
