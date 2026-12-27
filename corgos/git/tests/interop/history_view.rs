use super::Scratch;
use std::fs;

#[test]
fn closed_pager_stops_output_quietly() {
    use std::{io, process::Command};

    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    // Close the reader before spawning so even small writes reliably hit EPIPE.
    let run = |args: &[&str]| {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        Command::new(env!("CARGO_BIN_EXE_corgit"))
            .current_dir(&repo.0)
            .args(args)
            .stdin(fs::File::open(repo.0.join(".git/refs/heads/main")).unwrap())
            .stdout(writer)
            .output()
            .unwrap()
    };
    // A single buffered response reaches the pipe only at the final flush.
    for args in [&["show"][..], &["cat-file", "--batch-check", "--buffer"]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(141), "{args:?}: {out:?}");
        assert!(out.stderr.is_empty(), "{args:?}: {out:?}");
    }
    let bad = run(&["show", "missing"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(!bad.stderr.is_empty());
}

fn fixture() -> Scratch {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.git(&["tag", "-a", "old", "-m", "root"]);
    repo.git(&["branch", "side"]);
    fs::create_dir(repo.0.join("dir")).unwrap();
    fs::write(repo.0.join("dir/nested"), b"two\0binary\n").unwrap();
    repo.git(&["add", "dir"]);
    repo.git(&["commit", "-m", "second", "-m", "body\n\nend"]);
    repo.git(&["switch", "side"]);
    repo.git(&["commit", "--allow-empty", "-m", "parallel"]);
    repo.git(&["switch", "main"]);
    repo.git(&["merge", "--no-ff", "side", "-m", "merge sides"]);
    repo
}

#[test]
fn revisions_and_tree_walks_interoperate_in_loose_and_packed_stores() {
    let repo = fixture();
    for packed in [false, true] {
        if packed {
            repo.git(&["gc", "--prune=now"]);
        }
        for rev in [
            "HEAD~",
            "HEAD^2",
            "old^{}",
            "old^0",
            "HEAD^{tree}",
            "HEAD^{commit}",
            "HEAD^{}",
            "HEAD~1^",
            "HEAD^2~1",
            "HEAD:",
            "HEAD:dir",
            "HEAD:dir/nested",
            "old:hello.txt",
        ] {
            repo.same(&["rev-parse", rev]);
        }
        for rev in [
            "HEAD^3",
            "HEAD~~^",
            "HEAD^{blob}",
            "HEAD^{tree}~",
            "HEAD^-1",
            "HEAD~99999999999999999999",
            "old^{",
            "HEAD:../file",
            "HEAD:/dir",
            "HEAD:dir//nested",
            "HEAD:hello.txt/nested",
            "HEAD:absent",
        ] {
            repo.reject(&["rev-parse", rev]);
        }
        for args in [
            &["show", "HEAD:dir/nested"][..],
            &["show", "HEAD:"],
            &["show", "HEAD:dir"],
            &["show", "-s", "HEAD^"],
            &["show", "old"],
            &["show", "-s", "--oneline", "old"],
            &["show", "old^{}"],
            &["ls-tree", "HEAD"],
            &["ls-tree", "-rtz", "HEAD"],
            &["ls-tree", "-r", "--name-only", "HEAD"],
            &["rev-parse", "--short", "HEAD"],
            &["rev-parse", "--short=10", "HEAD"],
        ] {
            repo.same(args);
        }
        let full = String::from_utf8(repo.git(&["rev-parse", "HEAD"])).unwrap();
        for n in [7, 10, 39] {
            repo.same(&["rev-parse", &full[..n]]);
        }
        repo.reject(&["rev-parse", &full[..3]]);
    }
}

#[test]
fn history_order_ranges_and_merge_bases_agree_with_git() {
    let repo = fixture();
    for args in [
        &["rev-list", "HEAD"][..],
        &["rev-list", "--count", "old..HEAD"],
        &["rev-list", "--count", "main..side"],
        &["rev-list", "--parents", "HEAD"],
        &["log", "-n", "2", "--first-parent"],
        &["log", "--max-count=3", "--oneline"],
        &["log", "--oneline", "old.."],
        &["log", "--oneline", "--", "hello.txt"],
        &["log", "--oneline", "--", "dir/nested"],
        &["log", "--oneline", "--", "dir"],
        &["rev-list", "HEAD", "--", "dir/"],
        &["log", "--", "missing"],
        &["log", "--oneline", "--no-merges", "main"],
        &["log", "--oneline", "side..main"],
        &["merge-base", "HEAD^", "side"],
        &["merge-base", "side", "HEAD"],
    ] {
        repo.same(args);
    }
    for args in [
        &["log", "--max-count=-1"][..],
        &["log", "A...B"],
        &["log", "-n"],
        &["rev-list", "HEAD", "--count", "unknown"],
        &["ls-tree", "-g", "HEAD"],
    ] {
        repo.reject(args);
    }
}

#[test]
fn limited_log_and_fast_forward_stop_before_unneeded_ancestry() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    let root = String::from_utf8(repo.git(&["rev-parse", "HEAD"])).unwrap();
    repo.git(&["commit", "--allow-empty", "-m", "base"]);
    repo.git(&["switch", "-c", "new"]);
    repo.git(&["commit", "--allow-empty", "-m", "tip"]);
    repo.git(&["switch", "main"]);
    let expected = repo.git(&["log", "-1", "--oneline", "new"]);
    let path = format!(".git/objects/{}/{}", &root[..2], &root[2..40]);
    fs::remove_file(repo.0.join(path)).unwrap();
    assert_eq!(expected, repo.corgit(&["log", "-1", "--oneline", "new"]));
    repo.reject(&["rev-list", "new"]);
    repo.corgit(&["merge", "--ff-only", "new"]);
    assert_eq!(
        repo.git(&["rev-parse", "new"]),
        repo.corgit(&["rev-parse", "HEAD"])
    );
}

#[test]
fn ambiguous_prefix_is_rejected_across_pack_and_loose_objects() {
    use std::collections::BTreeMap;
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    let mut seen = BTreeMap::new();
    let (a, b, key) = (0u32..=65536)
        .find_map(|n| {
            let data = n.to_string().into_bytes();
            let object = corgos_git::Object {
                kind: corgos_git::Kind::Blob,
                data,
            };
            let id = object.id().unwrap().to_string();
            let short = id[..4].to_owned();
            seen.insert(short.clone(), n).map(|old| (old, n, short))
        })
        .unwrap();
    let write = |n: u32| {
        fs::write(repo.0.join("data"), n.to_string()).unwrap();
        let raw = repo.git(&["hash-object", "-w", "data"]);
        String::from_utf8(raw).unwrap().trim().to_owned()
    };
    let first = write(a);
    repo.git(&["tag", "one", &first]);
    repo.git(&["gc", "--prune=now"]);
    repo.same(&["rev-parse", &key]);
    let second = write(b);
    repo.reject(&["rev-parse", &key]);
    repo.same(&["rev-parse", "--short=4", &first]);
    repo.same(&["rev-parse", "--short=4", &second]);
}

#[test]
fn criss_cross_histories_require_a_unique_best_ancestor() {
    let repo = fixture();
    let merge = |left, right| {
        let id = repo.git(&[
            "commit-tree",
            "HEAD^{tree}",
            "-p",
            left,
            "-p",
            right,
            "-m",
            "merge",
        ]);
        String::from_utf8(id).unwrap().trim().to_owned()
    };
    let a = merge("HEAD^", "side");
    let b = merge("side", "HEAD^");
    let bases = repo.git(&["merge-base", "--all", &a, &b]);
    assert_eq!(bases.iter().filter(|&&c| c == b'\n').count(), 2);
    repo.reject(&["merge-base", &a, &b]);
    // The redundant root is not a second best common ancestor.
    let redundant = merge("old^{}", "HEAD^");
    repo.same(&["merge-base", &redundant, &b]);
}

#[test]
fn path_history_detects_mode_and_deletion_changes() {
    let repo = fixture();
    repo.git(&["update-index", "--chmod=+x", "hello.txt"]);
    repo.git(&["commit", "-m", "change mode"]);
    fs::remove_file(repo.0.join("hello.txt")).unwrap();
    repo.git(&["add", "-u"]);
    repo.git(&["commit", "-m", "remove"]);
    repo.same(&["log", "--oneline", "--", "hello.txt"]);
    repo.same(&["rev-list", "--count", "HEAD", "--", "hello.txt"]);
    repo.reject(&["log", "--", "dir/../hello.txt"]);
}
