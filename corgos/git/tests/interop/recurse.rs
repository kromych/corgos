use super::{fs, Scratch};

const MODULE: &str = "[submodule \"sdk\"]\n\tpath = libs/sdk\n\turl = ../child\n";

fn rev(repo: &Scratch, dir: &str, name: &str) -> String {
    String::from_utf8(repo.git(&["-C", dir, "rev-parse", name]))
        .unwrap()
        .trim()
        .to_owned()
}

fn stage_link(repo: &Scratch, dir: &str, path: &str, id: &str) {
    repo.git(&[
        "-C",
        dir,
        "update-index",
        "--add",
        "--cacheinfo",
        "160000",
        id,
        path,
    ]);
}

fn commit_file(repo: &Scratch, dir: &str, path: &str, data: &str) {
    fs::write(repo.0.join(dir).join(path), data).unwrap();
    repo.git(&["-C", dir, "add", path]);
    repo.git(&["-C", dir, "commit", "-m", "update"]);
}

fn parent_and_child() -> Scratch {
    let repo = Scratch::new();
    for dir in ["parent", "child"] {
        repo.git(&["init", "-b", "main", dir]);
    }
    commit_file(&repo, "child", "api", "pinned");
    repo
}

fn check_clone(repo: &Scratch, args: &[&str], success: bool) {
    let out = repo.command(env!("CARGO_BIN_EXE_corgit"), args);
    assert_eq!(
        out.status.code(),
        Some(i32::from(!success)),
        "{args:?}: {out:?}"
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stderr.contains('\r') && !stdout.contains('\r'));
    assert!(!stdout.contains("Clone stats: "));
    assert_eq!(
        stderr.matches("Clone stats: ").count(),
        usize::from(success),
        "{stderr}"
    );
    if success {
        let stats = stderr.lines().last().unwrap();
        assert!(stats.starts_with("Clone stats: "), "{stderr}");
        // Two .gitmodules files, api, data and, on Unix, a symlink.
        let files = if cfg!(unix) { " 5 files" } else { " 4 files" };
        for field in [files, " 2 submodules", " checked out"] {
            assert!(stats.contains(field), "{field:?} absent in {stats:?}");
        }
    }
}

#[test]
fn recursive_clones_use_each_pinned_commit_and_its_own_module_urls() {
    let repo = parent_and_child();
    repo.git(&["init", "-b", "main", "leaf"]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("data", repo.0.join("leaf/latest")).unwrap();
        repo.git(&["-C", "leaf", "add", "latest"]);
    }
    commit_file(&repo, "leaf", "data", "original");
    let leaf = rev(&repo, "leaf", "HEAD");
    stage_link(&repo, "child", "deps/leaf", &leaf);
    commit_file(
        &repo,
        "child",
        ".gitmodules",
        "[submodule \"library\"]\n\tpath = deps/leaf\n\turl = ../leaf\n",
    );
    let child = rev(&repo, "child", "HEAD");
    stage_link(&repo, "parent", "libs/sdk", &child);
    commit_file(&repo, "parent", ".gitmodules", MODULE);

    // Neither the parent's dirty file nor the child's newer commit has
    // a usable URL. Both links must be read from the selected trees.
    fs::write(repo.0.join("parent/.gitmodules"), "dirty").unwrap();
    commit_file(
        &repo,
        "child",
        ".gitmodules",
        "[submodule \"library\"]\n\tpath = deps/leaf\n\turl = ../missing\n",
    );
    commit_file(&repo, "leaf", "data", "newer");
    repo.git(&["-C", "parent", "gc", "--quiet"]);
    repo.corgit(&["clone", "parent", "plain"]);
    assert_eq!(
        fs::read_dir(repo.0.join("plain/libs/sdk")).unwrap().count(),
        0
    );
    check_clone(&repo, &["clone", "--recurse", "parent", "copy"], true);
    check_clone(
        &repo,
        &[
            "clone",
            "--packed",
            "--recurse-submodules",
            "parent",
            "bulk",
        ],
        true,
    );
    for root in ["copy", "bulk"] {
        let sdk = format!("{root}/libs/sdk");
        let library = format!("{sdk}/deps/leaf");
        for (path, oid) in [(&sdk, &child), (&library, &leaf)] {
            assert_eq!(&rev(&repo, path, "HEAD"), oid);
            assert_eq!(
                repo.command("git", &["-C", path, "symbolic-ref", "-q", "HEAD"])
                    .status
                    .code(),
                Some(1)
            );
        }
        assert_eq!(
            fs::read(repo.0.join(&library).join("data")).unwrap(),
            b"original"
        );
        for path in [root, &sdk, &library] {
            assert!(repo.git(&["-C", path, "status", "--porcelain"]).is_empty());
            repo.same(&["-C", path, "status", "--porcelain"]);
            repo.same(&["-C", path, "ls-files", "--stage"]);
            repo.git(&["-C", path, "fsck", "--strict"]);
        }
    }
}

#[test]
fn recursion_requires_a_worktree_and_one_url_per_gitlink() {
    let repo = parent_and_child();
    stage_link(&repo, "parent", "libs/sdk", &rev(&repo, "child", "HEAD"));
    repo.git(&["-C", "parent", "commit", "-m", "no metadata"]);
    check_clone(
        &repo,
        &["clone", "--recurse", "--bare", "parent", "bare"],
        false,
    );
    assert!(!repo.0.join("bare").exists());
    check_clone(&repo, &["clone", "--recurse", "parent", "missing"], false);
    for (dest, config) in [
        (
            "no-url",
            "[submodule \"sdk\"]\npath = libs/sdk\n".to_owned(),
        ),
        ("malformed", MODULE.replace("]", "")),
        ("wrong-path", MODULE.replace("libs/sdk", "libs/other")),
        ("two-urls", format!("{MODULE}url = ../child\n")),
        (
            "two-names",
            format!("{MODULE}{}", MODULE.replace("\"sdk\"", "\"other\"")),
        ),
    ] {
        commit_file(&repo, "parent", ".gitmodules", &config);
        check_clone(&repo, &["clone", "--recurse", "parent", dest], false);
        assert!(!repo.0.join(dest).join("libs/sdk/api").exists());
    }
}

#[test]
fn recursive_clone_rejects_a_symlink_to_otherwise_valid_metadata() {
    let repo = parent_and_child();
    stage_link(&repo, "parent", "libs/sdk", &rev(&repo, "child", "HEAD"));
    commit_file(&repo, "parent", "modules", MODULE);
    commit_file(&repo, "parent", ".gitmodules", "modules");

    // Git's index requires a regular .gitmodules. Model a received tree
    // with a link instead, preserving the target and the gitlink.
    let parent = repo.0.join("parent");
    let source =
        corgos_git::Repository::open(&super::host::Host, parent.to_str().unwrap()).unwrap();
    let tree = rev(&repo, "parent", "HEAD^{tree}").parse().unwrap();
    let mut object = source.object(tree).unwrap();
    assert!(object.data.starts_with(b"100644 .gitmodules\0"));
    object.data[..6].copy_from_slice(b"120000");
    let id = source.write_object(&object).unwrap().to_string();
    let commit = repo.git(&["-C", "parent", "commit-tree", &id, "-m", "link"]);
    let commit = std::str::from_utf8(&commit).unwrap().trim();
    repo.git(&["-C", "parent", "update-ref", "HEAD", commit]);
    check_clone(&repo, &["clone", "--recurse", "parent", "linked"], false);
    assert!(!repo.0.join("linked/libs/sdk/api").exists());
}

#[test]
fn unavailable_or_non_commit_pins_never_fall_back_to_the_child_tip() {
    let repo = parent_and_child();
    for (dest, pin) in [
        ("blob", rev(&repo, "child", "HEAD:api")),
        ("absent", "1".repeat(40)),
    ] {
        stage_link(&repo, "parent", "libs/sdk", &pin);
        commit_file(&repo, "parent", ".gitmodules", MODULE);
        check_clone(&repo, &["clone", "--recurse", "parent", dest], false);
        assert!(!repo.0.join(dest).join("libs/sdk/api").exists());
    }
}
