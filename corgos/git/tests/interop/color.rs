use super::{fs, Scratch};

fn strip_sgr(mut text: &str) -> String {
    let mut plain = String::new();
    while let Some((before, rest)) = text.split_once("\x1b[") {
        plain.push_str(before);
        let (params, after) = rest.split_once('m').expect("unterminated ANSI sequence");
        assert!(params.bytes().all(|b| b.is_ascii_digit() || b == b';'));
        text = after;
    }
    plain.push_str(text);
    plain
}

#[test]
fn color_changes_only_presentation_and_defaults_to_plain_in_pipes() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    repo.commit();
    repo.git(&["remote", "add", "origin", "../upstream"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    fs::write(repo.0.join("hello.txt"), "changed").unwrap();
    for args in [
        &["diff"][..],
        &["status"],
        &["branch", "-a"],
        &["remote", "-v"],
        &["log"],
        &["log", "--oneline"],
        &["show"],
    ] {
        let plain = repo.corgit(args);
        assert!(!plain.contains(&0x1b), "{args:?}");
        let mut forced = args.to_vec();
        forced.insert(1, "--color=always");
        let colored = String::from_utf8(repo.corgit(&forced)).unwrap();
        assert!(colored.contains("\x1b["), "{args:?}");
        assert_eq!(strip_sgr(&colored).as_bytes(), plain, "{args:?}");
        if args[0] == "diff" {
            for (text, code) in [("-hello", "31"), ("+changed", "32")] {
                let line = colored
                    .lines()
                    .find(|line| strip_sgr(line) == text)
                    .unwrap();
                assert!(
                    line.split("\x1b[").skip(1).any(|s| {
                        s.split_once('m')
                            .is_some_and(|(params, _)| params.split(';').any(|p| p == code))
                    }),
                    "{line:?}"
                );
            }
            assert_eq!(repo.corgit(&["--color=always", "diff"]), colored.as_bytes());
            for flag in ["--color=auto", "--color=never", "--no-color"] {
                assert_eq!(repo.corgit(&["diff", flag]), plain, "{flag}");
            }
        }
    }

    for args in [
        &["show", "HEAD", "-s"][..],
        &["log", "HEAD", "-n", "1"],
        &["reflog", "show", "-n", "1"],
        &["diff", "HEAD"],
    ] {
        let mut trailing = args.to_vec();
        trailing.insert(2, "--color=always");
        let mut leading = args.to_vec();
        leading.insert(1, "--color=always");
        let colored = repo.corgit(&trailing);
        assert!(colored.contains(&0x1b), "{args:?}");
        assert_eq!(colored, repo.corgit(&leading), "{args:?}");
    }
}

#[test]
fn forced_color_preserves_machine_output_and_raw_blobs() {
    let repo = Scratch::new();
    repo.corgit(&["init"]);
    fs::write(
        repo.0.join("patch"),
        "diff --git a/a b/a\n@@ -1 +1 @@\n-old\n+new\n",
    )
    .unwrap();
    fs::write(repo.0.join("binary"), b"+raw\0\xff\x1b[32m\n-end").unwrap();
    repo.git(&["add", "patch", "binary"]);
    repo.git(&["commit", "-m", "raw data"]);
    fs::write(repo.0.join("patch"), "edited\n").unwrap();
    for [cmd, arg] in [
        ["status", "--porcelain"],
        ["status", "--porcelain=v1"],
        ["status", "-z"],
        ["diff", "--name-only"],
        ["diff", "--name-status"],
        ["show", "HEAD:patch"],
        ["show", "HEAD:binary"],
    ] {
        let expected = repo.git(&[cmd, arg]);
        for args in [[cmd, "--color=always", arg], [cmd, arg, "--color=always"]] {
            assert_eq!(repo.corgit(&args), expected, "{args:?}");
        }
    }
}
