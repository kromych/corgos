//! Host integration test verifying every inbox program in `run.py` and
//! `corgos/user/apps/Cargo.toml` ships with a valid manual page under `data/man/`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("corgos dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn parse_run_py_apps(root: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(root.join("run.py")).expect("read run.py");
    let start = text.find("APPS = [").expect("find APPS list in run.py");
    let rest = &text[start..];
    let end = rest.find(']').expect("find closing bracket of APPS");
    let block = &rest[..end];
    let mut apps = BTreeSet::new();
    let mut in_str = false;
    let mut cur = String::new();
    for ch in block.chars() {
        if ch == '"' {
            if in_str {
                if !cur.is_empty() {
                    apps.insert(cur.clone());
                }
                cur.clear();
                in_str = false;
            } else {
                in_str = true;
            }
        } else if in_str {
            cur.push(ch);
        }
    }
    apps
}

fn parse_cargo_app_bins(root: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(root.join("corgos/user/apps/Cargo.toml"))
        .expect("read corgos/user/apps/Cargo.toml");
    let mut bins = BTreeSet::new();
    let mut expect_name = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "[[bin]]" {
            expect_name = true;
            continue;
        }
        if expect_name && trimmed.starts_with("name") {
            if let Some(first) = trimmed.find('"') {
                if let Some(last) = trimmed[first + 1..].find('"') {
                    bins.insert(String::from(&trimmed[first + 1..first + 1 + last]));
                }
            }
            expect_name = false;
        }
    }
    if let Ok(entries) = fs::read_dir(root.join("corgos/user/apps/src/bin")) {
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    bins.insert(String::from(stem));
                }
            }
        }
    }
    bins
}

#[test]
fn every_inbox_program_has_a_man_page() {
    let root = repo_root();
    let apps = parse_run_py_apps(&root);
    let cargo_bins = parse_cargo_app_bins(&root);
    assert!(!apps.is_empty(), "run.py APPS must not be empty");
    assert!(!cargo_bins.is_empty(), "corgos/user/apps/Cargo.toml must declare bins");

    let all_inbox: BTreeSet<String> = apps.union(&cargo_bins).cloned().collect();
    let man_dir = root.join("data/man");
    let mut missing = Vec::new();
    let mut malformed = Vec::new();

    for name in &all_inbox {
        let found = ["1", "8", "5"]
            .iter()
            .map(|sec| man_dir.join(format!("man{sec}/{name}.{sec}")))
            .find(|p| p.is_file());
        let Some(page_path) = found else {
            missing.push(name.clone());
            continue;
        };
        let body = fs::read_to_string(&page_path).expect("read man page");
        for section in ["\nNAME\n", "\nSYNOPSIS\n", "\nDESCRIPTION\n"] {
            if !body.contains(section) {
                malformed.push(format!("{} missing {}", page_path.display(), section.trim()));
            }
        }
        let summary_prefix = format!("    {name} - ");
        if !body.contains(&summary_prefix) {
            malformed.push(format!("{} missing `{summary_prefix}`", page_path.display()));
        }
    }

    assert!(
        missing.is_empty(),
        "Inbox programs missing manual pages under data/man/man{{1,5,8}}/: {missing:?}"
    );
    assert!(
        malformed.is_empty(),
        "Malformed manual pages: {malformed:?}"
    );
}
