//! Streaming Debian `Packages` RFC 822 index parser and transitive dependency resolver.
//!
//! Resolves `Depends`, `Pre-Depends`, `Provides`, and `a | b` disjunctions into a deterministic
//! dependency-first post-order install list for installing toolchains and libraries from Debian
//! mirrors.
//!
//! Limitations: version constraints (`>=`, `<<`, etc.) and architecture qualifiers are stripped
//! rather than evaluated, `Conflicts`/`Breaks` are not checked, and host-service/maintainer
//! packages (`systemd`, `debconf`, `dpkg`, etc.) are skipped for jail installations.

use crate::{ByteSource, PkgError};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

pub const DEBIAN_BOOKWORM_MIRROR: &str = "http://deb.debian.org/debian";

/// Debian Bookworm seed package set providing `gcc`, `g++`, `clang`, `rustc`, `cargo`,
/// `lld`, `binutils`, `make`, POSIX shell/coreutils, and development headers required to build
/// `expat -> zlib -> openssl -> curl -> pcre2 -> git` from source inside `/linux`.
pub const TOOLCHAIN_SEED_PACKAGES: &[&str] = &[
    // C / C++ / Clang / Rust toolchains + linker + dev headers
    "gcc",
    "g++",
    "clang",
    "rustc",
    "cargo",
    "lld",
    "binutils",
    "libc6-dev",
    "linux-libc-dev",
    // Shell + build utilities for autotools/Configure/Makefile
    "dash",
    "bash",
    "coreutils",
    "make",
    "tar",
    "gzip",
    "xz-utils",
    "bzip2",
    "sed",
    "gawk",
    "grep",
    "diffutils",
    "findutils",
    "perl",
    "pkg-config",
    "curl",
    "ca-certificates",
    // Git transitive dev headers
    "zlib1g-dev",
    "libssl-dev",
    "libexpat1-dev",
    "libpcre2-dev",
    "libcurl4-openssl-dev",
];

#[derive(Debug, Clone)]
pub struct DebPackage {
    pub name: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    /// Conjunctive normal form: each outer item is a list of `|` alternative package names.
    pub depends: Vec<Vec<String>>,
    pub provides: Vec<String>,
}

fn strip_dep_qualifier(raw: &str) -> &str {
    let s = raw.trim();
    let s = s.split('(').next().unwrap_or(s).trim();
    let s = s.split(':').next().unwrap_or(s).trim();
    s
}

fn parse_dep_list(value: &str, out: &mut Vec<Vec<String>>) {
    for group in value.split(',') {
        let mut alts = Vec::new();
        for alt in group.split('|') {
            let name = strip_dep_qualifier(alt);
            if !name.is_empty() {
                alts.push(String::from(name));
            }
        }
        if !alts.is_empty() {
            out.push(alts);
        }
    }
}

fn parse_provides_list(value: &str, out: &mut Vec<String>) {
    for item in value.split(',') {
        let name = strip_dep_qualifier(item);
        if !name.is_empty() {
            out.push(String::from(name));
        }
    }
}

/// Compact in-memory Debian `Packages` repository index (ignores Description text to save RAM).
#[derive(Default)]
pub struct DebIndex {
    pub packages: BTreeMap<String, DebPackage>,
    pub providers: BTreeMap<String, Vec<String>>,
}

impl DebIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stream-parse an uncompressed Debian `Packages` stream from any [`ByteSource`]
    /// (e.g. `AutoDecompressor` wrapping `Packages.gz` or `Packages.xz`).
    pub fn parse_from_source<R: ByteSource>(&mut self, src: &mut R) -> Result<usize, PkgError> {
        let mut line_buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 16384];
        let mut cur: Option<DebPackage> = None;
        let mut count = 0usize;

        loop {
            let n = src.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            for &b in &chunk[..n] {
                if b == b'\n' {
                    if let Ok(line) = core::str::from_utf8(&line_buf) {
                        let line = line.trim_end_matches('\r');
                        if self.ingest_line(line, &mut cur) {
                            count += 1;
                        }
                    }
                    line_buf.clear();
                } else if line_buf.len() < 16384 {
                    line_buf.push(b);
                }
            }
        }
        if !line_buf.is_empty() {
            if let Ok(line) = core::str::from_utf8(&line_buf) {
                if self.ingest_line(line.trim_end_matches('\r'), &mut cur) {
                    count += 1;
                }
            }
        }
        if self.finish_stanza(&mut cur) {
            count += 1;
        }
        Ok(count)
    }

    pub fn parse_str(&mut self, text: &str) -> usize {
        let mut cur = None;
        let mut count = 0;
        for line in text.lines() {
            if self.ingest_line(line, &mut cur) {
                count += 1;
            }
        }
        if self.finish_stanza(&mut cur) {
            count += 1;
        }
        count
    }

    fn finish_stanza(&mut self, cur: &mut Option<DebPackage>) -> bool {
        let Some(pkg) = cur.take() else {
            return false;
        };
        if pkg.name.is_empty() || pkg.filename.is_empty() {
            return false;
        }
        for virt in &pkg.provides {
            self.providers
                .entry(virt.clone())
                .or_default()
                .push(pkg.name.clone());
        }
        self.packages.insert(pkg.name.clone(), pkg);
        true
    }

    fn ingest_line(&mut self, line: &str, cur: &mut Option<DebPackage>) -> bool {
        if line.is_empty() {
            return self.finish_stanza(cur);
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return false; // Skip folded continuation lines (e.g. Description) to bound RAM use.
        }
        if let Some(val) = line.strip_prefix("Package: ") {
            let finished = self.finish_stanza(cur);
            *cur = Some(DebPackage {
                name: String::from(val.trim()),
                version: String::new(),
                filename: String::new(),
                sha256: String::new(),
                size: 0,
                depends: Vec::new(),
                provides: Vec::new(),
            });
            return finished;
        }
        let Some(pkg) = cur.as_mut() else {
            return false;
        };
        if let Some(val) = line.strip_prefix("Version: ") {
            pkg.version = String::from(val.trim());
        } else if let Some(val) = line.strip_prefix("Filename: ") {
            pkg.filename = String::from(val.trim());
        } else if let Some(val) = line.strip_prefix("SHA256: ") {
            pkg.sha256 = String::from(val.trim());
        } else if let Some(val) = line.strip_prefix("Size: ") {
            pkg.size = val.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("Depends: ") {
            parse_dep_list(val, &mut pkg.depends);
        } else if let Some(val) = line.strip_prefix("Pre-Depends: ") {
            parse_dep_list(val, &mut pkg.depends);
        } else if let Some(val) = line.strip_prefix("Provides: ") {
            parse_provides_list(val, &mut pkg.provides);
        }
        false
    }

    /// Resolve a package name or virtual `Provides:` to a concrete package in this index.
    fn resolve_concrete(&self, name: &str, already: &BTreeSet<String>) -> Option<String> {
        if self.packages.contains_key(name) {
            return Some(String::from(name));
        }
        if let Some(provs) = self.providers.get(name) {
            // Prefer a provider already selected in the install set to avoid extra packages.
            if let Some(existing) = provs.iter().find(|p| already.contains(*p)) {
                return Some(existing.clone());
            }
            if let Some(first) = provs.first() {
                return Some(first.clone());
            }
        }
        None
    }

    /// Resolve the transitive dependency closure for `seeds` in dependency-first
    /// post-order topological order (breaking cycles and preferring already-selected
    /// alternatives for `a | b` disjunctions).
    pub fn resolve_closure<'a>(&'a self, seeds: &[&str]) -> Vec<&'a DebPackage> {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut order: Vec<String> = Vec::new();

        // Packages that are Debian maintainer-script/init/doc-only overhead not needed inside jail.
        fn is_skippable_service_dep(name: &str) -> bool {
            matches!(
                name,
                "debconf"
                    | "debconf-2.0"
                    | "init-system-helpers"
                    | "systemd"
                    | "systemd-sysv"
                    | "sysvinit-utils"
                    | "dpkg"
                    | "install-info"
                    | "man-db"
                    | "sgml-base"
                    | "ucf"
                    | "openssl-provider-legacy"
            )
        }

        fn dfs(
            idx: &DebIndex,
            pkg_name: &str,
            visited: &mut BTreeSet<String>,
            order: &mut Vec<String>,
        ) {
            if visited.contains(pkg_name) || is_skippable_service_dep(pkg_name) {
                return;
            }
            let Some(concrete) = idx.resolve_concrete(pkg_name, visited) else {
                return;
            };
            if visited.contains(&concrete) {
                return;
            }
            visited.insert(concrete.clone());

            if let Some(pkg) = idx.packages.get(&concrete) {
                for alts in &pkg.depends {
                    // Clause is satisfied if any alternative is already visited or skippable.
                    if alts
                        .iter()
                        .any(|a| visited.contains(a) || is_skippable_service_dep(a))
                    {
                        continue;
                    }
                    // Otherwise pick the first concrete/resolvable alternative.
                    for alt in alts {
                        if let Some(target) = idx.resolve_concrete(alt, visited) {
                            dfs(idx, &target, visited, order);
                            break;
                        }
                    }
                }
            }
            order.push(concrete);
        }

        for &seed in seeds {
            dfs(self, seed, &mut visited, &mut order);
        }

        order
            .into_iter()
            .filter_map(|name| self.packages.get(&name))
            .collect()
    }
}
