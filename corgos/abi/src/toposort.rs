//! Deterministic Kahn's topological sort (`no_std`) for transitive package build graphs
//! (used by CorgOS's self-hosting `git` build orchestrator and formally verified in `formal/`).

pub const MAX_PACKAGES: usize = 32;
pub const MAX_DEPS_PER_PKG: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageSpec<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub url: &'a str,
    pub build_system: BuildSystem,
    pub deps: &'a [&'a str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildSystem {
    ConfigureMake, // ./configure --prefix=/usr && make && make install
    OpenSslPerl,   // ./Configure linux-<arch> --prefix=/usr && make && make install_sw
    GitMakefile,   // make prefix=/usr NO_PERL=YesPlease NO_TCLTK=YesPlease NO_GETTEXT=YesPlease && make install
}

/// Complete transitive source dependency DAG required to download and build
/// the latest upstream Git from source inside CorgOS.
pub const GIT_SOURCE_DAG: &[PackageSpec<'static>] = &[
    PackageSpec {
        name: "git",
        version: "2.48.1",
        url: "https://mirrors.edge.kernel.org/pub/software/scm/git/git-2.48.1.tar.gz",
        build_system: BuildSystem::GitMakefile,
        deps: &["zlib", "openssl", "curl", "expat", "pcre2"],
    },
    PackageSpec {
        name: "curl",
        version: "8.12.1",
        url: "https://curl.se/download/curl-8.12.1.tar.gz",
        build_system: BuildSystem::ConfigureMake,
        deps: &["zlib", "openssl"],
    },
    PackageSpec {
        name: "openssl",
        version: "3.4.1",
        url: "https://github.com/openssl/openssl/releases/download/openssl-3.4.1/openssl-3.4.1.tar.gz",
        build_system: BuildSystem::OpenSslPerl,
        deps: &["zlib"],
    },
    PackageSpec {
        name: "expat",
        version: "2.6.4",
        url: "https://github.com/libexpat/libexpat/releases/download/R_2_6_4/expat-2.6.4.tar.gz",
        build_system: BuildSystem::ConfigureMake,
        deps: &[],
    },
    PackageSpec {
        name: "pcre2",
        version: "10.45",
        url: "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.45/pcre2-10.45.tar.gz",
        build_system: BuildSystem::ConfigureMake,
        deps: &["zlib"],
    },
    PackageSpec {
        name: "zlib",
        version: "1.3.1",
        url: "https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz",
        build_system: BuildSystem::ConfigureMake,
        deps: &[],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopoError {
    TooManyNodes,
    UnknownDependency,
    CycleDetected,
}

/// Deterministic topological sort (Kahn's algorithm with lexicographic tie-breaking
/// by package name), supporting up to `MAX_PACKAGES` nodes.
///
/// For every node `i` and every dependency `d` of `i`, `d` is guaranteed to appear
/// strictly before `i` in the returned order `[usize; MAX_PACKAGES]`.
/// Returns `Ok(count)` where `out[0..count]` holds the sorted indices into `pkgs`.
pub fn topo_sort<'a>(
    pkgs: &[PackageSpec<'a>],
    out: &mut [usize; MAX_PACKAGES],
) -> Result<usize, TopoError> {
    let n = pkgs.len();
    if n > MAX_PACKAGES {
        return Err(TopoError::TooManyNodes);
    }

    // Build dependency adjacency: edge dep -> pkg means `dep` must be built before `pkg`.
    let mut indegree = [0usize; MAX_PACKAGES];
    let mut adj = [[false; MAX_PACKAGES]; MAX_PACKAGES];

    for (i, pkg) in pkgs.iter().enumerate() {
        for &dep_name in pkg.deps {
            let dep_idx = pkgs
                .iter()
                .position(|p| p.name == dep_name)
                .ok_or(TopoError::UnknownDependency)?;
            if dep_idx == i {
                return Err(TopoError::CycleDetected);
            }
            if !adj[dep_idx][i] {
                adj[dep_idx][i] = true;
                indegree[i] += 1;
            }
        }
    }

    let mut emitted = [false; MAX_PACKAGES];
    let mut count = 0usize;

    while count < n {
        // Pick the lexicographically smallest package name among ready (`indegree == 0`) nodes
        // so build order is deterministic regardless of input slice order.
        let mut chosen: Option<usize> = None;
        for i in 0..n {
            if !emitted[i] && indegree[i] == 0 {
                chosen = match chosen {
                    None => Some(i),
                    Some(prev) => {
                        if pkgs[i].name < pkgs[prev].name {
                            Some(i)
                        } else {
                            Some(prev)
                        }
                    }
                };
            }
        }
        let u = chosen.ok_or(TopoError::CycleDetected)?;
        emitted[u] = true;
        out[count] = u;
        count += 1;
        for v in 0..n {
            if adj[u][v] {
                indegree[v] -= 1;
            }
        }
    }

    Ok(count)
}
