//! Verification of CorgOS's topological dependency sorter (`corgos_abi::toposort`).
//!
//! Checks:
//! 1. Soundness and completeness on `GIT_SOURCE_DAG` (every dependency precedes its dependent,
//!    all transitive packages appear once, deterministic tie-breaking).
//! 2. Exhaustive enumeration over all 2^12 = 4,096 directed graphs on 4 nodes (without self-loops):
//!    - Every acyclic graph produces a valid permutation respecting all edges.
//!    - Every cyclic graph is rejected with `TopoError::CycleDetected`.

#[cfg(test)]
use corgos_abi::toposort::{topo_sort, BuildSystem, PackageSpec, TopoError, GIT_SOURCE_DAG, MAX_PACKAGES};

#[cfg(test)]
fn is_valid_topo_order(pkgs: &[PackageSpec], order: &[usize]) -> bool {
    if order.len() != pkgs.len() {
        return false;
    }
    let mut pos = [usize::MAX; MAX_PACKAGES];
    for (rank, &idx) in order.iter().enumerate() {
        if idx >= pkgs.len() || pos[idx] != usize::MAX {
            return false; // Duplicate or out-of-bounds index.
        }
        pos[idx] = rank;
    }
    for (i, pkg) in pkgs.iter().enumerate() {
        for &dep in pkg.deps {
            let Some(dep_idx) = pkgs.iter().position(|p| p.name == dep) else {
                return false;
            };
            if pos[dep_idx] >= pos[i] {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
fn has_cycle_dfs(n: usize, adj: &[[bool; 4]; 4]) -> bool {
    let mut color = [0u8; 4]; // 0=white, 1=gray, 2=black
    fn dfs(u: usize, n: usize, adj: &[[bool; 4]; 4], color: &mut [u8; 4]) -> bool {
        color[u] = 1;
        for v in 0..n {
            if adj[u][v] && (color[v] == 1 || (color[v] == 0 && dfs(v, n, adj, color))) {
                return true;
            }
        }
        color[u] = 2;
        false
    }
    for i in 0..n {
        if color[i] == 0 && dfs(i, n, adj, &mut color) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_topo_git_source_dag_sound_and_complete() {
        let mut order = [0usize; MAX_PACKAGES];
        let count = topo_sort(GIT_SOURCE_DAG, &mut order).expect("GIT_SOURCE_DAG must be acyclic");
        assert_eq!(count, GIT_SOURCE_DAG.len());
        assert!(is_valid_topo_order(GIT_SOURCE_DAG, &order[..count]));
        // Deterministic build order: expat, zlib, openssl, curl, pcre2, git.
        let names: Vec<&str> = order[..count].iter().map(|&i| GIT_SOURCE_DAG[i].name).collect();
        assert_eq!(names, vec!["expat", "zlib", "openssl", "curl", "pcre2", "git"]);
    }

    #[test]
    fn formal_topo_exhaustive_all_4096_4node_digraphs() {
        const NAMES: [&str; 4] = ["a", "b", "c", "d"];
        // Enumerate all 2^12 = 4,096 non-self-loop directed graphs on 4 vertices.
        let pairs = [
            (0, 1), (0, 2), (0, 3),
            (1, 0), (1, 2), (1, 3),
            (2, 0), (2, 1), (2, 3),
            (3, 0), (3, 1), (3, 2),
        ];
        for mask in 0u32..(1 << 12) {
            let mut adj = [[false; 4]; 4];
            let mut deps_vecs: [Vec<&'static str>; 4] = Default::default();
            for (bit, &(u, v)) in pairs.iter().enumerate() {
                if ((mask >> bit) & 1) != 0 {
                    // Edge u -> v means v depends on u.
                    adj[u][v] = true;
                    deps_vecs[v].push(NAMES[u]);
                }
            }
            let pkgs = [
                PackageSpec { name: "a", version: "1", url: "", build_system: BuildSystem::ConfigureMake, deps: &deps_vecs[0] },
                PackageSpec { name: "b", version: "1", url: "", build_system: BuildSystem::ConfigureMake, deps: &deps_vecs[1] },
                PackageSpec { name: "c", version: "1", url: "", build_system: BuildSystem::ConfigureMake, deps: &deps_vecs[2] },
                PackageSpec { name: "d", version: "1", url: "", build_system: BuildSystem::ConfigureMake, deps: &deps_vecs[3] },
            ];
            let mut out = [0usize; MAX_PACKAGES];
            let cyclic = has_cycle_dfs(4, &adj);
            match topo_sort(&pkgs, &mut out) {
                Ok(cnt) => {
                    assert!(!cyclic, "topo_sort accepted cyclic graph mask={mask:#x}");
                    assert!(is_valid_topo_order(&pkgs, &out[..cnt]));
                }
                Err(TopoError::CycleDetected) => {
                    assert!(cyclic, "topo_sort falsely rejected acyclic graph mask={mask:#x}");
                }
                Err(e) => panic!("unexpected topo_sort error: {e:?}"),
            }
        }
    }
}
