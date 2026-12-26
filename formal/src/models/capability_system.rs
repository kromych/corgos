//! Concurrent model: capability space derivation, badge immutability, transfer, and cascading revocation.
//!
//! Checks over all reachable 4-node capability graphs in the model:
//! - `RightsMonotonicity`: No derived or transferred capability exceeds its parent's or root's rights.
//! - `BadgeImmutability`: Once a capability carries a non-zero badge, no descendant can
//!   forge or alter that badge (non-impersonation across PIDs/tenants).
//! - `RevocationCompleteness`: Revoking a parent leaves no surviving transitive children.
//! - `Isolation`: A domain without an explicit IPC grant never holds a valid capability.

use crate::model_checker::FormalModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapNode {
    pub alive: bool,
    pub domain: u8,
    pub rights: u8, // 3-bit rights mask: `R`(1), `W`(2), `DERIVE`(4)
    pub badge: u8,  // 0 = unbadged, non-zero = immutable identity badge
    pub parent: u8, // 0xFF = root
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CapState {
    pub nodes: [CapNode; 4], // 0 = root in domain 0; 1..3 = derived/transferred slots
    pub revoked_node1: bool,
    pub granted_to_domain2: bool,
}

pub struct CapabilitySystemModel;

impl CapabilitySystemModel {
    /// Kernel `CSpace::derive` badge rule: only an unbadged cap may mint a badge;
    /// once badged, any request to change the badge is rejected (`None`).
    fn derive_badge(parent_badge: u8, requested: Option<u8>) -> Option<u8> {
        match (parent_badge, requested) {
            (0, Some(b)) => Some(b),
            (0, None) => Some(0),
            (existing, None) => Some(existing),
            (existing, Some(req)) if req == existing => Some(existing),
            (_, Some(_)) => None,
        }
    }
}

impl FormalModel for CapabilitySystemModel {
    type State = CapState;

    fn name(&self) -> &'static str {
        "CapabilitySystem(MonotonicityBadgeImmutabilityAndRevocation)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        let empty = CapNode {
            alive: false,
            domain: 0,
            rights: 0,
            badge: 0,
            parent: 0xFF,
        };
        let root = CapNode {
            alive: true,
            domain: 0,
            rights: 0b111, // `R | W | DERIVE`
            badge: 0,
            parent: 0xFF,
        };
        vec![CapState {
            nodes: [root, empty, empty, empty],
            revoked_node1: false,
            granted_to_domain2: false,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Action 1: Domain 0 derives node 1 from unbadged root (attenuated + minting badge 1 or 2).
        if s.nodes[0].alive && !s.nodes[1].alive && !s.revoked_node1 {
            for mask in [0b101u8, 0b001u8] {
                for req_badge in [None, Some(1u8), Some(2u8)] {
                    if let Some(badge) = Self::derive_badge(s.nodes[0].badge, req_badge) {
                        let mut n = s.clone();
                        n.nodes[1] = CapNode {
                            alive: true,
                            domain: 1,
                            rights: s.nodes[0].rights & mask,
                            badge,
                            parent: 0,
                        };
                        out.push(("derive_root_to_dom1", n));
                    }
                }
            }
        }

        // Action 2: Domain 1 attempts to derive node 2 for Domain 2 (including adversarial badge spoofing).
        if s.nodes[1].alive && (s.nodes[1].rights & 0b100) != 0 && !s.nodes[2].alive {
            for req_badge in [None, Some(1u8), Some(2u8), Some(9u8)] {
                if let Some(badge) = Self::derive_badge(s.nodes[1].badge, req_badge) {
                    let mut n = s.clone();
                    n.nodes[2] = CapNode {
                        alive: true,
                        domain: 2,
                        rights: s.nodes[1].rights & 0b001, // R only
                        badge,
                        parent: 1,
                    };
                    n.granted_to_domain2 = true;
                    out.push(("derive_dom1_to_dom2", n));
                }
            }
        }

        // Action 3: Domain 0 revokes node 1 (cascading revocation clears node 1 and transitive child node 2).
        if s.nodes[0].alive && s.nodes[1].alive {
            let mut n = s.clone();
            n.nodes[1].alive = false;
            n.revoked_node1 = true;
            let mut changed = true;
            while changed {
                changed = false;
                for i in 1..4 {
                    if n.nodes[i].alive {
                        let p = n.nodes[i].parent as usize;
                        if p < 4 && !n.nodes[p].alive {
                            n.nodes[i].alive = false;
                            changed = true;
                        }
                    }
                }
            }
            out.push(("revoke_cascading_node1", n));
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        for (i, node) in s.nodes.iter().enumerate() {
            if !node.alive {
                continue;
            }
            // RightsMonotonicity: child rights must be subset of parent's rights and root's rights.
            if (node.rights & !s.nodes[0].rights) != 0 {
                return Err(format!("Node {i} rights exceeded root rights!"));
            }
            if node.parent != 0xFF {
                let p = &s.nodes[node.parent as usize];
                if !p.alive {
                    return Err(format!(
                        "Dangling authority: node {i} alive after parent {} revoked!",
                        node.parent
                    ));
                }
                if (node.rights & !p.rights) != 0 {
                    return Err(format!(
                        "Node {i} rights exceeded parent {} rights!",
                        node.parent
                    ));
                }
                // `BadgeImmutability`: if parent has a non-zero badge, child must preserve it verbatim.
                if p.badge != 0 && node.badge != p.badge {
                    return Err(format!(
                        "Badge spoofing breach: node {i} forged badge {} from parent badge {}!",
                        node.badge, p.badge
                    ));
                }
            }
            // Isolation: Domain 2 cannot hold a live capability unless explicitly granted.
            if node.domain == 2 && !s.granted_to_domain2 {
                return Err("Isolation breach: Domain 2 holds ungranted capability!".into());
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.revoked_node1 && !s.nodes[1].alive && !s.nodes[2].alive
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;

    #[test]
    fn formal_model_capability_monotonicity_badge_and_revocation() {
        let stats = check_progress(&CapabilitySystemModel, 50_000)
            .expect("CapabilitySystem formal model check failed");
        assert!(stats.states_explored >= 12);
    }
}
