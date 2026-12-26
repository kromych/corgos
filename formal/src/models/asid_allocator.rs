//! Concurrent model: ASID allocator wraparound and SMP TLB shootdown safety.
//!
//! Models a bounded ASID space (`1..=MAX_ASID`) across 2 SMP CPUs and up to 5 address-space
//! lifecycles. Checks over all reachable model interleavings:
//! - `ZeroStaleTlbAlias`: Whenever a CPU activates a newly created `AddressSpace` `A` with ASID `k`,
//!   its TLB never contains a stale entry `(asid = k, owner != A)` from an earlier generation.
//! - `NonZeroAsid`: Every active user `AddressSpace` holds a non-zero ASID.

use crate::model_checker::FormalModel;

const MAX_ASID: u8 = 2; // Small wrap period forces frequent wraparound during BFS.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlbSlot {
    pub valid: bool,
    pub asid: u8,
    pub owner_gen: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AsidState {
    pub next_asid: u8,
    pub next_owner_gen: u8,
    pub live_owner_gen: [u8; 2], // Two concurrent address spaces (0 = dead)
    pub live_asid: [u8; 2],
    pub cpu_tlb: [TlbSlot; 2],   // Per-CPU cached user TLB entry
    pub pending_flush: [bool; 2],
    pub created_count: u8,
}

pub struct AsidAllocatorModel;

impl FormalModel for AsidAllocatorModel {
    type State = AsidState;

    fn name(&self) -> &'static str {
        "AsidAllocator(WraparoundAndTlbShootdown)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        let empty = TlbSlot {
            valid: false,
            asid: 0,
            owner_gen: 0,
        };
        vec![AsidState {
            next_asid: 1,
            next_owner_gen: 1,
            live_owner_gen: [0, 0],
            live_asid: [0, 0],
            cpu_tlb: [empty, empty],
            pending_flush: [false, false],
            created_count: 0,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Action 1: Create a new AddressSpace in a free slot by acquiring an unused ASID from the bitmap.
        if s.created_count < 5 {
            for slot in 0..2 {
                if s.live_owner_gen[slot] == 0 {
                    // Pick next free ASID in `1..=MAX_ASID` not held by any live AddressSpace.
                    for offset in 0..MAX_ASID {
                        let cand = ((s.next_asid - 1 + offset) % MAX_ASID) + 1;
                        let in_use = (0..2)
                            .any(|other| s.live_owner_gen[other] != 0 && s.live_asid[other] == cand);
                        if !in_use {
                            let mut n = s.clone();
                            n.next_asid = (cand % MAX_ASID) + 1;
                            n.live_owner_gen[slot] = n.next_owner_gen;
                            n.next_owner_gen += 1;
                            n.live_asid[slot] = cand;
                            n.created_count += 1;
                            out.push(("alloc_aspace_asid", n));
                            break;
                        }
                    }
                }
            }
        }

        // Action 2: CPU `c` runs live AddressSpace `slot`, populating its TLB if not already tagged.
        for cpu in 0..2 {
            for slot in 0..2 {
                if s.live_owner_gen[slot] != 0 {
                    let mut n = s.clone();
                    let asid = s.live_asid[slot];
                    // If CPU's TLB already has a valid entry with matching ASID, hardware hits it;
                    // otherwise hardware refills with the current owner.
                    if !(n.cpu_tlb[cpu].valid && n.cpu_tlb[cpu].asid == asid) {
                        n.cpu_tlb[cpu] = TlbSlot {
                            valid: true,
                            asid,
                            owner_gen: s.live_owner_gen[slot],
                        };
                        out.push(("cpu_run_and_fill_tlb", n));
                    }
                }
            }
        }

        // Action 3: Destroy a live AddressSpace: shoot down TLB for its ASID across all CPUs before releasing the ASID.
        for slot in 0..2 {
            if s.live_owner_gen[slot] != 0 {
                let mut n = s.clone();
                let dead_asid = n.live_asid[slot];
                for tlb in &mut n.cpu_tlb {
                    if tlb.valid && tlb.asid == dead_asid {
                        tlb.valid = false;
                    }
                }
                n.live_owner_gen[slot] = 0;
                n.live_asid[slot] = 0;
                out.push(("destroy_aspace_and_flush_asid", n));
            }
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        for slot in 0..2 {
            if s.live_owner_gen[slot] != 0 {
                if s.live_asid[slot] == 0 {
                    return Err("Live AddressSpace assigned reserved ASID 0!".into());
                }
                for cpu in 0..2 {
                    let t = s.cpu_tlb[cpu];
                    if t.valid && t.asid == s.live_asid[slot] && t.owner_gen != s.live_owner_gen[slot] {
                        return Err(format!(
                            "STALE TLB ALIAS on cpu={cpu}: asid={} belongs to live gen={} but TLB still caches dead gen={}!",
                            t.asid, s.live_owner_gen[slot], t.owner_gen
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.created_count >= 5 && s.live_owner_gen == [0, 0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;

    #[test]
    fn formal_model_asid_wraparound_zero_stale_tlb() {
        let stats = check_progress(&AsidAllocatorModel, 50_000)
            .expect("AsidAllocator formal model check failed");
        assert!(stats.states_explored >= 100);
    }
}
