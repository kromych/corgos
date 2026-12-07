//! Concurrent model: Copy-on-Write (CoW) shared frame refcounting and fault isolation.
//!
//! Checks all fork, write-fault (break-CoW), unmap, and exit interleavings for
//! two processes sharing a 2-frame pool:
//! - `ZeroWriteThrough`: A process never mutates a physical page while `refcount > 1`.
//! - `ZeroUseAfterFree`: No mapped PTE points to a freed physical frame (`refcount == 0`).
//! - `ExactRefcountConservation`: For every physical frame `p`, `refcount[p]` equals the
//!   number of live PTEs pointing to `p`.
//! - `ZeroMemoryLeak`: Once both processes exit, all frames return to `refcount == 0`.

use crate::model_checker::FormalModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pte {
    pub mapped: bool,
    pub phys: u8,     // 0 or 1
    pub writable: bool,
    pub cow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CowState {
    pub pte: [Pte; 2],         // Process 0 (parent) and Process 1 (child)
    pub frame_refs: [u8; 2],   // Refcount of physical frames 0 and 1
    pub frame_data: [u8; 2],   // Content version stored in frame 0 and 1
    pub expected_data: [u8; 2], // Logical content each process expects to observe
    pub forked: bool,
    pub exited: [bool; 2],
}

pub struct CowRefcountModel;

impl FormalModel for CowRefcountModel {
    type State = CowState;

    fn name(&self) -> &'static str {
        "CowRefcount(IsolationAndZeroLeak)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![CowState {
            pte: [
                Pte {
                    mapped: true,
                    phys: 0,
                    writable: true,
                    cow: false,
                },
                Pte {
                    mapped: false,
                    phys: 0,
                    writable: false,
                    cow: false,
                },
            ],
            frame_refs: [1, 0],
            frame_data: [1, 0],
            expected_data: [1, 0],
            forked: false,
            exited: [false, false],
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Action 1: Parent (0) forks Child (1) using Copy-on-Write (demotes parent PTE to RO+CoW, bumps refcount).
        if !s.forked && !s.exited[0] && s.pte[0].mapped {
            let mut n = s.clone();
            let p = n.pte[0].phys as usize;
            n.pte[0].writable = false;
            n.pte[0].cow = true;
            n.pte[1] = n.pte[0];
            n.frame_refs[p] += 1;
            n.expected_data[1] = n.expected_data[0];
            n.forked = true;
            out.push(("fork_cow", n));
        }

        // Action 2: Process `i` attempts a write to its mapped page.
        for i in 0..2 {
            if s.exited[i] || !s.pte[i].mapped {
                continue;
            }
            let new_val = (i as u8) + 2;
            if s.expected_data[i] == new_val {
                continue;
            }
            let p = s.pte[i].phys as usize;
            if s.pte[i].writable {
                // Fast path: already exclusive writable.
                let mut n = s.clone();
                n.frame_data[p] = new_val;
                n.expected_data[i] = new_val;
                out.push(("write_direct", n));
            } else if s.pte[i].cow {
                // Page-fault handler breaks CoW.
                if s.frame_refs[p] == 1 {
                    // Sole remaining owner: upgrade in place to writable without copying.
                    let mut n = s.clone();
                    n.pte[i].writable = true;
                    n.pte[i].cow = false;
                    n.frame_data[p] = new_val;
                    n.expected_data[i] = new_val;
                    out.push(("cow_fault_upgrade_sole_owner", n));
                } else {
                    // Shared frame (`refs > 1`): allocate private free frame, copy data, decrement old refcount.
                    if let Some(free_f) = (0..2).find(|&f| s.frame_refs[f] == 0) {
                        let mut n = s.clone();
                        n.frame_refs[free_f] = 1;
                        n.frame_data[free_f] = n.frame_data[p];
                        n.frame_refs[p] -= 1;
                        n.pte[i] = Pte {
                            mapped: true,
                            phys: free_f as u8,
                            writable: true,
                            cow: false,
                        };
                        n.frame_data[free_f] = new_val;
                        n.expected_data[i] = new_val;
                        out.push(("cow_fault_copy_private", n));
                    }
                }
            }
        }

        // Action 3: Process `i` unmaps/exits, decrementing refcount of its mapped frame.
        for i in 0..2 {
            if !s.exited[i] && (i == 0 || s.forked) {
                let mut n = s.clone();
                if n.pte[i].mapped {
                    let p = n.pte[i].phys as usize;
                    n.pte[i].mapped = false;
                    n.frame_refs[p] -= 1;
                }
                n.exited[i] = true;
                out.push(("process_exit_reclaim", n));
            }
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        // 1. Exact refcount conservation across all live PTEs.
        let mut counted = [0u8; 2];
        for i in 0..2 {
            if s.pte[i].mapped {
                let p = s.pte[i].phys as usize;
                counted[p] += 1;
                if s.frame_refs[p] == 0 {
                    return Err(format!("USE-AFTER-FREE: proc {i} maps freed frame {p}!"));
                }
                // 2. `ZeroWriteThrough`: a writable PTE must never point to a shared frame.
                if s.pte[i].writable && s.frame_refs[p] > 1 {
                    return Err(format!(
                        "COW WRITE-THROUGH: proc {i} has writable PTE to shared frame {p} (refs={})!",
                        s.frame_refs[p]
                    ));
                }
                // 3. Data isolation: each process must observe its expected logical value.
                if s.frame_data[p] != s.expected_data[i] {
                    return Err(format!(
                        "DATA CORRUPTION: proc {i} expected {} but frame {p} holds {}!",
                        s.expected_data[i], s.frame_data[p]
                    ));
                }
            }
        }
        if counted != s.frame_refs {
            return Err(format!(
                "REFCOUNT DRIFT: live PTE counts {:?} != frame_refs {:?}!",
                counted, s.frame_refs
            ));
        }
        // 4. ZeroMemoryLeak upon full exit.
        if s.exited[0] && s.exited[1] && s.frame_refs != [0, 0] {
            return Err(format!("FRAME LEAK after all processes exited: {:?}", s.frame_refs));
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.exited[0] && (s.exited[1] || !s.forked) && s.frame_refs == [0, 0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_model;

    #[test]
    fn formal_model_cow_refcount_isolation_and_zero_leak() {
        let stats = check_model(&CowRefcountModel, 50_000)
            .expect("CowRefcount formal model check failed");
        assert!(stats.states_explored >= 15);
    }
}
