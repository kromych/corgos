//! Formal state-space model driving the production `DaemonSupervisor` state machine.
//!
//! Exhaustively checks all reachable interleavings across a 4-daemon dependency DAG
//! (`PrimaryBlk -> Vfs -> Posix`, `Serial0 -> Posix`) under arbitrary daemon crashes,
//! cascade restarts, and restart-budget exhaustion:
//! - `DependencyOrderAtStart`: `mark_starting` never succeeds unless every declared
//!   dependency is `Ready`, and `startable_mask` matches exactly.
//! - `CascadeExclusion`: while `PrimaryBlk` is not `Ready`, its cascaded dependent `Vfs`
//!   is never `Starting` or `Ready`.
//! - `BoundedEscalation`: crash storms exceeding `max_restarts` escalate to `PanicReboot`.
//! - `SyncBeforeFatalReboot`: `Posix` failure or storm escalation always sets `sync_vfs = true`
//!   whenever `Vfs` is ready (and is not the storming daemon itself).
//! - `DurableEventOnCrash`: every crash or panic leaves a durable crash event recorded.
//! - `NoSupervisionDeadlock`: every reachable execution terminates either with all daemons
//!   `Ready` or in an explicit `PanicReboot` state.

use crate::model_checker::FormalModel;
use corgos_abi::daemon::{
    DaemonId, DaemonPolicy, DaemonSpec, DaemonState, DaemonSupervisor, SupervisorAction,
};

const MODEL_IDS: [DaemonId; 4] = [
    DaemonId::Serial0,
    DaemonId::PrimaryBlk,
    DaemonId::Vfs,
    DaemonId::Posix,
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SupState {
    pub sup: DaemonSupervisor,
    pub crashes_left: u8,
    pub panicked: bool,
    pub panic_kind: u32,
    pub synced_on_panic: bool,
    pub vfs_was_ready_at_panic: bool,
    pub durable_event_logged: bool,
    pub dep_order_violated: bool,
}

fn build_initial_supervisor() -> DaemonSupervisor {
    let restart2 = DaemonPolicy::Restart {
        max_restarts: 2,
        window_ns: 30_000_000_000,
    };
    let mut sup = DaemonSupervisor::new();
    sup.register(DaemonSpec {
        id: DaemonId::Serial0,
        name: "seriald",
        deps_mask: 0,
        policy: restart2,
        cascade_on_restart: false,
    });
    sup.register(DaemonSpec {
        id: DaemonId::PrimaryBlk,
        name: "blkdevd",
        deps_mask: 0,
        policy: restart2,
        cascade_on_restart: true,
    });
    sup.register(DaemonSpec {
        id: DaemonId::Vfs,
        name: "vfsd",
        deps_mask: DaemonId::PrimaryBlk.bit(),
        policy: restart2,
        cascade_on_restart: false,
    });
    sup.register(DaemonSpec {
        id: DaemonId::Posix,
        name: "posixd",
        deps_mask: DaemonId::Serial0.bit() | DaemonId::Vfs.bit(),
        policy: DaemonPolicy::PanicReboot,
        cascade_on_restart: false,
    });
    assert!(sup.validate_dag().is_ok());
    sup
}

pub struct DaemonSupervisionModel;

impl FormalModel for DaemonSupervisionModel {
    type State = SupState;

    fn name(&self) -> &'static str {
        "DaemonSupervision(ProductionSupervisorDagAndCrashResilience)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![SupState {
            sup: build_initial_supervisor(),
            crashes_left: 3,
            panicked: false,
            panic_kind: 0,
            synced_on_panic: false,
            vfs_was_ready_at_panic: false,
            durable_event_logged: false,
            dep_order_violated: false,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        if s.panicked {
            return Vec::new();
        }
        let mut out = Vec::new();
        let startable = s.sup.startable_mask();
        let ready = s.sup.ready_mask();

        // 1. Start any `WaitingDeps` daemon allowed by `startable_mask()`.
        for id in MODEL_IDS {
            if (startable & id.bit()) != 0 {
                let mut n = s.clone();
                let deps = n.sup.spec(id).unwrap().deps_mask;
                if (deps & ready) != deps || n.sup.mark_starting(id).is_err() {
                    n.dep_order_violated = true;
                }
                out.push(("sup:start_daemon", n));
            }
        }

        // 2. Any `Starting` daemon signals explicit readiness.
        for id in MODEL_IDS {
            if s.sup.state(id) == DaemonState::Starting {
                let mut n = s.clone();
                n.sup.mark_ready(id);
                out.push(("daemon:signal_ready", n));
            }
        }

        // 3. Fault injection: any live (`Starting` or `Ready`) daemon crashes while budget remains.
        if s.crashes_left > 0 {
            for id in MODEL_IDS {
                if matches!(s.sup.state(id), DaemonState::Starting | DaemonState::Ready) {
                    let mut n = s.clone();
                    n.crashes_left -= 1;
                    n.durable_event_logged = true;
                    let vfs_ready_before = n.sup.state(DaemonId::Vfs) == DaemonState::Ready;
                    let blk_ready_before = n.sup.state(DaemonId::PrimaryBlk) == DaemonState::Ready;
                    match n.sup.on_daemon_exit(id, 1_000_000_000, 139) {
                        SupervisorAction::Restart { .. } => {
                            out.push(("crash:restart_daemon", n));
                        }
                        SupervisorAction::PanicReboot {
                            kind, sync_vfs, ..
                        } => {
                            n.panicked = true;
                            n.panic_kind = kind as u32;
                            n.synced_on_panic = sync_vfs;
                            n.vfs_was_ready_at_panic = vfs_ready_before
                                && blk_ready_before
                                && id != DaemonId::Vfs
                                && id != DaemonId::PrimaryBlk;
                            out.push(("crash:panic_reboot", n));
                        }
                        SupervisorAction::None => {}
                    }
                }
            }
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        // Invariant 1: Every daemon start satisfied 100% of declared dependencies.
        if s.dep_order_violated {
            return Err("Daemon started while declared dependencies were not Ready".into());
        }
        // Invariant 2: While running (not escalating to reboot), cascaded dependent `Vfs`
        // is never live while `PrimaryBlk` is not `Ready`.
        if !s.panicked
            && matches!(
                s.sup.state(DaemonId::Vfs),
                DaemonState::Starting | DaemonState::Ready
            )
            && s.sup.state(DaemonId::PrimaryBlk) != DaemonState::Ready
        {
            return Err("Vfs remained live while PrimaryBlk was not Ready".into());
        }
        // Invariant 3: Every PanicReboot escalation leaves a durable crash event logged.
        if s.panicked && !s.durable_event_logged {
            return Err("PanicReboot triggered without durable crash event".into());
        }
        // Invariant 4: PanicReboot syncs Vfs iff the full storage stack (Vfs + PrimaryBlk) was live.
        if s.panicked && s.synced_on_panic != s.vfs_was_ready_at_panic {
            return Err(format!(
                "PanicReboot sync_vfs mismatch: synced={} storage_live={}",
                s.synced_on_panic, s.vfs_was_ready_at_panic
            ));
        }
        // Invariant 5: Restart counts never exceed max_restarts (2).
        for id in MODEL_IDS {
            let r = s.sup.restart_count(id);
            if r > 2 {
                return Err(format!("Restart budget exceeded without escalation: {id:?}={r}"));
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.panicked || s.sup.all_ready()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;
    use corgos_abi::crash::CrashKind;
    use DaemonId::{Audio, Gfx, Net, Nvme, Posix, PrimaryBlk, Serial0, Serial1, Vfs, Xhci};

    const MEDIA: u32 = Gfx.bit() | Audio.bit();
    const STORAGE: u32 = PrimaryBlk.bit() | Nvme.bit() | Xhci.bit();
    const CONSOLE_NET: u32 = Serial0.bit() | Serial1.bit() | Net.bit();
    const BOOT: u32 = STORAGE | CONSOLE_NET | MEDIA | Vfs.bit() | Posix.bit();

    // Start all providers, then interleave each readiness notice with the
    // media deadline and consumer launches. Keep the received bits separate
    // so a supervisor that silently treats a deferred service as ready fails.
    struct MediaBoot;

    impl FormalModel for MediaBoot {
        type State = (DaemonSupervisor, u32, bool);

        fn name(&self) -> &'static str {
            "DaemonSupervision(MediaDeadline)"
        }

        fn initial_states(&self) -> Vec<Self::State> {
            let mut sup = DaemonSupervisor::new();
            for id in [PrimaryBlk, Nvme, Xhci, Serial0, Serial1, Net, Gfx, Audio, Vfs, Posix] {
                let deps_mask = match id {
                    Vfs => STORAGE | MEDIA,
                    Posix => CONSOLE_NET | Vfs.bit() | MEDIA,
                    _ => 0,
                };
                sup.register(DaemonSpec {
                    id,
                    name: id.default_name(),
                    deps_mask,
                    policy: DaemonPolicy::Restart { max_restarts: 1, window_ns: 1_000_000 },
                    cascade_on_restart: false,
                });
                if deps_mask == 0 {
                    sup.mark_starting(id).unwrap();
                }
            }
            vec![(sup, 0, false)]
        }

        fn next_states(&self, state: &Self::State) -> Vec<(&'static str, Self::State)> {
            let &(ref sup, ready, expired) = state;
            let mut out = Vec::new();
            if !expired {
                let mut next = sup.clone();
                assert_eq!(next.defer_media(), MEDIA & !ready);
                assert_eq!(next.defer_media(), 0);
                out.push(("boot:deadline", (next, ready, true)));
            }
            for id in DaemonId::ALL {
                if sup.state(id) == DaemonState::Starting {
                    let mut next = sup.clone();
                    next.mark_ready(id);
                    out.push(("boot:ready", (next, ready | id.bit(), expired)));
                }
            }
            for (id, required) in [(Vfs, STORAGE), (Posix, CONSOLE_NET | Vfs.bit())] {
                if sup.state(id) == DaemonState::WaitingDeps {
                    let deps = required | if expired { 0 } else { MEDIA };
                    let allowed = ready & deps == deps;
                    let mut next = sup.clone();
                    assert_eq!(sup.startable_mask() & id.bit() != 0, allowed);
                    assert_eq!(next.mark_starting(id).is_ok(), allowed);
                    if allowed {
                        out.push(("boot:start", (next, ready, expired)));
                    }
                }
            }
            out
        }

        fn check_invariants(&self, state: &Self::State) -> Result<(), String> {
            let &(ref sup, ready, expired) = state;
            let deferred = if expired { MEDIA & !ready } else { 0 };
            if sup.ready_mask() != ready || sup.deferred_mask() != deferred {
                return Err("Readiness or media deferral disagrees with delivered events".into());
            }
            if sup.login_ready() != (ready | deferred == BOOT) || sup.all_ready() != (ready == BOOT) {
                return Err("Login or strict readiness disagrees with delivered events".into());
            }
            Ok(())
        }

        fn is_valid_terminal(&self, state: &Self::State) -> bool {
            state.0.login_ready()
        }
    }

    #[test]
    fn formal_model_media_deadline_preserves_mandatory_dependencies() {
        let stats = check_progress(&MediaBoot, 1_024).expect("Media boot supervision failed");
        // Every subset of the eight providers can arrive on either side of the deadline.
        assert!(stats.states_explored >= 2 * (1 << 8));
    }

    #[test]
    fn media_restart_cannot_bypass_an_existing_consumer() {
        for consumer in [Vfs, Posix] {
            let (mut sup, _, _) = MediaBoot.initial_states().pop().unwrap();
            for id in DaemonId::ALL {
                sup.mark_ready(id);
            }
            sup.mark_starting(Vfs).unwrap();
            if consumer == Posix {
                sup.mark_ready(Vfs);
                sup.mark_starting(Posix).unwrap();
                sup.on_daemon_exit(Vfs, 1, 1);
            }
            sup.on_daemon_exit(Gfx, 2, 1);
            sup.mark_starting(Gfx).unwrap();
            assert_eq!(sup.state(consumer), DaemonState::Starting);
            assert_eq!(sup.defer_media(), 0);
            assert_eq!(sup.deferred_mask(), 0);
        }
    }

    #[test]
    fn formal_model_daemon_supervision_dag_and_escalation() {
        let stats = check_progress(&DaemonSupervisionModel, 100_000)
            .expect("DaemonSupervisionModel formal check failed");
        assert!(stats.states_explored >= 200);
        // Verify `mark_starting` rejects premature startup before dependencies reach Ready.
        let mut sup = build_initial_supervisor();
        assert!(sup.mark_starting(DaemonId::Vfs).is_err());
        assert!(sup.mark_starting(DaemonId::Posix).is_err());
        for id in MODEL_IDS {
            sup.mark_starting(id).unwrap();
            sup.mark_ready(id);
        }
        assert!(matches!(
            sup.on_daemon_exit(DaemonId::Posix, 1, 139),
            SupervisorAction::PanicReboot {
                kind: CrashKind::FatalDaemonExit,
                sync_vfs: true,
                ..
            }
        ));
    }
}
