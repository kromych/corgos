//! Declarative daemon dependency graph and failure-supervision state machine.
//!
//! Used by root `/init` to enforce strict dependency-ordered startup (no daemon starts
//! until every declared dependency has signaled readiness) and resilient crash handling
//! (dependency-aware restart with sliding-window crash-loop escalation to sync + reboot).

#![forbid(unsafe_code)]

use crate::crash::CrashKind;
use core::fmt::{self, Write};

pub const MAX_DAEMONS: usize = 14;
pub const RESTART_HIST_CAP: usize = 8;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DaemonId {
    Serial0 = 0,
    Serial1 = 1,
    PrimaryBlk = 2,
    Xhci = 3,
    Vfs = 4,
    Rtl8168 = 5,
    IwlWifi = 6,
    Net = 7,
    Posix = 8,
    Nvme = 9,
    Ath10k = 10,
    Gfx = 11,
    Audio = 12,
    Bluetooth = 13,
}

impl DaemonId {
    pub const ALL: [DaemonId; MAX_DAEMONS] = [
        Self::Serial0,
        Self::Serial1,
        Self::PrimaryBlk,
        Self::Xhci,
        Self::Vfs,
        Self::Rtl8168,
        Self::IwlWifi,
        Self::Net,
        Self::Posix,
        Self::Nvme,
        Self::Ath10k,
        Self::Gfx,
        Self::Audio,
        Self::Bluetooth,
    ];

    #[inline]
    pub const fn bit(self) -> u32 {
        1u32 << (self as u8)
    }

    #[inline]
    pub const fn badge(self) -> u64 {
        1u64 << (self as u8)
    }

    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Serial0),
            1 => Some(Self::Serial1),
            2 => Some(Self::PrimaryBlk),
            3 => Some(Self::Xhci),
            4 => Some(Self::Vfs),
            5 => Some(Self::Rtl8168),
            6 => Some(Self::IwlWifi),
            7 => Some(Self::Net),
            8 => Some(Self::Posix),
            9 => Some(Self::Nvme),
            10 => Some(Self::Ath10k),
            11 => Some(Self::Gfx),
            12 => Some(Self::Audio),
            13 => Some(Self::Bluetooth),
            _ => None,
        }
    }

    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Serial0 => "seriald",
            Self::Serial1 => "seriald1",
            Self::PrimaryBlk => "blkdevd",
            Self::Xhci => "xhcid",
            Self::Vfs => "vfsd",
            Self::Rtl8168 => "rtl8168d",
            Self::IwlWifi => "iwlwifid",
            Self::Net => "netd",
            Self::Posix => "posixd",
            Self::Nvme => "nvmed",
            Self::Ath10k => "ath10kd",
            Self::Gfx => "gfxd",
            Self::Audio => "audiod",
            Self::Bluetooth => "bluetoothd",
        }
    }
}

/// Native syscall policy selected at address-space creation. Only the kernel
/// boots Init. The supervisor requests daemon roles by ID on each launch.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyscallRole {
    Init,
    Daemon(DaemonId),
    #[default]
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DaemonPolicy {
    /// Restart automatically up to `max_restarts` times within `window_ns`; exceeding the
    /// budget escalates to `PanicReboot` so a broken driver cannot spin forever.
    Restart { max_restarts: u8, window_ns: u64 },
    /// Immediately flush persistent storage, record a durable crash event, and reboot.
    PanicReboot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DaemonState {
    Absent,
    WaitingDeps,
    Starting,
    Ready,
    Escalated,
}

impl DaemonState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::WaitingDeps => "waiting_deps",
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Escalated => "escalated",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonDagError {
    CyclicDependency,
    MissingDependency { daemon: DaemonId, missing_dep: DaemonId },
    SelfDependency(DaemonId),
    DependenciesNotReady(DaemonId),
    DaemonAbsent(DaemonId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DaemonSpec {
    pub id: DaemonId,
    pub name: &'static str,
    /// Bitmask of `DaemonId::bit()` dependencies that must be `Ready` before starting.
    pub deps_mask: u32,
    pub policy: DaemonPolicy,
    /// When `true`, restarting this daemon first stops and re-queues its direct dependents
    /// (for example restarting `PrimaryBlk` resets `Vfs` so it reconnects to the fresh block driver).
    pub cascade_on_restart: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorAction {
    None,
    /// Stop all daemons in `stop_mask` (if live) and re-start any daemon whose deps are ready.
    Restart {
        failed: DaemonId,
        stop_mask: u32,
        restart_count: u32,
    },
    /// Flush `vfsd`, log a durable crash event, and trigger kernel panic + hardware reset.
    PanicReboot {
        trigger: DaemonId,
        kind: CrashKind,
        sync_vfs: bool,
        exit_code: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DaemonSlot {
    present: bool,
    spec: DaemonSpec,
    state: DaemonState,
    restart_count: u32,
    last_exit_code: i32,
    crash_times: [u64; RESTART_HIST_CAP],
    crash_hist_len: usize,
}

impl DaemonSlot {
    const fn absent(id: DaemonId) -> Self {
        Self {
            present: false,
            spec: DaemonSpec {
                id,
                name: id.default_name(),
                deps_mask: 0,
                policy: DaemonPolicy::PanicReboot,
                cascade_on_restart: false,
            },
            state: DaemonState::Absent,
            restart_count: 0,
            last_exit_code: 0,
            crash_times: [0; RESTART_HIST_CAP],
            crash_hist_len: 0,
        }
    }
}

/// Deterministic dependency-ordered daemon supervisor state machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DaemonSupervisor {
    slots: [DaemonSlot; MAX_DAEMONS],
    deferred: u32,
}

impl Default for DaemonSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonSupervisor {
    pub const fn new() -> Self {
        Self {
            deferred: 0,
            slots: [
                DaemonSlot::absent(DaemonId::Serial0),
                DaemonSlot::absent(DaemonId::Serial1),
                DaemonSlot::absent(DaemonId::PrimaryBlk),
                DaemonSlot::absent(DaemonId::Xhci),
                DaemonSlot::absent(DaemonId::Vfs),
                DaemonSlot::absent(DaemonId::Rtl8168),
                DaemonSlot::absent(DaemonId::IwlWifi),
                DaemonSlot::absent(DaemonId::Net),
                DaemonSlot::absent(DaemonId::Posix),
                DaemonSlot::absent(DaemonId::Nvme),
                DaemonSlot::absent(DaemonId::Ath10k),
                DaemonSlot::absent(DaemonId::Gfx),
                DaemonSlot::absent(DaemonId::Audio),
                DaemonSlot::absent(DaemonId::Bluetooth),
            ],
        }
    }

    pub fn register(&mut self, spec: DaemonSpec) {
        let idx = spec.id as usize;
        self.slots[idx] = DaemonSlot {
            present: true,
            spec,
            state: DaemonState::WaitingDeps,
            restart_count: 0,
            last_exit_code: 0,
            crash_times: [0; RESTART_HIST_CAP],
            crash_hist_len: 0,
        };
    }

    pub fn is_present(&self, id: DaemonId) -> bool {
        self.slots[id as usize].present
    }

    pub fn state(&self, id: DaemonId) -> DaemonState {
        self.slots[id as usize].state
    }

    pub fn spec(&self, id: DaemonId) -> Option<&DaemonSpec> {
        let s = &self.slots[id as usize];
        if s.present { Some(&s.spec) } else { None }
    }

    pub fn restart_count(&self, id: DaemonId) -> u32 {
        self.slots[id as usize].restart_count
    }

    pub fn last_exit_code(&self, id: DaemonId) -> i32 {
        self.slots[id as usize].last_exit_code
    }

    /// Validate that all declared dependencies exist and form a strict DAG, returning
    /// a valid topological startup order over present daemons.
    pub fn validate_dag(&self) -> Result<([DaemonId; MAX_DAEMONS], usize), DaemonDagError> {
        let mut present_count = 0usize;
        let mut indegree = [0u8; MAX_DAEMONS];

        for id in DaemonId::ALL {
            let slot = &self.slots[id as usize];
            if !slot.present {
                continue;
            }
            present_count += 1;
            let deps = slot.spec.deps_mask;
            if (deps & id.bit()) != 0 {
                return Err(DaemonDagError::SelfDependency(id));
            }
            for dep in DaemonId::ALL {
                if (deps & dep.bit()) != 0 {
                    if !self.slots[dep as usize].present {
                        return Err(DaemonDagError::MissingDependency {
                            daemon: id,
                            missing_dep: dep,
                        });
                    }
                    indegree[id as usize] += 1;
                }
            }
        }

        let mut order = [DaemonId::Serial0; MAX_DAEMONS];
        let mut out_len = 0usize;
        let mut emitted = [false; MAX_DAEMONS];

        loop {
            let mut progressed = false;
            for id in DaemonId::ALL {
                let idx = id as usize;
                if self.slots[idx].present && !emitted[idx] && indegree[idx] == 0 {
                    emitted[idx] = true;
                    order[out_len] = id;
                    out_len += 1;
                    progressed = true;
                    for other in DaemonId::ALL {
                        let oidx = other as usize;
                        if self.slots[oidx].present
                            && (self.slots[oidx].spec.deps_mask & id.bit()) != 0
                        {
                            indegree[oidx] -= 1;
                        }
                    }
                }
            }
            if !progressed {
                break;
            }
        }

        if out_len != present_count {
            return Err(DaemonDagError::CyclicDependency);
        }
        Ok((order, out_len))
    }

    /// Bitmask of all currently `Ready` daemons.
    pub fn ready_mask(&self) -> u32 {
        let mut mask = 0u32;
        for id in DaemonId::ALL {
            if self.slots[id as usize].state == DaemonState::Ready {
                mask |= id.bit();
            }
        }
        mask
    }

    /// Only before either consumer has received its endpoints, allow a text
    /// login to proceed without an unresponsive display or audio probe.
    /// The provider stays supervised and must still signal readiness.
    pub fn defer_media(&mut self) -> u32 {
        if self.state(DaemonId::Vfs) != DaemonState::WaitingDeps
            || self.state(DaemonId::Posix) != DaemonState::WaitingDeps
        {
            return 0;
        }
        let prior = self.deferred;
        for id in [DaemonId::Gfx, DaemonId::Audio] {
            if self.state(id) == DaemonState::Starting {
                self.deferred |= id.bit();
            }
        }
        self.deferred & !prior
    }

    pub fn deferred_mask(&self) -> u32 {
        self.deferred
    }

    pub fn dependencies(&self, id: DaemonId) -> u32 {
        let deps = self.slots[id as usize].spec.deps_mask;
        if matches!(id, DaemonId::Vfs | DaemonId::Posix) {
            deps & !self.deferred
        } else {
            deps
        }
    }

    pub fn login_ready(&self) -> bool {
        self.slots.iter().all(|s| {
            !s.present || s.state == DaemonState::Ready || self.deferred & s.spec.id.bit() != 0
        })
    }

    /// Bitmask of `WaitingDeps` daemons whose every declared dependency is currently `Ready`.
    pub fn startable_mask(&self) -> u32 {
        let ready = self.ready_mask();
        let mut out = 0u32;
        for id in DaemonId::ALL {
            let slot = &self.slots[id as usize];
            let deps = self.dependencies(id);
            if slot.present
                && slot.state == DaemonState::WaitingDeps
                && (deps & ready) == deps
            {
                out |= id.bit();
            }
        }
        out
    }

    /// Transition `id` from `WaitingDeps` -> `Starting`, verifying all dependencies are `Ready`.
    pub fn mark_starting(&mut self, id: DaemonId) -> Result<(), DaemonDagError> {
        let idx = id as usize;
        if !self.slots[idx].present {
            return Err(DaemonDagError::DaemonAbsent(id));
        }
        let deps = self.dependencies(id);
        if (deps & self.ready_mask()) != deps {
            return Err(DaemonDagError::DependenciesNotReady(id));
        }
        self.slots[idx].state = DaemonState::Starting;
        Ok(())
    }

    /// Transition `id` to `Ready` upon receiving its explicit readiness notification.
    pub fn mark_ready(&mut self, id: DaemonId) {
        let idx = id as usize;
        if self.slots[idx].present && self.slots[idx].state == DaemonState::Starting {
            self.deferred &= !id.bit();
            self.slots[idx].state = DaemonState::Ready;
        }
    }

    pub fn all_ready(&self) -> bool {
        self.slots
            .iter()
            .filter(|s| s.present)
            .all(|s| s.state == DaemonState::Ready)
    }

    /// Handle unexpected exit/fault of daemon `id` at monotonic timestamp `now_ns`.
    pub fn on_daemon_exit(
        &mut self,
        id: DaemonId,
        now_ns: u64,
        exit_code: i32,
    ) -> SupervisorAction {
        let idx = id as usize;
        if !self.slots[idx].present {
            return SupervisorAction::None;
        }
        self.slots[idx].last_exit_code = exit_code;
        let policy = self.slots[idx].spec.policy;
        let cascade = self.slots[idx].spec.cascade_on_restart;

        let storage_live_for_sync = self.slots[DaemonId::Vfs as usize].state == DaemonState::Ready
            && (!self.slots[DaemonId::PrimaryBlk as usize].present
                || self.slots[DaemonId::PrimaryBlk as usize].state == DaemonState::Ready)
            && id != DaemonId::Vfs
            && id != DaemonId::PrimaryBlk;

        match policy {
            DaemonPolicy::PanicReboot => {
                self.slots[idx].state = DaemonState::Escalated;
                SupervisorAction::PanicReboot {
                    trigger: id,
                    kind: CrashKind::FatalDaemonExit,
                    sync_vfs: storage_live_for_sync,
                    exit_code,
                }
            }
            DaemonPolicy::Restart {
                max_restarts,
                window_ns,
            } => {
                // Prune crash timestamps outside the sliding window and record this crash.
                let slot = &mut self.slots[idx];
                let mut kept = [0u64; RESTART_HIST_CAP];
                let mut k = 0usize;
                for &ts in &slot.crash_times[..slot.crash_hist_len] {
                    if now_ns.saturating_sub(ts) <= window_ns && k + 1 < RESTART_HIST_CAP {
                        kept[k] = ts;
                        k += 1;
                    }
                }
                kept[k] = now_ns;
                k += 1;
                slot.crash_times = kept;
                slot.crash_hist_len = k;

                if k > max_restarts as usize {
                    slot.state = DaemonState::Escalated;
                    return SupervisorAction::PanicReboot {
                        trigger: id,
                        kind: CrashKind::DaemonRestartStorm,
                        sync_vfs: storage_live_for_sync,
                        exit_code,
                    };
                }

                slot.restart_count = slot.restart_count.saturating_add(1);
                slot.state = DaemonState::WaitingDeps;
                let restart_count = slot.restart_count;

                let mut stop_mask = 0u32;
                if cascade {
                    for dep_id in DaemonId::ALL {
                        let dslot = &mut self.slots[dep_id as usize];
                        if dslot.present
                            && (dslot.spec.deps_mask & id.bit()) != 0
                            && matches!(dslot.state, DaemonState::Starting | DaemonState::Ready)
                        {
                            // Never cascade-kill `Posix` when a lower storage daemon restarts;
                            // only stop direct restartable dependents (`Vfs` on `PrimaryBlk`).
                            if matches!(dslot.spec.policy, DaemonPolicy::Restart { .. }) {
                                dslot.state = DaemonState::WaitingDeps;
                                stop_mask |= dep_id.bit();
                            }
                        }
                    }
                }

                SupervisorAction::Restart {
                    failed: id,
                    stop_mask,
                    restart_count,
                }
            }
        }
    }

    /// Format `/proc/daemons` status table into `out`.
    pub fn format_status(&self, out: &mut [u8]) -> usize {
        let mut w = SliceWriter { buf: out, pos: 0 };
        let _ = writeln!(w, "DAEMON       STATE        RESTARTS LAST_EXIT POLICY       DEPS");
        for id in DaemonId::ALL {
            let s = &self.slots[id as usize];
            if !s.present {
                continue;
            }
            let pol = match s.spec.policy {
                DaemonPolicy::Restart { .. } => "restart",
                DaemonPolicy::PanicReboot => "panic_reboot",
            };
            let _ = write!(
                w,
                "{:<12} {:<12} {:<8} {:<9} {:<12} ",
                s.spec.name,
                if self.deferred & id.bit() != 0 { "deferred" } else { s.state.as_str() },
                s.restart_count,
                s.last_exit_code,
                pol
            );
            let deps = self.dependencies(id);
            if deps == 0 {
                let _ = writeln!(w, "-");
            } else {
                let mut first = true;
                for dep in DaemonId::ALL {
                    if (deps & dep.bit()) != 0 {
                        if !first {
                            let _ = write!(w, ",");
                        }
                        let _ = write!(w, "{}", self.slots[dep as usize].spec.name);
                        first = false;
                    }
                }
                let _ = writeln!(w);
            }
        }
        w.pos
    }
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let take = bytes.len().min(avail);
        self.buf[self.pos..self.pos + take].copy_from_slice(&bytes[..take]);
        self.pos += take;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_supervisor() -> DaemonSupervisor {
        let mut sup = DaemonSupervisor::new();
        let restart3 = DaemonPolicy::Restart {
            max_restarts: 3,
            window_ns: 30_000_000_000,
        };
        sup.register(DaemonSpec {
            id: DaemonId::Serial0,
            name: "seriald",
            deps_mask: 0,
            policy: restart3,
            cascade_on_restart: false,
        });
        sup.register(DaemonSpec {
            id: DaemonId::PrimaryBlk,
            name: "blkdevd",
            deps_mask: 0,
            policy: restart3,
            cascade_on_restart: true,
        });
        sup.register(DaemonSpec {
            id: DaemonId::Vfs,
            name: "vfsd",
            deps_mask: DaemonId::PrimaryBlk.bit(),
            policy: restart3,
            cascade_on_restart: false,
        });
        sup.register(DaemonSpec {
            id: DaemonId::Net,
            name: "netd",
            deps_mask: 0,
            policy: restart3,
            cascade_on_restart: false,
        });
        sup.register(DaemonSpec {
            id: DaemonId::Posix,
            name: "posixd",
            deps_mask: DaemonId::Serial0.bit() | DaemonId::Vfs.bit() | DaemonId::Net.bit(),
            policy: DaemonPolicy::PanicReboot,
            cascade_on_restart: false,
        });
        sup
    }

    #[test]
    fn test_dependency_ordered_startup() {
        let mut sup = standard_supervisor();
        let (_, count) = sup.validate_dag().expect("valid DAG");
        assert_eq!(count, 5);

        // Initially only root daemons (Serial0, PrimaryBlk, Net) are startable.
        assert_eq!(
            sup.startable_mask(),
            DaemonId::Serial0.bit() | DaemonId::PrimaryBlk.bit() | DaemonId::Net.bit()
        );
        // Starting Vfs before PrimaryBlk is ready must be rejected.
        assert_eq!(
            sup.mark_starting(DaemonId::Vfs),
            Err(DaemonDagError::DependenciesNotReady(DaemonId::Vfs))
        );

        sup.mark_starting(DaemonId::Serial0).unwrap();
        sup.mark_starting(DaemonId::PrimaryBlk).unwrap();
        sup.mark_starting(DaemonId::Net).unwrap();
        sup.mark_ready(DaemonId::Serial0);
        sup.mark_ready(DaemonId::Net);
        // Vfs still blocked until PrimaryBlk is Ready; Posix still blocked on Vfs.
        assert_eq!(sup.startable_mask(), 0);

        sup.mark_ready(DaemonId::PrimaryBlk);
        assert_eq!(sup.startable_mask(), DaemonId::Vfs.bit());
        sup.mark_starting(DaemonId::Vfs).unwrap();
        assert_eq!(sup.startable_mask(), 0);

        sup.mark_ready(DaemonId::Vfs);
        assert_eq!(sup.startable_mask(), DaemonId::Posix.bit());
        sup.mark_starting(DaemonId::Posix).unwrap();
        sup.mark_ready(DaemonId::Posix);
        assert!(sup.all_ready());
    }

    #[test]
    fn test_cycle_and_missing_dep_rejected() {
        let mut sup = DaemonSupervisor::new();
        sup.register(DaemonSpec {
            id: DaemonId::Vfs,
            name: "vfsd",
            deps_mask: DaemonId::PrimaryBlk.bit(),
            policy: DaemonPolicy::PanicReboot,
            cascade_on_restart: false,
        });
        assert_eq!(
            sup.validate_dag(),
            Err(DaemonDagError::MissingDependency {
                daemon: DaemonId::Vfs,
                missing_dep: DaemonId::PrimaryBlk,
            })
        );

        sup.register(DaemonSpec {
            id: DaemonId::PrimaryBlk,
            name: "blkdevd",
            deps_mask: DaemonId::Vfs.bit(),
            policy: DaemonPolicy::PanicReboot,
            cascade_on_restart: false,
        });
        assert_eq!(sup.validate_dag(), Err(DaemonDagError::CyclicDependency));
    }

    #[test]
    fn test_cascade_restart_and_storm_escalation() {
        let mut sup = standard_supervisor();
        for id in [
            DaemonId::Serial0,
            DaemonId::PrimaryBlk,
            DaemonId::Net,
            DaemonId::Vfs,
            DaemonId::Posix,
        ] {
            sup.mark_starting(id).unwrap();
            sup.mark_ready(id);
        }

        // PrimaryBlk death triggers cascade stop of Vfs and restarts PrimaryBlk first.
        let act = sup.on_daemon_exit(DaemonId::PrimaryBlk, 1_000_000_000, 139);
        assert_eq!(
            act,
            SupervisorAction::Restart {
                failed: DaemonId::PrimaryBlk,
                stop_mask: DaemonId::Vfs.bit(),
                restart_count: 1,
            }
        );
        assert_eq!(sup.startable_mask(), DaemonId::PrimaryBlk.bit());
        sup.mark_starting(DaemonId::PrimaryBlk).unwrap();
        sup.mark_ready(DaemonId::PrimaryBlk);
        assert_eq!(sup.startable_mask(), DaemonId::Vfs.bit());
        sup.mark_starting(DaemonId::Vfs).unwrap();
        sup.mark_ready(DaemonId::Vfs);

        // 2 more crashes within 30 s succeed; 4th crash escalates to PanicReboot with sync_vfs.
        assert!(matches!(
            sup.on_daemon_exit(DaemonId::Net, 2_000_000_000, -1),
            SupervisorAction::Restart { restart_count: 1, .. }
        ));
        sup.mark_starting(DaemonId::Net).unwrap();
        sup.mark_ready(DaemonId::Net);
        assert!(matches!(
            sup.on_daemon_exit(DaemonId::Net, 3_000_000_000, -1),
            SupervisorAction::Restart { restart_count: 2, .. }
        ));
        sup.mark_starting(DaemonId::Net).unwrap();
        sup.mark_ready(DaemonId::Net);
        assert!(matches!(
            sup.on_daemon_exit(DaemonId::Net, 4_000_000_000, -1),
            SupervisorAction::Restart { restart_count: 3, .. }
        ));
        sup.mark_starting(DaemonId::Net).unwrap();
        sup.mark_ready(DaemonId::Net);
        assert_eq!(
            sup.on_daemon_exit(DaemonId::Net, 5_000_000_000, -1),
            SupervisorAction::PanicReboot {
                trigger: DaemonId::Net,
                kind: CrashKind::DaemonRestartStorm,
                sync_vfs: true,
                exit_code: -1,
            }
        );
    }

    #[test]
    fn test_posixd_death_syncs_and_panics() {
        let mut sup = standard_supervisor();
        for id in [
            DaemonId::Serial0,
            DaemonId::PrimaryBlk,
            DaemonId::Net,
            DaemonId::Vfs,
            DaemonId::Posix,
        ] {
            sup.mark_starting(id).unwrap();
            sup.mark_ready(id);
        }
        assert_eq!(
            sup.on_daemon_exit(DaemonId::Posix, 10_000_000_000, 139),
            SupervisorAction::PanicReboot {
                trigger: DaemonId::Posix,
                kind: CrashKind::FatalDaemonExit,
                sync_vfs: true,
                exit_code: 139,
            }
        );
    }
}
