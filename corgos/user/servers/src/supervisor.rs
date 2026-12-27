//! Daemon supervision runtime, durable crash archival, and resilience test.
//!
//! Drives [`corgos_abi::daemon::DaemonSupervisor`] inside root `/init`:
//! - Spawns daemons strictly in topological dependency order as each dependency signals
//!   `SLOT_READY_NOTIF` (no fixed boot sleeps).
//! - Watches every live daemon `AddressSpace` via `SYS_ASPACE_WATCH` and handles unexpected
//!   exits by logging a durable crash event and either restarting (with cascade stop of
//!   dependents when configured) or syncing storage + triggering kernel panic/reboot.
//! - Recovers previous-boot kernel panics (`SYS_CRASH_LOG`) and raw ext2 boot-block
//!   `DiskCrashRecord`s into `/var/log/corgos-crash.log` and `/proc/last_crash`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CapRights, CAP_SELF_ASPACE};
use corgos_abi::crash::{
    crash_log_action, valid_crash_log, CrashKind, CrashLogAction, CrashRecord, DiskCrashRecord,
    CRASH_STORE_BYTES, DISK_CRASH_BYTES,
};
use corgos_abi::daemon::{
    DaemonId, DaemonSpec, DaemonState, DaemonSupervisor, SupervisorAction, MAX_DAEMONS,
};
use corgos_abi::elf64::{EM_AARCH64, EM_X86_64};
use corgos_abi::perf::PerfImages;
use corgos_elf_posix::elf_loader::{native_image, Layout};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{
    PosixOp, PosixStat, EACCES, EIO, ENOENT, O_CREAT, O_EXCL, O_RDWR, S_IFDIR, S_IFMT, S_IFREG,
};
use corgos_abi::previous::BootBuild;
use corgos_abi::tar::TarIter;
use corgos_abi::vm::{
    VmPerms, PAGE_SIZE, USER_STACK_PAGES,
};
use libcorgo::{heap, sys, uprintln};

use crate::{ServerBootConfig, SLOT_AUDIO_EP, SLOT_GFX_EP, SLOT_READY_NOTIF};

const MEDIA_ENDPOINTS: [(DaemonId, CapId); 2] = [
    (DaemonId::Gfx, SLOT_GFX_EP),
    (DaemonId::Audio, SLOT_AUDIO_EP),
];

const CRASH_LOG_PATH: &str = "/var/log/corgos-crash.log";
const OLD_CRASH_LOG_PATH: &str = "/var/log/corgos-crash.log.1";
const LOG_BATCH: usize = 4;

pub struct DaemonRuntime {
    pub id: DaemonId,
    pub binary: &'static str,
    pub cfg: ServerBootConfig,
    pub caps: Vec<(CapId, CapId)>,
    pub has_ramdisk: bool,
    pub aspace_cap: CapId,
    pub tid: u32,
}

fn retire_failed_aspace(cap: &mut CapId, action: SupervisorAction) {
    // Deleting the last external reference can immediately reclaim DMA frames.
    // On a fatal exit keep them pinned through crash logging, sync and reset.
    if !matches!(action, SupervisorAction::PanicReboot { .. }) {
        let _ = sys::cap_delete(core::mem::take(cap));
    }
}

pub struct SupervisorRuntime<'a> {
    pub sup: DaemonSupervisor,
    pub daemons: [Option<DaemonRuntime>; MAX_DAEMONS],
    pub initrd: &'a [u8],
    pub live_ramdisk: Option<&'a [u8]>,
    pub ready_notif: CapId,
    ready_badges: [u64; MAX_DAEMONS],
    pub watch_notif: CapId,
    pub ctrl_cap: CapId,
    pub vfs_ep: CapId,
    pub blk_ep: CapId,
    pub posix_ep: CapId,
    pub pci_table: String,
    pub xhci_present: bool,
    pub arch: u32,
    pub last_crash_report: Vec<u8>,
    pending_crash_logs: VecDeque<Vec<u8>>,
    pub boot_recovery_done: bool,
    previous_boot: Option<String>,
    vfs_setup_pending: bool,
    crash_lba: Option<u64>,
    pending_launches: [bool; 3],
    pub recovered_prev_kernel_crash: Vec<u8>,
}

impl<'a> SupervisorRuntime<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        initrd: &'a [u8],
        live_ramdisk: Option<&'a [u8]>,
        ctrl_cap: CapId,
        vfs_ep: CapId,
        blk_ep: CapId,
        posix_ep: CapId,
        serial1_present: bool,
        pci_table: String,
        xhci_present: bool,
        arch: u32,
        test_mode: bool,
    ) -> Self {
        let ready_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("ready notif");
        let watch_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("watch notif");
        Self {
            sup: DaemonSupervisor::new(),
            daemons: [const { None }; MAX_DAEMONS],
            initrd,
            live_ramdisk,
            ready_notif,
            ready_badges: [0; MAX_DAEMONS],
            watch_notif,
            ctrl_cap,
            vfs_ep,
            blk_ep,
            posix_ep,
            pci_table,
            xhci_present,
            arch,
            last_crash_report: Vec::new(),
            pending_crash_logs: VecDeque::new(),
            boot_recovery_done: false,
            previous_boot: None,
            vfs_setup_pending: false,
            crash_lba: None,
            pending_launches: [!test_mode, !test_mode && serial1_present, !test_mode],
            recovered_prev_kernel_crash: Vec::new(),
        }
    }

    pub fn register(&mut self, spec: DaemonSpec, rt: DaemonRuntime) {
        let idx = spec.id as usize;
        self.sup.register(spec);
        self.daemons[idx] = Some(rt);
    }

    /// Validate that all registered daemons form an acyclic dependency DAG and start root daemons.
    pub fn validate_and_boot(&mut self) {
        let (order, count) = self
            .sup
            .validate_dag()
            .expect("FATAL: daemon dependency graph contains a cycle or missing dependency");
        let mut names = String::new();
        for (i, &id) in order[..count].iter().enumerate() {
            if i > 0 {
                names.push_str(" -> ");
            }
            if let Some(s) = self.sup.spec(id) {
                names.push_str(s.name);
            }
        }
        uprintln!("[init] Validated {count}-daemon dependency DAG: {names}");
        self.start_ready_daemons();
    }

    pub fn start_ready_daemons(&mut self) {
        let mask = self.sup.startable_mask();
        for id in DaemonId::ALL {
            if (mask & id.bit()) == 0 {
                continue;
            }
            self.sup
                .mark_starting(id)
                .expect("startable daemon must have satisfied dependencies");
            // A ready signal and an exit can arrive together. A pending signal from
            // the old instance must not unlock dependents of its replacement.
            let idx = id as usize;
            self.ready_badges[idx] = if self.ready_badges[idx] == id.badge() {
                id.badge() << MAX_DAEMONS
            } else {
                id.badge()
            };
            let ready_cap = sys::cap_derive(
                self.ready_notif,
                CapRights::SIGNAL | CapRights::GRANT,
                self.ready_badges[idx],
            )
            .expect("derive badged ready notif");
            let Some(rt) = self.daemons[idx].as_mut() else {
                let _ = sys::cap_delete(ready_cap);
                continue;
            };
            let ramdisk = if rt.has_ramdisk { self.live_ramdisk } else { None };
            // Keep the original grants for a late ready signal. Withholding
            // the endpoint makes /proc and client requests fail immediately.
            let deferred = self.sup.deferred_mask();
            let filtered;
            let caps = if deferred != 0 && matches!(id, DaemonId::Vfs | DaemonId::Posix) {
                filtered = rt.caps.iter().copied().filter(|&(_, dst)| {
                    !MEDIA_ENDPOINTS.iter().any(|&(provider, slot)| {
                        slot == dst && deferred & provider.bit() != 0
                    })
                }).collect::<Vec<_>>();
                &filtered
            } else {
                &rt.caps
            };
            let (aspace, tid) = spawn_daemon_instance(
                self.initrd,
                rt.binary,
                &rt.cfg,
                caps,
                ramdisk,
                ready_cap,
                self.watch_notif,
                id,
            );
            let _ = sys::cap_delete(ready_cap);
            rt.aspace_cap = aspace;
            rt.tid = tid;
            uprintln!(
                "[init] Started daemon {} (bin={}, tid={}, cpu={})",
                self.sup.spec(id).map_or(rt.binary, |s| s.name),
                rt.binary,
                tid,
                rt.cfg.target_cpu
            );
        }
    }

    fn stop_daemon(&mut self, id: DaemonId) {
        let idx = id as usize;
        let Some(rt) = self.daemons[idx].as_mut() else {
            return;
        };
        if rt.aspace_cap == 0 {
            return;
        }
        let aspace = rt.aspace_cap;
        rt.aspace_cap = 0;
        rt.tid = 0;
        let _ = sys::aspace_kill(aspace);
        // Bounded wait for target thread to finish exiting and abort any held Reply caps.
        for _ in 0..25u32 {
            if sys::aspace_exit_status(aspace).is_ok_and(|(exited, _)| exited) {
                break;
            }
            sys::thread_sleep_ns(10_000_000);
        }
        let _ = sys::cap_delete(aspace);
    }

    fn endpoint(&self, id: DaemonId, ep: CapId) -> WatchedEndpoint {
        let mut pending = id.bit();
        let mut mask = 0;
        // The daemon or any transitive dependency can exit while we wait.
        // Check coalesced exits already drained by this supervisor iteration.
        while pending != 0 {
            let Some(dep) = DaemonId::from_index(pending.trailing_zeros() as usize) else {
                return WatchedEndpoint::default();
            };
            let cap = self.daemons[dep as usize].as_ref().map_or(0, |rt| rt.aspace_cap);
            if self.sup.state(dep) != DaemonState::Ready || cap == 0
                || !sys::aspace_exit_status(cap).is_ok_and(|(exited, _)| !exited)
            {
                return WatchedEndpoint::default();
            }
            mask |= dep.bit();
            pending |= self.sup.dependencies(dep);
            pending &= !mask;
        }
        WatchedEndpoint { ep, notif: self.watch_notif, mask: u64::from(mask) }
    }

    fn block(&self) -> WatchedEndpoint {
        self.endpoint(DaemonId::PrimaryBlk, self.blk_ep)
    }

    fn vfs(&self) -> WatchedEndpoint {
        self.endpoint(DaemonId::Vfs, self.vfs_ep)
    }

    fn on_vfs_ready(&mut self, vfs: WatchedEndpoint) {
        // Only the filesystem server knows which volume was actually mounted.
        // Never infer an installation target from a generic Linux/ext signature.
        let req = IpcMsg { tag: PosixOp::RootBootBlock as u64, ..IpcMsg::default() };
        let Some(root) = vfs.call(&req) else { return };
        let persistent = self.live_ramdisk.is_none() && root.words[1] == 1;
        self.crash_lba = (persistent && root.words[0] as i64 >= 0).then_some(root.words[0]);
        // A VFS restart is not a reboot. Exchange the record only once, then
        // republish the original summary without consuming a newer checkpoint.
        if persistent {
            let summary = self.previous_boot.get_or_insert_with(|| {
                let summary = match exchange_boot_stats(vfs) {
                    Ok(Some(previous)) => format!("{previous}"),
                    Ok(None) => String::from("[previous] no saved shutdown record on this root\n"),
                    Err(e) => format!("[previous] disk record unavailable (err={e})\n"),
                };
                for line in summary.lines() {
                    uprintln!("{line}");
                }
                summary
            });
            publish_proc(vfs, "previous_boot", summary.as_bytes());
        }
        let _ = ensure_var_log(vfs);
        publish_proc(vfs, "pci", self.pci_table.as_bytes());
        if !self.xhci_present {
            publish_proc(vfs, "usb", b"");
        }
        if !self.boot_recovery_done {
            let mut buf = vec![0u8; CRASH_STORE_BYTES];
            let Ok(klen) = sys::crash_read_prev(self.ctrl_cap, &mut buf) else { return };
            self.boot_recovery_done = true;
            if klen > 0 {
                let report = buf[..klen].to_vec();
                uprintln!(
                    "[init] Recovered durable kernel/boot crash event ({klen} bytes); archiving to {CRASH_LOG_PATH}"
                );
                // A RAM-backed log may be displayed but cannot acknowledge durable recovery.
                self.boot_recovery_done = append_vfs_crash_log(vfs, &report).is_ok()
                    && persistent && sys::crash_consume_prev(self.ctrl_cap).is_ok();
                self.recovered_prev_kernel_crash = report.clone();
                self.last_crash_report = report;
            }
            // Keep any unacknowledged record at EOF so its retry can deduplicate it.
            if let Some(lba) = self.crash_lba.filter(|_| self.boot_recovery_done) {
                self.boot_recovery_done = self.recover_disk_crash(vfs, lba);
            }
        }
        self.boot_recovery_done &= self.vfs().ep != 0;
        self.vfs_setup_pending = persistent && !self.boot_recovery_done;
    }

    fn recover_disk_crash(&mut self, vfs: WatchedEndpoint, lba: u64) -> bool {
        let Some(frame) = IpcFrame::new(1) else { return false };
        if !crash_block_io(self.block(), lba, PosixOp::BlkRead, frame.cap) {
            return false;
        }
        let mut raw = [0; DISK_CRASH_BYTES];
        frame.read(&mut raw);
        drop(frame);
        let Some(disk) = DiskCrashRecord::decode(&raw).filter(|d| d.consumed == 0) else {
            return true;
        };
        let rec = disk.to_crash();
        let mut report = vec![0; 4096];
        let n = rec.format_report(&mut report);
        report.truncate(n);
        uprintln!(
            "[init] Recovered raw disk boot-block crash event (seq={}, daemon={}, {}); archiving to {CRASH_LOG_PATH}",
            rec.seq,
            rec.daemon_name_str(),
            rec.build()
        );
        self.last_crash_report = report;
        let mut ack = IpcMsg { tag: PosixOp::ConsumeRootCrash as u64, ..IpcMsg::default() };
        ack.words[1] = disk.seq;
        ack.words[2] = u64::from(disk.crc32);
        append_vfs_crash_log(vfs, &self.last_crash_report).is_ok()
            && vfs.call(&ack).is_some_and(|r| r.words[0] == 0)
    }

    fn vfs_work_pending(&self) -> bool {
        self.vfs_setup_pending || !self.pending_crash_logs.is_empty()
    }

    /// Yield to daemon events after one batch. Request an early wakeup only
    /// if progress was made and more entries are queued.
    fn retry_vfs_work(&mut self) -> bool {
        // A provider of a still-running VFS may have just restarted.
        if !self.vfs_work_pending() {
            return false;
        }
        let vfs = self.vfs();
        if vfs.ep == 0 {
            return false;
        }
        if self.vfs_setup_pending {
            self.on_vfs_ready(vfs);
        }
        // Preserve order and stop on the first failed barrier.
        let mut archived = 0;
        while archived < LOG_BATCH && !self.vfs_setup_pending {
            let Some(entry) = self.pending_crash_logs.front() else { break };
            if append_vfs_crash_log(vfs, entry).is_err() {
                break;
            }
            self.pending_crash_logs.pop_front();
            archived += 1;
        }
        if !self.last_crash_report.is_empty() {
            publish_proc(vfs, "last_crash", &self.last_crash_report);
        } else {
            publish_proc(vfs, "last_crash", b"none\n");
        }
        archived == LOG_BATCH && !self.pending_crash_logs.is_empty()
    }

    fn publish_daemon_table(&self) {
        if self.sup.state(DaemonId::Vfs) != DaemonState::Ready {
            return;
        }
        let mut buf = [0u8; 2048];
        let n = self.sup.format_status(&mut buf);
        publish_proc(self.vfs(), "daemons", &buf[..n]);
    }

    fn launch_shells(&mut self) {
        const COMMANDS: [(&[u8], &str); 3] = [
            (b"/bin/sh\0sh\0", "POSIX /bin/sh"),
            (b"/bin/sh\0sh\0--tty1\0", "secondary console /bin/sh (--tty1)"),
            (b"/bin/sshd\0sshd\0--daemon\0", "background /bin/sshd"),
        ];
        for (tty, (cmd, label)) in COMMANDS.into_iter().enumerate() {
            if !self.pending_launches[tty] {
                continue;
            }
            // A canceled call may still be reading its command in posixd.
            let Some(frame) = IpcFrame::new(1) else { return };
            frame.write(cmd);
            let mut req = IpcMsg { tag: PosixOp::ExecVe as u64, ..IpcMsg::default() };
            req.words[0] = cmd.len() as u64;
            req.words[1] = tty as u64;
            req.caps[0] = frame.cap;
            req.cap_count = 1;
            let Some(rep) = self.endpoint(DaemonId::Posix, self.posix_ep).call(&req) else {
                return;
            };
            let pid = rep.words[0] as i64;
            if pid > 0 {
                self.pending_launches[tty] = false;
                uprintln!("[init] Launched {label} as PID {pid}");
            } else if tty == 0 {
                // Reserve PID 1 for the primary shell on a failed first launch.
                return;
            }
        }
    }

    fn attach_media(&self, provider: DaemonId) {
        let Some(&(_, slot)) = MEDIA_ENDPOINTS.iter().find(|&&(id, _)| id == provider) else {
            return;
        };
        for client in [DaemonId::Vfs, DaemonId::Posix] {
            let Some(rt) = self.daemons[client as usize].as_ref() else { continue };
            if rt.aspace_cap == 0 {
                continue;
            }
            // Each consumer gets exactly its original rights. A concurrently
            // exiting consumer will get its grants again on restart.
            if let Some(&(src, _)) = rt.caps.iter().find(|&&(_, dst)| dst == slot) {
                if let Err(e) = sys::cap_copy(src, rt.aspace_cap, slot) {
                    uprintln!("[init] Cannot attach {provider:?} to {client:?}: {e:?}");
                }
            }
        }
    }

    fn handle_ready_bits(&mut self, bits: u64) {
        for id in DaemonId::ALL {
            if (bits & self.ready_badges[id as usize]) == 0 {
                continue;
            }
            if self.sup.state(id) != DaemonState::Starting {
                continue;
            }
            if self.sup.deferred_mask() & id.bit() != 0 {
                self.attach_media(id);
            }
            self.sup.mark_ready(id);
            let name = self.sup.spec(id).map_or(id.default_name(), |s| s.name);
            if self.pending_launches[0] {
                sys::boot_status(self.ctrl_cap, &format!("[init] Daemon {name} signaled ready\n"));
            } else {
                uprintln!("[init] Daemon {name} signaled ready");
            }
            self.vfs_setup_pending |= id == DaemonId::Vfs;
        }
    }

    fn handle_exit_bits(&mut self, bits: u64) {
        for id in DaemonId::ALL {
            if (bits & id.badge()) == 0 || !self.sup.is_present(id) {
                continue;
            }
            let idx = id as usize;
            let cur_aspace = self.daemons[idx].as_ref().map_or(0, |r| r.aspace_cap);
            if cur_aspace == 0 {
                continue;
            }
            let (exited, exit_code) = sys::aspace_exit_status(cur_aspace).unwrap_or((true, -1));
            if !exited {
                // Stale watch bit from an already-stopped older instance.
                continue;
            }
            let now_ns = sys::clock_ns();
            let action = self.sup.on_daemon_exit(id, now_ns, exit_code);
            if let Some(rt) = self.daemons[idx].as_mut() {
                retire_failed_aspace(&mut rt.aspace_cap, action);
                rt.tid = 0;
            }
            if id == DaemonId::PrimaryBlk {
                self.crash_lba = None;
            }

            let name = self.sup.spec(id).map_or(id.default_name(), |s| s.name);
            let unix_secs = sys::clock_realtime_ns() / 1_000_000_000;
            uprintln!(
                "[init] ERROR: daemon {name} died unexpectedly (exit_code={exit_code}, uptime_ms={})",
                now_ns / 1_000_000
            );

            match action {
                SupervisorAction::None => {}
                SupervisorAction::Restart {
                    stop_mask,
                    restart_count,
                    ..
                } => {
                    uprintln!(
                        "[init] Recovering daemon {name} via dependency-ordered restart (attempt #{restart_count}, stop_mask={stop_mask:#x})"
                    );
                    for sid in DaemonId::ALL {
                        if (stop_mask & sid.bit()) != 0 {
                            let sname = self.sup.spec(sid).map_or(sid.default_name(), |s| s.name);
                            uprintln!("[init] Stopping dependent daemon {sname} before restarting {name}");
                            self.stop_daemon(sid);
                        }
                    }

                    let line = format!(
                        "=== CORGOS DAEMON CRASH unix={unix_secs} uptime_ms={} daemon={name} exit={exit_code} action=restart attempt={restart_count} {} ===\n",
                        now_ns / 1_000_000,
                        BootBuild::default()
                    );
                    self.last_crash_report = line.as_bytes().to_vec();
                    // Restart first. VFS itself may be waiting on the failed daemon.
                    self.start_ready_daemons();
                    if self.pending_crash_logs.len() == 64 {
                        self.pending_crash_logs.pop_front();
                    }
                    self.pending_crash_logs.push_back(line.into_bytes());

                    let _ = sys::crash_record(
                        self.ctrl_cap,
                        CrashKind::FatalDaemonExit,
                        name.as_bytes(),
                        exit_code,
                        format!("daemon {name} crashed and restarted (attempt #{restart_count})")
                            .as_bytes(),
                    );
                }
                SupervisorAction::PanicReboot {
                    trigger: _,
                    kind,
                    sync_vfs,
                    exit_code,
                } => {
                    let reason = format!(
                        "fatal daemon failure: {name} exited with code {exit_code} ({})",
                        kind.as_str()
                    );
                    uprintln!("[init] FATAL: {reason}; syncing durable storage and rebooting...");
                    let line = format!(
                        "=== CORGOS CRASH EVENT kind={} unix={unix_secs} uptime_ms={} daemon={name} exit={exit_code} {} ===\nreason: {reason}\n",
                        kind.as_str(),
                        now_ns / 1_000_000,
                        BootBuild::default()
                    );
                    if sync_vfs {
                        let _ = append_vfs_crash_log(self.vfs(), line.as_bytes());
                        let _ = vfs_sync(self.vfs());
                    }
                    if self.sup.state(DaemonId::PrimaryBlk) == DaemonState::Ready {
                        let mut rec = CrashRecord::zeroed();
                        rec.kind = kind as u32;
                        rec.seq = 1;
                        rec.arch = self.arch;
                        rec.exit_code = exit_code;
                        rec.unix_secs = unix_secs;
                        rec.uptime_ns = now_ns;
                        rec.set_daemon_name(name.as_bytes());
                        rec.set_msg(reason.as_bytes());
                        rec.finalize();
                        if let Some(lba) = self.crash_lba {
                            let disk = DiskCrashRecord::from_crash(&rec);
                            let _ = write_raw_disk_crash(self.block(), lba, &disk);
                        }
                    }
                    sys::crash_panic_reboot(
                        self.ctrl_cap,
                        kind,
                        name.as_bytes(),
                        exit_code,
                        reason.as_bytes(),
                    );
                }
            }
        }
    }

    /// Process one event-wait cycle. Return true when an archive batch filled
    /// and there are more pending records.
    pub fn step_once(&mut self, timeout_ns: u64) -> bool {
        let mut wait_items = [
            EventWaitItem {
                cap: self.watch_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            },
            EventWaitItem {
                cap: self.ready_notif,
                kind: 0,
                user_data: 2,
                triggered_badge: 0,
            },
        ];
        let notified = sys::event_wait(&mut wait_items, timeout_ns).is_ok();
        if notified {
            if wait_items[0].triggered_badge != 0 {
                self.handle_exit_bits(wait_items[0].triggered_badge);
            }
            if wait_items[1].triggered_badge != 0 {
                self.handle_ready_bits(wait_items[1].triggered_badge);
            }
        }
        // Publish boot state before starting newly unblocked dependents.
        // Failed daemons were already restarted by handle_exit_bits.
        let backlog = self.retry_vfs_work();
        if notified {
            self.publish_daemon_table();
            self.start_ready_daemons();
        }
        backlog
    }

    fn report_boot_delay(&mut self) {
        if self.sup.login_ready() {
            sys::boot_status(self.ctrl_cap, "[boot] Cannot start /bin/sh. Check the root filesystem. Retrying.\n");
            return;
        }
        let mut waiting = String::from("[boot] Waiting for");
        for id in DaemonId::ALL {
            // Report the providers currently starting, not the entire chain of
            // consumers waiting for them (e.g. vfsd and posixd behind xhcid).
            if self.sup.state(id) == DaemonState::Starting && self.sup.deferred_mask() & id.bit() == 0 {
                waiting.push(' ');
                waiting.push_str(self.sup.spec(id).map_or(id.default_name(), |s| s.name));
            }
        }
        waiting.push('\n');
        sys::boot_status(self.ctrl_cap, &waiting);
        for rt in self.daemons.iter().flatten() {
            if self.sup.state(rt.id) != DaemonState::Starting || self.sup.deferred_mask() & rt.id.bit() != 0 {
                continue;
            }
            let cpu = rt.cfg.target_cpu;
            let name = rt.binary;
            if let Ok(sample) = sys::perf_read(corgos_abi::cap::CAP_PERF_READER, cpu) {
                let now = sample.latest;
                let age = sys::clock_ns().saturating_sub(now.timestamp_ns) / 1_000_000;
                let calls = now.syscalls.saturating_sub(sample.prev.syscalls);
                let irqs = now.irqs.saturating_sub(sample.prev.irqs);
                let switches = now.ctx_switches.saturating_sub(sample.prev.ctx_switches);
                sys::boot_status(self.ctrl_cap, &format!(
                    "[boot] {name} cpu={cpu} sample_age_ms={age} syscalls={calls} irqs={irqs} switches={switches}\n"
                ));
            }
        }
        if self.sup.defer_media() != 0 {
            sys::boot_status(self.ctrl_cap, "[boot] Continuing in text mode while media drivers start.\n");
            self.start_ready_daemons();
        }
    }

    pub fn run_forever(&mut self) -> ! {
        let mut retry_ns = 5_000_000_000;
        let mut previous = None;
        let mut report_at = None;
        loop {
            // Keep processing exit and ready events between retries. Allocation
            // failures may have no corresponding event, so also arm a retry.
            let mut timeout_ns = 0;
            if self.pending_launches.contains(&true) && self.sup.login_ready() {
                self.launch_shells();
                if self.pending_launches.contains(&true) {
                    timeout_ns = 1_000_000_000;
                }
            }
            // A failed allocation or storage barrier may recover without
            // another daemon-ready event. Sleep between attempts.
            if timeout_ns == 0 && self.vfs_work_pending() && self.sup.login_ready() {
                timeout_ns = retry_ns;
            }
            // A machine with a stuck driver may never send another ready event.
            // Arm one wakeup per change in readiness, only until the first login.
            if self.pending_launches[0] {
                let now = sys::clock_ns();
                let ready = self.sup.ready_mask() | self.sup.deferred_mask();
                if previous != Some(ready) {
                    previous = Some(ready);
                    report_at = Some(now.saturating_add(3_000_000_000));
                }
                if let Some(deadline) = report_at {
                    if now >= deadline {
                        self.report_boot_delay();
                        report_at = None;
                        // Deferral can start vfsd without a notification. Give
                        // that new startup stage its own diagnostic deadline.
                        if self.sup.deferred_mask() & !ready != 0 {
                            continue;
                        }
                    } else if timeout_ns == 0 || deadline - now < timeout_ns {
                        timeout_ns = deadline - now;
                    }
                }
            }
            retry_ns = if self.step_once(timeout_ns) { 10_000_000 } else { 5_000_000_000 };
        }
    }

    /// Wait until every registered daemon has reached `DaemonState::Ready` (bounded timeout).
    pub fn wait_all_ready(&mut self, max_wait_ns: u64) -> bool {
        let deadline = sys::clock_ns().saturating_add(max_wait_ns);
        while !self.sup.all_ready() {
            let now = sys::clock_ns();
            if now >= deadline {
                return false;
            }
            self.step_once((deadline - now).min(200_000_000));
        }
        true
    }

    /// End-to-end live resilience & durable crash-event verification mode (`test_resilience=true`).
    pub fn run_resilience_self_test(&mut self) -> ! {
        use corgos_abi::syscall::SysError;
        let stalled = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("test endpoint");
        let sync = IpcMsg { tag: PosixOp::Sync as u64, ..IpcMsg::default() };
        for _ in 0..3 {
            assert!(matches!(sys::ipc_call_timeout(stalled, &sync, 5_000_000), Err(SysError::TimedOut)));
            assert!(matches!(sys::ipc_try_recv(stalled), Err(SysError::WouldBlock)));
        }
        sys::cap_delete(stalled).expect("release test endpoint");
        uprintln!("[RESILIENCE-TEST] PASS: timed out sync withdrawn before delivery");
        assert!(
            self.wait_all_ready(15_000_000_000),
            "[RESILIENCE-TEST] FAIL: timed out waiting for dependency-ordered boot"
        );
        // Exercise both policies against a real disposable supervisor reference.
        // The cloned supervisor cannot change any live daemon's restart state.
        let mut policy = self.sup.clone();
        let mut cap = sys::cap_create(CapKind::AddressSpace, 0, 0, 0).expect("test aspace");
        let original = cap;
        retire_failed_aspace(&mut cap, policy.on_daemon_exit(DaemonId::Posix, 0, -1));
        assert!(cap == original && sys::aspace_exit_status(original).is_ok());
        retire_failed_aspace(&mut cap, policy.on_daemon_exit(DaemonId::Net, 0, -1));
        assert!(cap == 0 && sys::aspace_exit_status(original).is_err());
        uprintln!("[RESILIENCE-TEST] PASS: fatal exit retains address space until reset");
        const TEST_PATH: &str = "/tmp_persist_test.bin";
        let expected_payload: Vec<u8> = (0..16384usize)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3) ^ 0x5A) & 0xFF) as u8)
            .collect();

        // Boot #2 path: previous boot triggered a kernel panic -> verify recovery + intact disk data!
        let prev_str = core::str::from_utf8(&self.recovered_prev_kernel_crash).unwrap_or("");
        if prev_str.contains("deliberate resilience verification kernel panic") {
            uprintln!("[RESILIENCE-TEST] Boot #2 detected recovered kernel panic crash record");
            let readback = vfs_read_file(self.vfs(), TEST_PATH, expected_payload.len())
                .expect("[RESILIENCE-TEST] FAIL: could not read persisted payload after panic reboot");
            assert_eq!(
                readback, expected_payload,
                "[RESILIENCE-TEST] FAIL: persisted payload corrupted across kernel panic reboot"
            );
            let crash_log = vfs_read_file(self.vfs(), CRASH_LOG_PATH, 32768)
                .expect("[RESILIENCE-TEST] FAIL: missing /var/log/corgos-crash.log");
            let log_str = core::str::from_utf8(&crash_log).unwrap_or("");
            assert!(
                log_str.contains("daemon=vfsd")
                    && log_str.contains("daemon=blkdevd")
                    && log_str.contains("daemon=netd")
                    && log_str.contains("daemon=seriald")
                    && log_str.contains("daemon=gfxd")
                    && log_str.contains("daemon=audiod")
                    && log_str.contains("kind=kernel_panic"),
                "[RESILIENCE-TEST] FAIL: incomplete durable crash log:\n{log_str}"
            );
            let proc_crash = vfs_read_file(self.vfs(), "/proc/last_crash", 16384)
                .expect("[RESILIENCE-TEST] FAIL: missing /proc/last_crash");
            let proc_str = core::str::from_utf8(&proc_crash).unwrap_or("");
            assert!(
                proc_str.contains("kind=kernel_panic"),
                "[RESILIENCE-TEST] FAIL: /proc/last_crash missing kernel_panic"
            );
            let id = proc_str.lines().find_map(|line| line.strip_prefix("kernel_id="));
            let frames = proc_str.lines().find_map(|line| line.strip_prefix("return_rvas: "));
            assert!(
                id.is_some_and(|s| s.len() == 45 && s.as_bytes()[5..].iter().all(u8::is_ascii_hexdigit))
                    && frames.is_some_and(|s| s.starts_with("0x") && s.split_ascii_whitespace().all(|pc| {
                        pc == "out-of-image" || pc.strip_prefix("0x").is_some_and(|hex| u32::from_str_radix(hex, 16).is_ok())
                    })),
                "[RESILIENCE-TEST] FAIL: missing kernel identity or malformed return RVAs"
            );
            uprintln!(
                "[RESILIENCE-TEST] Verified: 6 daemon crashes + kernel panic durably archived in {CRASH_LOG_PATH} ({} bytes) and /proc/last_crash; persisted 16 KiB file 100% intact across reboot",
                crash_log.len()
            );
            uprintln!("[RESILIENCE-TEST] ALL PASS");
            sys::shutdown(0);
        }

        // Boot #1 path: write persistent payload (without explicit Sync), kill daemons one by one,
        // verify automatic recovery + zero data loss, then trigger deliberate kernel panic reboot.
        verify_crash_log_rotation(self.vfs());
        uprintln!("[RESILIENCE-TEST] Boot #1: writing 16 KiB test payload to {TEST_PATH} (write-through durability)");
        vfs_write_new_file(self.vfs(), TEST_PATH, &expected_payload)
            .expect("[RESILIENCE-TEST] FAIL: write test payload");

        for target in [
            DaemonId::Vfs,
            DaemonId::PrimaryBlk,
            DaemonId::Net,
            DaemonId::Serial0,
            DaemonId::Gfx,
            DaemonId::Audio,
        ] {
            let name = self.sup.spec(target).map_or(target.default_name(), |s| s.name);
            let before_restarts = self.sup.restart_count(target);
            let victim_aspace = self.daemons[target as usize]
                .as_ref()
                .map_or(0, |r| r.aspace_cap);
            assert!(
                victim_aspace != 0,
                "[RESILIENCE-TEST] FAIL: daemon {name} has no live aspace"
            );
            uprintln!("[RESILIENCE-TEST] Injecting crash into daemon {name}...");
            let _ = sys::aspace_kill(victim_aspace);
            let deadline = sys::clock_ns().saturating_add(10_000_000_000);
            while self.sup.restart_count(target) == before_restarts || !self.sup.all_ready() {
                let now = sys::clock_ns();
                assert!(
                    now < deadline,
                    "[RESILIENCE-TEST] FAIL: daemon {name} did not recover within 10s"
                );
                self.step_once((deadline - now).min(100_000_000));
            }
            let readback = vfs_read_file(self.vfs(), TEST_PATH, expected_payload.len())
                .expect("[RESILIENCE-TEST] FAIL: readback after daemon recovery");
            assert_eq!(
                readback, expected_payload,
                "[RESILIENCE-TEST] FAIL: data loss after {name} crash!"
            );
            uprintln!(
                "[RESILIENCE-TEST] PASS: {name} recovered (restarts={}) with zero data loss",
                self.sup.restart_count(target)
            );
        }

        let daemons_txt = vfs_read_file(self.vfs(), "/proc/daemons", 4096)
            .expect("[RESILIENCE-TEST] FAIL: /proc/daemons unreadable");
        uprintln!(
            "[RESILIENCE-TEST] /proc/daemons:\n{}",
            core::str::from_utf8(&daemons_txt).unwrap_or("")
        );
        let _ = vfs_sync(self.vfs());
        uprintln!("[RESILIENCE-TEST] Boot #1 daemon crash tests passed; triggering deliberate kernel panic for reboot recovery test...");
        sys::crash_test_panic(self.ctrl_cap);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_daemon_instance(
    initrd: &[u8],
    name: &str,
    cfg: &ServerBootConfig,
    caps: &[(CapId, CapId)],
    ramdisk: Option<&[u8]>,
    ready_cap: CapId,
    watch_notif: CapId,
    id: DaemonId,
) -> (CapId, u32) {
    let entry = TarIter::find(initrd, name).expect("Missing server binary in initrd.tar");
    let expected_machine = if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else {
        EM_AARCH64
    };
    let layout = Layout::random(sys::random_word);
    let plan = native_image(entry.data, expected_machine, layout).expect("Invalid server PIE");
    let layout = layout.aligned(plan.alignment);
    let aspace = sys::cap_create(CapKind::AddressSpace, id as u64 + 1, 0, 0)
        .expect("alloc server aspace");
    let scratch_va = heap::reserve_va_range(PAGE_SIZE as u64);
    let images = PerfImages::main(layout.image, layout.image, plan.image_end());
    sys::aspace_set_images(aspace, &images).expect("record server image");
    for seg in plan.segments {
        let pages = seg.pages.len() as u64;
        sys::vm_map(aspace, corgos_abi::cap::CAP_NULL, seg.va_start,
            VmPerms::READ | VmPerms::WRITE, pages).expect("map server segment");
        for (i, page) in seg.pages.into_iter().enumerate() {
            if page.iter().any(|&b| b != 0) {
                sys::vm_write(aspace, seg.va_start + (i * PAGE_SIZE) as u64, &page)
                    .expect("populate server segment");
            }
        }
        sys::vm_protect(aspace, seg.va_start, pages, seg.perms).expect("protect server segment");
    }
    let mut cfg = *cfg;
    if ramdisk.is_some() {
        cfg.bar_phys = layout.ramdisk;
    }
    sys::vm_map(
        aspace,
        corgos_abi::cap::CAP_NULL,
        layout.stack - (USER_STACK_PAGES * PAGE_SIZE) as u64,
        VmPerms::READ | VmPerms::WRITE,
        USER_STACK_PAGES as u64,
    )
    .expect("map stack");

    let (cfg_frame, _) = sys::frame_alloc(1).expect("OOM cfg page");
    sys::vm_map(CAP_SELF_ASPACE, cfg_frame, scratch_va, VmPerms::READ | VmPerms::WRITE, 1)
        .expect("map cfg scratch");
    // SAFETY: `scratch_va` maps freshly allocated `cfg_frame` RW and is 4 KiB-aligned for `ServerBootConfig`.
    unsafe { core::ptr::write(scratch_va as *mut ServerBootConfig, cfg) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
    sys::vm_map(aspace, cfg_frame, layout.config, VmPerms::READ, 1).expect("map server cfg");
    let _ = sys::cap_delete(cfg_frame);
    heap::release_va_range(scratch_va, PAGE_SIZE as u64);

    if let Some(rd) = ramdisk {
        let rd_pages = rd.len().div_ceil(PAGE_SIZE);
        sys::vm_map(
            aspace,
            0,
            layout.ramdisk,
            VmPerms::READ | VmPerms::WRITE,
            rd_pages as u64,
        )
        .expect("map live ramdisk in blkdevd");
        let mut off = 0usize;
        while off < rd.len() {
            let chunk = (rd.len() - off).min(65536);
            sys::vm_write(aspace, layout.ramdisk + off as u64, &rd[off..off + chunk])
                .expect("populate live ramdisk");
            off += chunk;
        }
    }

    let _ = sys::aspace_set_name(aspace, name);
    for &(src_cap, dst_slot) in caps {
        if src_cap != 0 {
            sys::cap_copy(src_cap, aspace, dst_slot).expect("grant cap to server");
        }
    }
    sys::cap_copy(ready_cap, aspace, SLOT_READY_NOTIF).expect("grant ready notif");
    // Register exit watch BEFORE spawning thread so early exits cannot race watch registration.
    sys::aspace_watch(aspace, watch_notif, id.badge()).expect("watch server aspace");

    let srv_sp = if cfg!(target_arch = "x86_64") {
        layout.stack - 24
    } else {
        layout.stack - 16
    };
    let tid = sys::thread_spawn(
        aspace,
        plan.entry_va,
        srv_sp,
        layout.config,
        cfg.target_cpu,
    )
    .expect("spawn server thread");
    (aspace, tid)
}

/// Scoped IPC scratch mapping. The supervisor is single-threaded and must
/// return to its event loop on Revoked instead of retrying its own dead daemon.
struct IpcFrame {
    cap: CapId,
    va: u64,
    pages: usize,
}

impl IpcFrame {
    fn new(pages: usize) -> Option<Self> {
        let (cap, _) = sys::frame_alloc(pages).ok()?;
        let size = (pages * PAGE_SIZE) as u64;
        let va = heap::reserve_va_range(size);
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, VmPerms::READ | VmPerms::WRITE, pages as u64).is_err() {
            heap::release_va_range(va, size);
            let _ = sys::cap_delete(cap);
            return None;
        }
        Some(Self { cap, va, pages })
    }

    fn write(&self, bytes: &[u8]) {
        assert!(bytes.len() <= self.pages * PAGE_SIZE);
        // SAFETY: the owned mapping is writable and no IPC is outstanding during the copy.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.va as *mut u8, bytes.len()) };
    }

    fn read(&self, dst: &mut [u8]) {
        assert!(dst.len() <= self.pages * PAGE_SIZE);
        // SAFETY: the owned mapping is readable and IPC completed before this copy.
        unsafe { core::ptr::copy_nonoverlapping(self.va as *const u8, dst.as_mut_ptr(), dst.len()) };
    }
}

impl Drop for IpcFrame {
    fn drop(&mut self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, self.pages as u64).is_ok() {
            heap::release_va_range(self.va, (self.pages * PAGE_SIZE) as u64);
        }
        let _ = sys::cap_delete(self.cap);
    }
}

/// Only this supervisor can restart a missing dependency.
#[derive(Clone, Copy, Default)]
struct WatchedEndpoint {
    ep: CapId,
    notif: CapId,
    mask: u64,
}

impl WatchedEndpoint {
    fn call(self, request: &IpcMsg) -> Option<IpcMsg> {
        if self.ep == 0 {
            return None;
        }
        sys::ipc_call_watched(self.ep, request, self.notif, self.mask).ok()
    }
}

fn publish_proc(vfs_ep: WatchedEndpoint, key: &str, payload: &[u8]) {
    let n = payload.len().min(65536);
    let Some(data) = IpcFrame::new(n.div_ceil(PAGE_SIZE).max(1)) else { return };
    data.write(&payload[..n]);
    let _ = vfs_path_call(vfs_ep, PosixOp::ProcPublish, key, n as u64, 0, data.cap);
}

fn vfs_path_call(vfs_ep: WatchedEndpoint, op: PosixOp, path: &str, w1: u64, w2: u64, data_shm: CapId) -> Option<IpcMsg> {
    if path.len() >= PAGE_SIZE {
        return None;
    }
    let frame = IpcFrame::new(1)?;
    frame.write(path.as_bytes());
    let mut req = IpcMsg { tag: op as u64, ..IpcMsg::default() };
    req.words[0] = path.len() as u64;
    req.words[1] = w1;
    req.words[2] = w2;
    req.caps[0] = frame.cap;
    req.caps[1] = data_shm;
    req.cap_count = if data_shm != 0 { 2 } else { 1 };
    vfs_ep.call(&req)
}

fn exchange_boot_stats(vfs: WatchedEndpoint) -> Result<Option<corgos_abi::previous::BootStats>, i32> {
    use corgos_abi::previous::{BootStats, BOOT_STATS_BYTES};
    let frame = IpcFrame::new(1).ok_or(-EIO)?;
    let now = BootStats {
        generation: sys::sysinfo().map_or(0, |info| u64::from(info.boot_generation)),
        uptime_ms: sys::clock_ns() / 1_000_000,
        unix_secs: sys::clock_realtime_ns() / 1_000_000_000,
        ..BootStats::default()
    };
    frame.write(&now.encode());
    let reply = vfs_path_call(vfs, PosixOp::BootSnapshot, "/", BOOT_STATS_BYTES as u64, 1, frame.cap)
        .ok_or(-EIO)?;
    if reply.words[0] != 0 {
        return Err(reply.words[0] as i32);
    }
    if reply.words[1] == 0 {
        return Ok(None);
    }
    let mut raw = [0; BOOT_STATS_BYTES];
    frame.read(&mut raw);
    let previous = BootStats::decode(&raw).ok_or(-EIO)?;
    if !previous.precedes(now.generation) {
        uprintln!("[previous] ignoring an older boot record on this root");
        return Ok(None);
    }
    Ok(Some(previous))
}

fn vfs_sync(vfs_ep: WatchedEndpoint) -> bool {
    vfs_path_call(vfs_ep, PosixOp::Sync, "/", 0, 0, 0).is_some_and(|r| (r.words[0] as i64) >= 0)
}

fn vfs_status(reply: Option<IpcMsg>) -> Result<(), i32> {
    match reply.ok_or(-EIO)?.words[0] as i32 {
        0 => Ok(()),
        code => Err(code),
    }
}

fn vfs_lstat(vfs: WatchedEndpoint, path: &str) -> Result<PosixStat, i32> {
    let stat = IpcFrame::new(1).ok_or(-EIO)?;
    vfs_status(vfs_path_call(vfs, PosixOp::Lstat, path, 0, 0, stat.cap))?;
    // SAFETY: successful Lstat populated this owned readable page with a PosixStat.
    Ok(unsafe { core::ptr::read_unaligned(stat.va as *const PosixStat) })
}

fn ensure_var_log(vfs: WatchedEndpoint) -> Result<(), i32> {
    // Check every path component before looking up a child. The archive must
    // stay on the original ext2 root (st_dev 1), under root-owned directories.
    for path in ["/", "/var", "/var/log"] {
        let stat = match vfs_lstat(vfs, path) {
            Err(e) if e == -ENOENT && path != "/" => {
                vfs_status(vfs_path_call(vfs, PosixOp::Mkdir, path, 0o755, 0, 0))?;
                vfs_lstat(vfs, path)?
            }
            result => result?,
        };
        if stat.st_dev != 1 || stat.st_uid != 0 || stat.st_mode & (S_IFMT | 0o022) != S_IFDIR {
            return Err(-EACCES);
        }
    }
    Ok(())
}

fn log_size(vfs: WatchedEndpoint, path: &str) -> Result<Option<usize>, i32> {
    let stat = match vfs_lstat(vfs, path) {
        Err(e) if e == -ENOENT => return Ok(None),
        result => result?,
    };
    if stat.st_dev != 1 || stat.st_mode & S_IFMT != S_IFREG {
        return Err(-EACCES);
    }
    let size = usize::try_from(stat.st_size).map_err(|_| -EIO)?;
    let header = vfs_read_file(vfs, path, size.min(32)).ok_or(-EIO)?;
    if !valid_crash_log(&stat, &header, path == OLD_CRASH_LOG_PATH) {
        return Err(-EACCES);
    }
    if stat.st_mode & 0o777 != 0o600 {
        vfs_status(vfs_path_call(vfs, PosixOp::Chmod, path, 0o600, 0, 0))?;
    }
    Ok(Some(size))
}

fn create_crash_log(vfs: WatchedEndpoint) -> Result<(), i32> {
    let flags = O_CREAT | O_EXCL | O_RDWR;
    vfs_status(vfs_path_call(vfs, PosixOp::Open, CRASH_LOG_PATH, flags as u64, 0o600, 0))
}

fn append_vfs_crash_log(vfs: WatchedEndpoint, data: &[u8]) -> Result<(), i32> {
    ensure_var_log(vfs)?;
    let mut size = log_size(vfs, CRASH_LOG_PATH)?;
    let offset = size.unwrap_or(0);
    let n = offset.min(data.len());
    let tail = vfs_read_at(vfs, CRASH_LOG_PATH, offset - n, n).ok_or(-EIO)?;
    let action = crash_log_action(offset, &tail, data).ok_or(-EIO)?;
    if action == CrashLogAction::Rotate {
        // Rename retains one prior generation. Refuse to replace an unrelated
        // file or alias at the backup path. Never unlink a caller-supplied path.
        log_size(vfs, OLD_CRASH_LOG_PATH)?;
        let name = IpcFrame::new(1).ok_or(-EIO)?;
        name.write(OLD_CRASH_LOG_PATH.as_bytes());
        vfs_status(vfs_path_call(
            vfs, PosixOp::Rename, CRASH_LOG_PATH, OLD_CRASH_LOG_PATH.len() as u64, 0, name.cap,
        ))?;
        size = None;
    }
    if size.is_none() {
        create_crash_log(vfs)?;
    }
    if action != CrashLogAction::Sync && !vfs_write_at(vfs, CRASH_LOG_PATH, size.unwrap_or(0), data) {
        return Err(-EIO);
    }
    vfs_status(vfs_path_call(vfs, PosixOp::Fsync, CRASH_LOG_PATH, 0, 0, 0))
}

/// Only run on a fresh resilience-test image. A sparse file exercises the
/// rotation threshold without filling the test disk with dummy reports.
fn verify_crash_log_rotation(vfs: WatchedEndpoint) {
    use corgos_abi::crash::CRASH_LOG_BYTES;
    if ensure_var_log(vfs).is_err()
        || ![CRASH_LOG_PATH, OLD_CRASH_LOG_PATH]
            .iter()
            .all(|path| matches!(vfs_lstat(vfs, path), Err(e) if e == -ENOENT))
    {
        return;
    }
    let seed = b"=== CORGOS DAEMON CRASH unix=0 uptime_ms=0 daemon=test exit=1 action=restart attempt=1 ===\n";
    let next = b"=== CORGOS CRASH EVENT seq=1 kind=boot_log unix=0 uptime_ms=1 cpu=0 arch=0 exit=0 ===\n";
    create_crash_log(vfs).expect("exclusive crash log creation");
    assert!(vfs_write_at(vfs, CRASH_LOG_PATH, 0, seed));
    let tail = CRASH_LOG_BYTES - seed.len();
    assert!(vfs_write_at(vfs, CRASH_LOG_PATH, tail, seed));
    append_vfs_crash_log(vfs, seed).expect("retry at rotation threshold");
    assert_eq!(log_size(vfs, CRASH_LOG_PATH), Ok(Some(CRASH_LOG_BYTES)));
    assert_eq!(log_size(vfs, OLD_CRASH_LOG_PATH), Ok(None));

    append_vfs_crash_log(vfs, next).expect("rotate full crash log");
    append_vfs_crash_log(vfs, next).expect("retry after rotation");
    assert_eq!(log_size(vfs, OLD_CRASH_LOG_PATH), Ok(Some(CRASH_LOG_BYTES)));
    assert_eq!(log_size(vfs, CRASH_LOG_PATH), Ok(Some(next.len())));
    assert_eq!(vfs_read_at(vfs, OLD_CRASH_LOG_PATH, tail, seed.len()).unwrap(), seed);
    assert_eq!(vfs_read_file(vfs, CRASH_LOG_PATH, next.len()).unwrap(), next);
    uprintln!("[RESILIENCE-TEST] PASS: crash log deduplication and rotation");
}

fn vfs_write_new_file(vfs_ep: WatchedEndpoint, path: &str, data: &[u8]) -> Result<(), i32> {
    let open_rep = vfs_path_call(
        vfs_ep,
        PosixOp::Open,
        path,
        (O_CREAT | O_RDWR | corgos_abi::posix::O_TRUNC) as u64,
        0o644,
        0,
    )
    .ok_or(-5)?;
    if (open_rep.words[0] as i64) < 0 {
        return Err(open_rep.words[0] as i64 as i32);
    }
    if vfs_write_at(vfs_ep, path, 0, data) {
        Ok(())
    } else {
        Err(-5)
    }
}

fn vfs_write_at(vfs_ep: WatchedEndpoint, path: &str, start_off: usize, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(32768);
        let Some(frame) = IpcFrame::new(chunk.div_ceil(PAGE_SIZE)) else { return false };
        frame.write(&data[off..off + chunk]);
        let Some(rep) = vfs_path_call(
            vfs_ep, PosixOp::Write, path, (start_off + off) as u64, chunk as u64, frame.cap,
        ) else { return false };
        let wrote = rep.words[0] as usize;
        if wrote == 0 || wrote > chunk {
            return false;
        }
        off += wrote;
    }
    true
}

fn vfs_read_file(vfs_ep: WatchedEndpoint, path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    vfs_read_at(vfs_ep, path, 0, max_bytes)
}

fn vfs_read_at(vfs_ep: WatchedEndpoint, path: &str, start: usize, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while out.len() < max_bytes {
        let chunk = (max_bytes - out.len()).min(32768);
        let frame = IpcFrame::new(chunk.div_ceil(PAGE_SIZE))?;
        let off = out.len();
        let got = vfs_path_call(
            vfs_ep, PosixOp::Read, path, (start + off) as u64, chunk as u64, frame.cap,
        )?.words[0] as usize;
        if got > chunk {
            return None;
        }
        if got == 0 {
            break;
        }
        out.resize(off + got, 0);
        frame.read(&mut out[off..]);
    }
    Some(out)
}

fn crash_block_io(ep: WatchedEndpoint, lba: u64, op: PosixOp, cap: CapId) -> bool {
    let mut req = IpcMsg { tag: op as u64, ..IpcMsg::default() };
    req.words[0] = lba;
    req.words[1] = 2;
    req.caps[0] = cap;
    req.cap_count = 1;
    ep.call(&req).is_some_and(|r| r.words[0] == DISK_CRASH_BYTES as u64)
}

fn write_raw_disk_crash(ep: WatchedEndpoint, lba: u64, rec: &DiskCrashRecord) -> bool {
    let Some(frame) = IpcFrame::new(1) else { return false };
    frame.write(&rec.encode());
    crash_block_io(ep, lba, PosixOp::BlkWrite, frame.cap)
}
