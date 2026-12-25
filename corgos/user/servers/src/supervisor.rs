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

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CapRights, CAP_SELF_ASPACE};
use corgos_abi::crash::{CrashKind, CrashRecord, DiskCrashRecord, DISK_CRASH_BYTES};
use corgos_abi::daemon::{
    DaemonId, DaemonSpec, DaemonState, DaemonSupervisor, SupervisorAction, MAX_DAEMONS,
};
use corgos_abi::elf64::{Elf64, EM_AARCH64, EM_X86_64, PT_LOAD};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, PosixStat, O_CREAT, O_RDWR};
use corgos_abi::tar::TarIter;
use corgos_abi::vm::{
    align_down, align_up, VmPerms, PAGE_SIZE, USER_STACK_BOTTOM, USER_STACK_PAGES, USER_STACK_TOP,
};
use libcorgo::{heap, sys, uprintln};

use crate::{ipc_call_resilient, ServerBootConfig, SERVER_CFG_VA, SLOT_READY_NOTIF};

pub const LIVE_RAMDISK_VA: u64 = 0x0000_0004_0000_0000;
const CRASH_LOG_PATH: &str = "/var/log/corgos-crash.log";

pub struct DaemonRuntime {
    pub id: DaemonId,
    pub binary: &'static str,
    pub cfg: ServerBootConfig,
    pub caps: Vec<(CapId, CapId)>,
    pub has_ramdisk: bool,
    pub aspace_cap: CapId,
    pub tid: u32,
}

pub struct SupervisorRuntime<'a> {
    pub sup: DaemonSupervisor,
    pub daemons: [Option<DaemonRuntime>; MAX_DAEMONS],
    pub initrd: &'a [u8],
    pub live_ramdisk: Option<&'a [u8]>,
    pub ready_notif: CapId,
    pub watch_notif: CapId,
    pub ctrl_cap: CapId,
    pub vfs_ep: CapId,
    pub blk_ep: CapId,
    pub posix_ep: CapId,
    pub serial1_present: bool,
    pub pci_table: String,
    pub xhci_present: bool,
    pub arch: u32,
    pub last_crash_report: Vec<u8>,
    pub pending_crash_logs: Vec<Vec<u8>>,
    pub boot_recovery_done: bool,
    pub shells_launched: bool,
    pub recovered_prev_kernel_crash: Vec<u8>,
    pub test_mode: bool,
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
            watch_notif,
            ctrl_cap,
            vfs_ep,
            blk_ep,
            posix_ep,
            serial1_present,
            pci_table,
            xhci_present,
            arch,
            last_crash_report: Vec::new(),
            pending_crash_logs: Vec::new(),
            boot_recovery_done: false,
            shells_launched: false,
            recovered_prev_kernel_crash: Vec::new(),
            test_mode,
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
            let ready_cap = sys::cap_derive(
                self.ready_notif,
                CapRights::SIGNAL | CapRights::GRANT,
                id.badge(),
            )
            .expect("derive badged ready notif");
            let idx = id as usize;
            let Some(rt) = self.daemons[idx].as_mut() else {
                let _ = sys::cap_delete(ready_cap);
                continue;
            };
            let ramdisk = if rt.has_ramdisk { self.live_ramdisk } else { None };
            let (aspace, tid) = spawn_daemon_instance(
                self.initrd,
                rt.binary,
                &rt.cfg,
                &rt.caps,
                ramdisk,
                ready_cap,
                self.watch_notif,
                id.badge(),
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

    fn on_vfs_ready(&mut self) {
        ensure_var_log(self.vfs_ep);
        publish_proc(self.vfs_ep, "pci", self.pci_table.as_bytes());
        if !self.xhci_present {
            publish_proc(self.vfs_ep, "usb", b"");
        }
        if !self.boot_recovery_done {
            self.boot_recovery_done = true;
            let mut buf = vec![0u8; 12288];
            let klen = sys::crash_read_prev(self.ctrl_cap, &mut buf).unwrap_or(0);
            if klen > 0 {
                let report = buf[..klen].to_vec();
                uprintln!(
                    "[init] Recovered durable kernel/boot crash event ({klen} bytes); archiving to {CRASH_LOG_PATH}"
                );
                let _ = append_vfs_crash_log(self.vfs_ep, &report);
                let _ = sys::crash_consume_prev(self.ctrl_cap);
                self.recovered_prev_kernel_crash = report.clone();
                self.last_crash_report = report;
            }
            if let Some(disk_rec) = read_and_consume_raw_disk_crash(self.blk_ep) {
                let mut rbuf = vec![0u8; 4096];
                let n = disk_rec.format_report(&mut rbuf);
                if n > 0 {
                    uprintln!(
                        "[init] Recovered raw disk boot-block crash event (seq={}, daemon={}); archiving to {CRASH_LOG_PATH}",
                        disk_rec.seq,
                        disk_rec.daemon_name_str()
                    );
                    let _ = append_vfs_crash_log(self.vfs_ep, &rbuf[..n]);
                    self.last_crash_report = rbuf[..n].to_vec();
                }
            }
        }
        if !self.pending_crash_logs.is_empty() {
            let queued = core::mem::take(&mut self.pending_crash_logs);
            for entry in queued {
                let _ = append_vfs_crash_log(self.vfs_ep, &entry);
            }
        }
        if !self.last_crash_report.is_empty() {
            publish_proc(self.vfs_ep, "last_crash", &self.last_crash_report);
        } else {
            publish_proc(self.vfs_ep, "last_crash", b"none\n");
        }
    }

    fn publish_daemon_table(&self) {
        if self.sup.state(DaemonId::Vfs) != DaemonState::Ready {
            return;
        }
        let mut buf = [0u8; 2048];
        let n = self.sup.format_status(&mut buf);
        publish_proc(self.vfs_ep, "daemons", &buf[..n]);
    }

    fn launch_shells(&mut self) {
        let (shm, _) = sys::frame_alloc(1).expect("init exec shm");
        let va = heap::reserve_va_range(4096);
        sys::vm_map(CAP_SELF_ASPACE, shm, va, VmPerms::READ | VmPerms::WRITE, 1).expect("map shm");
        let cmd = b"/bin/sh\0sh\0";
        // SAFETY: `va` maps freshly allocated `shm` RW for 4096 bytes (`cmd.len() <= 4096`).
        unsafe { core::ptr::copy_nonoverlapping(cmd.as_ptr(), va as *mut u8, cmd.len()) };

        let mut req = IpcMsg {
            tag: PosixOp::ExecVe as u64,
            ..IpcMsg::default()
        };
        req.words[0] = cmd.len() as u64;
        req.caps[0] = shm;
        req.cap_count = 1;
        let rep = ipc_call_resilient(self.posix_ep, &req).expect("init: launch /bin/sh failed");
        uprintln!("[init] Launched POSIX /bin/sh as PID {}", rep.words[0] as i64);

        if self.serial1_present {
            let (shm2, _) = sys::frame_alloc(1).expect("init exec2 shm");
            let va2 = heap::reserve_va_range(4096);
            sys::vm_map(CAP_SELF_ASPACE, shm2, va2, VmPerms::READ | VmPerms::WRITE, 1)
                .expect("map shm2");
            let cmd2 = b"/bin/sh\0sh\0--tty1\0";
            // SAFETY: `va2` maps freshly allocated `shm2` RW for 4096 bytes (`cmd2.len() <= 4096`).
            unsafe { core::ptr::copy_nonoverlapping(cmd2.as_ptr(), va2 as *mut u8, cmd2.len()) };
            let mut req2 = IpcMsg {
                tag: PosixOp::ExecVe as u64,
                ..IpcMsg::default()
            };
            req2.words[0] = cmd2.len() as u64;
            req2.words[1] = 1;
            req2.caps[0] = shm2;
            req2.cap_count = 1;
            let rep2 =
                ipc_call_resilient(self.posix_ep, &req2).expect("init: launch tty1 /bin/sh failed");
            uprintln!(
                "[init] Launched secondary console /bin/sh (--tty1) as PID {}",
                rep2.words[0] as i64
            );
        }

        // Auto-start detached SSH-2 daemon (`/bin/sshd --daemon`) on port 22 for remote administration.
        if let Ok((shm3, _)) = sys::frame_alloc(1) {
            let va3 = heap::reserve_va_range(4096);
            if sys::vm_map(CAP_SELF_ASPACE, shm3, va3, VmPerms::READ | VmPerms::WRITE, 1).is_ok() {
                let cmd3 = b"/bin/sshd\0sshd\0--daemon\0";
                // SAFETY: `va3` maps freshly allocated `shm3` RW for 4096 bytes (`cmd3.len() <= 4096`).
                unsafe {
                    core::ptr::copy_nonoverlapping(cmd3.as_ptr(), va3 as *mut u8, cmd3.len());
                }
                let mut req3 = IpcMsg {
                    tag: PosixOp::ExecVe as u64,
                    ..IpcMsg::default()
                };
                req3.words[0] = cmd3.len() as u64;
                req3.words[1] = 2; // detached stdio (`/dev/null`)
                req3.caps[0] = shm3;
                req3.cap_count = 1;
                if let Ok(rep3) = ipc_call_resilient(self.posix_ep, &req3) {
                    let pid3 = rep3.words[0] as i64;
                    if pid3 > 0 {
                        uprintln!("[init] Launched background /bin/sshd as PID {pid3}");
                    }
                }
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, va3, 1);
            }
            let _ = sys::cap_delete(shm3);
        }
    }

    fn handle_ready_bits(&mut self, bits: u64) {
        for id in DaemonId::ALL {
            if (bits & id.badge()) == 0 {
                continue;
            }
            if self.sup.state(id) != DaemonState::Starting {
                continue;
            }
            self.sup.mark_ready(id);
            let name = self.sup.spec(id).map_or(id.default_name(), |s| s.name);
            uprintln!("[init] Daemon {name} signaled ready");
            if id == DaemonId::Vfs {
                self.on_vfs_ready();
            }
            self.publish_daemon_table();
            self.start_ready_daemons();
            if !self.shells_launched && self.sup.all_ready() {
                self.shells_launched = true;
                self.publish_daemon_table();
                if !self.test_mode {
                    self.launch_shells();
                }
            }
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
            if let Some(rt) = self.daemons[idx].as_mut() {
                rt.aspace_cap = 0;
                rt.tid = 0;
            }
            let _ = sys::cap_delete(cur_aspace);

            let name = self.sup.spec(id).map_or(id.default_name(), |s| s.name);
            let now_ns = sys::clock_ns();
            let unix_secs = sys::clock_realtime_ns() / 1_000_000_000;
            uprintln!(
                "[init] ERROR: daemon {name} died unexpectedly (exit_code={exit_code}, uptime_ms={})",
                now_ns / 1_000_000
            );

            match self.sup.on_daemon_exit(id, now_ns, exit_code) {
                SupervisorAction::None => {}
                SupervisorAction::Restart {
                    failed,
                    stop_mask,
                    restart_count,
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
                        "=== CORGOS DAEMON CRASH unix={unix_secs} uptime_ms={} daemon={name} exit={exit_code} action=restart attempt={restart_count} ===\n",
                        now_ns / 1_000_000
                    );
                    self.last_crash_report = line.as_bytes().to_vec();
                    let vfs_up = self.sup.state(DaemonId::Vfs) == DaemonState::Ready
                        && failed != DaemonId::Vfs
                        && (stop_mask & DaemonId::Vfs.bit()) == 0;
                    if vfs_up {
                        let _ = append_vfs_crash_log(self.vfs_ep, line.as_bytes());
                        publish_proc(self.vfs_ep, "last_crash", &self.last_crash_report);
                        self.publish_daemon_table();
                    } else {
                        self.pending_crash_logs.push(line.into_bytes());
                    }

                    let _ = sys::crash_record(
                        self.ctrl_cap,
                        CrashKind::FatalDaemonExit,
                        name.as_bytes(),
                        exit_code,
                        format!("daemon {name} crashed and restarted (attempt #{restart_count})")
                            .as_bytes(),
                    );
                    self.start_ready_daemons();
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
                        "=== CORGOS CRASH EVENT kind={} unix={unix_secs} uptime_ms={} daemon={name} exit={exit_code} ===\nreason: {reason}\n",
                        kind.as_str(),
                        now_ns / 1_000_000
                    );
                    if sync_vfs {
                        let _ = append_vfs_crash_log(self.vfs_ep, line.as_bytes());
                        let _ = vfs_sync(self.vfs_ep);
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
                        let _ = write_raw_disk_crash(self.blk_ep, &rec);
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

    /// Process one event-wait cycle across readiness and daemon-exit notifications.
    pub fn step_once(&mut self, timeout_ns: u64) {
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
        if sys::event_wait(&mut wait_items, timeout_ns).is_err() {
            return;
        }
        if wait_items[0].triggered_badge != 0 {
            self.handle_exit_bits(wait_items[0].triggered_badge);
        }
        if wait_items[1].triggered_badge != 0 {
            self.handle_ready_bits(wait_items[1].triggered_badge);
        }
    }

    pub fn run_forever(&mut self) -> ! {
        loop {
            self.step_once(0);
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
        assert!(
            self.wait_all_ready(15_000_000_000),
            "[RESILIENCE-TEST] FAIL: timed out waiting for dependency-ordered boot"
        );
        const TEST_PATH: &str = "/tmp_persist_test.bin";
        let expected_payload: Vec<u8> = (0..16384usize)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3) ^ 0x5A) & 0xFF) as u8)
            .collect();

        // Boot #2 path: previous boot triggered a kernel panic -> verify recovery + intact disk data!
        let prev_str = core::str::from_utf8(&self.recovered_prev_kernel_crash).unwrap_or("");
        if prev_str.contains("deliberate resilience verification kernel panic") {
            uprintln!("[RESILIENCE-TEST] Boot #2 detected recovered kernel panic crash record");
            let readback = vfs_read_file(self.vfs_ep, TEST_PATH, expected_payload.len())
                .expect("[RESILIENCE-TEST] FAIL: could not read persisted payload after panic reboot");
            assert_eq!(
                readback, expected_payload,
                "[RESILIENCE-TEST] FAIL: persisted payload corrupted across kernel panic reboot"
            );
            let crash_log = vfs_read_file(self.vfs_ep, CRASH_LOG_PATH, 32768)
                .expect("[RESILIENCE-TEST] FAIL: missing /var/log/corgos-crash.log");
            let log_str = core::str::from_utf8(&crash_log).unwrap_or("");
            assert!(
                log_str.contains("daemon=vfsd")
                    && log_str.contains("daemon=blkdevd")
                    && log_str.contains("daemon=netd")
                    && log_str.contains("daemon=seriald")
                    && log_str.contains("kind=kernel_panic"),
                "[RESILIENCE-TEST] FAIL: incomplete durable crash log:\n{log_str}"
            );
            let proc_crash = vfs_read_file(self.vfs_ep, "/proc/last_crash", 16384)
                .expect("[RESILIENCE-TEST] FAIL: missing /proc/last_crash");
            let proc_str = core::str::from_utf8(&proc_crash).unwrap_or("");
            assert!(
                proc_str.contains("kind=kernel_panic"),
                "[RESILIENCE-TEST] FAIL: /proc/last_crash missing kernel_panic"
            );
            uprintln!(
                "[RESILIENCE-TEST] Verified: 4 daemon crashes + kernel panic durably archived in {CRASH_LOG_PATH} ({} bytes) and /proc/last_crash; persisted 16 KiB file 100% intact across reboot",
                crash_log.len()
            );
            uprintln!("[RESILIENCE-TEST] ALL PASS");
            sys::shutdown(0);
        }

        // Boot #1 path: write persistent payload (without explicit Sync), kill daemons one by one,
        // verify automatic recovery + zero data loss, then trigger deliberate kernel panic reboot.
        uprintln!("[RESILIENCE-TEST] Boot #1: writing 16 KiB test payload to {TEST_PATH} (write-through durability)");
        vfs_write_new_file(self.vfs_ep, TEST_PATH, &expected_payload)
            .expect("[RESILIENCE-TEST] FAIL: write test payload");

        for target in [
            DaemonId::Vfs,
            DaemonId::PrimaryBlk,
            DaemonId::Net,
            DaemonId::Serial0,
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
            let readback = vfs_read_file(self.vfs_ep, TEST_PATH, expected_payload.len())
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

        let daemons_txt = vfs_read_file(self.vfs_ep, "/proc/daemons", 4096)
            .expect("[RESILIENCE-TEST] FAIL: /proc/daemons unreadable");
        uprintln!(
            "[RESILIENCE-TEST] /proc/daemons:\n{}",
            core::str::from_utf8(&daemons_txt).unwrap_or("")
        );
        let _ = vfs_sync(self.vfs_ep);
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
    watch_badge: u64,
) -> (CapId, u32) {
    let entry = TarIter::find(initrd, name).expect("Missing server binary in initrd.tar");
    let expected_machine = if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else {
        EM_AARCH64
    };
    let elf = Elf64::parse(entry.data, expected_machine).expect("Invalid server ELF64");
    let aspace = sys::cap_create(CapKind::AddressSpace, 0, 0, 0).expect("alloc server aspace");
    let scratch_va = heap::reserve_va_range(PAGE_SIZE as u64);

    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i).expect("phdr");
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let perms = ph.vm_perms(true).expect("server violates W^X");
        let seg_start = align_down(ph.p_vaddr, PAGE_SIZE as u64);
        let seg_end = align_up(ph.p_vaddr + ph.p_memsz, PAGE_SIZE as u64);
        let src = elf.segment_bytes(&ph).expect("seg bytes");

        let mut va = seg_start;
        while va < seg_end {
            let (frame, _) = sys::frame_alloc(1).expect("OOM loading server");
            sys::vm_map(CAP_SELF_ASPACE, frame, scratch_va, VmPerms::READ | VmPerms::WRITE, 1)
                .expect("map scratch");
            // SAFETY: `scratch_va` maps freshly allocated `frame` RW for `PAGE_SIZE` bytes exclusively in `init`.
            let dst = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, PAGE_SIZE) };
            dst.fill(0);

            let cs = va.max(ph.p_vaddr);
            let ce = (va + PAGE_SIZE as u64).min(ph.p_vaddr + ph.p_filesz);
            if ce > cs {
                let doff = (cs - va) as usize;
                let soff = (cs - ph.p_vaddr) as usize;
                dst[doff..doff + (ce - cs) as usize]
                    .copy_from_slice(&src[soff..soff + (ce - cs) as usize]);
            }
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
            sys::vm_map(aspace, frame, va, perms, 1).expect("map server seg");
            let _ = sys::cap_delete(frame);
            va += PAGE_SIZE as u64;
        }
    }

    sys::vm_map(
        aspace,
        corgos_abi::cap::CAP_NULL,
        USER_STACK_BOTTOM,
        VmPerms::READ | VmPerms::WRITE,
        USER_STACK_PAGES as u64,
    )
    .expect("map stack");

    let (cfg_frame, _) = sys::frame_alloc(1).expect("OOM cfg page");
    sys::vm_map(CAP_SELF_ASPACE, cfg_frame, scratch_va, VmPerms::READ | VmPerms::WRITE, 1)
        .expect("map cfg scratch");
    // SAFETY: `scratch_va` maps freshly allocated `cfg_frame` RW and is 4 KiB-aligned for `ServerBootConfig`.
    unsafe { core::ptr::write(scratch_va as *mut ServerBootConfig, *cfg) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
    sys::vm_map(aspace, cfg_frame, SERVER_CFG_VA, VmPerms::READ, 1).expect("map server cfg");
    let _ = sys::cap_delete(cfg_frame);

    if let Some(rd) = ramdisk {
        let rd_pages = rd.len().div_ceil(PAGE_SIZE);
        sys::vm_map(
            aspace,
            0,
            LIVE_RAMDISK_VA,
            VmPerms::READ | VmPerms::WRITE,
            rd_pages as u64,
        )
        .expect("map live ramdisk in blkdevd");
        let mut off = 0usize;
        while off < rd.len() {
            let chunk = (rd.len() - off).min(65536);
            sys::vm_write(aspace, LIVE_RAMDISK_VA + off as u64, &rd[off..off + chunk])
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
    sys::aspace_watch(aspace, watch_notif, watch_badge).expect("watch server aspace");

    let srv_sp = if cfg!(target_arch = "x86_64") {
        USER_STACK_TOP - 24
    } else {
        USER_STACK_TOP - 16
    };
    let tid = sys::thread_spawn(
        aspace,
        elf.header().e_entry,
        srv_sp,
        SERVER_CFG_VA,
        cfg.target_cpu,
    )
    .expect("spawn server thread");
    (aspace, tid)
}

pub fn publish_proc(vfs_ep: CapId, key: &str, payload: &[u8]) {
    let Ok((kcap, _)) = sys::frame_alloc(1) else {
        return;
    };
    let kva = heap::reserve_va_range(4096);
    if sys::vm_map(CAP_SELF_ASPACE, kcap, kva, VmPerms::READ | VmPerms::WRITE, 1).is_err() {
        let _ = sys::cap_delete(kcap);
        return;
    }
    let klen = key.len().min(4095);
    // SAFETY: `kva` maps 4 KiB RW exclusively in `init` (`klen < 4096`).
    unsafe { core::ptr::copy_nonoverlapping(key.as_ptr(), kva as *mut u8, klen) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, kva, 1);

    let dlen = payload.len().min(65536);
    let dpages = dlen.div_ceil(4096).clamp(1, 16);
    let Ok((dcap, _)) = sys::frame_alloc(dpages) else {
        let _ = sys::cap_delete(kcap);
        return;
    };
    let dva = heap::reserve_va_range((dpages * 4096) as u64);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        dcap,
        dva,
        VmPerms::READ | VmPerms::WRITE,
        dpages as u64,
    )
    .is_ok()
    {
        if dlen > 0 {
            // SAFETY: `dva` maps `dpages * 4096 >= dlen` bytes RW exclusively in `init`.
            unsafe { core::ptr::copy_nonoverlapping(payload.as_ptr(), dva as *mut u8, dlen) };
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, dva, dpages as u64);
        let mut msg = IpcMsg {
            tag: PosixOp::ProcPublish as u64,
            ..IpcMsg::default()
        };
        msg.words[0] = klen as u64;
        msg.words[1] = dlen as u64;
        msg.caps[0] = kcap;
        msg.caps[1] = dcap;
        msg.cap_count = 2;
        let _ = ipc_call_resilient(vfs_ep, &msg);
    }
    let _ = sys::cap_delete(kcap);
    let _ = sys::cap_delete(dcap);
}

fn vfs_path_call(vfs_ep: CapId, op: PosixOp, path: &str, w1: u64, w2: u64, data_shm: CapId) -> Option<IpcMsg> {
    let (pcap, _) = sys::frame_alloc(1).ok()?;
    let pva = heap::reserve_va_range(4096);
    if sys::vm_map(CAP_SELF_ASPACE, pcap, pva, VmPerms::READ | VmPerms::WRITE, 1).is_err() {
        let _ = sys::cap_delete(pcap);
        return None;
    }
    let plen = path.len().min(4095);
    // SAFETY: `pva` maps 4 KiB RW exclusively in `init`.
    unsafe { core::ptr::copy_nonoverlapping(path.as_ptr(), pva as *mut u8, plen) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, pva, 1);

    let mut req = IpcMsg {
        tag: op as u64,
        ..IpcMsg::default()
    };
    req.words[0] = plen as u64;
    req.words[1] = w1;
    req.words[2] = w2;
    req.caps[0] = pcap;
    req.cap_count = if data_shm != 0 {
        req.caps[1] = data_shm;
        2
    } else {
        1
    };
    let rep = ipc_call_resilient(vfs_ep, &req).ok();
    let _ = sys::cap_delete(pcap);
    rep
}

fn vfs_sync(vfs_ep: CapId) -> bool {
    vfs_path_call(vfs_ep, PosixOp::Sync, "/", 0, 0, 0).is_some_and(|r| (r.words[0] as i64) >= 0)
}

fn ensure_var_log(vfs_ep: CapId) {
    let _ = vfs_path_call(vfs_ep, PosixOp::Mkdir, "/var", 0o755, 0, 0);
    let _ = vfs_path_call(vfs_ep, PosixOp::Mkdir, "/var/log", 0o755, 0, 0);
}

fn append_vfs_crash_log(vfs_ep: CapId, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    ensure_var_log(vfs_ep);
    let Some(open_rep) = vfs_path_call(
        vfs_ep,
        PosixOp::Open,
        CRASH_LOG_PATH,
        (O_CREAT | O_RDWR) as u64,
        0o644,
        0,
    ) else {
        return false;
    };
    if (open_rep.words[0] as i64) < 0 {
        return false;
    }

    let mut offset = 0usize;
    if let Ok((scap, _)) = sys::frame_alloc(1) {
        if let Some(st_rep) = vfs_path_call(vfs_ep, PosixOp::Stat, CRASH_LOG_PATH, 0, 0, scap) {
            if (st_rep.words[0] as i64) >= 0 {
                let sva = heap::reserve_va_range(4096);
                if sys::vm_map(CAP_SELF_ASPACE, scap, sva, VmPerms::READ, 1).is_ok() {
                    // SAFETY: `sva` maps `scap` readable containing `PosixStat` from `vfsd`.
                    let st = unsafe { core::ptr::read_unaligned(sva as *const PosixStat) };
                    offset = st.st_size.max(0) as usize;
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, sva, 1);
                }
            }
        }
        let _ = sys::cap_delete(scap);
    }

    let ok = vfs_write_at(vfs_ep, CRASH_LOG_PATH, offset, data);
    let _ = vfs_sync(vfs_ep);
    ok
}

fn vfs_write_new_file(vfs_ep: CapId, path: &str, data: &[u8]) -> Result<(), i32> {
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

fn vfs_write_at(vfs_ep: CapId, path: &str, start_off: usize, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(32768);
        let pages = chunk.div_ceil(4096).max(1);
        let Ok((dcap, _)) = sys::frame_alloc(pages) else {
            return false;
        };
        let dva = heap::reserve_va_range((pages * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            dcap,
            dva,
            VmPerms::READ | VmPerms::WRITE,
            pages as u64,
        )
        .is_err()
        {
            let _ = sys::cap_delete(dcap);
            return false;
        }
        // SAFETY: `dva` maps `pages * 4096 >= chunk` bytes RW exclusively in `init`.
        unsafe { core::ptr::copy_nonoverlapping(data[off..].as_ptr(), dva as *mut u8, chunk) };
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, dva, pages as u64);
        let rep = vfs_path_call(
            vfs_ep,
            PosixOp::Write,
            path,
            (start_off + off) as u64,
            chunk as u64,
            dcap,
        );
        let _ = sys::cap_delete(dcap);
        match rep {
            Some(r) if (r.words[0] as i64) >= 0 => {
                let wrote = r.words[0] as usize;
                if wrote == 0 {
                    return false;
                }
                off += wrote;
            }
            _ => return false,
        }
    }
    true
}

fn vfs_read_file(vfs_ep: CapId, path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < max_bytes {
        let chunk = (max_bytes - off).min(32768);
        let pages = chunk.div_ceil(4096).max(1);
        let (dcap, _) = sys::frame_alloc(pages).ok()?;
        let rep = vfs_path_call(vfs_ep, PosixOp::Read, path, off as u64, chunk as u64, dcap);
        let got = match rep {
            Some(r) if (r.words[0] as i64) >= 0 => r.words[0] as usize,
            _ => {
                let _ = sys::cap_delete(dcap);
                return if out.is_empty() { None } else { Some(out) };
            }
        };
        if got == 0 {
            let _ = sys::cap_delete(dcap);
            break;
        }
        let dva = heap::reserve_va_range((pages * 4096) as u64);
        if sys::vm_map(CAP_SELF_ASPACE, dcap, dva, VmPerms::READ, pages as u64).is_ok() {
            // SAFETY: `dva` maps `pages * 4096 >= got` readable bytes populated by `vfsd`.
            let s = unsafe { core::slice::from_raw_parts(dva as *const u8, got) };
            out.extend_from_slice(s);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, dva, pages as u64);
        }
        let _ = sys::cap_delete(dcap);
        off += got;
        if got < chunk {
            break;
        }
    }
    Some(out)
}

/// Locate the ext2 partition start LBA on `blk_ep` (verifying ext2 magic `0xEF53` at `start + 2`)
/// so raw `DiskCrashRecord` reads/writes strictly target the reserved 1024-byte ext2 boot block.
fn find_ext2_boot_block_lba(blk_ep: CapId, shm_cap: CapId, shm_va: u64) -> Option<u64> {
    let info_req = IpcMsg {
        tag: PosixOp::BlkInfo as u64,
        ..IpcMsg::default()
    };
    let sectors = ipc_call_resilient(blk_ep, &info_req).ok()?.words[0];
    if sectors < 16 {
        return None;
    }
    let read_secs = |lba: u64, cnt: u64| -> bool {
        let mut req = IpcMsg {
            tag: PosixOp::BlkRead as u64,
            ..IpcMsg::default()
        };
        req.words[0] = lba;
        req.words[1] = cnt;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        ipc_call_resilient(blk_ep, &req).is_ok_and(|r| (r.words[0] as i64) >= 0)
    };
    // Check raw ext2 superblock at LBA 2 (offset 1024).
    if read_secs(2, 2) {
        // SAFETY: `shm_va` maps 4 KiB RW owned by caller.
        let sb = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 1024) };
        if u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
            return Some(0);
        }
    }
    // Otherwise inspect GPT table for the first Linux/CorgOS ext2 partition.
    const LINUX_FS_GUID: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    if sectors >= 64 && read_secs(1, 1) {
        // SAFETY: `shm_va` maps 4 KiB RW owned by caller.
        let hdr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if &hdr[0..8] == b"EFI PART" {
            let part_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
            let num_parts = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(16) as usize;
            let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
            if (128..=512).contains(&entry_sz) && part_lba > 0 && read_secs(part_lba, 8) {
                let mut candidates = Vec::new();
                // SAFETY: `shm_va` maps 4 KiB RW (`8 * 512 = 4096`).
                let tbl = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 4096) };
                for i in 0..num_parts {
                    let off = i * entry_sz;
                    if off + 128 > tbl.len() {
                        break;
                    }
                    let ent = &tbl[off..off + 128];
                    if ent[0..16] == LINUX_FS_GUID {
                        let first_lba = u64::from_le_bytes(ent[32..40].try_into().ok()?);
                        if first_lba >= 34 && first_lba + 8 < sectors {
                            candidates.push(first_lba);
                        }
                    }
                }
                for first_lba in candidates {
                    if read_secs(first_lba + 2, 2) {
                        // SAFETY: `shm_va` maps 4 KiB RW holding ext2 superblock at `first_lba + 2`.
                        let sb = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 1024) };
                        if u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
                            return Some(first_lba);
                        }
                    }
                }
            }
        }
    }
    None
}

fn write_raw_disk_crash(blk_ep: CapId, rec: &CrashRecord) -> bool {
    let Ok((shm_cap, _)) = sys::frame_alloc(1) else {
        return false;
    };
    let shm_va = heap::reserve_va_range(4096);
    if sys::vm_map(CAP_SELF_ASPACE, shm_cap, shm_va, VmPerms::READ | VmPerms::WRITE, 1).is_err() {
        let _ = sys::cap_delete(shm_cap);
        return false;
    }
    let ok = if let Some(base_lba) = find_ext2_boot_block_lba(blk_ep, shm_cap, shm_va) {
        let disk = DiskCrashRecord::from_crash(rec);
        let raw = disk.encode();
        // SAFETY: `shm_va` maps 4 KiB RW exclusively here (`DISK_CRASH_BYTES == 1024`).
        unsafe { core::ptr::copy_nonoverlapping(raw.as_ptr(), shm_va as *mut u8, DISK_CRASH_BYTES) };
        let mut req = IpcMsg {
            tag: PosixOp::BlkWrite as u64,
            ..IpcMsg::default()
        };
        req.words[0] = base_lba;
        req.words[1] = 2;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        ipc_call_resilient(blk_ep, &req).is_ok_and(|r| (r.words[0] as i64) >= 0)
    } else {
        false
    };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, 1);
    let _ = sys::cap_delete(shm_cap);
    ok
}

fn read_and_consume_raw_disk_crash(blk_ep: CapId) -> Option<CrashRecord> {
    let (shm_cap, _) = sys::frame_alloc(1).ok()?;
    let shm_va = heap::reserve_va_range(4096);
    if sys::vm_map(CAP_SELF_ASPACE, shm_cap, shm_va, VmPerms::READ | VmPerms::WRITE, 1).is_err() {
        let _ = sys::cap_delete(shm_cap);
        return None;
    }
    let mut result = None;
    if let Some(base_lba) = find_ext2_boot_block_lba(blk_ep, shm_cap, shm_va) {
        let mut req = IpcMsg {
            tag: PosixOp::BlkRead as u64,
            ..IpcMsg::default()
        };
        req.words[0] = base_lba;
        req.words[1] = 2;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        if ipc_call_resilient(blk_ep, &req).is_ok_and(|r| (r.words[0] as i64) >= 0) {
            let mut raw = [0u8; DISK_CRASH_BYTES];
            // SAFETY: `shm_va` maps 4 KiB RW populated with 2 sectors (1024 bytes).
            unsafe { core::ptr::copy_nonoverlapping(shm_va as *const u8, raw.as_mut_ptr(), DISK_CRASH_BYTES) };
            if let Some(mut disk) = DiskCrashRecord::decode(&raw) {
                if disk.consumed == 0 {
                    result = Some(disk.to_crash());
                    // Mark consumed and write back to the reserved boot block.
                    disk.consumed = 1;
                    let updated = disk.encode();
                    // SAFETY: `shm_va` maps 4 KiB RW exclusively here.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            updated.as_ptr(),
                            shm_va as *mut u8,
                            DISK_CRASH_BYTES,
                        );
                    }
                    let mut wreq = IpcMsg {
                        tag: PosixOp::BlkWrite as u64,
                        ..IpcMsg::default()
                    };
                    wreq.words[0] = base_lba;
                    wreq.words[1] = 2;
                    wreq.caps[0] = shm_cap;
                    wreq.cap_count = 1;
                    let _ = ipc_call_resilient(blk_ep, &wreq);
                }
            }
        }
    }
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, 1);
    let _ = sys::cap_delete(shm_cap);
    result
}
