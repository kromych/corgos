//! Multi-CPU SMP stress test (`/bin/stresstest`).
//!
//! Exercises concurrent workloads across all online CPUs in four phases:
//! 1. Process churn: 4 waves of 6 forked workers performing anonymous
//!    `mmap`/`munmap`, pipe I/O, and exit/reap while checking RAM reclamation.
//! 2. Concurrent ext2/3/4 file I/O: 4 forked workers creating, writing,
//!    checksumming, `stat`-ing, and unlinking files over VirtIO-Blk.
//! 3. Concurrent networking: UDP datagram bursts, 3 parallel loopback TCP
//!    client/server pairs, and VirtIO-Net ICMP echo pings via `smoltcp 0.14`.
//! 4. Stability audit: confirms periodic PMU samples continue advancing on
//!    every CPU with zero unexpected page faults.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::jail::JailRlimits;
use corgos_abi::perf::PerfSample;
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use corgos_net::http::{
    http_get_stream_with_store, http_post_stream_with_store, HttpConnector, HttpError, HttpStream,
};
use corgos_net::pki::TrustStore;
use corgos_net::tls;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[path = "stresstest/counters.rs"]
mod counters;
#[path = "stresstest/network.rs"]
mod network;

fn checksum(bytes: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

fn phase1_process_churn_and_reclamation() -> usize {
    let info_before = sys::sysinfo().expect("sysinfo before");
    let mut total_spawned = 0usize;

    // 4 waves x 6 concurrent workers across all SMP CPUs = 24 concurrent process lifecycles.
    for wave in 0..4u32 {
        let mut children: Vec<(i32, i32, u8)> = Vec::new();
        for w in 0..6u32 {
            let (rfd, wfd) = posix::pipe().expect("stress pipe");
            let expected_code = ((wave * 10 + w + 1) & 0x7F) as u8;
            let pid = posix::fork();
            assert!(pid >= 0, "stress fork failed wave={wave} w={w}: {pid}");
            if pid == 0 {
                posix::close(rfd);
                // Exercise anonymous mmap/munmap + CPU compute + brief sleep inside worker.
                let va = posix::mmap_anon(2, VmPerms::READ | VmPerms::WRITE).expect("worker mmap");
                // SAFETY: `va` is a freshly mapped 2-page RW anonymous user allocation.
                unsafe {
                    let p = va as *mut u64;
                    for i in 0..128usize {
                        p.add(i).write_volatile((wave as u64) << 32 | (w as u64) << 16 | i as u64);
                    }
                    let mut acc = 0u64;
                    for i in 0..128usize {
                        acc = acc.wrapping_add(p.add(i).read_volatile());
                    }
                    let msg = acc.to_le_bytes();
                    let _ = posix::write(wfd, &msg);
                }
                assert_eq!(posix::munmap(va, 2), 0);
                posix::nanosleep(2_000_000);
                posix::close(wfd);
                posix::exit(expected_code as i32);
            }
            posix::close(wfd);
            children.push((pid, rfd, expected_code));
            total_spawned += 1;
        }

        // Concurrently read pipe results and reap every child via waitpid().
        for (pid, rfd, expected_code) in children {
            let mut buf = [0u8; 8];
            let n = posix::read(rfd, &mut buf);
            assert_eq!(n, 8, "worker pipe short read for pid={pid}: {n}");
            posix::close(rfd);
            let (wpid, status) = posix::waitpid(pid, 0).expect("stress waitpid");
            assert_eq!(wpid, pid as u32);
            assert_eq!(
                ((status >> 8) & 0xFF) as u8,
                expected_code,
                "worker exit code mismatch"
            );
        }
        pprintln!("  [stress] wave {}/4 complete ({} workers)", wave + 1, total_spawned);
    }

    // Brief yield so CPU 0 idle reaper runs and reclaims dead stacks/aspace tables.
    posix::nanosleep(20_000_000);
    let info_after = sys::sysinfo().expect("sysinfo after");
    let drop_mib = info_before
        .free_ram_bytes
        .saturating_sub(info_after.free_ram_bytes)
        >> 20;
    assert!(
        drop_mib < 16,
        "Excessive RAM drop after 24 process lifecycles: {drop_mib} MiB"
    );
    pprintln!(
        "[STRESS 1/4 PASS] Concurrent process/thread churn: {total_spawned} SMP workers spawned/piped/reaped (free_ram={} MiB)",
        info_after.free_ram_bytes >> 20
    );
    total_spawned
}

fn reap_workers(pids: Vec<i32>, test: &str) {
    // Reap the entire batch before reporting the first failure. A signal or
    // core dump sets the low byte even when the exit code byte is zero.
    let mut failed = None;
    for pid in pids {
        let result = posix::waitpid(pid, 0);
        if result != Ok((pid as u32, 0)) && failed.is_none() {
            failed = Some((pid, result));
        }
    }
    if let Some((pid, result)) = failed {
        let (wpid, st) = result.expect("worker waitpid");
        assert_eq!(wpid, pid as u32, "{test} waitpid");
        assert_eq!(st, 0, "{test} worker pid={pid} failed status={st:#x}");
    }
}

fn phase2_concurrent_file_io() -> usize {
    let dir = "/stress_io";
    assert_eq!(posix::mkdir(dir, 0o700), 0, "stress mkdir {dir}");

    let mut pids: Vec<i32> = Vec::new();
    let workers = 4u32;
    let files_per_worker = 3u32;

    for w in 0..workers {
        let pid = posix::fork();
        assert!(pid >= 0, "file stress fork failed");
        if pid == 0 {
            for f in 0..files_per_worker {
                let path = format!("{dir}/w{w}_f{f}.dat");
                let fd = posix::open(&path, O_CREAT | O_RDWR | O_EXCL, 0o600);
                assert!(fd >= 0, "stress open {path} failed: {fd}");
                let mut payload = [0u8; 1536];
                for (i, slot) in payload.iter_mut().enumerate() {
                    *slot = ((w * 37 + f * 17 + i as u32) & 0xFF) as u8;
                }
                let expected_hash = checksum(&payload);
                assert_eq!(posix::write(fd, &payload) as usize, payload.len());
                assert_eq!(posix::lseek(fd, 0, SEEK_SET), 0);

                let mut verify = [0u8; 1536];
                let got = posix::read(fd, &mut verify);
                assert_eq!(got as usize, payload.len());
                assert_eq!(checksum(&verify), expected_hash, "file checksum mismatch for {path}");
                assert_eq!(posix::close(fd), 0);

                let st = posix::stat(&path).expect("stress stat");
                assert_eq!(st.st_size as usize, payload.len());
            }
            posix::exit(0);
        }
        pids.push(pid);
    }

    reap_workers(pids, "file stress");

    let ents = posix::getdents(dir).expect("stress getdents");
    let mut found = 0usize;
    for w in 0..workers {
        for f in 0..files_per_worker {
            let name = format!("w{w}_f{f}.dat");
            if ents
                .iter()
                .any(|e| &e.d_name[..e.d_namlen as usize] == name.as_bytes())
            {
                found += 1;
            }
            let path = format!("{dir}/{name}");
            assert_eq!(posix::unlink(&path), 0, "stress unlink {path}");
        }
    }
    let total_files = (workers * files_per_worker) as usize;
    assert_eq!(found, total_files, "missing files in /stress_io getdents");
    assert_eq!(posix::rmdir(dir), 0, "stress rmdir /stress_io");
    pprintln!(
        "[STRESS 2/4 PASS] Concurrent ext2/3/4 file I/O: {workers} parallel workers x {files_per_worker} files ({total_files} checksummed + unlinked)"
    );
    total_files
}

fn phase3_concurrent_network_stress() {
    let lo_ip = u32::from_be_bytes([127, 0, 0, 1]);
    let gw_raw = posix::net_gateway();
    let gw_ip = if gw_raw != 0 {
        gw_raw
    } else {
        u32::from_be_bytes([10, 0, 2, 2])
    };
    let (_, _, _, _, hw_present) = posix::net_info();

    // Launch 4 concurrent network stress workers:
    // - Worker 0: 8-datagram UDP burst
    // - Workers 1..3: 3 parallel TCP client/server streams on ports 7101..7103
    // - Main parent concurrently runs VirtIO-Net ICMP pings to 10.0.2.2.
    let mut net_pids: Vec<i32> = Vec::new();

    // UDP burst worker
    let udp_pid = posix::fork();
    assert!(udp_pid >= 0);
    if udp_pid == 0 {
        let rx = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        let tx = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        assert!(rx >= 0 && tx >= 0);
        assert_eq!(posix::bind(rx, lo_ip, 7090), 0);
        for seq in 0..8u8 {
            let pkt = [b'U', b'D', b'P', b'-', b'0' + seq, 0xA5, 0x5A, seq];
            assert_eq!(posix::sendto(tx, &pkt, lo_ip, 7090), pkt.len() as isize);
            let mut buf = [0u8; 32];
            let (got, _, _) = posix::recvfrom(rx, &mut buf).expect("stress udp recv");
            assert_eq!(&buf[..got], &pkt);
        }
        posix::close(rx);
        posix::close(tx);
        posix::exit(0);
    }
    net_pids.push(udp_pid);

    // 3 parallel TCP client/server worker pairs on ports 7101..7103
    for idx in 0..3u16 {
        let port = 7101 + idx;
        let tcp_pid = posix::fork();
        assert!(tcp_pid >= 0);
        if tcp_pid == 0 {
            let srv = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            assert!(srv >= 0);
            assert_eq!(posix::bind(srv, lo_ip, port), 0);
            assert_eq!(posix::listen(srv, 4), 0);
            let cli_pid = posix::fork();
            assert!(cli_pid >= 0);
            if cli_pid == 0 {
                posix::close(srv);
                let cli = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                assert!(cli >= 0);
                assert_eq!(posix::connect(cli, lo_ip, port), 0);
                let payload = format!("corgos-tcp-stress-stream-{idx}-payload-ok");
                assert_eq!(posix::write(cli, payload.as_bytes()), payload.len() as isize);
                posix::close(cli);
                posix::exit(0);
            }
            let conn = posix::accept(srv);
            assert!(conn >= 0, "stress tcp accept port={port} failed: {conn}");
            let mut rbuf = [0u8; 64];
            let n = posix::read(conn, &mut rbuf);
            let expected = format!("corgos-tcp-stress-stream-{idx}-payload-ok");
            assert_eq!(n as usize, expected.len());
            assert_eq!(&rbuf[..n as usize], expected.as_bytes());
            posix::close(conn);
            posix::close(srv);
            let (_, cst) = posix::waitpid(cli_pid, 0).expect("tcp client wait");
            assert_eq!((cst >> 8) & 0xFF, 0);
            posix::exit(0);
        }
        net_pids.push(tcp_pid);
    }

    // While UDP and 3 TCP streams run across CPUs, issue VirtIO-Net ICMP pings.
    let mut icmp_ok = 0u32;
    if hw_present {
        for seq in 10..13u16 {
            assert!(posix::net_ping(gw_ip, seq), "stress ICMP ping seq={seq} failed");
            icmp_ok += 1;
        }
    }

    for pid in net_pids {
        let (_, st) = posix::waitpid(pid, 0).expect("net worker waitpid");
        assert_eq!((st >> 8) & 0xFF, 0, "net stress worker failed");
    }

    pprintln!(
        "[STRESS 3/4 PASS] Concurrent networking (smoltcp 0.14): 8 UDP bursts + 3 parallel TCP streams + {icmp_ok} VirtIO-Net ICMP pings"
    );
}

fn phase4_stability_and_perf_audit(before: &[PerfSample]) {
    let info = sys::sysinfo().expect("sysinfo audit");
    // Wait up to 1.25 s so both busy CPUs (250 ms period) and idle CPUs (1 Hz deep-idle period)
    // complete at least one periodic PMU sample after the stress waves.
    let mut total_pf = 0u64;
    let mut total_ctx = 0u64;
    let mut advanced = 0u32;
    for _ in 0..13 {
        posix::nanosleep(100_000_000);
        total_pf = 0;
        total_ctx = 0;
        advanced = 0;
        for c in 0..info.cpu_count {
            let ro = sys::perf_read(CAP_PERF_READER, c).expect("perf_read audit");
            total_pf += ro.latest.page_faults;
            let first = &before[c as usize];
            total_ctx += ro.latest.ctx_switches.saturating_sub(first.ctx_switches);
            if ro.latest.sample_seq > first.sample_seq {
                advanced += 1;
            }
        }
        if advanced == info.cpu_count {
            break;
        }
    }
    let pf_before: u64 = before.iter().map(|s| s.page_faults).sum();
    let delta_pf = total_pf.saturating_sub(pf_before);
    assert_eq!(
        advanced, info.cpu_count,
        "Not all CPUs kept taking periodic perf reads under stress ({advanced}/{})",
        info.cpu_count
    );
    assert_eq!(
        delta_pf, 0,
        "Unexpected user/kernel page faults during stress test: {delta_pf} (before={pf_before}, after={total_pf})"
    );
    pprintln!(
        "[STRESSTEST] ALL 4/4 MULTI-CPU STRESS PHASES PASSED (cpus={}/{}, ctx_switches={}, page_faults=0, free_ram={} MiB)",
        info.online_cpus,
        info.cpu_count,
        total_ctx,
        info.free_ram_bytes >> 20
    );
}

fn run_cmd_capture(path: &str, args: &[&str]) -> (i32, String) {
    let (rfd, wfd) = posix::pipe().expect("cmd pipe");
    let pid = posix::fork();
    assert!(pid >= 0, "cmd fork failed: {pid}");
    if pid == 0 {
        posix::close(rfd);
        posix::dup2(wfd, 1);
        posix::close(wfd);
        posix::execve(path, args);
        posix::exit(127);
    }
    posix::close(wfd);
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = posix::read(rfd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    posix::close(rfd);
    let (_, st) = posix::waitpid(pid, 0).expect("cmd waitpid");
    let code = if (st & 0x7F) != 0 {
        128 + (st & 0x7F)
    } else {
        (st >> 8) & 0xFF
    };
    (code, String::from(core::str::from_utf8(&out).unwrap_or("")))
}

fn read_line_marker(fd: i32, needle: &str) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 128];
    while out.len() < 4096 {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if core::str::from_utf8(&out).is_ok_and(|s| s.contains(needle)) {
            break;
        }
    }
    String::from(core::str::from_utf8(&out).unwrap_or(""))
}

fn exhaust_1_kill_semantics() {
    let self_pid = posix::getpid();
    assert_eq!(posix::kill(1, SIGKILL), -EPERM, "PID 1 must be protected from SIGKILL");
    assert_eq!(posix::kill(999_999, 0), -ESRCH, "unknown PID must return -ESRCH");
    assert_eq!(posix::kill(self_pid, 0), 0, "signal 0 probe on self must succeed");
    assert_eq!(posix::kill(self_pid, 99), -EINVAL, "out-of-range signal must return -EINVAL");

    // 1a. Kill a CPU-spinning child with SIGKILL.
    let spin_pid = posix::fork();
    assert!(spin_pid >= 0);
    if spin_pid == 0 {
        let mut x = 1u64;
        loop {
            x = core::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    }
    posix::nanosleep(15_000_000);
    assert_eq!(posix::kill(spin_pid as u32, 0), 0);
    assert_eq!(posix::kill(spin_pid as u32, SIGKILL), 0);
    let (wpid, st) = posix::waitpid(spin_pid, 0).expect("waitpid killed spinner");
    assert_eq!(wpid, spin_pid as u32);
    assert_eq!(st & 0x7F, SIGKILL);
    assert_eq!(posix::kill(spin_pid as u32, 0), -ESRCH);

    // 1b. Kill a child blocked in `read()` on a pipe with SIGTERM; verify parent sees POLLERR/EPIPE.
    let (pr, pw) = posix::pipe().expect("kill pipe");
    let pipe_pid = posix::fork();
    assert!(pipe_pid >= 0);
    if pipe_pid == 0 {
        posix::close(pw);
        let mut b = [0u8; 16];
        let _ = posix::read(pr, &mut b);
        posix::exit(0);
    }
    posix::close(pr);
    posix::nanosleep(15_000_000);
    assert_eq!(posix::kill(pipe_pid as u32, SIGTERM), 0);
    let (wpid2, st2) = posix::waitpid(pipe_pid, 0).expect("waitpid pipe victim");
    assert_eq!(wpid2, pipe_pid as u32);
    assert_eq!(st2 & 0x7F, SIGTERM);
    assert_eq!(posix::write(pw, b"x"), -EPIPE as isize);
    posix::close(pw);

    // 1c. Kill a long-sleeping child via `/bin/kill -9 <pid>` and verify prompt termination.
    let sleep_pid = posix::fork();
    assert!(sleep_pid >= 0);
    if sleep_pid == 0 {
        posix::nanosleep(60_000_000_000);
        posix::exit(0);
    }
    posix::nanosleep(15_000_000);
    let t0 = sys::clock_ns();
    let pid_s = format!("{sleep_pid}");
    let (kc, _) = run_cmd_capture("/bin/kill", &["kill", "-9", &pid_s]);
    assert_eq!(kc, 0, "/bin/kill -9 {sleep_pid} failed");
    let (wpid3, st3) = posix::waitpid(sleep_pid, 0).expect("waitpid sleeper");
    let kill_ms = sys::clock_ns().saturating_sub(t0) / 1_000_000;
    assert_eq!(wpid3, sleep_pid as u32);
    assert_eq!(st3 & 0x7F, SIGKILL);
    assert!(kill_ms < 2000, "killing sleeping child took too long: {kill_ms}ms");

    let (lc, lout) = run_cmd_capture("/bin/kill", &["kill", "-l"]);
    assert_eq!(lc, 0);
    assert!(lout.contains("SIGKILL") && lout.contains("SIGTERM"));

    pprintln!(
        "[EXHAUST 1/5 PASS] kill semantics verified (PID1=-EPERM, spinner/pipe/sleeper killed in {kill_ms}ms, /bin/kill CLI ok)"
    );
}

fn exhaust_2_process_storm() {
    let info_before = sys::sysinfo().expect("sysinfo before storm");
    let (pr, pw) = posix::pipe().expect("storm gate pipe");
    let mut children: Vec<i32> = Vec::new();
    let mut last_err = 0i32;

    // Fork processes holding a pipe read end + 1 private page until hitting kernel capacity.
    for _ in 0..260usize {
        let pid = posix::fork();
        if pid < 0 {
            last_err = pid;
            break;
        }
        if pid == 0 {
            posix::close(pw);
            if let Ok(va) = posix::mmap_anon(1, VmPerms::READ | VmPerms::WRITE) {
                // SAFETY: `va` is a freshly mapped 1-page RW anonymous allocation owned by this child.
                unsafe { core::ptr::write_volatile(va as *mut u64, 0xA5A5_5A5A); }
            }
            let mut b = [0u8; 4];
            let _ = posix::read(pr, &mut b);
            posix::close(pr);
            posix::exit(0);
        }
        children.push(pid);
    }
    posix::close(pr);

    let peak = children.len();
    assert!(
        peak >= 64 && last_err < 0,
        "Expected process storm to reach kernel limit (peak={peak}, last_err={last_err})"
    );

    // Kill the first half with SIGKILL while blocked in `read()`, and let the second half exit on EOF.
    let half = peak / 2;
    for &pid in &children[..half] {
        assert_eq!(posix::kill(pid as u32, SIGKILL), 0);
    }
    posix::close(pw);

    for (idx, &pid) in children.iter().enumerate() {
        let (wpid, st) = posix::waitpid(pid, 0).expect("storm waitpid");
        assert_eq!(wpid, pid as u32);
        if idx < half {
            assert_eq!(st & 0x7F, SIGKILL);
        } else {
            assert_eq!((st >> 8) & 0xFF, 0);
        }
    }

    posix::nanosleep(120_000_000);
    // Recovery wave: verify 12 fresh processes can be forked and reaped.
    for _ in 0..12 {
        let pid = posix::fork();
        assert!(pid >= 0, "recovery fork failed after process storm: {pid}");
        if pid == 0 {
            posix::exit(0);
        }
        let (_, st) = posix::waitpid(pid, 0).expect("recovery waitpid");
        assert_eq!((st >> 8) & 0xFF, 0);
    }

    posix::nanosleep(60_000_000);
    let info_after = sys::sysinfo().expect("sysinfo after storm");
    let drop_mib = info_before
        .free_ram_bytes
        .saturating_sub(info_after.free_ram_bytes)
        >> 20;
    assert!(
        drop_mib < 16,
        "Excessive RAM drop after {peak}-process storm: {drop_mib} MiB"
    );
    pprintln!(
        "[EXHAUST 2/5 PASS] Process storm reached kernel cap (peak={peak}, err={last_err}, killed={half}, exited={}, recovered=12, free_ram={} MiB)",
        peak - half,
        info_after.free_ram_bytes >> 20
    );
}

fn exhaust_3_thread_cap(concurrent_io: bool) {
    let info_before = sys::sysinfo().expect("sysinfo before thread cap");
    // Exhaust kernel MAX_THREADS via Linux `clone(CLONE_VM|CLONE_THREAD)` + `FUTEX_WAIT`, wake all, recover 16.
    let (code, out) = run_cmd_capture(
        "/linux/bin/linux_elf_probe",
        &["linux_elf_probe", "--test-thread-exhaust"],
    );
    assert_eq!(code, 0, "thread exhaustion probe failed: code={code}, out={out}");
    assert!(out.contains("THREAD_EXHAUST_OK"), "unexpected thread probe output: {out}");

    posix::nanosleep(80_000_000);
    let info_after = sys::sysinfo().expect("sysinfo after thread cap");
    let drop_mib = info_before
        .free_ram_bytes
        .saturating_sub(info_after.free_ram_bytes)
        >> 20;
    let slack = if concurrent_io { 48 } else { 16 };
    assert!(drop_mib < slack, "RAM leaked after thread cap storm: {drop_mib} MiB");
    pprintln!(
        "[EXHAUST 3a/5 PASS] Linux clone() global thread cap storm passed ({}, free_ram={} MiB)",
        out.trim(),
        info_after.free_ram_bytes >> 20
    );
}

fn exhaust_3_thread_kill(concurrent_io: bool) {
    let info_before = sys::sysinfo().expect("sysinfo before thread kill");
    // Spawn a 17-thread Linux process (8 CPU spinners + 8 futex waiters + main), then kill -9 it.
    let (rfd, wfd) = posix::pipe().expect("thread kill pipe");
    let vpid = posix::fork();
    assert!(vpid >= 0);
    if vpid == 0 {
        posix::close(rfd);
        posix::dup2(wfd, 1);
        posix::close(wfd);
        posix::execve(
            "/linux/bin/linux_elf_probe",
            &["linux_elf_probe", "--test-thread-kill-victim"],
        );
        posix::exit(127);
    }
    posix::close(wfd);
    let ready = read_line_marker(rfd, "THREAD_KILL_READY");
    assert!(ready.contains("THREAD_KILL_READY"), "thread victim never reached READY: {ready}");
    assert_eq!(posix::kill(vpid as u32, SIGKILL), 0);
    posix::close(rfd);
    let (wpid, st) = posix::waitpid(vpid, 0).expect("waitpid thread kill victim");
    assert_eq!(wpid, vpid as u32);
    assert_eq!(st & 0x7F, SIGKILL);

    posix::nanosleep(100_000_000);
    let info_after = sys::sysinfo().expect("sysinfo after thread kill");
    let drop_mib = info_before
        .free_ram_bytes
        .saturating_sub(info_after.free_ram_bytes)
        >> 20;
    let slack = if concurrent_io { 48 } else { 16 };
    assert!(drop_mib < slack, "RAM leaked after multithreaded kill: {drop_mib} MiB");
    pprintln!(
        "[EXHAUST 3b/5 PASS] 17-thread Linux SIGKILL teardown passed (free_ram={} MiB)",
        info_after.free_ram_bytes >> 20
    );
}

fn exhaust_3_thread_storm(concurrent_io: bool) {
    exhaust_3_thread_cap(concurrent_io);
    exhaust_3_thread_kill(concurrent_io);
}

fn exhaust_4_fd_pipe_socket_mem(concurrent_io: bool) {
    let lo_ip = u32::from_be_bytes([127, 0, 0, 1]);
    let (rfd, wfd) = posix::pipe().expect("fd exhaust sync pipe");

    // 4a. Exhaust MAX_FDS (256) with bound UDP/TCP sockets, pipes, and /dev/null, then kill -9 without close().
    let fd_pid = posix::fork();
    assert!(fd_pid >= 0);
    if fd_pid == 0 {
        posix::close(rfd);
        for p in 0..8u16 {
            let s = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            assert!(s >= 0);
            assert_eq!(posix::bind(s, lo_ip, 7600 + p), 0);
        }
        for p in 0..8u16 {
            let s = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            assert!(s >= 0);
            assert_eq!(posix::bind(s, lo_ip, 7620 + p), 0);
            assert_eq!(posix::listen(s, 2), 0);
        }
        for _ in 0..16 {
            let (pr, pw) = posix::pipe().expect("child pipe");
            let _ = posix::write(pw, b"hold");
            let _ = pr;
        }
        let mut opened = 0u32;
        let mut hit_emfile = false;
        for _ in 0..300 {
            let fd = posix::open("/dev/null", O_RDONLY, 0);
            if fd == -EMFILE {
                hit_emfile = true;
                break;
            }
            assert!(fd >= 0, "unexpected open error: {fd}");
            opened += 1;
        }
        assert!(hit_emfile && opened >= 180, "expected -EMFILE, opened={opened}");
        let msg = format!("FD_EXHAUST_READY opened={opened}\n");
        let _ = posix::write(wfd, msg.as_bytes());
        // Hold every FD/socket/pipe open until killed by parent.
        posix::nanosleep(60_000_000_000);
        posix::exit(0);
    }
    posix::close(wfd);
    let fd_ready = read_line_marker(rfd, "FD_EXHAUST_READY");
    assert!(fd_ready.contains("FD_EXHAUST_READY"), "fd child failed: {fd_ready}");
    assert_eq!(posix::kill(fd_pid as u32, SIGKILL), 0);
    posix::close(rfd);
    let (_, fd_st) = posix::waitpid(fd_pid, 0).expect("waitpid fd victim");
    assert_eq!(fd_st & 0x7F, SIGKILL);

    // Verify all 16 bound UDP/TCP ports were released by `cleanup_proc_resources`.
    for p in 0..8u16 {
        let su = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        assert!(su >= 0 && posix::bind(su, lo_ip, 7600 + p) == 0, "UDP port {} leaked", 7600 + p);
        posix::close(su);
        let st = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        assert!(st >= 0 && posix::bind(st, lo_ip, 7620 + p) == 0, "TCP port {} leaked", 7620 + p);
        posix::close(st);
    }

    // 4b. Physical memory pressure & reclamation: touch up to 64 MiB (leaving >= 48 MiB headroom) in a child,
    //     kill -9 it without `munmap`, and verify physical pages return to `sysinfo().free_ram_bytes`.
    let info_before = sys::sysinfo().expect("sysinfo before mem");
    let target_mib = ((info_before.free_ram_bytes >> 20).saturating_sub(48)).min(64);
    let (mr, mw) = posix::pipe().expect("mem sync pipe");
    let mem_pid = posix::fork();
    assert!(mem_pid >= 0);
    if mem_pid == 0 {
        posix::close(mr);
        // Oversized invalid allocation must fail without crashing.
        assert!(posix::mmap_anon(1_000_000, VmPerms::READ | VmPerms::WRITE).is_err());
        let mut touched_mib = 0u64;
        for _ in 0..(target_mib / 4) {
            let Ok(va) = posix::mmap_anon(1024, VmPerms::READ | VmPerms::WRITE) else {
                break;
            };
            for pg in 0..1024usize {
                // SAFETY: `va` is a mapped 4 MiB (1024-page) RW anonymous allocation owned by this child.
                unsafe { core::ptr::write_volatile((va + (pg * 4096) as u64) as *mut u64, pg as u64); }
            }
            touched_mib += 4;
        }
        let msg = format!("MEM_TOUCHED={touched_mib}\n");
        let _ = posix::write(mw, msg.as_bytes());
        posix::nanosleep(60_000_000_000);
        posix::exit(0);
    }
    posix::close(mw);
    let mem_ready = read_line_marker(mr, "MEM_TOUCHED=");
    assert!(mem_ready.contains("MEM_TOUCHED="), "mem child failed: {mem_ready}");
    let info_during = sys::sysinfo().expect("sysinfo during mem");
    assert_eq!(posix::kill(mem_pid as u32, SIGKILL), 0);
    posix::close(mr);
    let (_, mem_st) = posix::waitpid(mem_pid, 0).expect("waitpid mem victim");
    assert_eq!(mem_st & 0x7F, SIGKILL);

    posix::nanosleep(120_000_000);
    let info_after = sys::sysinfo().expect("sysinfo after mem");
    let consumed_mib = info_before
        .free_ram_bytes
        .saturating_sub(info_during.free_ram_bytes)
        >> 20;
    let recovered_mib = info_after
        .free_ram_bytes
        .saturating_sub(info_during.free_ram_bytes)
        >> 20;
    let slack = if concurrent_io { 32 } else { 4 };
    assert!(
        consumed_mib >= 16 && recovered_mib + slack >= consumed_mib,
        "Expected full RAM reclaim after SIGKILL: consumed={consumed_mib} MiB, recovered={recovered_mib} MiB"
    );
    pprintln!(
        "[EXHAUST 4/5 PASS] FD (-EMFILE), 16 pipes, 16 bound sockets, & {consumed_mib} MiB RAM reclaimed ({recovered_mib} MiB) on SIGKILL"
    );
}

fn exhaust_5_jail_bomb_and_kill_jail() {
    let lim = JailRlimits {
        max_mem_bytes: 32 * 1024 * 1024,
        max_cpu_ns: 0,
        cpu_quota_ns: 50_000_000,
        cpu_period_ns: 100_000_000,
        max_disk_bytes: 0,
        max_net_bps: 0,
        max_net_burst_bytes: 0,
        max_procs: 12,
        _pad: 0,
    };
    posix::jail_set_limits("linux", &lim).expect("jail_set_limits bomb");

    // 5a. Confined jail fork-bomb + `/bin/kill -9 --jail linux`.
    for round in 0..2u32 {
        let (rfd, wfd) = posix::pipe().expect("jail bomb pipe");
        let bpid = posix::fork();
        assert!(bpid >= 0);
        if bpid == 0 {
            posix::close(rfd);
            posix::dup2(wfd, 1);
            posix::close(wfd);
            posix::execve(
                "/linux/bin/linux_elf_probe",
                &["linux_elf_probe", "--test-jail-bomb"],
            );
            posix::exit(127);
        }
        posix::close(wfd);
        let ready = read_line_marker(rfd, "JAIL_BOMB_READY");
        assert!(ready.contains("JAIL_BOMB_READY"), "jail bomb round {round} failed: {ready}");

        let probe_alive = posix::jail_kill("linux", 0);
        let jstat_hot = posix::jail_stat("linux").expect("jail_stat hot");
        assert!(
            probe_alive >= 10 && jstat_hot.usage.proc_count >= 10,
            "Expected jailed bomb to pack jail (probe={probe_alive}, procs={})",
            jstat_hot.usage.proc_count
        );

        let (kc, kout) = if round == 0 {
            run_cmd_capture("/bin/kill", &["kill", "-9", "--jail", "linux"])
        } else {
            run_cmd_capture("/bin/jail", &["jail", "kill", "linux", "-9"])
        };
        assert_eq!(kc, 0, "jail kill round {round} failed: {kout}");
        posix::close(rfd);
        let (wpid, st) = posix::waitpid(bpid, 0).expect("waitpid jail bomb");
        assert_eq!(wpid, bpid as u32);
        assert_eq!(st & 0x7F, SIGKILL);

        posix::nanosleep(80_000_000);
        assert_eq!(posix::jail_kill("linux", 0), 0, "survivors left in jail after round {round}");
        let jstat_clean = posix::jail_stat("linux").expect("jail_stat clean");
        assert_eq!(
            jstat_clean.usage.proc_count, 0,
            "jail proc_count did not return to 0 after round {round}"
        );
    }

    // Restore unlimited rlimits and verify jail is completely healthy afterwards.
    posix::jail_set_limits("linux", &JailRlimits::UNLIMITED).expect("restore unlimited");
    let (pc, pout) = run_cmd_capture("/linux/bin/linux_elf_probe", &["linux_elf_probe"]);
    assert_eq!(pc, 0, "post-bomb linux_elf_probe failed: code={pc}, out={pout}");
    assert_eq!(pout.trim(), "LINUX-JAIL-ELF64-OK");

    pprintln!(
        "[EXHAUST 5/5 PASS] Confined jail fork-bomb (max_procs=12) terminated by `/bin/kill --jail` and `/bin/jail kill` (proc_count -> 0, jail operational)"
    );
}

struct StressTcpStream {
    fd: i32,
}

impl Drop for StressTcpStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            posix::close(self.fd);
        }
    }
}

impl HttpStream for StressTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        let n = posix::read(self.fd, buf);
        if n < 0 {
            Err(HttpError::IoError)
        } else {
            Ok(n as usize)
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        let mut off = 0usize;
        while off < buf.len() {
            let n = posix::write(self.fd, &buf[off..]);
            if n <= 0 {
                return Err(HttpError::IoError);
            }
            off += n as usize;
        }
        Ok(())
    }
}

struct StressConnector<'a> {
    interface: Option<&'a network::Interface>,
    connected: bool,
}

impl HttpConnector for StressConnector<'_> {
    type Stream = StressTcpStream;

    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, HttpError> {
        let ip = if self.interface.is_some() {
            // Do not follow a redirect to another peer or a different protocol.
            if self.connected {
                return Err(HttpError::BadResponse);
            }
            self.connected = true;
            u32::from(host.parse::<core::net::Ipv4Addr>().map_err(|_| HttpError::InvalidUrl)?)
        } else {
            posix::dns_resolve(host).map_err(|_| HttpError::ConnectFailed)?
        };
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err(HttpError::ConnectFailed);
        }
        let stream = StressTcpStream { fd };
        if let Some(nic) = self.interface {
            posix::bind_interface(fd, &nic.name, nic.ip.into()).map_err(|_| HttpError::ConnectFailed)?;
        }
        if posix::connect(fd, ip, port) != 0 {
            return Err(HttpError::ConnectFailed);
        }
        Ok(stream)
    }
}

fn fill_pattern(buf: &mut [u8], seed: u8, block_idx: u32) {
    let base = ((seed as u64) << 56) | ((block_idx as u64) << 24) | 0x00A5_5A3C_u64;
    let (chunks, rem) = buf.as_chunks_mut::<8>();
    let mut w = base;
    for chunk in chunks {
        w = w.wrapping_add(0x9E37_79B9_7F4A_7C15);
        *chunk = w.to_le_bytes();
    }
    for (i, b) in rem.iter_mut().enumerate() {
        *b = seed.wrapping_add((block_idx as u8).wrapping_add(i as u8));
    }
}

fn update_fnv(h: u32, bytes: &[u8]) -> u32 {
    let mut a = (h as u64) ^ 0x9E37_79B9_7F4A_7C15;
    let mut b = (h as u64).rotate_left(17) ^ 0xBF58_476D_1CE4_E5B9;
    let mut c = (h as u64).rotate_left(31) ^ 0x94D0_49BB_1331_11EB;
    let mut d = (h as u64).rotate_left(47) ^ 0x517C_C1B7_2722_0A95;
    let (chunks, rem) = bytes.as_chunks::<32>();
    for ch in chunks {
        let w0 = u64::from_le_bytes([ch[0], ch[1], ch[2], ch[3], ch[4], ch[5], ch[6], ch[7]]);
        let w1 = u64::from_le_bytes([ch[8], ch[9], ch[10], ch[11], ch[12], ch[13], ch[14], ch[15]]);
        let w2 = u64::from_le_bytes([ch[16], ch[17], ch[18], ch[19], ch[20], ch[21], ch[22], ch[23]]);
        let w3 = u64::from_le_bytes([ch[24], ch[25], ch[26], ch[27], ch[28], ch[29], ch[30], ch[31]]);
        a = (a ^ w0).wrapping_mul(0x1000_0000_01B3);
        b = (b ^ w1).wrapping_mul(0x1000_0000_01B3);
        c = (c ^ w2).wrapping_mul(0x1000_0000_01B3);
        d = (d ^ w3).wrapping_mul(0x1000_0000_01B3);
    }
    let mut acc = a ^ b.rotate_left(13) ^ c.rotate_left(29) ^ d.rotate_left(43);
    for &byte in rem {
        acc = (acc ^ (byte as u64)).wrapping_mul(0x1000_0000_01B3);
    }
    (acc ^ (acc >> 32)) as u32
}

fn load_stress_trust_store() -> TrustStore {
    let mut store = TrustStore::with_mozilla_roots();
    if let Ok(pem) = posix::read_file_to_string("/etc/ssl/local-roots.pem") {
        let _ = store.add_pem_bundle(&pem);
    }
    store
}

fn print_perf_snapshot(tag: &str, before: &[PerfSample]) {
    let info = sys::sysinfo().expect("sysinfo");
    let mut total_ctx = 0u64;
    let mut total_irq = 0u64;
    let mut total_sys = 0u64;
    let mut total_pf = 0u64;
    let mut busy_str = String::new();
    let mut sampled = 0;
    for (c, first) in before.iter().enumerate() {
        let Some(d) = sys::perf_read(CAP_PERF_READER, c as u32)
            .ok()
            .and_then(|ro| counters::delta(first, &ro.latest))
        else {
            busy_str.push_str(&format!("c{c}:n/a "));
            continue;
        };
        sampled += 1;
        total_ctx += d.ctx;
        total_irq += d.irqs;
        total_sys += d.syscalls;
        total_pf += d.faults;
        busy_str.push_str(&format!("c{c}:{}/{}ms ", d.busy_ms, d.span_ms));
    }
    pprintln!(
        "[{tag}] perf: delta_cpus={sampled}/{} syscalls={total_sys} irqs={total_irq} ctx_sw={total_ctx} pf={total_pf} free_ram={}MiB busy/span {}",
        before.len(),
        info.free_ram_bytes >> 20,
        busy_str.trim()
    );
}

fn fork_retry_eagain() -> i32 {
    for _ in 0..400 {
        let pid = posix::fork();
        if pid != -EAGAIN {
            return pid;
        }
        posix::nanosleep(5_000_000);
    }
    posix::fork()
}

/// Alternate allocations to fragment one 256 KiB write across 64 runs.
/// The neighboring file must retain its own contents across every overwrite.
fn run_disk_scatter(args: &[String]) {
    const COUNT: usize = 64;
    const PAGE: usize = 4096;
    const ROUNDS: u64 = 64;
    let dir = "/stress_scatter";
    let paths = ["/stress_scatter/data", "/stress_scatter/neighbor"];
    // Check against a freshly generated pattern, even after a reboot when
    // neither the original write buffer nor the block cache is available.
    let verify = || {
        let mut actual = vec![0; COUNT * PAGE];
        for (path, fill) in paths.into_iter().zip([0xa5, 0x5a]) {
            let fd = posix::open(path, O_RDONLY, 0);
            assert!(fd >= 0, "scatter open {path}");
            assert_eq!(posix::read(fd, &mut actual), actual.len() as isize);
            assert_eq!(posix::read(fd, &mut [0]), 0, "scatter trailing data in {path}");
            assert_eq!(posix::close(fd), 0);
            let mut expected = [fill; PAGE];
            for (i, page) in actual.as_chunks::<PAGE>().0.iter().enumerate() {
                if path == paths[0] {
                    expected[0] = i as u8;
                    expected[1] = ROUNDS as u8;
                } else {
                    expected[0] = !(i as u8);
                }
                assert!(*page == expected, "scatter mismatch in {path} page {i}");
            }
        }
    };
    let keep = match args {
        [] => false,
        [arg] if arg == "keep" => true,
        [arg] if arg == "check" => {
            verify();
            pprintln!("[SCATTER CHECK PASS] files=2 pages={COUNT}");
            return;
        }
        _ => {
            pprintln!("usage: stresstest --scatter [keep|check]");
            posix::exit(1);
        }
    };
    assert_eq!(posix::mkdir(dir, 0o700), 0, "scatter mkdir");
    let files = paths.map(|path| posix::open(path, O_CREAT | O_RDWR | O_EXCL, 0o600));
    assert!(files.iter().all(|&fd| fd >= 0), "scatter create");
    let mut data = vec![0xa5; COUNT * PAGE];
    let mut neighbor = vec![0x5a; COUNT * PAGE];
    for i in 0..COUNT {
        let at = i * PAGE;
        data[at] = i as u8;
        neighbor[at] = !data[at];
        for (fd, page) in files.iter().zip([&data, &neighbor]) {
            assert_eq!(posix::write(*fd, &page[at..at + PAGE]), PAGE as isize);
        }
    }
    assert_eq!(posix::sync(), 0);
    let start = sys::clock_ns();
    for n in 1..=ROUNDS {
        for page in data.as_chunks_mut::<PAGE>().0 {
            page[1] = n as u8;
        }
        assert_eq!(posix::lseek(files[0], 0, SEEK_SET), 0);
        assert_eq!(posix::write(files[0], &data), data.len() as isize);
    }
    assert_eq!(posix::fsync(files[0]), 0);
    let elapsed_us = (sys::clock_ns() - start) / 1000;
    for fd in files {
        assert_eq!(posix::close(fd), 0);
    }
    verify();
    if !keep {
        for path in paths {
            assert_eq!(posix::unlink(path), 0);
        }
        assert_eq!(posix::rmdir(dir), 0);
    }
    pprintln!("[SCATTER PASS] writes={ROUNDS} pages={COUNT} elapsed_us={elapsed_us}");
}

fn run_disk_duplex(workers_per_dir: usize, size_kib: usize, dir: &str) -> (u64, u64, u64) {
    let total_bytes = size_kib.checked_mul(1024).expect("disk16 size overflow");
    assert!(total_bytes > 0, "disk16 needs a nonempty workload");
    assert_eq!(posix::mkdir(dir, 0o700), 0, "disk16 mkdir {dir}");
    let chunk_sz = 262_144usize;
    let mut buf = vec![0u8; chunk_sz];

    // Seed read-set files once and record expected FNV-1a checksums.
    let mut expected_r_hash = vec![0u32; workers_per_dir];
    for (i, slot) in expected_r_hash.iter_mut().enumerate().take(workers_per_dir) {
        let path = format!("{dir}/r{i:02}.bin");
        let fd = posix::open(&path, O_CREAT | O_RDWR | O_EXCL, 0o600);
        assert!(fd >= 0, "disk duplex seed open {path} failed: {fd}");
        let mut h = 2166136261u32;
        let mut off = 0usize;
        let mut blk = 0u32;
        while off < total_bytes {
            let take = (total_bytes - off).min(chunk_sz);
            fill_pattern(&mut buf[..take], (i as u8).wrapping_mul(13).wrapping_add(5), blk);
            h = update_fnv(h, &buf[..take]);
            let mut woff = 0usize;
            while woff < take {
                let n = posix::write(fd, &buf[woff..take]);
                assert!(n > 0, "disk seed write failed: {n}");
                woff += n as usize;
            }
            off += take;
            blk += 1;
        }
        assert_eq!(posix::close(fd), 0, "disk16 seed close {path}");
        *slot = h;
    }
    assert_eq!(posix::sync(), 0, "disk16 seed sync");

    let t0 = sys::clock_ns();
    let mut pids = Vec::with_capacity(workers_per_dir * 2);

    // Spawn `workers_per_dir` parallel writers.
    for i in 0..workers_per_dir {
        let pid = fork_retry_eagain();
        assert!(pid >= 0, "disk16 writer fork {i} failed: {pid}");
        if pid == 0 {
            let path = format!("{dir}/w{i:02}.bin");
            let fd = posix::open(&path, O_CREAT | O_RDWR | O_EXCL, 0o600);
            if fd < 0 {
                posix::exit(10);
            }
            let mut wbuf = vec![0u8; chunk_sz];
            let mut h_exp = 2166136261u32;
            let mut off = 0usize;
            let mut blk = 0u32;
            while off < total_bytes {
                let take = (total_bytes - off).min(chunk_sz);
                fill_pattern(&mut wbuf[..take], (i as u8).wrapping_mul(17).wrapping_add(3), blk);
                h_exp = update_fnv(h_exp, &wbuf[..take]);
                let mut woff = 0usize;
                while woff < take {
                    let n = posix::write(fd, &wbuf[woff..take]);
                    if n <= 0 {
                        posix::exit(11);
                    }
                    woff += n as usize;
                }
                off += take;
                blk += 1;
            }
            if posix::lseek(fd, 0, SEEK_SET) != 0 {
                posix::exit(12);
            }
            let mut h_got = 2166136261u32;
            let mut roff = 0usize;
            while roff < total_bytes {
                let take = (total_bytes - roff).min(chunk_sz);
                let n = posix::read(fd, &mut wbuf[..take]);
                if n <= 0 {
                    posix::exit(13);
                }
                h_got = update_fnv(h_got, &wbuf[..n as usize]);
                roff += n as usize;
            }
            if posix::close(fd) != 0 {
                posix::exit(15);
            }
            if h_got != h_exp {
                posix::exit(14);
            }
            posix::exit(0);
        }
        pids.push(pid);
    }

    // Spawn `workers_per_dir` parallel readers simultaneously.
    for (i, &want_hash) in expected_r_hash.iter().enumerate() {
        let pid = fork_retry_eagain();
        assert!(pid >= 0, "disk16 reader fork {i} failed: {pid}");
        if pid == 0 {
            let path = format!("{dir}/r{i:02}.bin");
            let fd = posix::open(&path, O_RDONLY, 0);
            if fd < 0 {
                posix::exit(20);
            }
            let mut rbuf = vec![0u8; chunk_sz];
            for _pass in 0..2 {
                if posix::lseek(fd, 0, SEEK_SET) != 0 {
                    posix::exit(21);
                }
                let mut h = 2166136261u32;
                let mut roff = 0usize;
                while roff < total_bytes {
                    let take = (total_bytes - roff).min(chunk_sz);
                    let n = posix::read(fd, &mut rbuf[..take]);
                    if n <= 0 {
                        posix::exit(22);
                    }
                    h = update_fnv(h, &rbuf[..n as usize]);
                    roff += n as usize;
                }
                if h != want_hash {
                    posix::exit(23);
                }
            }
            if posix::close(fd) != 0 {
                posix::exit(24);
            }
            posix::exit(0);
        }
        pids.push(pid);
    }

    reap_workers(pids, "disk16");
    assert_eq!(posix::sync(), 0, "disk16 workload sync");
    let elapsed_ms = (sys::clock_ns().saturating_sub(t0) / 1_000_000).max(1);

    // Clean up files and directory.
    for i in 0..workers_per_dir {
        for kind in ['w', 'r'] {
            let path = format!("{dir}/{kind}{i:02}.bin");
            assert_eq!(posix::unlink(&path), 0, "disk16 unlink {path}");
        }
    }
    assert_eq!(posix::rmdir(dir), 0, "disk16 rmdir {dir}");
    assert_eq!(posix::sync(), 0, "disk16 cleanup sync");

    let wr_bytes = (workers_per_dir * total_bytes) as u64;
    // Writers also read back 1 pass, and readers read 2 passes -> 3 * workers * total_bytes read.
    let rd_bytes = (workers_per_dir * total_bytes * 3) as u64;
    (wr_bytes, rd_bytes, elapsed_ms)
}

fn run_https_duplex(
    base_url: &str,
    workers_per_dir: usize,
    size_kib: usize,
) -> (u64, u64, u64) {
    let base = base_url.trim_end_matches('/');
    let total_bytes = (size_kib * 1024) as u64;
    let store = load_stress_trust_store();
    let unix_secs = posix::clock_snapshot().unix_sec.max(1_798_000_000) as u64;
    tls::mix_entropy(&sys::clock_ns().to_le_bytes());

    let t0 = sys::clock_ns();
    let mut pids = Vec::with_capacity(workers_per_dir * 2);

    for upload in [false, true] {
        for i in 0..workers_per_dir {
            let pid = fork_retry_eagain();
            if pid < 0 {
                network::stop_workers(&pids);
                pprintln!("[https16] fork failed: {pid}");
                posix::exit(1);
            }
            if pid == 0 {
                network::worker(base, total_bytes, unix_secs, &store, None, i, upload);
            }
            pids.push(pid);
        }
    }
    reap_workers(pids, "https16");
    let elapsed_ms = (sys::clock_ns().saturating_sub(t0) / 1_000_000).max(1);
    let rx_bytes = (workers_per_dir as u64) * total_bytes;
    let tx_bytes = (workers_per_dir as u64) * total_bytes;
    (rx_bytes, tx_bytes, elapsed_ms)
}

fn run_combo_exhaustion_and_throughput(https_url: Option<&str>, before: &[PerfSample]) {
    pprintln!("=== CorgOS Simultaneous Resource Exhaustion + Duplex Throughput Test ===");
    let info0 = sys::sysinfo().expect("sysinfo combo");
    pprintln!(
        "[COMBO] Platform: CPUs={}/{}, RAM={} MiB (free={} MiB)",
        info0.online_cpus,
        info0.cpu_count,
        info0.total_ram_bytes >> 20,
        info0.free_ram_bytes >> 20
    );

    // Pipe used to stop continuous background throughput loops once all exhaustion phases finish.
    let (stop_r, stop_w) = posix::pipe().expect("combo stop pipe");

    // Launch background duplex disk stress coordinator (8x8 = 16 parallel disk workers)
    // looping continuously so disk I/O actively overlaps every exhaustion and SIGKILL phase.
    let disk_coord = posix::fork();
    assert!(disk_coord >= 0, "combo disk_coord fork failed");
    if disk_coord == 0 {
        posix::close(stop_w);
        let mut tot_wr = 0u64;
        let mut tot_rd = 0u64;
        let mut tot_ms = 0u64;
        let mut rounds = 0u32;
        loop {
            let (wr, rd, ms) = run_disk_duplex(8, 2048, "/stress_combo_d");
            tot_wr += wr;
            tot_rd += rd;
            tot_ms += ms;
            rounds += 1;
            let mut pfd = [PollFd {
                fd: stop_r,
                events: POLLIN,
                revents: 0,
            }];
            if posix::poll_timeout(&mut pfd, 0) > 0 || rounds >= 64 {
                break;
            }
        }
        posix::close(stop_r);
        let w_mbs = (tot_wr * 1000) / (tot_ms.max(1) * 1024 * 1024);
        let r_mbs = (tot_rd * 1000) / (tot_ms.max(1) * 1024 * 1024);
        pprintln!(
            "[COMBO-DISK] 8x8 duplex x{rounds} rounds in {tot_ms}ms: write={} MiB ({w_mbs} MiB/s), read={} MiB ({r_mbs} MiB/s)",
            tot_wr >> 20,
            tot_rd >> 20
        );
        posix::exit(0);
    }

    // Launch background duplex network stress coordinator (8x8 HTTPS if URL given, else loopback TCP)
    // looping continuously alongside exhaustion phases.
    let net_coord = posix::fork();
    assert!(net_coord >= 0, "combo net_coord fork failed");
    if net_coord == 0 {
        posix::close(stop_w);
        let mut tot_rx = 0u64;
        let mut tot_tx = 0u64;
        let mut tot_ms = 0u64;
        let mut rounds = 0u32;
        loop {
            if let Some(url) = https_url {
                let (rx, tx, ms) = run_https_duplex(url, 8, 2048);
                tot_rx += rx;
                tot_tx += tx;
                tot_ms += ms;
            } else {
                phase3_concurrent_network_stress();
            }
            rounds += 1;
            let mut pfd = [PollFd {
                fd: stop_r,
                events: POLLIN,
                revents: 0,
            }];
            if posix::poll_timeout(&mut pfd, 0) > 0 || rounds >= 64 {
                break;
            }
        }
        posix::close(stop_r);
        if https_url.is_some() {
            let rx_mbs = (tot_rx * 1000) / (tot_ms.max(1) * 1024 * 1024);
            let tx_mbs = (tot_tx * 1000) / (tot_ms.max(1) * 1024 * 1024);
            pprintln!(
                "[COMBO-HTTPS] 8x8 duplex x{rounds} rounds in {tot_ms}ms: rx={} MiB ({rx_mbs} MiB/s), tx={} MiB ({tx_mbs} MiB/s)",
                tot_rx >> 20,
                tot_tx >> 20
            );
        }
        posix::exit(0);
    }
    posix::close(stop_r);

    // Concurrently execute resource exhaustion and kill tests while disk and network streams run.
    exhaust_1_kill_semantics();
    exhaust_4_fd_pipe_socket_mem(true);
    exhaust_5_jail_bomb_and_kill_jail();
    exhaust_3_thread_kill(true);

    // Scale memory-pressure burst for large-RAM hosts (up to 256 MiB while leaving >= 128 MiB free).
    let info_m = sys::sysinfo().expect("sysinfo bigmem");
    let big_mib = ((info_m.free_ram_bytes >> 20).saturating_sub(128)).min(256);
    if big_mib >= 96 {
        let (mr, mw) = posix::pipe().expect("bigmem pipe");
        let bpid = posix::fork();
        assert!(bpid >= 0);
        if bpid == 0 {
            posix::close(mr);
            let mut got_mib = 0u64;
            for _ in 0..(big_mib / 8) {
                let Ok(va) = posix::mmap_anon(2048, VmPerms::READ | VmPerms::WRITE) else {
                    break;
                };
                for pg in 0..2048usize {
                    // SAFETY: `va` maps 8 MiB (2048 pages) RW exclusively owned by this child.
                    unsafe {
                        core::ptr::write_volatile((va + (pg * 4096) as u64) as *mut u64, pg as u64);
                    }
                }
                got_mib += 8;
            }
            let msg = format!("BIGMEM_READY={got_mib}\n");
            let _ = posix::write(mw, msg.as_bytes());
            posix::nanosleep(60_000_000_000);
            posix::exit(0);
        }
        posix::close(mw);
        let ready = read_line_marker(mr, "BIGMEM_READY=");
        assert!(ready.contains("BIGMEM_READY="), "bigmem child failed: {ready}");
        assert_eq!(posix::kill(bpid as u32, SIGKILL), 0);
        posix::close(mr);
        let (_, st) = posix::waitpid(bpid, 0).expect("waitpid bigmem");
        assert_eq!(st & 0x7F, SIGKILL);
        pprintln!("[COMBO-MEM] Reclaimed {big_mib} MiB burst allocation on SIGKILL during active I/O");
    }

    // Signal background throughput coordinators to finish their current round and reap them.
    posix::close(stop_w);
    let (_, dst) = posix::waitpid(disk_coord, 0).expect("combo wait disk_coord");
    assert_eq!(dst, 0, "combo disk_coord failed status={dst:#x}");
    let (_, nst) = posix::waitpid(net_coord, 0).expect("combo wait net_coord");
    assert_eq!(nst, 0, "combo net_coord failed status={nst:#x}");

    // Follow with global process-table and thread-table cap storms once throughput workers finish,
    // so concurrent `fork()` calls in background I/O loops cannot collide with intentional `-EAGAIN`.
    exhaust_2_process_storm();
    exhaust_3_thread_cap(false);
    posix::nanosleep(150_000_000);
    let info_end = sys::sysinfo().expect("sysinfo combo end");
    let net_leak_mib = info0
        .free_ram_bytes
        .saturating_sub(info_end.free_ram_bytes)
        >> 20;
    assert!(
        net_leak_mib <= 24,
        "End-of-combo RAM leak detected: before={} MiB after={} MiB (delta={net_leak_mib} MiB)",
        info0.free_ram_bytes >> 20,
        info_end.free_ram_bytes >> 20
    );
    print_perf_snapshot("COMBO", before);
    phase4_stability_and_perf_audit(before);
    pprintln!("[STRESSTEST-COMBO] SIMULTANEOUS EXHAUSTION + THROUGHPUT PASSED");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let info = sys::sysinfo().expect("sysinfo");
    let mut before = Vec::new();
    for c in 0..info.cpu_count {
        let Ok(ro) = sys::perf_read(CAP_PERF_READER, c) else {
            pprintln!("stresstest: host root performance counters required");
            posix::exit(1);
        };
        before.push(ro.latest);
    }

    if args.iter().any(|a| a == "--https8" || a == "--nic") {
        if let Err(e) = network::run(&args[1..]) {
            pprintln!("[HTTPS8 FAIL] {e}");
            posix::exit(1);
        }
        print_perf_snapshot("HTTPS8 sampled changes", &before);
    } else if let Some(pos) = args.iter().position(|a| a == "--scatter") {
        run_disk_scatter(&args[pos + 1..]);
    } else if let Some(pos) = args.iter().position(|a| a == "--disk16") {
        let size_kib = args
            .get(pos + 1)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(2048);
        pprintln!("=== CorgOS 16x16 Duplex Disk I/O Stress Test ({size_kib} KiB/worker) ===");
        let (wr, rd, ms) = run_disk_duplex(16, size_kib, "/stress_d16");
        let w_kbs = (wr * 1000) / (ms * 1024);
        let r_kbs = (rd * 1000) / (ms * 1024);
        let tot_kbs = ((wr + rd) * 1000) / (ms * 1024);
        pprintln!(
            "[DISK16 PASS] 16W+16R in {ms}ms: write={} MiB ({}.{} MiB/s), read={} MiB ({}.{} MiB/s), total={}.{} MiB/s",
            wr >> 20,
            w_kbs / 1024,
            (w_kbs % 1024) * 10 / 1024,
            rd >> 20,
            r_kbs / 1024,
            (r_kbs % 1024) * 10 / 1024,
            tot_kbs / 1024,
            (tot_kbs % 1024) * 10 / 1024,
        );
        print_perf_snapshot("DISK16", &before);
        phase4_stability_and_perf_audit(&before);
    } else if let Some(pos) = args.iter().position(|a| a == "--https16") {
        let url = args
            .get(pos + 1)
            .map(String::as_str)
            .unwrap_or("https://10.0.2.2:8443");
        let size_kib = args
            .get(pos + 2)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(2048);
        pprintln!(
            "=== CorgOS 16x16 Duplex HTTPS (TLS 1.3) Stress Test ({url}, {size_kib} KiB/worker) ==="
        );
        let (rx, tx, ms) = run_https_duplex(url, 16, size_kib);
        let rx_kbs = (rx * 1000) / (ms * 1024);
        let tx_kbs = (tx * 1000) / (ms * 1024);
        let tot_kbs = ((rx + tx) * 1000) / (ms * 1024);
        pprintln!(
            "[HTTPS16 PASS] 16DL+16UL in {ms}ms: rx={} MiB ({}.{} MiB/s), tx={} MiB ({}.{} MiB/s), total={}.{} MiB/s",
            rx >> 20,
            rx_kbs / 1024,
            (rx_kbs % 1024) * 10 / 1024,
            tx >> 20,
            tx_kbs / 1024,
            (tx_kbs % 1024) * 10 / 1024,
            tot_kbs / 1024,
            (tot_kbs % 1024) * 10 / 1024,
        );
        print_perf_snapshot("HTTPS16", &before);
        phase4_stability_and_perf_audit(&before);
    } else if let Some(pos) = args.iter().position(|a| a == "--combo") {
        let url = args.get(pos + 1).map(String::as_str);
        run_combo_exhaustion_and_throughput(url, &before);
    } else if args.iter().any(|a| a == "--exhaust" || a == "-e") {
        pprintln!("=== CorgOS Process, Thread & Resource Exhaustion Stress Test ===");
        exhaust_1_kill_semantics();
        exhaust_2_process_storm();
        exhaust_3_thread_storm(false);
        exhaust_4_fd_pipe_socket_mem(false);
        exhaust_5_jail_bomb_and_kill_jail();
        phase4_stability_and_perf_audit(&before);
        pprintln!("[STRESSTEST-EXHAUST] ALL 5/5 EXHAUSTION & KILL PHASES PASSED");
    } else {
        pprintln!("=== CorgOS Multi-CPU SMP Stress Test ===");
        let _ = phase1_process_churn_and_reclamation();
        let _ = phase2_concurrent_file_io();
        phase3_concurrent_network_stress();
        phase4_stability_and_perf_audit(&before);
    }
    posix::exit(0);
}
