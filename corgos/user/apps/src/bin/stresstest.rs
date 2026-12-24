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
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::jail::JailRlimits;
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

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

fn phase2_concurrent_file_io() -> usize {
    let dir = "/stress_io";
    let _ = posix::mkdir(dir, 0o755);

    let mut pids: Vec<i32> = Vec::new();
    let workers = 4u32;
    let files_per_worker = 3u32;

    for w in 0..workers {
        let pid = posix::fork();
        assert!(pid >= 0, "file stress fork failed");
        if pid == 0 {
            for f in 0..files_per_worker {
                let path = format!("{dir}/w{w}_f{f}.dat");
                let fd = posix::open(&path, O_CREAT | O_RDWR | O_TRUNC, 0o644);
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

    for pid in pids {
        let (_, st) = posix::waitpid(pid, 0).expect("file stress waitpid");
        assert_eq!((st >> 8) & 0xFF, 0, "file worker failed");
    }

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
    assert_eq!(posix::unlink(dir), 0, "stress rmdir /stress_io");
    pprintln!(
        "[STRESS 2/4 PASS] Concurrent ext2/3/4 file I/O: {workers} parallel workers x {files_per_worker} files ({total_files} checksummed + unlinked)"
    );
    total_files
}

fn phase3_concurrent_network_stress() {
    let lo_ip = u32::from_be_bytes([127, 0, 0, 1]);
    let gw_ip = u32::from_be_bytes([10, 0, 2, 2]);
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

fn phase4_stability_and_perf_audit(seq_before: &[u64]) {
    let info = sys::sysinfo().expect("sysinfo audit");
    // Ensure at least one new 250 ms periodic PMU sample completes after stress.
    posix::nanosleep(280_000_000);

    let mut total_pf = 0u64;
    let mut total_ctx = 0u64;
    let mut advanced = 0u32;
    for c in 0..info.cpu_count {
        let ro = sys::perf_read(CAP_PERF_READER, c).expect("perf_read audit");
        total_pf += ro.latest.page_faults;
        total_ctx += ro.latest.ctx_switches;
        if ro.latest.sample_seq > seq_before[c as usize] {
            advanced += 1;
        }
    }
    assert_eq!(
        advanced, info.cpu_count,
        "Not all CPUs kept taking periodic perf reads under stress ({advanced}/{})",
        info.cpu_count
    );
    assert_eq!(total_pf, 0, "Unexpected user/kernel page faults during stress test: {total_pf}");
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

fn exhaust_3_thread_storm() {
    let info_before = sys::sysinfo().expect("sysinfo before thread storm");
    // 3a. Exhaust kernel MAX_THREADS via Linux `clone(CLONE_VM|CLONE_THREAD)` + `FUTEX_WAIT`, wake all, recover 16.
    let (code, out) = run_cmd_capture(
        "/linux/bin/linux_elf_probe",
        &["linux_elf_probe", "--test-thread-exhaust"],
    );
    assert_eq!(code, 0, "thread exhaustion probe failed: code={code}, out={out}");
    assert!(out.contains("THREAD_EXHAUST_OK"), "unexpected thread probe output: {out}");

    // 3b. Spawn a 17-thread Linux process (8 CPU spinners + 8 futex waiters + main), then kill -9 it.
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
    let info_after = sys::sysinfo().expect("sysinfo after thread storm");
    let drop_mib = info_before
        .free_ram_bytes
        .saturating_sub(info_after.free_ram_bytes)
        >> 20;
    assert!(drop_mib < 16, "RAM leaked after multithreaded kill: {drop_mib} MiB");
    pprintln!(
        "[EXHAUST 3/5 PASS] Linux clone() thread storm & 17-thread SIGKILL teardown passed ({}, free_ram={} MiB)",
        out.trim(),
        info_after.free_ram_bytes >> 20
    );
}

fn exhaust_4_fd_pipe_socket_mem() {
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
    assert!(
        consumed_mib >= 16 && recovered_mib + 4 >= consumed_mib,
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

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let exhaust = args.iter().any(|a| a == "--exhaust" || a == "-e");
    let info = sys::sysinfo().expect("sysinfo");
    let mut seq_before = Vec::new();
    for c in 0..info.cpu_count {
        seq_before.push(sys::perf_read(CAP_PERF_READER, c).unwrap().latest.sample_seq);
    }
    if exhaust {
        pprintln!("=== CorgOS Process, Thread & Resource Exhaustion Stress Test ===");
        exhaust_1_kill_semantics();
        exhaust_2_process_storm();
        exhaust_3_thread_storm();
        exhaust_4_fd_pipe_socket_mem();
        exhaust_5_jail_bomb_and_kill_jail();
        phase4_stability_and_perf_audit(&seq_before);
        pprintln!("[STRESSTEST-EXHAUST] ALL 5/5 EXHAUSTION & KILL PHASES PASSED");
    } else {
        pprintln!("=== CorgOS Multi-CPU SMP Stress Test ===");
        let _ = phase1_process_churn_and_reclamation();
        let _ = phase2_concurrent_file_io();
        phase3_concurrent_network_stress();
        phase4_stability_and_perf_audit(&seq_before);
    }
    posix::exit(0);
}
