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
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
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

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    pprintln!("=== CorgOS Multi-CPU SMP Stress Test ===");
    let info = sys::sysinfo().expect("sysinfo");
    let mut seq_before = Vec::new();
    for c in 0..info.cpu_count {
        seq_before.push(sys::perf_read(CAP_PERF_READER, c).unwrap().latest.sample_seq);
    }
    let _ = phase1_process_churn_and_reclamation();
    let _ = phase2_concurrent_file_io();
    phase3_concurrent_network_stress();
    phase4_stability_and_perf_audit(&seq_before);
    posix::exit(0);
}
