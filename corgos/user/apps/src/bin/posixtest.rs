//! End-to-end verification suite (`/bin/posixtest`) covering 9 subsystems:
//! 1. Target ISA features and SMP CPU count.
//! 2. Periodic per-CPU PMU reads, `CLOCK_REALTIME`, and the sampling stack profiler.
//! 3. Persistent ext2/3/4 storage over VirtIO-Blk.
//! 4. POSIX `fork`, `pipe`, `poll`, `execve`, and `waitpid`.
//! 5. `mmap`/`munmap`, W^X, stack guard pages, RO `copy_to_user`, and capability isolation.
//! 6. Networking (`smoltcp` UDP, TCP across `fork`, and VirtIO-Net ICMP echo).
//! 7. Linux-ABI ELF64 jail confinement, resource limits, and packet filtering.
//! 8. Topological build-order planning via `/bin/buildgit --plan`.
//! 9. Multi-user UNIX permissions, secured filesystem, auth rate limiting, and `sysctl`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use corgos_abi::boot::{is_x86_64_arch, ARCH_X86_64_V2};
use corgos_abi::cap::{CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn test_isa_and_smp() {
    let info = sys::sysinfo().expect("SYS_SYSINFO");
    let isa = if is_x86_64_arch(info.arch) {
        // Exercise target x86-64 instructions (`POPCNT` and bit scan/count) in Ring 3.
        let x: u64 = 0x0F0F_F0F0_1234_5678;
        assert_eq!(x.count_ones(), 29);
        assert_eq!(x.leading_zeros(), 4);
        if info.arch == ARCH_X86_64_V2 {
            "x86-64-v2"
        } else {
            "x86-64-v3"
        }
    } else {
        // Exercise ARMv8.4-A instructions (LSE atomics / NEON) in EL0.
        let a = core::sync::atomic::AtomicU64::new(40);
        let prev = a.fetch_add(2, core::sync::atomic::Ordering::AcqRel);
        assert_eq!(prev, 40);
        assert_eq!(a.load(core::sync::atomic::Ordering::Acquire), 42);
        "ARMv8.4-A"
    };
    assert!(
        info.online_cpus >= 1 && info.online_cpus == info.cpu_count,
        "Expected all configured CPUs online ({}/{})",
        info.online_cpus,
        info.cpu_count
    );
    pprintln!(
        "[TEST 1/8 PASS] ISA={isa}, SMP CPUs={}/{}, RAM={} MiB",
        info.online_cpus,
        info.cpu_count,
        info.total_ram_bytes >> 20
    );
}

#[inline(never)]
fn prof_leaf(iters: u32) -> u64 {
    let mut acc = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..iters {
        acc = core::hint::black_box(acc.wrapping_mul(6364136223846793005).wrapping_add(i as u64));
    }
    acc
}

#[inline(never)]
fn prof_mid(rounds: u32) -> u64 {
    let mut acc = 0u64;
    for _ in 0..rounds {
        acc ^= core::hint::black_box(prof_leaf(2048));
    }
    acc
}

#[inline(never)]
fn prof_outer(deadline_ns: u64) -> u64 {
    let mut acc = 0u64;
    while sys::clock_ns() < deadline_ns {
        acc = acc.wrapping_add(core::hint::black_box(prof_mid(8)));
    }
    acc
}

fn test_periodic_perf_reads() {
    let info = sys::sysinfo().expect("SYS_SYSINFO");
    let mut seq_before = vec![0u64; info.cpu_count as usize];
    for c in 0..info.cpu_count {
        let ro = sys::perf_read(CAP_PERF_READER, c).expect("perf_read before");
        seq_before[c as usize] = ro.latest.sample_seq;
    }
    // Wait up to 1200 ms (checking every 200 ms) so both active CPUs (250 ms period) and
    // idle CPUs (1000 ms `IDLE_PERF_PERIOD_NS`) record a fresh local-timer PMU sample.
    let mut advanced_cpus = 0u32;
    for _ in 0..6 {
        posix::nanosleep(200_000_000);
        advanced_cpus = 0;
        for c in 0..info.cpu_count {
            let ro = sys::perf_read(CAP_PERF_READER, c).expect("perf_read after");
            if ro.latest.sample_seq > seq_before[c as usize] {
                advanced_cpus += 1;
            }
        }
        if advanced_cpus == info.cpu_count {
            break;
        }
    }
    assert!(
        advanced_cpus == info.cpu_count,
        "Expected periodic perf reads to advance on all {} CPUs (advanced={advanced_cpus})",
        info.cpu_count
    );
    let r0 = sys::perf_read(CAP_PERF_READER, 0).unwrap();
    // Verify lock-free wall-clock timekeeping (`CLOCK_REALTIME` seeded from UEFI RTC / SNTP)
    // and `/proc/time` telemetry.
    let rt0 = posix::clock_gettime(CLOCK_REALTIME);
    assert!(
        rt0.tv_sec >= corgos_abi::time::MIN_VALID_RTC_SECS as i64,
        "CLOCK_REALTIME must be seeded to a valid post-2020 UTC epoch, got {}",
        rt0.tv_sec
    );
    posix::nanosleep(20_000_000);
    let rt1 = posix::clock_gettime(CLOCK_REALTIME);
    let rt0_ns = (rt0.tv_sec as i128) * 1_000_000_000 + (rt0.tv_nsec as i128);
    let rt1_ns = (rt1.tv_sec as i128) * 1_000_000_000 + (rt1.tv_nsec as i128);
    assert!(rt1_ns >= rt0_ns, "CLOCK_REALTIME moved backward without step");
    let proc_time = posix::read_file_to_string("/proc/time").expect("read /proc/time");
    assert!(proc_time.contains("utc:") && proc_time.contains("source:"));

    // Verify lock-free sampling stack-backtrace profiler (`SYS_PERF_PROFILE`):
    // 1. Unprivileged call without `CAP_PERF_READER` should fail.
    assert!(
        sys::perf_profile_start(CAP_SELF_ASPACE, 100).is_err(),
        "Unprivileged SYS_PERF_PROFILE without PerfReader cap MUST fail!"
    );
    // 2. Start 200 Hz sampling, burn ~160 ms in a 3-deep frame-pointer call chain, stop, and drain.
    let kernel_id = sys::perf_kernel_id(CAP_PERF_READER).expect("perf_kernel_id");
    assert!(kernel_id.machine().is_some(), "kernel symbol identity unavailable");
    let _ = sys::perf_profile_reset(CAP_PERF_READER);
    sys::perf_profile_start(CAP_PERF_READER, 200).expect("perf_profile_start");
    let burn = prof_outer(sys::clock_ns().saturating_add(160_000_000));
    core::hint::black_box(burn);
    let hdr = sys::perf_profile_status(CAP_PERF_READER).expect("perf_profile_status");
    assert_eq!(hdr.sample_hz, 200);
    let _ = sys::perf_profile_stop(CAP_PERF_READER);
    let proc_prof = posix::read_file_to_string("/proc/profile").expect("read /proc/profile");
    assert!(proc_prof.contains("active:") && proc_prof.contains("total_samples:"));

    let mut total_prof_samples = 0usize;
    let mut self_samples = 0usize;
    let mut max_depth = 0usize;
    let mut sbuf = vec![corgos_abi::perf::PerfStackSample::default(); corgos_abi::perf::PERF_RING_CAP];
    for c in 0..info.cpu_count {
        if let Ok((got, _next_seq, _dropped)) =
            sys::perf_profile_read(CAP_PERF_READER, c, 0, &mut sbuf)
        {
            total_prof_samples += got;
            for s in &sbuf[..got] {
                let d = s.depth as usize;
                for &frame in &s.frames[..d] {
                    if s.flags & corgos_abi::perf::PERF_FLAG_KERNEL != 0 {
                        assert!(corgos_abi::perf::kernel_rva(frame).is_some()
                            || frame == corgos_abi::perf::kernel_frame(None));
                    } else {
                        assert!(frame <= corgos_abi::vm::USER_SPACE_MAX);
                    }
                }
                if d > max_depth {
                    max_depth = d;
                }
                let end = s.comm.iter().position(|&b| b == 0).unwrap_or(s.comm.len());
                if &s.comm[..end] == b"posixtest" && d >= 2 {
                    self_samples += 1;
                }
            }
        }
    }
    let _ = sys::perf_profile_reset(CAP_PERF_READER);
    assert!(
        total_prof_samples >= 5 && self_samples >= 3 && max_depth >= 2,
        "Expected live stack-backtrace samples for posixtest (total={total_prof_samples}, self_deep={self_samples}, max_depth={max_depth})"
    );
    pprintln!(
        "[TEST 2/8 PASS] Periodic PMU perf reads active on {advanced_cpus}/{} CPUs (cpu0 seq={}->{}, cycles={}, irqs={}, syscalls={}) + CLOCK_REALTIME unix={} + stack profiler (samples={total_prof_samples}, self_deep={self_samples}, max_depth={max_depth})",
        info.cpu_count,
        seq_before[0],
        r0.latest.sample_seq,
        r0.latest.cycles,
        r0.latest.irqs,
        r0.latest.syscalls,
        rt1.tv_sec
    );
}

// Exercise the native checked read on each storage fixture before its
// ordinary unlink. No credentials or external services are involved.
fn test_private_read(path: &str, expected: &[u8]) {
    let original = posix::lstat(path).unwrap().st_mode & 0o7777;
    for mode in [0o400, 0o600] {
        assert_eq!(posix::chmod(path, mode), 0);
        assert_eq!(posix::read_private_text(path).unwrap().as_bytes(), expected);
    }
    assert_eq!(posix::chmod(path, 0o640), 0);
    let denied = posix::read_private_text(path);
    assert_eq!(posix::chmod(path, original), 0);
    assert_eq!(denied, Err(-EACCES));
}

fn test_tmpfs_tree_and_open_files() {
    let dir = "/tmp/posixtest-tree";
    let moved = "/tmp/posixtest-moved";
    let file = "/tmp/posixtest-tree/file";
    let new_file = "/tmp/posixtest-moved/file";
    assert_eq!(posix::mkdir(dir, 0o700), 0);
    assert_eq!(posix::chmod(dir, 0o750), 0);
    assert_eq!(posix::stat(dir).unwrap().st_mode & S_IFMT, S_IFDIR);
    let fd = posix::open(file, O_CREAT | O_RDWR, 0o600);
    assert!(fd >= 0);
    assert_eq!(posix::write(fd, b"abc"), 3);
    assert_eq!(posix::open(file, O_CREAT | O_EXCL | O_TRUNC | O_RDWR, 0o600), -EEXIST);
    assert_eq!(posix::read_file_bytes(file).unwrap(), b"abc");
    test_private_read(file, b"abc");
    assert_eq!(posix::rmdir(file), -ENOTDIR);
    assert_eq!(posix::unlink(dir), -EISDIR);
    assert_eq!(posix::rmdir(dir), -ENOTEMPTY);
    assert_eq!(posix::rename(dir, "/tmp/posixtest-tree/sub"), -EINVAL);
    assert_eq!(posix::rename(dir, moved), 0);
    assert!(posix::stat(file).is_err());
    assert_eq!(posix::rename(new_file, new_file), 0);
    assert_eq!(posix::write(fd, b"d"), 1);
    assert_eq!(posix::read_file_bytes(new_file).unwrap(), b"abcd");
    assert_eq!(posix::mkdir(dir, 0o700), 0);
    assert_eq!(posix::rename(dir, moved), -ENOTEMPTY);
    assert_eq!(posix::rename(dir, new_file), -ENOTDIR);
    assert_eq!(posix::write(fd, b"e"), 1);
    let reader = posix::open(new_file, O_RDONLY, 0);
    assert!(reader >= 0);
    assert_eq!(posix::unlink(new_file), 0);
    assert_eq!(posix::write(fd, b"f"), 1);
    let mut buf = [0u8; 8];
    assert_eq!(posix::pread(reader, &mut buf, 4), 2);
    assert_eq!(&buf[..2], b"ef");
    assert_eq!(posix::pread(reader, &mut buf, 6), 0);
    assert_eq!(posix::read(reader, &mut buf), 6);
    assert_eq!(&buf[..6], b"abcdef");
    assert_eq!(posix::lseek(reader, 10, SEEK_SET), 10);
    assert_eq!(posix::read(reader, &mut buf), 0);
    assert_eq!(posix::close(reader), 0);
    assert_eq!(posix::close(fd), 0);
    assert_eq!(posix::rmdir(dir), 0);
    assert_eq!(posix::rmdir(moved), 0);

    let sample = posix::read_file_to_string("/proc/battery").expect("battery status");
    assert!(
        sample == "present: 0\n"
            || sample.strip_prefix("present: 0\nreason: ")
                .is_some_and(|reason| !reason.lines().next().unwrap_or("").is_empty())
            || sample.starts_with("present: 1\nac_online: ")
    );
}

fn test_ref_replacement(path: &str, lock: &str) {
    let fd = posix::open(path, O_CREAT | O_EXCL | O_WRONLY, 0o600);
    assert!(fd >= 0);
    assert_eq!(posix::write(fd, b"old"), 3);
    assert_eq!(posix::close(fd), 0);
    let reader = posix::open(path, O_RDONLY, 0);
    assert!(reader >= 0);
    let writer = posix::open(lock, O_CREAT | O_EXCL | O_WRONLY, 0o600);
    assert!(writer >= 0);
    assert_eq!(posix::open(lock, O_CREAT | O_EXCL | O_WRONLY, 0o600), -EEXIST);
    assert_eq!(posix::write(writer, b"new"), 3);
    assert_eq!(posix::open(lock, O_CREAT | O_EXCL | O_TRUNC | O_WRONLY, 0o600), -EEXIST);
    assert_eq!(posix::fsync(writer), 0);
    let mut buf = [0; 3];
    assert_eq!(posix::pread(writer, &mut buf, 0), -EBADF as isize);
    let copy = posix::dup(reader);
    assert!(copy >= 0);
    assert_eq!(posix::lseek(reader, 2, SEEK_SET), 2);
    assert_eq!(posix::pread(copy, &mut buf, 0), 3);
    assert_eq!(buf, *b"old");
    assert_eq!(posix::pread(copy, &mut buf, -1), -EINVAL as isize);
    assert_eq!(posix::pread(copy, &mut buf, 1 << 35), 0);
    assert_eq!(posix::lseek(reader, 0, SEEK_CUR), 2);
    assert_eq!(posix::rename_atomic(lock, "/not-a-sibling"), -EXDEV);
    assert_eq!(posix::read_file_bytes(path).unwrap(), b"old");
    assert_eq!(posix::rename_atomic(lock, path), 0);
    assert_eq!(posix::fsync(writer), 0);
    assert_eq!(posix::close(writer), 0);
    buf.fill(0);
    assert_eq!(posix::pread(copy, &mut buf, 0), 3);
    assert_eq!(buf, *b"old");
    assert_eq!(posix::close(copy), 0);
    assert_eq!(posix::pread(copy, &mut buf, 0), -EBADF as isize);
    assert_eq!(posix::read(reader, &mut buf), 1);
    assert_eq!(buf[0], b'd');
    assert_eq!(posix::close(reader), 0);
    assert_eq!(posix::read_file_bytes(path).unwrap(), b"new");
    assert_eq!(posix::open(lock, O_RDONLY, 0), -ENOENT);
    assert_eq!(posix::unlink(path), 0);
}

fn test_full_directory_names() {
    let dir = "/testdir/names";
    assert_eq!(posix::mkdir(dir, 0o700), 0);
    let prefix = "f".repeat(63);
    let last = alloc::format!("{prefix}{}", "z".repeat(192));
    for name in [&prefix, &last] {
        let path = alloc::format!("{dir}/{name}");
        let fd = posix::open(&path, O_CREAT | O_WRONLY | O_EXCL, 0o600);
        assert!(fd >= 0);
        assert_eq!(posix::close(fd), 0);
    }
    let legacy = posix::getdents(dir).unwrap();
    assert_eq!(legacy.iter().filter(|d| d.d_namlen == 63).count(), 2);
    let full = posix::getdents_checked_from(dir, 0).unwrap();
    assert_eq!(full.len(), legacy.len());
    for name in [&prefix, &last] {
        let i = full.iter().position(|d| d.checked_name() == Ok(name.as_str())).unwrap();
        let resumed = posix::getdents_long_from(dir, i).unwrap();
        assert_eq!(resumed[0].checked_name(), Ok(name.as_str()));
        assert_eq!(resumed.len(), full.len() - i);
    }
    assert!(posix::getdents_long_from(dir, full.len()).unwrap().is_empty());
    assert!(posix::getdents_long_from("/", usize::MAX).unwrap().is_empty());
    let (rc, names) = capture_exec_stdout("/bin/ls", &["ls", dir]);
    assert_eq!(rc, 0);
    assert!(names.lines().any(|n| n == prefix));
    assert!(names.lines().any(|n| n == last));
    assert_eq!(posix::symlink("/testdir/file.txt", "/testdir/names/link"), 0);
    let strict = O_RDONLY | O_REGULAR_NOLINKS;
    assert_eq!(posix::open("/testdir/names/link", strict, 0), -ELOOP);
    assert_eq!(posix::symlink("/testdir", "/testdir/names/parent"), 0);
    assert_eq!(posix::open("/testdir/names/parent/file.txt", strict, 0), -ELOOP);
    assert_eq!(posix::unlink("/testdir/names/parent"), 0);
    assert_eq!(posix::open("/dev/null", strict, 0), -EACCES);
    let regular = posix::open("/testdir/file.txt", strict, 0);
    assert!(regular >= 0);
    assert_eq!(posix::close(regular), 0);
    let staged = "/testdir/names/hidden";
    let published = "/testdir/names/download";
    let fd = posix::open(staged, O_REGULAR_NOLINKS | O_CREAT | O_EXCL | O_WRONLY, 0o600);
    assert!(fd >= 0);
    assert_eq!(posix::write(fd, b"draft"), 5);
    assert_eq!(posix::fsync(fd), 0);
    assert_eq!(posix::close(fd), 0);
    assert_eq!(posix::rename_new(staged, "/testdir/names/link"), -EEXIST);
    assert_eq!(posix::rename_new(staged, published), 0);
    let fd = posix::open(staged, O_CREAT | O_EXCL | O_WRONLY, 0o600);
    assert!(fd >= 0);
    assert_eq!(posix::close(fd), 0);
    assert_eq!(posix::rename_new(staged, published), -EEXIST);
    assert_eq!(posix::lstat(staged).unwrap().st_size, 0);
    let st = posix::lstat(published).unwrap();
    assert_eq!((st.st_size, st.st_mode), (5, S_IFREG | 0o600));
    let (rc, output) = capture_exec_stdout("/bin/rm", &["rm", "-r", dir]);
    assert_eq!(rc, 0, "recursive removal failed: {output}");
    assert!(posix::stat(dir).is_err());
    assert!(posix::stat("/testdir/file.txt").is_ok());
}

fn test_ext2_storage_driver() {
    test_tmpfs_tree_and_open_files();
    test_ref_replacement("/tmp/test-ref", "/tmp/test-ref.lock");
    let _ = posix::unlink("/testdir/file.txt");
    let _ = posix::rmdir("/testdir");
    assert_eq!(posix::mkdir("/testdir", 0o755), 0, "mkdir /testdir failed");

    test_ref_replacement("/testdir/ref", "/testdir/ref.lock");
    let fd = posix::open("/testdir/file.txt", O_CREAT | O_RDWR | O_TRUNC, 0o644);
    assert!(fd >= 0, "open create failed: {fd}");
    let payload = b"CorgOS VirtIO-Blk + ext2 persistence OK";
    assert_eq!(posix::write(fd, payload) as usize, payload.len());
    assert_eq!(posix::fsync(fd), 0);
    assert_eq!(posix::lseek(fd, 0, SEEK_SET), 0);

    let mut rb = [0u8; 128];
    let got = posix::read(fd, &mut rb);
    assert_eq!(got as usize, payload.len());
    assert_eq!(&rb[..payload.len()], payload);
    assert_eq!(posix::close(fd), 0);

    assert_eq!(posix::fsync(fd), -EBADF);
    let st = posix::stat("/testdir/file.txt").expect("stat /testdir/file.txt");
    assert_eq!(st.st_size as usize, payload.len());
    test_private_read("/testdir/file.txt", payload);
    let alias = "/testdir/alias";
    assert_eq!(posix::link("/testdir/file.txt", alias), 0);
    let writer = posix::open(alias, O_WRONLY, 0);
    assert!(writer >= 0);
    assert_eq!(posix::rename_atomic("/testdir/file.txt", alias), 0);
    assert_eq!(posix::write(writer, b"X"), 1);
    assert_eq!(posix::close(writer), 0);
    assert_eq!(posix::read_file_bytes("/testdir/file.txt").unwrap()[0], b'X');
    assert_eq!(posix::unlink(alias), 0);
    let ents = posix::getdents("/testdir").expect("getdents /testdir");
    assert!(ents.iter().any(|e| &e.d_name[..e.d_namlen as usize] == b"file.txt"));

    test_full_directory_names();
    assert_eq!(posix::unlink("/testdir/file.txt"), 0);
    assert!(posix::stat("/testdir/file.txt").is_err());
    assert_eq!(posix::rmdir("/testdir"), 0);
    pprintln!("[TEST 3/8 PASS] Persistent ext2/3/4 storage over VirtIO-Blk (mkdir/open/write/lseek/read/stat/getdents/unlink)");
}

fn test_fd_failure_cleanup() {
    let (r, w) = posix::pipe().expect("pipe");
    assert_eq!(posix::pread(r, &mut [0], 0), -ESPIPE as isize);
    assert_eq!(posix::fsync(-1), -EBADF);
    assert_eq!(posix::fsync(w), -EINVAL);
    assert_eq!(posix::dup2(w, w), w);
    assert_eq!(posix::dup2(w, -1), -EBADF);

    let path = "/tmp/posixtest-fd";
    let file = posix::open(path, O_CREAT | O_RDWR | O_TRUNC, 0o600);
    assert!(file >= 0);
    assert_eq!(posix::write(file, b"keep"), 4);
    let mut copies = alloc::vec::Vec::new();
    loop {
        let fd = posix::dup(file);
        if fd < 0 {
            assert_eq!(fd, -EMFILE);
            break;
        }
        copies.push(fd);
    }
    assert_eq!(posix::dup(w), -EMFILE);
    assert_eq!(posix::pipe(), Err(-EMFILE));
    assert_eq!(posix::open(path, O_WRONLY | O_TRUNC, 0), -EMFILE);
    assert_eq!(posix::close(w), 0);
    // With one open slot, a failed pipe must not install its read end.
    assert_eq!(posix::pipe(), Err(-EMFILE));
    assert_eq!(posix::dup(file), w);
    assert_eq!(posix::close(w), 0);
    let mut poll = [PollFd { fd: r, events: POLLIN, revents: 0 }];
    assert_eq!(posix::poll(&mut poll), 1);
    assert_ne!(poll[0].revents & POLLHUP, 0);
    assert_eq!(posix::close(r), 0);
    for fd in copies {
        assert_eq!(posix::close(fd), 0);
    }
    assert_eq!(posix::close(file), 0);
    assert_eq!(posix::read_file_bytes(path).unwrap(), b"keep");
    assert_eq!(posix::unlink(path), 0);
}

// Both directions of this handshake rely on dup2 replacing the last
// endpoint. No read, write, explicit close or exit should be needed to
// wake a poller once the other side has gone away.
fn test_poll_implicit_close() {
    let (read, write) = posix::pipe().expect("poll pipe");
    let (ack_read, ack_write) = posix::pipe().expect("ack pipe");
    let pid = posix::fork();
    assert!(pid >= 0);
    if pid == 0 {
        posix::close(read);
        posix::close(ack_read);
        posix::nanosleep(20_000_000);
        assert_eq!(posix::dup2(ack_write, write), write);
        // POLLERR is unconditional. Requesting POLLOUT would return
        // immediately because this pipe is empty.
        let mut ack = [PollFd { fd: ack_write, events: 0, revents: 0 }];
        assert_eq!(posix::poll_timeout(&mut ack, 4000), 1);
        assert_eq!(ack[0].revents, POLLERR);
        posix::exit(0);
    }
    posix::close(write);
    posix::close(ack_write);
    let mut poll = [PollFd { fd: read, events: POLLIN, revents: 0 }];
    let n = posix::poll_timeout(&mut poll, 2000);
    assert_eq!(posix::dup2(read, ack_read), ack_read);
    let (_, status) = posix::waitpid(pid, 0).expect("wait for poll acknowledgement");
    posix::close(read);
    posix::close(ack_read);
    assert_eq!(n, 1);
    assert_eq!(poll[0].revents, POLLHUP);
    assert_eq!(status, 0);
}

// Simulate a parent disappearing after the Fork reply, before it calls
// SYS_THREAD_FORK or sends ForkAbort. No thread can close the extra writer.
fn test_abandoned_fork() {
    use corgos_abi::cap::CAP_POSIX_ENDPOINT;
    use corgos_abi::ipc::IpcMsg;

    let (read, write) = posix::pipe().expect("abandoned fork pipe");
    let pid = posix::fork();
    assert!(pid >= 0);
    if pid == 0 {
        let req = IpcMsg { tag: PosixOp::Fork as u64, ..IpcMsg::default() };
        let reservation = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).unwrap();
        assert!(reservation.words[0] as i64 > 0 && reservation.cap_count == 1);
        posix::exit(0);
    }
    assert_eq!(posix::close(write), 0);
    assert_eq!(posix::waitpid(pid, 0), Ok((pid as u32, 0)));
    let mut poll = [PollFd { fd: read, events: POLLIN, revents: 0 }];
    assert_eq!(posix::poll(&mut poll), 1);
    assert_eq!(poll[0].revents, POLLHUP);
    assert_eq!(posix::close(read), 0);
}

fn test_controlling_pty() {
    let pid = posix::fork();
    assert!(pid >= 0);
    if pid != 0 {
        assert_eq!(posix::waitpid(pid, 0), Ok((pid as u32, 0)));
        return;
    }

    let (input, keyboard) = posix::pipe().unwrap();
    let (display, output) = posix::pipe().unwrap();
    assert_eq!(posix::dup2(input, 0), 0);
    assert_eq!(posix::dup2(output, 1), 1);
    assert_eq!(posix::set_controlling_pty(true), -ENOTTY);
    assert_eq!(posix::pty_set_size(input, 80, 24), 0);
    assert_eq!(posix::pty_set_size(output, 80, 24), 0);
    assert_eq!(posix::dup2(keyboard, 1), 1);
    assert_eq!(posix::set_controlling_pty(true), -ENOTTY); // same pipe
    assert_eq!(posix::dup2(output, 1), 1);
    assert_eq!(posix::set_controlling_pty(true), 0);
    posix::close(input);
    posix::close(output);

    // Like a piped pager, reopen the controlling terminal after losing stdin.
    let null = posix::open("/dev/null", O_RDONLY, 0);
    assert_eq!(posix::dup2(null, 0), 0);
    let reader = posix::open("/dev/tty", O_RDONLY | O_NONBLOCK, 0);
    let writer = posix::open("/dev/tty", O_WRONLY, 0);
    assert!(reader >= 0 && writer >= 0);
    assert_eq!(posix::read(reader, &mut [0]), -(EAGAIN as isize));
    for (src, dst, byte) in [(keyboard, reader, b'q'), (writer, display, b'x')] {
        assert_eq!(posix::write(src, &[byte]), 1);
        let mut poll = [PollFd { fd: dst, events: POLLIN, revents: 0 }];
        assert_eq!(posix::poll(&mut poll), 1);
        assert_eq!(poll[0].revents, POLLIN);
        let mut buf = [0];
        assert_eq!(posix::read(dst, &mut buf), 1);
        assert_eq!(buf[0], byte);
    }

    while posix::dup(null) >= 0 {}
    for mode in [O_RDONLY, O_WRONLY] {
        assert_eq!(posix::open("/dev/tty", mode, 0), -EMFILE);
    }
    for fd in [reader, writer, 1] {
        assert_eq!(posix::close(fd), 0);
    }
    assert_eq!(posix::write(keyboard, b"q"), -(EPIPE as isize));
    let mut poll = [PollFd { fd: display, events: POLLIN, revents: 0 }];
    assert_eq!(posix::poll(&mut poll), 1);
    assert_eq!(poll[0].revents, POLLHUP);
    assert_eq!(posix::read(display, &mut [0]), 0);
    posix::close(keyboard);
    posix::close(display);
    assert_eq!(posix::open("/dev/tty", O_RDONLY, 0), -ENODEV);
    assert_eq!(posix::open("/dev/tty", O_WRONLY, 0), -ENODEV);
    assert_eq!(posix::set_controlling_pty(false), 0);
    for mode in [O_RDONLY, O_WRONLY] {
        assert_eq!(posix::open("/dev/tty", mode, 0), -ENODEV);
    }
    posix::exit(0);
}

// Inspect just the ELF headers and notes, plus the instruction at the saved
// syscall PC. A failed or skipped dump must never remove an older file.
fn expect_child_core(signal: i32, operation: fn()) -> i64 {
    use corgos_abi::elf64::{Elf64, EM_AARCH64, EM_X86_64, PT_LOAD, PT_NOTE};
    use corgos_elf_posix::coredump::{ET_CORE, NT_CORGOS_RVA, NT_PRPSINFO, NT_PRSTATUS, NT_SIGINFO, PF_X};

    let pid = posix::fork();
    assert!(pid >= 0);
    if pid == 0 {
        operation();
        posix::exit(127);
    }
    assert_eq!(posix::waitpid(pid, 0), Ok((pid as u32, signal | 0x80)));
    let path = alloc::format!("/var/cores/core.posixtest.{pid}");
    let st = posix::lstat(&path).expect("missing child core");
    assert!(st.st_size >= 4096);
    assert_eq!((st.st_uid, st.st_gid, st.st_nlink), (0, 0, 1));
    assert_eq!(st.st_mode, S_IFREG | 0o600);
    let fd = posix::open(&path, O_RDONLY, 0);
    assert!(fd >= 0);
    let mut prefix = vec![0; 32768];
    let n = posix::read(fd, &mut prefix);
    assert!(n > 0);
    let prefix = &prefix[..n as usize];
    let x86 = cfg!(target_arch = "x86_64");
    let elf = Elf64::parse(prefix, if x86 { EM_X86_64 } else { EM_AARCH64 }).unwrap();
    assert_eq!(elf.header().e_type, ET_CORE);
    let ph = elf.phdr(0).unwrap();
    assert_eq!(ph.p_type, PT_NOTE);
    let notes = elf.segment_bytes(&ph).unwrap();
    let le32 = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let le64 = |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let note = |kind| {
        let mut rest = notes;
        loop {
            assert!(rest.len() >= 12, "missing core note {kind:#x}");
            let start = 12 + (le32(rest, 0) as usize).next_multiple_of(4);
            let end = start + le32(rest, 4) as usize;
            if le32(rest, 8) == kind {
                break &rest[start..end];
            }
            rest = &rest[end.next_multiple_of(4)..];
        }
    };
    assert_eq!(le32(note(NT_PRPSINFO), 24), pid as u32);
    assert_eq!(le32(note(NT_SIGINFO), 0), signal as u32);
    let status = note(NT_PRSTATUS);
    assert_eq!(le32(status, 0), signal as u32);
    // elf_gregset_t starts at byte 112. RIP is register 16, AArch64 PC is 32.
    let pc = le64(status, 112 + 8 * if x86 { 16 } else { 32 });
    let desc = note(NT_CORGOS_RVA);
    let word = |i: usize| le64(desc, i * 8);
    assert_eq!((word(0), word(1), word(2)), (1, 1, pc));
    assert_eq!(pc.checked_sub(word(4)), Some(word(3)), "bad core RVA");
    assert!((word(5)..word(6)).contains(&pc));

    if signal == SIGSYS {
        let info = note(NT_SIGINFO);
        let number = le64(status, 112 + 8 * if x86 { 15 } else { 8 });
        assert_eq!(le64(info, 16), pc);
        assert_eq!(le32(info, 24) as u64, number);
        assert_eq!(le32(info, 28), if x86 { 0xc000003e } else { 0xc00000b7 });
        // Only the prefix is resident. Locate the executable PT_LOAD and
        // seek directly to the saved syscall (x86-64) or svc #0 (AArch64).
        let insn: &[u8] = if x86 { &[0x0f, 0x05] } else { &[0x01, 0, 0, 0xd4] };
        let offset = prefix[elf.header().e_phoff as usize..]
            .chunks_exact(elf.header().e_phentsize as usize)
            .take(elf.phdr_count())
            .find_map(|ph| {
                if le32(ph, 0) != PT_LOAD || le32(ph, 4) & PF_X == 0 {
                    return None;
                }
                let delta = pc.checked_sub(le64(ph, 16))?;
                if delta.checked_add(insn.len() as u64)? > le64(ph, 32) {
                    return None;
                }
                le64(ph, 8).checked_add(delta)
            })
            .expect("missing syscall instruction in child core") as i64;
        assert_eq!(posix::lseek(fd, offset, SEEK_SET), offset);
        let mut bytes = [0; 4];
        assert_eq!(posix::read(fd, &mut bytes[..insn.len()]), insn.len() as isize);
        assert_eq!(&bytes[..insn.len()], insn);
    }
    assert_eq!(posix::close(fd), 0);
    assert_eq!(posix::unlink(&path), 0);
    st.st_size
}

fn test_fork_pipe_poll_exec_waitpid() {
    // Exercise the real debug syscall with a burst crossing at most one
    // normal budget boundary. The parent must retain its own allowance.
    let writer = posix::fork();
    assert!(writer >= 0);
    if writer == 0 {
        for _ in 0..768 {
            sys::debug_write(b".");
        }
        posix::nanosleep(1_050_000_000);
        sys::debug_write(b"\n[LOG] writer resumed\n");
        posix::exit(0);
    }
    sys::debug_write(b"[LOG] independent writer active\n");
    assert_eq!(posix::waitpid(writer, 0).unwrap().1, 0);

    test_fd_failure_cleanup();
    test_poll_implicit_close();
    test_abandoned_fork();
    test_controlling_pty();
    let (rfd, wfd) = posix::pipe().expect("pipe()");
    let pid = posix::fork();
    assert!(pid >= 0, "fork() failed: {pid}");
    if pid == 0 {
        posix::close(rfd);
        let msg = b"hello-across-cpus-via-pipe";
        let _ = posix::write(wfd, msg);
        posix::close(wfd);
        posix::exit(42);
    }
    posix::close(wfd);

    let mut buf = [0u8; 64];
    let n = posix::read(rfd, &mut buf);
    assert_eq!(&buf[..n as usize], b"hello-across-cpus-via-pipe");

    // Verify poll() reports POLLHUP once child closes write end.
    let (wpid, status) = posix::waitpid(pid, 0).expect("waitpid");
    assert_eq!(wpid, pid as u32);
    assert_eq!((status >> 8) & 0xFF, 42);
    let mut pfds = [PollFd {
        fd: rfd,
        events: POLLIN,
        revents: 0,
    }];
    let pr = posix::poll(&mut pfds);
    assert!(pr >= 1 && (pfds[0].revents & POLLHUP) != 0);
    posix::close(rfd);

    // Verify `fork()` + `execve("/bin/echo")` piped back into the parent.
    let alias = "/exec-echo-link";
    assert_eq!(posix::symlink("/bin/echo", alias), 0);
    let (er, ew) = posix::pipe().expect("pipe exec");
    let epid = posix::fork();
    if epid == 0 {
        posix::close(er);
        posix::dup2(ew, 1);
        posix::close(ew);
        posix::execve(alias, &["echo", "execve-elf-ok"]);
        posix::exit(99);
    }
    posix::close(ew);
    let mut ebuf = [0u8; 64];
    let mut total = 0usize;
    while total < ebuf.len() {
        let en = posix::read(er, &mut ebuf[total..]);
        if en <= 0 {
            break;
        }
        total += en as usize;
    }
    posix::close(er);
    let (_, est) = posix::waitpid(epid, 0).expect("waitpid exec");
    assert_eq!((est >> 8) & 0xFF, 0);
    assert_eq!(&ebuf[..total], b"execve-elf-ok\n");
    assert_eq!(posix::unlink(alias), 0);
    let log = posix::exec_log().expect("read root exec history");
    assert!(log.contains("path=/exec-echo-link image=/bin/echo\n"));
    assert!(!log.contains("execve-elf-ok"));

    let fault = || {
        let bad_ptr = core::hint::black_box(0x0000_0000_0000_1000usize as *const u64);
        // SAFETY: Deliberate unmapped-page read in the isolated test child.
        let _ = core::hint::black_box(unsafe { core::ptr::read_volatile(bad_ptr) });
    };
    // Check inheritance in a separate process. The original parent still
    // needs its normal diagnostics for the next assertion.
    let private = posix::fork();
    assert!(private >= 0);
    if private == 0 {
        posix::disable_core().unwrap();
        let worker = posix::fork();
        assert!(worker >= 0);
        if worker == 0 {
            fault();
            posix::exit(127);
        }
        assert_eq!(posix::waitpid(worker, 0), Ok((worker as u32, SIGSEGV)));
        let path = alloc::format!("/var/cores/core.posixtest.{worker}");
        assert_eq!(posix::lstat(&path).err(), Some(-ENOENT));
        posix::exit(0);
    }
    assert_eq!(posix::waitpid(private, 0), Ok((private as u32, 0)));
    let core_size = expect_child_core(SIGSEGV, fault);

    // Verify `SIGKILL` delivery terminates child and is logged.
    let kpid = posix::fork();
    assert!(kpid >= 0, "fork() for SIGKILL test failed");
    if kpid == 0 {
        loop {
            posix::nanosleep(50_000_000);
        }
    }
    posix::nanosleep(20_000_000);
    assert_eq!(posix::kill(kpid as u32, SIGKILL), 0);
    let (wpid_k, wst_k) = posix::waitpid(kpid, 0).expect("waitpid kill");
    assert_eq!(wpid_k, kpid as u32);
    assert_eq!(wst_k & 0x7F, SIGKILL);

    pprintln!(
        "[TEST 4/8 PASS] POSIX fork + pipe + poll + execve + waitpid + SIGSEGV ELF64 core dump ({} B) + SIGKILL",
        core_size
    );
}

fn test_ipc_reclamation() {
    use corgos_abi::cap::{CapKind, CapRights};
    use corgos_abi::ipc::IpcMsg;
    use corgos_abi::syscall::SysError;

    // Exceed both kernel pool sizes, keeping a derived handle past each deletion.
    for kind in [CapKind::Endpoint, CapKind::Notification] {
        for _ in 0..300 {
            let cap = sys::cap_create(kind, 0, 0, 0).expect("recycled IPC slot");
            let copy = sys::cap_derive(cap, CapRights::all(), 0).expect("copy IPC cap");
            sys::cap_delete(cap).unwrap();
            if kind == CapKind::Notification {
                sys::notify_signal(copy, 42).unwrap();
                assert_eq!(sys::notify_wait_timeout(copy, 1_000_000), Ok(42));
            } else {
                assert!(matches!(sys::ipc_try_recv(copy), Err(SysError::WouldBlock)));
            }
            sys::cap_delete(copy).unwrap();
        }
    }

    let ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).unwrap();
    let pid = posix::fork();
    assert!(pid >= 0);
    let empty = IpcMsg::default();
    if pid == 0 {
        // Queued and direct handoffs report failure on different sides.
        assert!(matches!(sys::ipc_call(ep, &empty), Err(SysError::Revoked | SysError::OutOfMemory)));
        assert!(matches!(sys::ipc_call(ep, &empty), Err(SysError::Revoked)));
        assert_eq!(sys::ipc_call(ep, &empty).unwrap().tag, 42);
        posix::exit(0);
    }

    let (read, write) = posix::pipe().expect("fork rollback pipe");
    let mut slots = alloc::vec::Vec::new();
    while let Ok(id) = sys::cap_derive(ep, CapRights::SEND, 0) {
        slots.push(id);
    }
    assert!(matches!(sys::ipc_recv(ep), Err(SysError::Revoked | SysError::OutOfMemory)));
    // The full capability table cannot accept the child endpoint. The
    // provisional fork must release its copy of the pipe writer.
    let fork_result = posix::fork();
    for id in slots {
        sys::cap_delete(id).unwrap();
    }
    assert_eq!(fork_result, -ENOMEM);
    assert_eq!(posix::close(write), 0);
    let mut poll = [PollFd { fd: read, events: POLLIN, revents: 0 }];
    assert_eq!(posix::poll(&mut poll), 1);
    assert_eq!(poll[0].revents, POLLHUP);
    assert_eq!(posix::close(read), 0);
    let (_, reply) = sys::ipc_recv(ep).unwrap();
    // A failed transfer after consuming the reply must still release the caller.
    let invalid = IpcMsg { cap_count: 1, ..empty };
    assert_eq!(sys::ipc_reply(reply, &invalid), Err(SysError::InvalidCap));
    let (_, reply) = sys::ipc_recv(ep).unwrap();
    sys::ipc_reply(reply, &IpcMsg { tag: 42, ..empty }).unwrap();
    assert_eq!(posix::waitpid(pid, 0), Ok((pid as u32, 0)));
    // A server exits with a request still in its endpoint, then another
    // call races an already-dead server. Neither may survive to the restart.
    posix::discard_fork_scratch();
    let (tid, server) = sys::thread_fork_with_aspace(0, 0, 0).unwrap();
    if tid == 0 {
        let mut items = [corgos_abi::ipc::EventWaitItem { cap: ep, ..Default::default() }];
        let ready = sys::event_wait(&mut items, 2_000_000_000);
        sys::thread_exit(if ready == Ok(1) { 0 } else { 1 });
    }
    let watch = sys::cap_create(CapKind::Notification, 0, 0, 0).unwrap();
    sys::aspace_watch(server, watch, 1).unwrap();
    for _ in 0..2 {
        assert!(matches!(sys::ipc_call_watched(ep, &empty, watch, 1), Err(SysError::Revoked)));
    }
    assert_eq!(sys::notify_wait_timeout(watch, 1_000_000), Ok(1));
    assert_eq!(sys::aspace_exit_status(server), Ok((true, 0)));
    assert!(matches!(sys::ipc_try_recv(ep), Err(SysError::WouldBlock)));
    sys::cap_delete(server).unwrap();

    // An accepted request can block on another daemon. Interrupt on the
    // dependency's badge and reject the eventual reply without losing events.
    let proceed = sys::cap_create(CapKind::Notification, 0, 0, 0).unwrap();
    posix::discard_fork_scratch();
    let (tid, server) = sys::thread_fork_with_aspace(0, 0, 0).unwrap();
    if tid == 0 {
        let (_, reply) = sys::ipc_recv(ep).unwrap();
        sys::notify_signal(watch, 2).unwrap();
        let ack = sys::notify_wait_timeout(proceed, 2_000_000_000);
        let late = sys::ipc_reply(reply, &empty);
        sys::thread_exit(if ack == Ok(1) && late == Err(SysError::Revoked) { 0 } else { 1 });
    }
    sys::aspace_watch(server, watch, 1).unwrap();
    sys::notify_signal(watch, 4).unwrap();
    assert!(matches!(sys::ipc_call_watched(ep, &empty, watch, 3), Err(SysError::Revoked)));
    assert_eq!(sys::notify_wait_timeout(watch, 1_000_000), Ok(6));
    sys::notify_signal(proceed, 1).unwrap();
    assert_eq!(sys::notify_wait_timeout(watch, 2_000_000_000), Ok(1));
    assert_eq!(sys::aspace_exit_status(server), Ok((true, 0)));
    for cap in [proceed, server, watch, ep] {
        sys::cap_delete(cap).unwrap();
    }
    pprintln!("[IPC] Pool reuse, full CSpace and failed reply recovery passed");
}

/// Consecutive execs of the same image exercise the cached ELF template.
/// Keep the sampled pages inside a private pipe across exec. Only the mask
/// of regions unchanged on all three launches is returned to the parent.
fn probe_layout(init_sp: u64, stage: u8) -> ! {
    use corgos_abi::vm::{PAGE_SIZE, USER_HEAP_BASE, USER_HEAP_LIMIT, USER_MMAP_BASE, USER_MMAP_LIMIT, USER_STACK_TOP};

    let heap = vec![0u8; 4096];
    let mapping = posix::mmap_anon(1, VmPerms::READ | VmPerms::WRITE).expect("probe mmap");
    let addrs = [_start as *const () as u64, init_sp, heap.as_ptr() as u64, mapping];
    assert!((USER_MMAP_LIMIT..USER_STACK_TOP).contains(&init_sp));
    assert!((USER_HEAP_BASE..USER_HEAP_LIMIT).contains(&addrs[2]));
    assert!((USER_MMAP_BASE..USER_MMAP_LIMIT).contains(&mapping));
    let mut sample = [0u8; 33];
    for (i, addr) in addrs.iter().enumerate() {
        let page = addr / PAGE_SIZE as u64;
        sample[i * 8..i * 8 + 8].copy_from_slice(&page.to_ne_bytes());
    }
    assert_eq!(posix::munmap(mapping, 1), 0);
    sample[32] = 0b1111;
    if stage > 1 {
        let mut previous = [0u8; 33];
        if posix::isatty(3) || posix::read(3, &mut previous) != previous.len() as isize {
            posix::exit(125);
        }
        posix::close(3);
        sample[32] = previous[32];
        for i in 0..4 {
            if sample[i * 8..i * 8 + 8] != previous[i * 8..i * 8 + 8] {
                sample[32] &= !(1 << i);
            }
        }
    }
    if stage == 3 {
        posix::exit(i32::from(sample[32]));
    }
    let (rfd, wfd) = posix::pipe().expect("layout pipe");
    assert_eq!(posix::write(wfd, &sample), sample.len() as isize);
    posix::close(wfd);
    if rfd != 3 {
        assert_eq!(posix::dup2(rfd, 3), 3);
        posix::close(rfd);
    }
    let next = if stage == 1 { "--layout-2" } else { "--layout-3" };
    posix::execve("/bin/posixtest", &["posixtest", next]);
    posix::exit(127);
}

fn test_va_reuse() {
    // The first-fit allocator should return the same scratch window even
    // after enough iterations to cross several page tables without reuse.
    posix::discard_fork_scratch();
    let anchor = libcorgo::heap::reserve_va_range(256 * 1024);
    libcorgo::heap::release_va_range(anchor, 256 * 1024);
    for _ in 0..24 {
        posix::stat("/bin/sh").expect("scratch IPC");
        posix::discard_fork_scratch();
        let probe = libcorgo::heap::reserve_va_range(256 * 1024);
        assert_eq!(probe, anchor);
        libcorgo::heap::release_va_range(probe, 256 * 1024);
    }
    let rw = VmPerms::READ | VmPerms::WRITE;
    let original = posix::mmap_anon(2, rw).unwrap();
    assert_eq!(posix::munmap(original, 2), 0);
    assert_eq!(posix::munmap(original, 2), 0);
    assert_eq!(posix::mmap_anon(usize::MAX, rw), Err(-ENOMEM));
    assert!(posix::mmap_anon(2, rw | VmPerms::EXEC).is_err());
    let first = posix::mmap_anon(2, rw).unwrap();
    assert_eq!(first, original);
    let second = posix::mmap_anon(2, rw).unwrap();
    assert_ne!(second, first);
    assert_eq!(posix::munmap(second, 2), 0);
    assert_eq!(posix::munmap(first, 2), 0);
}

fn test_mmap_and_wx_enforcement(init_sp: u64) {
    use corgos_abi::vm::{align_up, PAGE_SIZE, STACK_STRIDE, USER_STACK_PAGES};

    let (fixed, _) = capture_exec_stdout("/bin/posixtest", &["posixtest", "--layout-1"]);
    assert_eq!(fixed, 0, "exec ASLR failed (text=1, stack=2, heap=4, mmap=8)");
    pprintln!("[ASLR] Text, stack, heap and mmap varied across repeated exec");
    test_ipc_reclamation();
    test_va_reuse();
    let va = posix::mmap_anon(2, VmPerms::READ | VmPerms::WRITE).expect("mmap RW");
    // SAFETY: `mmap_anon(2, READ | WRITE)` just mapped 2 page-aligned RW pages at `va` owned by this test.
    unsafe {
        *(va as *mut u64) = 0xCAFE_BABE_1234_5678;
        assert_eq!(*(va as *const u64), 0xCAFE_BABE_1234_5678);
    }
    assert_eq!(posix::munmap(va, 2), 0);

    // Verify the microkernel rejects W^X (`VmPerms::WRITE | VmPerms::EXEC`) and
    // rejects mapping either user stack guard page (lower overflow and upper underflow).
    let (frame, _) = sys::frame_alloc(1).expect("frame");
    let bad_va = libcorgo::heap::reserve_va_range(4096);
    let wx_res = sys::vm_map(
        CAP_SELF_ASPACE,
        frame,
        bad_va,
        VmPerms::READ | VmPerms::WRITE | VmPerms::EXEC,
        1,
    );
    let stack_top = align_up(init_sp, STACK_STRIDE) - PAGE_SIZE as u64;
    let ov_guard_res = sys::vm_map(
        CAP_SELF_ASPACE,
        frame,
        stack_top - ((USER_STACK_PAGES + 1) * PAGE_SIZE) as u64,
        VmPerms::READ | VmPerms::WRITE,
        1,
    );
    let un_guard_res = sys::vm_map(
        CAP_SELF_ASPACE,
        frame,
        stack_top,
        VmPerms::READ | VmPerms::WRITE,
        1,
    );
    let _ = sys::cap_delete(frame);
    assert_eq!(wx_res, Err(corgos_abi::syscall::SysError::WxViolation));
    assert_eq!(ov_guard_res, Err(corgos_abi::syscall::SysError::InvalidArg));
    assert_eq!(un_guard_res, Err(corgos_abi::syscall::SysError::InvalidArg));

    // Adversarial kernel boundary checks:
    // 1. Confused-deputy write check: `SYS_SYSINFO` writing to a read-only page must return Fault.
    let ro_va = posix::mmap_anon(1, VmPerms::READ).expect("mmap RO");
    let ro_write_res = sys::raw_syscall(corgos_abi::syscall::SYS_SYSINFO, ro_va, 0, 0, 0, 0);
    assert_eq!(
        ro_write_res,
        corgos_abi::syscall::SysError::Fault.as_raw(),
        "Kernel copy_to_user MUST reject writing to Read-Only user page!"
    );
    let ro_mem_res = sys::raw_syscall(corgos_abi::syscall::SYS_MEM_STATS, ro_va, 0, 0, 0, 0);
    assert_eq!(
        ro_mem_res,
        corgos_abi::syscall::SysError::Fault.as_raw(),
        "SYS_MEM_STATS MUST reject writing to Read-Only user page!"
    );
    assert_eq!(posix::munmap(ro_va, 1), 0);

    // 1b. Exact physical memory conservation and `DmaFrame` / `Frame` reclamation check:
    //     exercises repeated `WRITE_COMBINE` and reversed-order (`cap_delete` before `vm_unmap`)
    //     `UNCACHED` DMA hotplug cycles and verifies zero leaked DMA/Frame/PT pages.
    let m0 = sys::mem_stats().expect("SYS_MEM_STATS before");
    assert!(m0.usable_ram_bytes > 0 && m0.free_ram_bytes > 0);
    assert_eq!(
        m0.conservation_delta_pages, 0,
        "Pre-test physical conservation delta != 0: {m0:?}"
    );
    assert_eq!(
        m0.category_delta_pages, 0,
        "Pre-test category delta != 0: {m0:?}"
    );
    let mut pt_after_first = 0u64;
    for cycle in 0..4usize {
        let dma_pages = 512usize; // 2 MiB contiguous DMA buffer
        let (dma_cap, dma_pa) = sys::dma_alloc(dma_pages).expect("dma_alloc");
        assert!(dma_pa != 0 && (dma_pa & 0xFFF) == 0);
        let m_alloc = sys::mem_stats().expect("mem_stats during dma");
        assert!(
            m_alloc.dma_cap_pages >= m0.dma_cap_pages + dma_pages as u64,
            "dma_cap_pages did not account for allocated DmaFrame"
        );
        let va = libcorgo::heap::reserve_va_range((dma_pages * 4096) as u64);
        let perms = if cycle == 3 {
            VmPerms::READ | VmPerms::WRITE | VmPerms::UNCACHED
        } else {
            VmPerms::READ | VmPerms::WRITE | VmPerms::WRITE_COMBINE
        };
        sys::vm_map(CAP_SELF_ASPACE, dma_cap, va, perms, dma_pages as u64).expect("vm_map dma");
        // SAFETY: `va..va + dma_pages * 4096` is mapped RW to the freshly allocated DMA buffer.
        unsafe {
            core::ptr::write_volatile(va as *mut u64, 0xCAFE_BABE_0000_0000 | cycle as u64);
            core::ptr::write_volatile(
                (va + ((dma_pages - 1) * 4096) as u64) as *mut u64,
                0xDEAD_BEEF_0000_0000 | cycle as u64,
            );
        }
        if cycle == 3 {
            // Reversed teardown: delete capability first, then unmap PTEs.
            sys::cap_delete(dma_cap).expect("cap_delete dma before unmap");
            let m_mid = sys::mem_stats().expect("mem_stats mid reversed dma");
            assert!(
                m_mid.dma_cap_pages >= m0.dma_cap_pages + dma_pages as u64,
                "DmaFrame freed prematurely while still mapped!"
            );
            sys::vm_unmap(CAP_SELF_ASPACE, va, dma_pages as u64).expect("vm_unmap dma");
        } else {
            sys::vm_unmap(CAP_SELF_ASPACE, va, dma_pages as u64).expect("vm_unmap dma");
            sys::cap_delete(dma_cap).expect("cap_delete dma");
        }
        libcorgo::heap::release_va_range(va, (dma_pages * 4096) as u64);
        if cycle == 0 {
            pt_after_first = sys::mem_stats().expect("mem_stats cycle 0").page_table_pages;
        }
    }
    let (f_cap, _) = sys::frame_alloc(256).expect("frame_alloc");
    let f_va = libcorgo::heap::reserve_va_range(256 * 4096);
    sys::vm_map(CAP_SELF_ASPACE, f_cap, f_va, VmPerms::READ | VmPerms::WRITE, 256)
        .expect("vm_map frame");
    sys::vm_unmap(CAP_SELF_ASPACE, f_va, 256).expect("vm_unmap frame");
    libcorgo::heap::release_va_range(f_va, 256 * 4096);
    sys::cap_delete(f_cap).expect("cap_delete frame");

    let m1 = sys::mem_stats().expect("SYS_MEM_STATS after");
    assert_eq!(
        m1.dma_cap_pages, m0.dma_cap_pages,
        "DmaFrame pages leaked across hotplug cycles: before={} after={}",
        m0.dma_cap_pages, m1.dma_cap_pages
    );
    assert_eq!(
        m1.frame_cap_pages, m0.frame_cap_pages,
        "Frame pages leaked: before={} after={}",
        m0.frame_cap_pages, m1.frame_cap_pages
    );
    assert!(
        m1.page_table_pages <= pt_after_first + 2,
        "Page tables grew across recycled VA cycles: after_cycle0={pt_after_first} final={}",
        m1.page_table_pages
    );
    assert_eq!(
        m1.conservation_delta_pages, 0,
        "Post-test physical conservation delta != 0: {m1:?}"
    );
    assert_eq!(
        m1.category_delta_pages, 0,
        "Post-test category delta != 0: {m1:?}"
    );
    let meminfo_txt = posix::read_file_to_string("/proc/meminfo").expect("read /proc/meminfo");
    assert!(
        meminfo_txt.contains("DmaCaps:") && meminfo_txt.contains("ConservationDelta:"),
        "/proc/meminfo missing kernel memory counters: {meminfo_txt}"
    );

    // 1c. Demand-zero `alloc_zeroed` check: a 2 MiB `vec![0u8; ...]` must read as all zeroes
    //     without eagerly faulting 512 physical pages into `user_anon_pages`.
    let mz0 = sys::mem_stats().expect("mem_stats before lazy vec");
    let lazy_buf = vec![0u8; 2 * 1024 * 1024];
    assert_eq!(lazy_buf[0], 0);
    assert_eq!(lazy_buf[1024 * 1024], 0);
    assert_eq!(lazy_buf[2 * 1024 * 1024 - 1], 0);
    let mz1 = sys::mem_stats().expect("mem_stats during lazy vec");
    assert!(
        mz1.user_anon_pages <= mz0.user_anon_pages + 32,
        "2 MiB zeroed Vec eagerly faulted {} physical pages",
        mz1.user_anon_pages.saturating_sub(mz0.user_anon_pages)
    );
    drop(lazy_buf);

    // 2. Capability badge immutability: attempting to forge another PID's badge via `SYS_CAP_DERIVE`
    //    on an already-badged endpoint capability should be rejected with `AccessDenied`.
    let spoof_ep = sys::cap_create(corgos_abi::cap::CapKind::Endpoint, 0, 0, 0).expect("ep");
    let badged = sys::cap_derive(
        spoof_ep,
        corgos_abi::cap::CapRights::SEND | corgos_abi::cap::CapRights::DERIVE,
        777,
    )
    .expect("mint initial badge from unbadged cap");
    let forge = sys::cap_derive(badged, corgos_abi::cap::CapRights::SEND, 1);
    assert_eq!(
        forge,
        Err(corgos_abi::syscall::SysError::AccessDenied),
        "Badge spoofing on an already-badged capability MUST be rejected!"
    );
    let _ = sys::cap_delete(badged);
    let _ = sys::cap_delete(spoof_ep);

    // Native applications cannot call daemon-only operations, even as root.
    expect_child_core(SIGSYS, || {
        let _ = sys::clock_step(
            CAP_SELF_ASPACE, 1_000_000_000, 0, corgos_abi::time::ClockSource::Manual, 0, 0,
        );
    });
    expect_child_core(SIGSYS, || {
        let _ = sys::jail_set_config(CAP_SELF_ASPACE, 1, &corgos_abi::jail::JailKernelConfig::default());
    });
    expect_child_core(SIGSYS, || {
        let role = corgos_abi::daemon::DaemonId::Posix as u64 + 1;
        let _ = sys::cap_create(corgos_abi::cap::CapKind::AddressSpace, role, 0, 0);
    });
    pprintln!("[SIGSYS] Daemon-only syscalls stopped with private cores and exact instruction PCs");

    pprintln!("[TEST 5/8 PASS] POSIX mmap/munmap + W^X + stack guards + RO copy_to_user + badge immutability verified");
}

fn test_networking_sockets_and_virtio_net() {
    // 1. Loopback UDP socket test
    let lo_ip = u32::from_be_bytes([127, 0, 0, 1]);
    let s_rx = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    let s_tx = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert!(s_rx >= 0 && s_tx >= 0);
    assert_eq!(posix::bind(s_rx, lo_ip, 5000), 0);
    assert_eq!(posix::sendto(s_tx, b"udp-datagram-ok", lo_ip, 5000), 15);
    let mut ubuf = [0u8; 64];
    let (un, _, _) = posix::recvfrom(s_rx, &mut ubuf).expect("udp recvfrom");
    assert_eq!(&ubuf[..un], b"udp-datagram-ok");
    posix::close(s_rx);
    posix::close(s_tx);

    // 2. Loopback TCP stream test across forked client and server processes.
    let srv = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert!(srv >= 0);
    assert_eq!(posix::bind(srv, lo_ip, 6000), 0);
    assert_eq!(posix::listen(srv, 4), 0);
    let cpid = posix::fork();
    if cpid == 0 {
        posix::close(srv);
        let cli = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        assert_eq!(posix::connect(cli, lo_ip, 6000), 0);
        assert_eq!(posix::write(cli, b"tcp-stream-ok"), 13);
        posix::close(cli);
        posix::exit(0);
    }
    let conn = posix::accept(srv);
    assert!(conn >= 0, "accept failed: {conn}");
    let mut tbuf = [0u8; 64];
    let tn = posix::read(conn, &mut tbuf);
    assert_eq!(&tbuf[..tn as usize], b"tcp-stream-ok");
    posix::close(conn);
    posix::close(srv);
    let _ = posix::waitpid(cpid, 0);

    // 3. Hardware NIC ICMP echo ping to the active DHCPv4/default gateway.
    let (_, rx_before, tx_before, _, hw_present) = posix::net_info();
    let gw_raw = posix::net_gateway();
    let gw_ip = if gw_raw != 0 {
        gw_raw
    } else {
        u32::from_be_bytes([10, 0, 2, 2])
    };
    let ping_ok = if hw_present {
        posix::nanosleep(50_000_000); // allow initial ARP reply to land
        posix::net_ping(gw_ip, 1)
    } else {
        true
    };
    let (_, rx_after, tx_after, icmp_replies, _) = posix::net_info();
    assert!(ping_ok, "Hardware NIC ICMP ping to gateway {gw_ip:#010x} failed");
    pprintln!(
        "[TEST 6/8 PASS] Networking (smoltcp 0.14): UDP + TCP fork/accept + hw={hw_present} (tx={tx_before}->{tx_after}, rx={rx_before}->{rx_after}, icmp_replies={icmp_replies})"
    );
}

fn capture_exec_stdout(path: &str, args: &[&str]) -> (i32, alloc::string::String) {
    let (rfd, wfd) = posix::pipe().expect("pipe capture");
    let pid = posix::fork();
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        posix::close(rfd);
        posix::dup2(wfd, 1);
        posix::close(wfd);
        posix::execve(path, args);
        posix::exit(127);
    }
    posix::close(wfd);
    let mut out = alloc::vec::Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = posix::read(rfd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    posix::close(rfd);
    let (_, st) = posix::waitpid(pid, 0).expect("waitpid capture");
    let sig = st & 0x7F;
    let code = if sig != 0 {
        128 + sig
    } else {
        (st >> 8) & 0xFF
    };
    (code, alloc::string::String::from(core::str::from_utf8(&out).unwrap_or("")))
}

fn test_foreign_linux_elf64_personality() {
    let (code, out) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe"]);
    assert_eq!(code, 0, "linux_elf_probe exited with {code}, out={out}");
    assert_eq!(out.trim(), "LINUX-JAIL-ELF64-OK");

    // Verify all 4 jail rlimits live (memory, CPU, disk space, network bandwidth + prlimit64 ceiling):
    let _ = posix::jail_set_limits("linux", &corgos_abi::jail::JailRlimits::UNLIMITED);
    let base_disk = posix::jail_stat("linux").map_or(0, |j| j.usage.disk_bytes);
    let lim = corgos_abi::jail::JailRlimits {
        max_mem_bytes: 5 * 1024 * 1024, // 5 MiB ceiling -> 8 MiB mmap fails with -ENOMEM.
        max_cpu_ns: 150_000_000,        // 150 ms hard CPU limit -> spin loop killed with SIGXCPU.
        cpu_quota_ns: 0,
        cpu_period_ns: 0,
        max_disk_bytes: base_disk + 24 * 1024, // +24 KiB quota -> 256 KiB write hits -EDQUOT.
        max_net_bps: 32 * 1024,                // 32 KiB/s with 4 KiB burst -> 32 KiB TX+RX shaped >= 400 ms.
        max_net_burst_bytes: 4096,
        max_procs: 8,
        _pad: 0,
    };
    posix::jail_set_limits("linux", &lim).expect("jail_set_limits(linux)");

    // 7a. Memory rlimit enforcement (-ENOMEM) + prlimit64 ceiling non-escalation (-EPERM)
    let (mc, mo) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-mem"]);
    assert_eq!(mc, 0, "mem limit probe failed: code={mc}, out={mo}");
    assert_eq!(mo.trim(), "MEM_LIMIT_ENFORCED");
    let (rc, ro) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-rlimit-esc"]);
    assert_eq!(rc, 0, "prlimit64 ceiling probe failed: code={rc}, out={ro}");
    assert_eq!(ro.trim(), "RLIMIT_CEILING_OK");

    // 7b. Disk space quota enforcement (-EDQUOT) + unlink reclaim
    let (dc, do_out) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-disk"]);
    assert_eq!(dc, 0, "disk quota probe failed: code={dc}, out={do_out}");
    assert_eq!(do_out.trim(), "DISK_QUOTA_ENFORCED");

    // 7c. Network bandwidth token-bucket shaping (16 KiB TX + 16 KiB RX @ 32 KiB/s)
    let t0 = sys::clock_ns();
    let (nc, no) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-net"]);
    let net_elapsed_ms = sys::clock_ns().saturating_sub(t0) / 1_000_000;
    assert_eq!(nc, 0, "net bw probe failed: code={nc}, out={no}");
    assert_eq!(no.trim(), "NET_BW_SHAPED_OK");
    assert!(
        net_elapsed_ms >= 350,
        "Expected network bandwidth shaper to delay 32 KiB @ 32 KiB/s (elapsed={net_elapsed_ms}ms)"
    );

    // 7d. Preemptive hard CPU limit (150 ms) kills the infinite spin loop with SIGXCPU (128+24=152).
    let (cc, _) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-cpu"]);
    assert_eq!(
        cc,
        128 + SIGXCPU,
        "Expected infinite CPU loop to be killed with SIGXCPU (152), got {cc}"
    );

    let jstat = posix::jail_stat("linux").expect("jail_stat(linux)");
    assert!(jstat.usage.mem_denied_count >= 1, "expected mem_denied_count >= 1");
    assert!(jstat.usage.disk_denied_count >= 1, "expected disk_denied_count >= 1");
    assert!(jstat.usage.net_throttled_ns > 0, "expected net_throttled_ns > 0");
    assert!(jstat.usage.cpu_ns >= 100_000_000, "expected cpu_ns >= 100ms");

    // Restore unlimited rlimits before the firewall test so traffic filtering runs without throttling.
    posix::jail_set_limits("linux", &corgos_abi::jail::JailRlimits::UNLIMITED)
        .expect("restore linux jail limits");

    let (wc, wo) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-socket-waits"]);
    assert_eq!(wc, 0, "socket waits probe failed: code={wc}, out={wo}");
    assert_eq!(wo.trim(), "SOCKET_WAITS_OK");
    pprintln!("[linux-jail] TCP/UDP waits, timeouts, cancellation, peer close and reconnect passed");

    // 7e. Per-jail traffic filtering (default-deny egress/ingress, CIDR + port ACLs, ingress drop)
    let lo_ip = u32::from_be_bytes([127, 0, 0, 1]);
    let net10_ip = u32::from_be_bytes([10, 0, 2, 0]);
    let fw_tcp_srv = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    let fw_udp_srv = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert!(fw_tcp_srv >= 0 && fw_udp_srv >= 0);
    assert_eq!(posix::bind(fw_tcp_srv, lo_ip, 7101), 0);
    assert_eq!(posix::listen(fw_tcp_srv, 4), 0);
    assert_eq!(posix::bind(fw_udp_srv, lo_ip, 7102), 0);

    let mut fw = corgos_abi::jail::JailFilterPolicy::deny_all();
    assert!(fw.add_rule(corgos_abi::jail::JailFilterRule::new(
        corgos_abi::jail::FILTER_ACTION_ALLOW,
        corgos_abi::jail::FILTER_DIR_EGRESS,
        corgos_abi::jail::FILTER_PROTO_TCP,
        lo_ip,
        32,
        7101,
        7101,
    )));
    assert!(fw.add_rule(corgos_abi::jail::JailFilterRule::new(
        corgos_abi::jail::FILTER_ACTION_ALLOW,
        corgos_abi::jail::FILTER_DIR_EGRESS,
        corgos_abi::jail::FILTER_PROTO_UDP,
        lo_ip,
        32,
        7102,
        7102,
    )));
    assert!(fw.add_rule(corgos_abi::jail::JailFilterRule::new(
        corgos_abi::jail::FILTER_ACTION_ALLOW,
        corgos_abi::jail::FILTER_DIR_INGRESS,
        corgos_abi::jail::FILTER_PROTO_TCP,
        lo_ip,
        32,
        7103,
        7103,
    )));
    assert!(fw.add_rule(corgos_abi::jail::JailFilterRule::new(
        corgos_abi::jail::FILTER_ACTION_ALLOW,
        corgos_abi::jail::FILTER_DIR_EGRESS,
        corgos_abi::jail::FILTER_PROTO_UDP,
        lo_ip,
        32,
        7104,
        7104,
    )));
    assert!(fw.add_rule(corgos_abi::jail::JailFilterRule::new(
        corgos_abi::jail::FILTER_ACTION_ALLOW,
        corgos_abi::jail::FILTER_DIR_INGRESS,
        corgos_abi::jail::FILTER_PROTO_UDP,
        net10_ip,
        24,
        7104,
        7104,
    )));
    posix::jail_set_filter("linux", &fw).expect("jail_set_filter(linux)");

    let (fc, fo) = capture_exec_stdout("/linux/bin/linux_elf_probe", &["linux_elf_probe", "--test-fw"]);
    assert_eq!(fc, 0, "fw filter probe failed: code={fc}, out={fo}");
    assert_eq!(fo.trim(), "FW_FILTER_ENFORCED");

    let tcp_conn = posix::accept(fw_tcp_srv);
    assert!(tcp_conn >= 0, "fw allowed TCP accept failed");
    let mut tbuf = [0u8; 32];
    let tn = posix::read(tcp_conn, &mut tbuf);
    assert_eq!(&tbuf[..tn as usize], b"fw-tcp-ok");
    posix::close(tcp_conn);
    posix::close(fw_tcp_srv);

    let mut ubuf = [0u8; 32];
    let (un, _, _) = posix::recvfrom(fw_udp_srv, &mut ubuf).expect("fw allowed UDP recvfrom");
    assert_eq!(&ubuf[..un], b"fw-udp-ok");
    posix::close(fw_udp_srv);

    let fw_after = posix::jail_get_filter("linux").expect("jail_get_filter(linux)");
    assert!(fw_after.egress_allowed >= 3, "expected egress_allowed >= 3");
    assert!(fw_after.egress_denied >= 3, "expected egress_denied >= 3");
    assert!(fw_after.ingress_denied >= 2, "expected ingress_denied >= 2");
    let jstat_fw = posix::jail_stat("linux").expect("jail_stat(linux) fw");
    assert!(jstat_fw.usage.net_filtered_count >= 5, "expected net_filtered_count >= 5");

    // Restore the allow-all filter policy on `/linux` after the firewall test.
    posix::jail_set_filter("linux", &corgos_abi::jail::JailFilterPolicy::allow_all())
        .expect("restore linux jail filter");

    pprintln!(
        "[TEST 7/8 PASS] Foreign Linux-ABI ELF64 chroot/jail confinement, rlimits & firewall verified (mem_denied={}, disk_denied={}, net_shaped={}ms, cpu_killed={}ms, fw_denied={})",
        jstat.usage.mem_denied_count,
        jstat.usage.disk_denied_count,
        net_elapsed_ms,
        jstat.usage.cpu_ns / 1_000_000,
        jstat_fw.usage.net_filtered_count
    );
}

fn test_git_toposort_orchestrator() {
    let (code, out) = capture_exec_stdout("/bin/buildgit", &["buildgit", "--plan"]);
    assert_eq!(code, 0, "buildgit --plan failed with {code}");
    assert!(
        out.contains("TOPO_ORDER: expat -> zlib -> openssl -> curl -> pcre2 -> git"),
        "unexpected topo order: {out}"
    );
    pprintln!("[TEST 8/8 PASS] Self-hosting git topological DAG verified (/bin/buildgit --plan: expat -> zlib -> openssl -> curl -> pcre2 -> git)");
}

/// Exercise both the VFS and raw kernel interfaces after setuid and again
/// after exec. A device being absent must not count as a permission denial.
fn assert_unprivileged_diagnostics() {
    assert!(matches!(posix::login_log(), Err(e) if e == -EPERM));
    assert!(matches!(posix::exec_log(), Err(e) if e == -EPERM));
    assert!(matches!(posix::limit_log(), Err(e) if e == -EPERM));
    assert!(posix::ssh_auth_audit(0, "password", "root", true).is_err());
    use corgos_abi::syscall::SysError;

    fn denied<T>(result: Result<T, SysError>) {
        assert!(matches!(result, Err(SysError::InvalidCap | SysError::AccessDenied | SysError::Revoked)));
    }

    assert_ne!(posix::getuid(), 0);
    assert_ne!(posix::geteuid(), 0);
    for path in [
        "/proc/dmesg", "/proc/stacks", "/proc/previous_boot", "/proc/last_crash", "/proc/e2fsck",
        "/proc/perf", "/proc/profile", "/proc/uefi", "/proc/efi", "/proc/acpi", "/proc/nvme",
        "/proc/gfx",
    ] {
        assert_eq!(posix::open(path, O_RDONLY, 0), -EACCES, "{path}");
    }
    for app in corgos_abi::perm::ROOT_ONLY_APPS {
        let path = alloc::format!("/bin/{app}");
        assert_eq!(posix::open(&path, O_RDONLY, 0), -EACCES, "{path}");
    }
    let mut cursor = 0u64;
    let mut buf = [0u8; 64];
    denied(sys::console_log_read(CAP_PERF_READER, &mut cursor, &mut buf));
    denied(sys::crash_read_prev(CAP_PERF_READER, &mut buf));
    denied(sys::perf_kernel_id(CAP_PERF_READER));
    denied(sys::perf_read(CAP_PERF_READER, 0));
    denied(sys::perf_profile_status(CAP_PERF_READER));
    denied(sys::perf_snapshot(CAP_PERF_READER));
    let mut table = [corgos_abi::acpi::AcpiTableSummary::default()];
    denied(sys::acpi_list_tables(CAP_PERF_READER, &mut table));
    denied(sys::acpi_read_table(CAP_PERF_READER, 0, 0, &mut buf));
    denied(sys::efi_var_query_info(
        CAP_PERF_READER,
        corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT,
    ));
    denied(sys::efi_var_get(
        CAP_PERF_READER,
        b"CorgosSelfTest",
        &corgos_abi::efi::CORGOS_VENDOR_GUID,
        &mut buf,
    ));
}

fn test_directory_search() {
    const DIR: &str = "/home/sec_alice/walk";
    const DEEP: &str = "/home/sec_alice/walk/deep";
    const LEAF: &str = "/home/sec_alice/walk/deep/leaf";
    const ALIAS: &str = "/home/sec_alice/alias";
    const VIA_LINK: &str = "/home/sec_alice/alias/leaf";
    assert_eq!(posix::mkdir(DIR, 0o700), 0);
    assert_eq!(posix::mkdir(DEEP, 0o700), 0);
    let fd = posix::open(LEAF, O_CREAT | O_EXCL | O_WRONLY, 0o600);
    assert!(fd >= 0);
    posix::close(fd);
    assert_eq!(posix::symlink("walk/deep", ALIAS), 0);
    assert_eq!(posix::lstat(ALIAS).unwrap().st_mode & S_IFMT, S_IFLNK);
    assert_eq!(posix::stat(ALIAS).unwrap().st_mode & S_IFMT, S_IFDIR);
    assert_eq!(posix::open(ALIAS, O_CREAT | O_EXCL | O_WRONLY, 0o600), -EEXIST);

    // The ancestor must be searchable on every request, including after
    // following a relative link. Directory read permission is independent.
    assert_eq!(posix::chmod(DIR, 0o600), 0);
    assert_eq!(posix::stat(LEAF).unwrap_err(), -EACCES);
    assert_eq!(posix::open(VIA_LINK, O_RDONLY, 0), -EACCES);
    assert_eq!(posix::chmod(DIR, 0o100), 0);
    assert!(posix::stat(LEAF).is_ok());
    let fd = posix::open(VIA_LINK, O_RDONLY, 0);
    assert!(fd >= 0);
    posix::close(fd);
    assert_eq!(posix::stat("/home/sec_alice/alias/leaf/child").unwrap_err(), -ENOTDIR);
    assert_eq!(posix::stat("/home/sec_alice/walk/missing/child").unwrap_err(), -ENOENT);

    assert_eq!(posix::chmod(DIR, 0o700), 0);
    assert_eq!(posix::unlink(ALIAS), 0);
    assert_eq!(posix::unlink(LEAF), 0);
    assert_eq!(posix::rmdir(DEEP), 0);
    assert_eq!(posix::rmdir(DIR), 0);
}

fn test_users_permissions_and_sysctl() {
    assert_eq!(posix::console_login_required(), Ok(false));
    assert_eq!(posix::sudo_exec(&[alloc::string::String::from("echo")]), -EPERM);
    let (code, out) = capture_exec_stdout("/bin/sudo", &["sudo", "--", "echo", "a; echo b", "c"]);
    assert_eq!(code, 0, "sudo echo failed");
    assert_eq!(out.trim(), "a; echo b c", "sudo must not interpret shell syntax");
    let (code, _) = capture_exec_stdout("/bin/sudo", &["sudo", "./echo"]);
    assert_ne!(code, 0, "sudo must not resolve a relative command from cwd");

    // 1. Verify root filesystem security layout established by `posixd`.
    let sh_st = posix::stat("/etc/shadow").expect("stat /etc/shadow");
    assert_eq!(sh_st.st_mode & 0o7777, 0o600, "/etc/shadow must be 0600");
    assert_eq!(sh_st.st_uid, 0, "/etc/shadow must be owned by root");
    let ssh_st = posix::stat("/etc/ssh").expect("stat /etc/ssh");
    assert_eq!(ssh_st.st_mode & 0o7777, 0o700, "/etc/ssh must be 0700");
    let tmp_st = posix::stat("/tmp").expect("stat /tmp");
    assert_eq!(tmp_st.st_mode & 0o7777, 0o1777, "/tmp must be sticky 1777");
    let root_st = posix::stat("/root").expect("stat /root");
    assert_eq!(root_st.st_mode & 0o7777, 0o700, "/root must be 0700");
    let ssl_priv = posix::stat("/etc/ssl/private").expect("stat /etc/ssl/private");
    assert_eq!(ssl_priv.st_mode & 0o7777, 0o700, "/etc/ssl/private must be 0700");
    let pki_priv = posix::stat("/etc/pki/tls/private").expect("stat /etc/pki/tls/private");
    assert_eq!(pki_priv.st_mode & 0o7777, 0o700, "/etc/pki/tls/private must be 0700");
    let ssl_certs = posix::stat("/etc/ssl/certs").expect("stat /etc/ssl/certs");
    assert_eq!(ssl_certs.st_mode & 0o7777, 0o755, "/etc/ssl/certs must be 0755");

    // 2. Verify `sysctl`: non-security policy writable by root, `security.*` immutable even for root.
    assert_eq!(
        posix::sysctl_set("security.wx_enforce", "0"),
        Err(-EPERM),
        "security.wx_enforce must reject writes"
    );
    let set_out = posix::sysctl_set("hw.console.screensaver_sec", "240").expect("sysctl set");
    assert!(set_out.contains("240"), "unexpected sysctl output: {set_out}");
    let _ = posix::sysctl_set("hw.console.screensaver_sec", "180");

    // 3. Create unprivileged test user `sec_alice` and root-owned sticky file in `/tmp`.
    let (alice_uid, alice_gid) = match posix::auth_useradd(
        "sec_alice",
        None,
        None,
        "/home/sec_alice",
        "/bin/sh",
        "alice_pw_1",
    ) {
        Ok(ids) => ids,
        Err(e) if e == -EEXIST => posix::auth_verify("sec_alice", "alice_pw_1")
            .or_else(|_| {
                let _ = posix::auth_passwd("sec_alice", "", "alice_pw_1");
                posix::auth_verify("sec_alice", "alice_pw_1")
            })
            .expect("existing sec_alice verify"),
        Err(e) => panic!("auth_useradd failed: {e}"),
    };
    assert!(alice_uid >= 1000 && alice_gid >= 1000);

    let rfd = posix::open("/tmp/root_sticky_test", O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    assert!(rfd >= 0);
    let _ = posix::write(rfd, b"root-only");
    posix::close(rfd);
    let _ = posix::chown("/tmp/root_sticky_test", Some(0), Some(0));

    let parent_pid = posix::getpid();
    let child = posix::fork();
    assert!(child >= 0, "fork failed");
    if child == 0 {
        let private = posix::open("/proc/stacks", O_RDONLY, 0);
        assert!(private >= 0);
        assert_eq!(posix::setgid(alice_gid), 0, "setgid failed");
        assert_eq!(posix::setuid(alice_uid), 0, "setuid failed");
        assert_eq!(posix::read(private, &mut [0; 8]), -(EBADF as isize));
        assert_eq!(posix::getuid(), alice_uid);
        assert_eq!(posix::geteuid(), alice_uid);

        // Privilege re-escalation must fail.
        assert_eq!(posix::setuid(0), -EPERM);
        assert_eq!(posix::setgid(0), -EPERM);

        // Secret files, /proc/dmesg, and raw TTYs must deny non-root.
        assert_eq!(posix::open("/etc/shadow", O_RDONLY, 0), -EACCES);
        assert_eq!(posix::open("/etc/host_secret", O_RDONLY, 0), -EACCES);
        assert_eq!(posix::open("/dev/ttyS0", O_RDONLY, 0), -EACCES);
        assert_eq!(posix::chdir("/root"), -EACCES);
        assert_eq!(posix::chdir("/etc/ssh"), -EACCES);

        assert_unprivileged_diagnostics();
        let (code, out) = capture_exec_stdout("/bin/posixtest", &["posixtest", "--check-unprivileged"]);
        assert_eq!(code, 0, "exec restored privileged diagnostics: {out}");
        assert_eq!(out.trim(), "unprivileged");

        // Hardlink and symlink attacks targeting `/etc/shadow` must be blocked.
        assert_eq!(posix::link("/etc/shadow", "/home/sec_alice/hl_shadow"), -EPERM);
        let _ = posix::unlink("/home/sec_alice/sym_shadow");
        assert_eq!(posix::symlink("/etc/shadow", "/home/sec_alice/sym_shadow"), 0);
        assert_eq!(posix::open("/home/sec_alice/sym_shadow", O_RDONLY, 0), -EACCES);
        let _ = posix::unlink("/home/sec_alice/sym_shadow");

        // Sticky `/tmp` must block unlinking or rename-overwriting root's file.
        assert_eq!(posix::unlink("/tmp/root_sticky_test"), -EPERM);
        let afd = posix::open("/tmp/alice_sticky_test", O_WRONLY | O_CREAT | O_TRUNC, 0o600);
        assert!(afd >= 0);
        assert_eq!(posix::write(afd, b"alice"), 5);
        posix::close(afd);
        assert_eq!(posix::rename("/tmp/alice_sticky_test", "/tmp/root_sticky_test"), -EPERM);
        assert_eq!(posix::unlink("/tmp/alice_sticky_test"), 0);

        // Own file creation/read works, and writing through an O_RDONLY descriptor fails with -EBADF.
        let own = posix::open("/home/sec_alice/note.txt", O_WRONLY | O_CREAT | O_TRUNC, 0o600);
        assert!(own >= 0);
        assert_eq!(posix::write(own, b"ok"), 2);
        posix::close(own);
        let ro = posix::open("/home/sec_alice/note.txt", O_RDONLY, 0);
        assert!(ro >= 0);
        assert_eq!(posix::write(ro, b"no"), -EBADF as isize);
        posix::close(ro);
        test_directory_search();

        // Privileged ops (chmod/chown/sysctl/hostname/bind<1024/kill root/useradd/root passwd) must fail.
        assert_eq!(posix::chmod("/etc/passwd", 0o777), -EPERM);
        assert_eq!(posix::chown("/home/sec_alice/note.txt", Some(0), None), -EPERM);
        assert_eq!(posix::sysctl_set("hw.console.scale", "2"), Err(-EPERM));
        assert_eq!(posix::sethostname("pwned"), -EPERM);
        let sock = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        assert!(sock >= 0);
        assert_eq!(posix::bind(sock, 0, 22), -EACCES);
        posix::close(sock);
        assert_eq!(posix::kill(1, SIGTERM), -EPERM);
        assert_eq!(posix::kill(parent_pid, SIGTERM), -EPERM);
        // Non-root must not be able to execute `/bin/sshd` (mode 0700) or signal the live sshd PID.
        assert_eq!(posix::execve("/bin/sshd", &["sshd", "-p", "2222"]), -EACCES);
        if let Ok(pid_txt) = posix::read_file_to_string("/var/run/sshd.pid") {
            if let Ok(sshd_pid) = pid_txt.trim().parse::<u32>() {
                assert_eq!(posix::kill(sshd_pid, SIGTERM), -EPERM);
            }
        }
        assert_eq!(
            posix::auth_useradd("mallory", None, None, "", "", "x"),
            Err(-EPERM)
        );
        assert_eq!(posix::auth_passwd("root", "", "pwned"), Err(-EPERM));

        // Self password update with valid old password succeeds; wrong old password fails.
        assert_eq!(posix::auth_passwd("sec_alice", "wrong", "newpw"), Err(-EACCES));
        assert!(posix::auth_passwd("sec_alice", "alice_pw_1", "alice_pw_2").is_ok());
        assert!(posix::auth_verify("sec_alice", "alice_pw_2").is_ok());
        assert!(posix::auth_passwd("sec_alice", "alice_pw_2", "alice_pw_1").is_ok());

        // PKI private dirs must deny non-root, and CA cert dirs must deny writes.
        assert_eq!(posix::chdir("/etc/ssl/private"), -EACCES);
        assert_eq!(posix::chdir("/etc/pki/tls/private"), -EACCES);
        assert_eq!(
            posix::open("/etc/ssl/certs/rogue.pem", O_WRONLY | O_CREAT | O_TRUNC, 0o644),
            -EACCES
        );

        // Per-user limits: non-root can read own limits, cannot raise limits, and cannot query root.
        let my_lim = posix::get_user_limits(alice_uid).expect("get own user limits");
        assert!(my_lim.max_procs > 0);
        assert_eq!(posix::get_user_limits(0), Err(-EPERM));
        assert_eq!(
            posix::set_user_limits(alice_uid, &corgos_abi::perm::UserResourceLimits::unlimited()),
            Err(-EPERM)
        );
        // Non-root must not be able to write UEFI NVRAM variables (lacks CapRights::CONTROL).
        assert!(
            sys::efi_var_set(
                CAP_PERF_READER,
                b"CorgosUnprivTest",
                &corgos_abi::efi::CORGOS_VENDOR_GUID,
                corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT,
                b"no"
            )
            .is_err(),
            "non-root process must be denied SYS_EFI_VAR(SET)"
        );
        posix::exit(0);
    }

    let (_, st) = posix::waitpid(child, 0).expect("waitpid sec_alice");
    assert_eq!(st, 0, "sec_alice security isolation child failed (status={st})");

    // 4. Verify per-user resource limit enforcement (file size limit `-EDQUOT`).
    let tight = corgos_abi::perm::UserResourceLimits {
        max_procs: 16,
        max_open_files: 32,
        max_mem_bytes: 64 * 1024 * 1024,
        max_file_bytes: 16,
        max_cpu_ms: 0,
    };
    posix::set_user_limits(alice_uid, &tight).expect("set tight user limits");
    let lim_child = posix::fork();
    assert!(lim_child >= 0);
    if lim_child == 0 {
        assert_eq!(posix::setgid(alice_gid), 0);
        assert_eq!(posix::setuid(alice_uid), 0);
        let fd = posix::open("/home/sec_alice/lim.bin", O_WRONLY | O_CREAT | O_TRUNC, 0o600);
        assert!(fd >= 0);
        assert_eq!(posix::write(fd, b"12345678"), 8);
        assert!(matches!(posix::limit_log(), Err(e) if e == -EPERM));
        for _ in 0..32 {
            assert_eq!(posix::write(fd, b"0123456789ABCDEF"), -EDQUOT as isize);
        }
        posix::close(fd);
        let _ = posix::unlink("/home/sec_alice/lim.bin");
        posix::exit(0);
    }
    let (_, lst) = posix::waitpid(lim_child, 0).expect("waitpid lim_child");
    assert_eq!(lst, 0, "per-user limit enforcement child failed (status={lst})");
    let log = posix::limit_log().expect("read private user limit history");
    let key = alloc::format!("uid={alice_uid} resource=file_bytes limit=16 ");
    let mut entries = log.lines().filter(|line| line.contains(&key));
    let entry = entries.next().expect("missing file limit denial");
    assert!(entry.contains("requested=24 count=32 "), "{entry}");
    assert!(entries.next().is_none());
    posix::set_user_limits(alice_uid, &corgos_abi::perm::UserResourceLimits::default_non_root())
        .expect("restore default user limits");

    // 5. Verify user whose home directory is inside `/linux` jail cannot access external host FS.
    let (jail_uid, jail_gid) = match posix::auth_useradd(
        "jail_bob",
        None,
        None,
        "/linux/home/jail_bob",
        "/bin/sh",
        "bob_pw_1",
    ) {
        Ok(ids) => ids,
        Err(e) if e == -EEXIST => posix::auth_verify("jail_bob", "bob_pw_1")
            .expect("existing jail_bob verify"),
        Err(e) => panic!("auth_useradd jail_bob failed: {e}"),
    };
    let jchild = posix::fork();
    assert!(jchild >= 0);
    if jchild == 0 {
        assert_eq!(posix::setgid(jail_gid), 0);
        assert_eq!(posix::setuid(jail_uid), 0);
        // CWD is confined to virtual `/home/jail_bob`; external host files must be invisible.
        assert_eq!(posix::getcwd(), "/home/jail_bob");
        assert!(posix::open("/etc/host_secret", O_RDONLY, 0) < 0);
        assert!(posix::open("/etc/shadow", O_RDONLY, 0) < 0);
        assert!(posix::open("../../../../etc/host_secret", O_RDONLY, 0) < 0);
        assert!(posix::open("../../../../etc/passwd", O_RDONLY, 0) < 0);
        // Symlink inside jail pointing to `/etc/host_secret` stays trapped inside `/linux`.
        let _ = posix::unlink("/home/jail_bob/esc");
        assert_eq!(posix::symlink("/etc/host_secret", "/home/jail_bob/esc"), 0);
        assert!(posix::open("/home/jail_bob/esc", O_RDONLY, 0) < 0);
        let _ = posix::unlink("/home/jail_bob/esc");
        // A relative link with excess ".." stays at the jail root, and
        // the remaining path component still resolves inside that jail.
        assert_eq!(posix::symlink("../../../../etc", "/home/jail_bob/esc"), 0);
        for path in ["/etc/motd", "/home/jail_bob/esc/motd"] {
            let mfd = posix::open(path, O_RDONLY, 0);
            assert!(mfd >= 0, "jailed user should see /linux/etc/motd via {path}");
            let mut mbuf = [0u8; 64];
            let mn = posix::read(mfd, &mut mbuf);
            posix::close(mfd);
            assert!(mn > 0);
            assert!(core::str::from_utf8(&mbuf[..mn as usize])
                .unwrap_or("")
                .contains("CorgOS-Linux-Jail"));
        }
        assert_eq!(posix::unlink("/home/jail_bob/esc"), 0);
        posix::exit(0);
    }
    let (_, jst) = posix::waitpid(jchild, 0).expect("waitpid jail_bob");
    assert_eq!(jst, 0, "jail-home confinement child failed (status={jst})");

    // 6. Verify ACPI table inspection (`SYS_ACPI_TABLE` + `/proc/acpi`) and UEFI NVRAM (`SYS_EFI_VAR` + `/proc/efi`).
    let mut acpi_tbls =
        alloc::vec![corgos_abi::acpi::AcpiTableSummary::default(); corgos_abi::acpi::MAX_ACPI_TABLES];
    let acpi_cnt = sys::acpi_list_tables(CAP_PERF_READER, &mut acpi_tbls).expect("acpi_list_tables");
    assert!(acpi_cnt >= 3, "expected RSDP/XSDT/FACP in ACPI tables, got {acpi_cnt}");
    assert_eq!(&acpi_tbls[0].signature, b"RSDP");
    let mut rsdp_head = [0u8; 8];
    let nread = sys::acpi_read_table(CAP_PERF_READER, 0, 0, &mut rsdp_head).expect("read RSDP");
    assert_eq!(nread, 8);
    assert_eq!(&rsdp_head, b"RSD PTR ");
    assert!(sys::acpi_read_table(CAP_PERF_READER, 999, 0, &mut rsdp_head).is_err());

    let pfd = posix::open("/proc/acpi", O_RDONLY, 0);
    assert!(pfd >= 0, "/proc/acpi must be readable");
    let mut pbuf = [0u8; 512];
    let pn = posix::read(pfd, &mut pbuf);
    posix::close(pfd);
    assert!(pn > 0);
    let ptxt = core::str::from_utf8(&pbuf[..pn as usize]).unwrap_or("");
    assert!(ptxt.contains("RSDP") && ptxt.contains("FACP"));

    let efd = posix::open("/proc/efi", O_RDONLY, 0);
    assert!(efd >= 0, "/proc/efi must be readable");
    let en = posix::read(efd, &mut pbuf);
    posix::close(efd);
    assert!(en > 0);

    let qinfo = sys::efi_var_query_info(
        CAP_PERF_READER,
        corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT,
    )
    .expect("efi_var_query_info");
    if qinfo.supported != 0 {
        let mut nbuf = [0u8; 256];
        let mut guid = [0u8; 16];
        let (st, nlen) = sys::efi_var_next(CAP_PERF_READER, &mut nbuf, 0, &mut guid).expect("efi_var_next");
        assert_eq!(st, corgos_abi::efi::EFI_SUCCESS);
        assert!(nlen > 0);

        let payload = b"corgos-rt-ok";
        let set_st = sys::efi_var_set(
            CAP_PERF_READER,
            b"CorgosSelfTest",
            &corgos_abi::efi::CORGOS_VENDOR_GUID,
            corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT,
            payload,
        )
        .expect("efi_var_set");
        assert_eq!(set_st, corgos_abi::efi::EFI_SUCCESS);

        let mut got = [0u8; 64];
        let (gst, gattrs, glen) = sys::efi_var_get(
            CAP_PERF_READER,
            b"CorgosSelfTest",
            &corgos_abi::efi::CORGOS_VENDOR_GUID,
            &mut got,
        )
        .expect("efi_var_get");
        assert_eq!(gst, corgos_abi::efi::EFI_SUCCESS);
        assert_eq!(gattrs & corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT, corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT);
        assert_eq!(&got[..glen], payload);

        let del_st = sys::efi_var_set(
            CAP_PERF_READER,
            b"CorgosSelfTest",
            &corgos_abi::efi::CORGOS_VENDOR_GUID,
            0,
            &[],
        )
        .expect("efi_var_delete");
        assert_eq!(del_st, corgos_abi::efi::EFI_SUCCESS);
        let (gst2, _, _) = sys::efi_var_get(
            CAP_PERF_READER,
            b"CorgosSelfTest",
            &corgos_abi::efi::CORGOS_VENDOR_GUID,
            &mut got,
        )
        .expect("efi_var_get after delete");
        assert_eq!(gst2, corgos_abi::efi::EFI_NOT_FOUND);
    }

    let _ = posix::unlink("/tmp/root_sticky_test");
    pprintln!("[TEST 9/9 PASS] Multi-user DAC permissions, sticky /tmp, PBKDF2 auth, capability downgrade, per-user limits, jail-home confinement, PKI, sysctl, ACPI, and UEFI NVRAM verified");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    match posix::read_args(arg0).get(1).map(|arg| arg.as_str()) {
        Some("--layout-1") => probe_layout(arg0, 1),
        Some("--layout-2") => probe_layout(arg0, 2),
        Some("--layout-3") => probe_layout(arg0, 3),
        Some("--check-unprivileged") => {
            assert_unprivileged_diagnostics();
            pprintln!("unprivileged");
            posix::exit(0);
        }
        _ => {}
    }
    pprintln!("=== CorgOS End-to-End POSIX & Microkernel Verification Suite ===");
    test_isa_and_smp();
    test_periodic_perf_reads();
    test_ext2_storage_driver();
    test_fork_pipe_poll_exec_waitpid();
    test_mmap_and_wx_enforcement(arg0);
    test_networking_sockets_and_virtio_net();
    test_foreign_linux_elf64_personality();
    test_git_toposort_orchestrator();
    test_users_permissions_and_sysctl();
    pprintln!("[POSIXTEST] ALL 9/9 SUITES PASSED");
    posix::exit(0);
}
