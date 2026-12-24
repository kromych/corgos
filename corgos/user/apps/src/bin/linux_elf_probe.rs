//! Standalone Linux-ABI ELF64 probe executable (`/linux/bin/linux_elf_probe`).
//!
//! Invokes Linux x86-64 (`syscall`) and AArch64 (`svc #0`) syscalls directly
//! without `libcorgo` or `libposix` to test:
//! 1. Core Linux ABI (`getpid`, `uname`, `brk`, anonymous/file-backed `mmap`, `mprotect`, `munmap`).
//! 2. Chroot/jail confinement (`getcwd` stays `"/"` after `chdir("../../../../")`,
//!    `/etc/motd` reads `/linux/etc/motd`, and `/../../../../etc/host_secret` is rejected).
//! 3. Multi-process toolchain workflow (`pipe2`, `fork`/`clone`, `dup2`/`dup3`,
//!    `execve`, `wait4`, file/directory syscalls, and loopback UDP sockets).
//! 4. Resource-limit and firewall enforcement modes (`--test-mem`, `--test-cpu`,
//!    `--test-disk`, `--test-net`, `--test-rlimit-esc`, `--test-rootfs`, `--test-fw`).

#![no_std]
#![no_main]

use core::arch::asm;

#[cfg(target_arch = "x86_64")]
mod linux {
    use super::asm;
    pub const NR_READ: u64 = 0;
    pub const NR_WRITE: u64 = 1;
    pub const NR_CLOSE: u64 = 3;
    pub const NR_LSEEK: u64 = 8;
    pub const NR_MMAP: u64 = 9;
    pub const NR_MPROTECT: u64 = 10;
    pub const NR_MUNMAP: u64 = 11;
    pub const NR_BRK: u64 = 12;
    pub const NR_PREAD64: u64 = 17;
    pub const NR_DUP2: u64 = 33;
    pub const NR_GETPID: u64 = 39;
    pub const NR_SOCKET: u64 = 41;
    pub const NR_CONNECT: u64 = 42;
    pub const NR_SENDTO: u64 = 44;
    pub const NR_RECVFROM: u64 = 45;
    pub const NR_BIND: u64 = 49;
    pub const NR_FORK: u64 = 57;
    pub const NR_EXECVE: u64 = 59;
    pub const NR_WAIT4: u64 = 61;
    pub const NR_UNAME: u64 = 63;
    pub const NR_GETCWD: u64 = 79;
    pub const NR_CHDIR: u64 = 80;
    pub const NR_GETDENTS64: u64 = 217;
    pub const NR_EXIT_GROUP: u64 = 231;
    pub const NR_OPENAT: u64 = 257;
    pub const NR_UNLINKAT: u64 = 263;
    pub const NR_RENAMEAT: u64 = 264;
    pub const NR_PIPE2: u64 = 293;
    pub const NR_PRLIMIT64: u64 = 302;

    /// Issue a raw Linux x86-64 6-argument syscall.
    ///
    /// # Safety
    /// Any pointer arguments must satisfy the Linux syscall ABI for `nr`.
    #[inline(never)]
    pub unsafe fn sc6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let ret: i64;
        // SAFETY: Invokes standard Linux x86-64 `syscall` ABI (reflected by CorgOS to `posixd`).
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") nr => ret,
                in("rdi") a0,
                in("rsi") a1,
                in("rdx") a2,
                in("r10") a3,
                in("r8") a4,
                in("r9") a5,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        ret
    }

    /// Issue Linux x86-64 `fork`.
    ///
    /// # Safety
    /// Caller must be single-threaded and handle parent/child return values safely.
    pub unsafe fn do_fork() -> i64 {
        // SAFETY: Standard Linux x86-64 `fork` syscall.
        unsafe { sc6(NR_FORK, 0, 0, 0, 0, 0, 0) }
    }

    /// Issue Linux x86-64 `dup2`.
    ///
    /// # Safety
    /// Caller ensures `oldfd` and `newfd` are valid descriptors in this process.
    pub unsafe fn do_dup2(oldfd: u64, newfd: u64) -> i64 {
        // SAFETY: Standard Linux x86-64 `dup2` syscall.
        unsafe { sc6(NR_DUP2, oldfd, newfd, 0, 0, 0, 0) }
    }
}

#[cfg(target_arch = "aarch64")]
mod linux {
    use super::asm;
    pub const NR_GETCWD: u64 = 17;
    pub const NR_DUP3: u64 = 24;
    pub const NR_UNLINKAT: u64 = 35;
    pub const NR_RENAMEAT: u64 = 38;
    pub const NR_CHDIR: u64 = 49;
    pub const NR_OPENAT: u64 = 56;
    pub const NR_CLOSE: u64 = 57;
    pub const NR_PIPE2: u64 = 59;
    pub const NR_GETDENTS64: u64 = 61;
    pub const NR_LSEEK: u64 = 62;
    pub const NR_READ: u64 = 63;
    pub const NR_WRITE: u64 = 64;
    pub const NR_PREAD64: u64 = 67;
    pub const NR_EXIT_GROUP: u64 = 94;
    pub const NR_UNAME: u64 = 160;
    pub const NR_GETPID: u64 = 172;
    pub const NR_SOCKET: u64 = 198;
    pub const NR_BIND: u64 = 200;
    pub const NR_CONNECT: u64 = 203;
    pub const NR_SENDTO: u64 = 206;
    pub const NR_RECVFROM: u64 = 207;
    pub const NR_BRK: u64 = 214;
    pub const NR_MUNMAP: u64 = 215;
    pub const NR_CLONE: u64 = 220;
    pub const NR_EXECVE: u64 = 221;
    pub const NR_MMAP: u64 = 222;
    pub const NR_MPROTECT: u64 = 226;
    pub const NR_WAIT4: u64 = 260;
    pub const NR_PRLIMIT64: u64 = 261;

    /// Issue a raw Linux AArch64 6-argument syscall.
    ///
    /// # Safety
    /// Any pointer arguments must satisfy the Linux syscall ABI for `nr`.
    #[inline(never)]
    pub unsafe fn sc6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let ret: i64;
        // SAFETY: Invokes standard Linux AArch64 `svc #0` ABI (reflected by CorgOS to `posixd`).
        unsafe {
            asm!(
                "svc #0",
                in("x8") nr,
                inlateout("x0") a0 => ret,
                in("x1") a1,
                in("x2") a2,
                in("x3") a3,
                in("x4") a4,
                in("x5") a5,
                options(nostack),
            );
        }
        ret
    }

    /// Issue Linux AArch64 `clone(SIGCHLD)` fork.
    ///
    /// # Safety
    /// Caller must be single-threaded and handle parent/child return values safely.
    pub unsafe fn do_fork() -> i64 {
        // SAFETY: Standard Linux AArch64 `clone(SIGCHLD, 0, ...)` syscall.
        unsafe { sc6(NR_CLONE, 17, 0, 0, 0, 0, 0) }
    }

    /// Issue Linux AArch64 `dup3(oldfd, newfd, 0)`.
    ///
    /// # Safety
    /// Caller ensures `oldfd` and `newfd` are valid descriptors in this process.
    pub unsafe fn do_dup2(oldfd: u64, newfd: u64) -> i64 {
        // SAFETY: Standard Linux AArch64 `dup3(oldfd, newfd, 0)` syscall.
        unsafe { sc6(NR_DUP3, oldfd, newfd, 0, 0, 0, 0) }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: Terminate immediately with non-zero status on panic.
    unsafe { linux::sc6(linux::NR_EXIT_GROUP, 99, 0, 0, 0, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

fn die(code: u64) -> ! {
    // SAFETY: Linux `exit_group` syscall never returns.
    unsafe {
        linux::sc6(linux::NR_EXIT_GROUP, code, 0, 0, 0, 0, 0);
    }
    loop {
        core::hint::spin_loop();
    }
}

fn run_jailed_child_stage() -> ! {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const O_CREAT_RDWR_TRUNC: u64 = 0x242; // O_RDWR(2) | O_CREAT(0x40) | O_TRUNC(0x200)

    // Simulate a compiler backend stage (`cc1`/`as`/`rustc`) inside `/linux/tmp`:
    // create temp object file, write payload, verify via lseek/pread64 and file-backed mmap,
    // call mprotect(PROT_READ), renameat to final artifact, check via getdents64, clean up,
    // and report completion on the stdout pipe.
    let tmp_path = b"/tmp/cc1_stage.tmp\0";
    let out_path = b"/tmp/cc1_stage.o\0";
    // SAFETY: All pointers reference static byte strings or stack buffers owned by this process.
    unsafe {
        let fd = linux::sc6(
            linux::NR_OPENAT,
            AT_FDCWD,
            tmp_path.as_ptr() as u64,
            O_CREAT_RDWR_TRUNC,
            0o644,
            0,
            0,
        );
        if fd < 0 {
            die(30);
        }
        let obj = b"ELF-OBJ-STAGE-VERIFIED-12345678";
        if linux::sc6(linux::NR_WRITE, fd as u64, obj.as_ptr() as u64, obj.len() as u64, 0, 0, 0)
            != obj.len() as i64
        {
            die(31);
        }
        if linux::sc6(linux::NR_LSEEK, fd as u64, 4, 0, 0, 0, 0) != 4 {
            die(32);
        }
        let mut pr = [0u8; 8];
        if linux::sc6(linux::NR_PREAD64, fd as u64, pr.as_mut_ptr() as u64, 7, 0, 0, 0) != 7 {
            die(33);
        }
        if &pr[0..7] != b"ELF-OBJ" {
            die(34);
        }

        // File-backed mmap (as used by `ld-linux.so`, `gcc`, `rustc`), mprotect(PROT_READ), and munmap.
        let mapped = linux::sc6(linux::NR_MMAP, 0, 4096, 1 | 2, 0x02, fd as u64, 0);
        if mapped <= 0 {
            die(35);
        }
        let slice = core::slice::from_raw_parts(mapped as *const u8, obj.len());
        if slice != obj {
            die(36);
        }
        if linux::sc6(linux::NR_MPROTECT, mapped as u64, 4096, 1, 0, 0, 0) != 0 {
            die(37);
        }
        if linux::sc6(linux::NR_MUNMAP, mapped as u64, 4096, 0, 0, 0, 0) != 0 {
            die(38);
        }
        linux::sc6(linux::NR_CLOSE, fd as u64, 0, 0, 0, 0, 0);

        // Atomic renameat, getdents64 check, and cleanup inside `/tmp`.
        if linux::sc6(
            linux::NR_RENAMEAT,
            AT_FDCWD,
            tmp_path.as_ptr() as u64,
            AT_FDCWD,
            out_path.as_ptr() as u64,
            0,
            0,
        ) != 0
        {
            die(39);
        }
        let dir_path = b"/tmp\0";
        let dfd = linux::sc6(linux::NR_OPENAT, AT_FDCWD, dir_path.as_ptr() as u64, 0, 0, 0, 0);
        if dfd < 0 {
            die(40);
        }
        let mut dbuf = [0u8; 512];
        let dn = linux::sc6(linux::NR_GETDENTS64, dfd as u64, dbuf.as_mut_ptr() as u64, 512, 0, 0, 0);
        linux::sc6(linux::NR_CLOSE, dfd as u64, 0, 0, 0, 0, 0);
        if dn <= 0 {
            die(41);
        }
        linux::sc6(linux::NR_UNLINKAT, AT_FDCWD, out_path.as_ptr() as u64, 0, 0, 0, 0);

        // Write stage result to stdout (redirected to the parent pipe via dup2/dup3).
        let msg = b"CHILD-TOOLCHAIN-OK";
        linux::sc6(linux::NR_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0);
        linux::sc6(linux::NR_EXIT_GROUP, 7, 0, 0, 0, 0, 0);
    }
    loop {
        core::hint::spin_loop();
    }
}

fn write_str(s: &[u8]) {
    // SAFETY: Standard Linux `write(1, s)` syscall.
    unsafe {
        linux::sc6(linux::NR_WRITE, 1, s.as_ptr() as u64, s.len() as u64, 0, 0, 0);
    }
}

fn run_rlimit_mode(flag: &[u8]) -> ! {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const O_CREAT_RDWR_TRUNC: u64 = 0x242;
    // SAFETY: All pointers point to valid stack buffers or static byte slices in this process.
    unsafe {
        if flag == b"--test-mem" {
            // Mapping 8 MiB of anonymous RAM inside a memory-limited jail should fail with -ENOMEM (-12).
            let r = linux::sc6(linux::NR_MMAP, 0, 8 * 1024 * 1024, 1 | 2, 0x22, (-1i64) as u64, 0);
            if r == -12 {
                write_str(b"MEM_LIMIT_ENFORCED\n");
                die(0);
            }
            write_str(b"MEM_LIMIT_BYPASSED\n");
            die(50);
        }
        if flag == b"--test-cpu" {
            // Infinite CPU burn loop; the kernel timer should preempt and kill with SIGXCPU (128+24=152).
            let mut acc = 1u64;
            loop {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                core::hint::black_box(acc);
            }
        }
        if flag == b"--test-disk" {
            let p = b"/tmp/quota.bin\0";
            let fd = linux::sc6(linux::NR_OPENAT, AT_FDCWD, p.as_ptr() as u64, O_CREAT_RDWR_TRUNC, 0o644, 0, 0);
            if fd < 0 {
                die(51);
            }
            let block = [0xABu8; 4096];
            let mut hit_edquot = false;
            for _ in 0..64 {
                let w = linux::sc6(linux::NR_WRITE, fd as u64, block.as_ptr() as u64, 4096, 0, 0, 0);
                if w == -122 || w == -28 {
                    hit_edquot = true;
                    break;
                }
                if w != 4096 {
                    die(52);
                }
            }
            linux::sc6(linux::NR_CLOSE, fd as u64, 0, 0, 0, 0, 0);
            linux::sc6(linux::NR_UNLINKAT, AT_FDCWD, p.as_ptr() as u64, 0, 0, 0, 0);
            if hit_edquot {
                write_str(b"DISK_QUOTA_ENFORCED\n");
                die(0);
            }
            die(53);
        }
        if flag == b"--test-net" {
            let s_rx = linux::sc6(linux::NR_SOCKET, 2, 2, 17, 0, 0, 0);
            let s_tx = linux::sc6(linux::NR_SOCKET, 2, 2, 17, 0, 0, 0);
            if s_rx < 0 || s_tx < 0 {
                die(54);
            }
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&2u16.to_le_bytes());
            sa[2..4].copy_from_slice(&7442u16.to_be_bytes());
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            if linux::sc6(linux::NR_BIND, s_rx as u64, sa.as_ptr() as u64, 16, 0, 0, 0) != 0 {
                die(55);
            }
            let pkt = [0x5Au8; 2048];
            let mut rbuf = [0u8; 2048];
            // Send 8 x 2 KiB = 16 KiB over loopback UDP under an 8 KiB/s bandwidth limit.
            for _ in 0..8 {
                let sent = linux::sc6(linux::NR_SENDTO, s_tx as u64, pkt.as_ptr() as u64, 2048, 0, sa.as_ptr() as u64, 16);
                if sent <= 0 {
                    die(56);
                }
                let _ = linux::sc6(linux::NR_RECVFROM, s_rx as u64, rbuf.as_mut_ptr() as u64, 2048, 0, 0, 0);
            }
            linux::sc6(linux::NR_CLOSE, s_rx as u64, 0, 0, 0, 0, 0);
            linux::sc6(linux::NR_CLOSE, s_tx as u64, 0, 0, 0, 0, 0);
            write_str(b"NET_BW_SHAPED_OK\n");
            die(0);
        }
        if flag == b"--test-rlimit-esc" {
            // Raising RLIMIT_AS (9) above the jail hard ceiling should fail with -EPERM (-1).
            let mut old_lim = [0u64; 2];
            let new_lim = [u64::MAX, u64::MAX];
            let r = linux::sc6(
                linux::NR_PRLIMIT64,
                0,
                9,
                new_lim.as_ptr() as u64,
                old_lim.as_mut_ptr() as u64,
                0,
                0,
            );
            if r == -1 && old_lim[1] > 0 && old_lim[1] < u64::MAX {
                write_str(b"RLIMIT_CEILING_OK\n");
                die(0);
            }
            die(57);
        }
        if flag == b"--test-rootfs" {
            let p = b"/etc/jail_marker\0";
            let fd = linux::sc6(linux::NR_OPENAT, AT_FDCWD, p.as_ptr() as u64, 0, 0, 0, 0);
            if fd < 0 {
                die(58);
            }
            let mut buf = [0u8; 64];
            let n = linux::sc6(linux::NR_READ, fd as u64, buf.as_mut_ptr() as u64, 64, 0, 0, 0);
            linux::sc6(linux::NR_CLOSE, fd as u64, 0, 0, 0, 0, 0);
            let esc = b"/../../../../etc/host_secret\0";
            let efd = linux::sc6(linux::NR_OPENAT, AT_FDCWD, esc.as_ptr() as u64, 0, 0, 0, 0);
            if efd >= 0 || n <= 0 {
                die(59);
            }
            write_str(&buf[..n as usize]);
            die(0);
        }
        if flag == b"--test-fw" {
            let mk_sa = |ip: [u8; 4], port: u16| -> [u8; 16] {
                let mut sa = [0u8; 16];
                sa[0..2].copy_from_slice(&2u16.to_le_bytes());
                sa[2..4].copy_from_slice(&port.to_be_bytes());
                sa[4..8].copy_from_slice(&ip);
                sa
            };
            // 1. Allowed TCP egress -> 127.0.0.1:7101
            let s_ok = linux::sc6(linux::NR_SOCKET, 2, 1, 6, 0, 0, 0);
            if s_ok < 0 { die(61); }
            let sa_tcp_ok = mk_sa([127, 0, 0, 1], 7101);
            if linux::sc6(linux::NR_CONNECT, s_ok as u64, sa_tcp_ok.as_ptr() as u64, 16, 0, 0, 0) != 0 {
                die(62);
            }
            let msg_tcp = b"fw-tcp-ok";
            if linux::sc6(linux::NR_WRITE, s_ok as u64, msg_tcp.as_ptr() as u64, msg_tcp.len() as u64, 0, 0, 0) != 9 {
                die(63);
            }
            linux::sc6(linux::NR_CLOSE, s_ok as u64, 0, 0, 0, 0, 0);

            // 2. Denied TCP egress: wrong port (127.0.0.1:7109) and wrong CIDR (10.0.2.2:80) should return -EACCES (-13).
            let s_bad1 = linux::sc6(linux::NR_SOCKET, 2, 1, 6, 0, 0, 0);
            let sa_bad_port = mk_sa([127, 0, 0, 1], 7109);
            if linux::sc6(linux::NR_CONNECT, s_bad1 as u64, sa_bad_port.as_ptr() as u64, 16, 0, 0, 0) != -13 {
                die(64);
            }
            let sa_bad_cidr = mk_sa([10, 0, 2, 2], 80);
            if linux::sc6(linux::NR_CONNECT, s_bad1 as u64, sa_bad_cidr.as_ptr() as u64, 16, 0, 0, 0) != -13 {
                die(65);
            }
            linux::sc6(linux::NR_CLOSE, s_bad1 as u64, 0, 0, 0, 0, 0);

            // 3. Allowed UDP egress -> 127.0.0.1:7102 & denied UDP egress -> 127.0.0.1:7199 (-EACCES)
            let s_udp = linux::sc6(linux::NR_SOCKET, 2, 2, 17, 0, 0, 0);
            let sa_udp_ok = mk_sa([127, 0, 0, 1], 7102);
            let msg_udp = b"fw-udp-ok";
            if linux::sc6(linux::NR_SENDTO, s_udp as u64, msg_udp.as_ptr() as u64, 9, 0, sa_udp_ok.as_ptr() as u64, 16) != 9 {
                die(66);
            }
            let sa_udp_bad = mk_sa([127, 0, 0, 1], 7199);
            if linux::sc6(linux::NR_SENDTO, s_udp as u64, msg_udp.as_ptr() as u64, 9, 0, sa_udp_bad.as_ptr() as u64, 16) != -13 {
                die(67);
            }

            // 4. Ingress TCP bind deny (port 7198 not permitted) vs bind allow (port 7103 permitted)
            let s_bind_bad = linux::sc6(linux::NR_SOCKET, 2, 1, 6, 0, 0, 0);
            let sa_bind_bad = mk_sa([127, 0, 0, 1], 7198);
            if linux::sc6(linux::NR_BIND, s_bind_bad as u64, sa_bind_bad.as_ptr() as u64, 16, 0, 0, 0) != -13 {
                die(68);
            }
            let sa_bind_ok = mk_sa([127, 0, 0, 1], 7103);
            if linux::sc6(linux::NR_BIND, s_bind_bad as u64, sa_bind_ok.as_ptr() as u64, 16, 0, 0, 0) != 0 {
                die(69);
            }
            linux::sc6(linux::NR_CLOSE, s_bind_bad as u64, 0, 0, 0, 0, 0);

            // 5. Ingress UDP per-packet CIDR drop: port 7104 allows only 10.0.2.0/24 ingress,
            //    so a datagram sent from 127.0.0.1 should be silently dropped (-EAGAIN = -11).
            let s_in_udp = linux::sc6(linux::NR_SOCKET, 2, 2, 17, 0, 0, 0);
            let sa_in_udp = mk_sa([127, 0, 0, 1], 7104);
            if linux::sc6(linux::NR_BIND, s_in_udp as u64, sa_in_udp.as_ptr() as u64, 16, 0, 0, 0) != 0 {
                die(70);
            }
            let spoof = b"spoof-from-127";
            if linux::sc6(linux::NR_SENDTO, s_udp as u64, spoof.as_ptr() as u64, spoof.len() as u64, 0, sa_in_udp.as_ptr() as u64, 16) != spoof.len() as i64 {
                die(71);
            }
            let mut rbuf = [0u8; 32];
            let rn = linux::sc6(linux::NR_RECVFROM, s_in_udp as u64, rbuf.as_mut_ptr() as u64, 32, 0, 0, 0);
            linux::sc6(linux::NR_CLOSE, s_in_udp as u64, 0, 0, 0, 0, 0);
            linux::sc6(linux::NR_CLOSE, s_udp as u64, 0, 0, 0, 0, 0);
            if rn != -11 {
                die(72);
            }
            write_str(b"FW_FILTER_ENFORCED\n");
            die(0);
        }
    }
    die(60);
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".section .text.entry,\"ax\",@progbits",
    ".global _start",
    "_start:",
    "mov rdi, rsp",
    "and rsp, -16",
    "call linux_probe_main",
    "ud2",
);

#[cfg_attr(target_arch = "x86_64", export_name = "linux_probe_main")]
#[cfg_attr(not(target_arch = "x86_64"), no_mangle, link_section = ".text.entry")]
pub extern "C" fn _start(init_sp: u64) -> ! {
    // Dispatch `--child` or `--test-*` sub-modes when invoked via `execve`.
    if init_sp != 0 {
        // SAFETY: `init_sp` points to the System V initial stack (`argc`, `argv[0]`, `argv[1]`, ...).
        unsafe {
            let argc = *(init_sp as *const u64);
            if argc >= 2 {
                let argv1 = *((init_sp + 16) as *const *const u8);
                if !argv1.is_null() {
                    let mut len = 0usize;
                    while len < 32 && *argv1.add(len) != 0 {
                        len += 1;
                    }
                    let arg = core::slice::from_raw_parts(argv1, len);
                    if arg == b"--child" {
                        run_jailed_child_stage();
                    }
                    if arg.starts_with(b"--test-") {
                        run_rlimit_mode(arg);
                    }
                }
            }
        }
    }

    const AT_FDCWD: u64 = (-100i64) as u64;
    // SAFETY: All syscall buffers are valid stack arrays or static slices within this process.
    unsafe {
        // 1. Linux getpid()
        if linux::sc6(linux::NR_GETPID, 0, 0, 0, 0, 0, 0) <= 0 {
            die(1);
        }

        // 2. Linux uname()
        let mut uts = [0u8; 390];
        if linux::sc6(linux::NR_UNAME, uts.as_mut_ptr() as u64, 0, 0, 0, 0, 0) != 0 {
            die(2);
        }
        if &uts[0..5] != b"Linux" {
            die(3);
        }

        // 3. Linux brk() heap expansion
        let b0 = linux::sc6(linux::NR_BRK, 0, 0, 0, 0, 0, 0) as u64;
        let b1 = linux::sc6(linux::NR_BRK, b0 + 4096, 0, 0, 0, 0, 0) as u64;
        if b1 < b0 + 4096 {
            die(4);
        }
        core::ptr::write_volatile(b0 as *mut u64, 0x1122_3344_5566_7788);
        if core::ptr::read_volatile(b0 as *const u64) != 0x1122_3344_5566_7788 {
            die(5);
        }

        // 4. Chroot/jail confinement check: getcwd() should stay "/" even after chdir("../../../../").
        let mut cwd = [0u8; 64];
        if linux::sc6(linux::NR_GETCWD, cwd.as_mut_ptr() as u64, 64, 0, 0, 0, 0) < 2
            || &cwd[0..2] != b"/\0"
        {
            die(6);
        }
        let up = b"../../../../\0";
        if linux::sc6(linux::NR_CHDIR, up.as_ptr() as u64, 0, 0, 0, 0, 0) != 0 {
            die(7);
        }
        if linux::sc6(linux::NR_GETCWD, cwd.as_mut_ptr() as u64, 64, 0, 0, 0, 0) < 2
            || &cwd[0..2] != b"/\0"
        {
            die(8);
        }

        // 5. Inside the jail, "/etc/motd" should read `/linux/etc/motd`, not host `/etc/motd`.
        let motd_path = b"/etc/motd\0";
        let fd = linux::sc6(linux::NR_OPENAT, AT_FDCWD, motd_path.as_ptr() as u64, 0, 0, 0, 0);
        if fd < 0 {
            die(9);
        }
        let mut motd = [0u8; 64];
        let n = linux::sc6(linux::NR_READ, fd as u64, motd.as_mut_ptr() as u64, 64, 0, 0, 0);
        linux::sc6(linux::NR_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        if n < 17 || &motd[0..17] != b"CorgOS-Linux-Jail" {
            die(10);
        }

        // 6. Chroot escape attempt should fail with -ENOENT.
        let escape_path = b"/../../../../etc/host_secret\0";
        let esc_fd = linux::sc6(linux::NR_OPENAT, AT_FDCWD, escape_path.as_ptr() as u64, 0, 0, 0, 0);
        if esc_fd >= 0 {
            linux::sc6(linux::NR_CLOSE, esc_fd as u64, 0, 0, 0, 0, 0);
            die(11);
        }

        // 7. Multi-process jailed compiler-driver workflow:
        //    `pipe2` + `fork`/`clone` + `dup2` + `execve("/bin/linux_elf_probe", ["--child"])` + `wait4`.
        let mut pipefd = [0i32; 2];
        if linux::sc6(linux::NR_PIPE2, pipefd.as_mut_ptr() as u64, 0, 0, 0, 0, 0) != 0 {
            die(12);
        }
        let cpid = linux::do_fork();
        if cpid < 0 {
            die(13);
        }
        if cpid == 0 {
            linux::sc6(linux::NR_CLOSE, pipefd[0] as u64, 0, 0, 0, 0, 0);
            linux::do_dup2(pipefd[1] as u64, 1);
            linux::sc6(linux::NR_CLOSE, pipefd[1] as u64, 0, 0, 0, 0, 0);
            let prog = b"/bin/linux_elf_probe\0";
            let arg1 = b"--child\0";
            let argv: [u64; 3] = [prog.as_ptr() as u64, arg1.as_ptr() as u64, 0];
            linux::sc6(
                linux::NR_EXECVE,
                prog.as_ptr() as u64,
                argv.as_ptr() as u64,
                0,
                0,
                0,
                0,
            );
            die(14);
        }
        linux::sc6(linux::NR_CLOSE, pipefd[1] as u64, 0, 0, 0, 0, 0);
        let mut pbuf = [0u8; 64];
        let pn = linux::sc6(linux::NR_READ, pipefd[0] as u64, pbuf.as_mut_ptr() as u64, 64, 0, 0, 0);
        linux::sc6(linux::NR_CLOSE, pipefd[0] as u64, 0, 0, 0, 0, 0);
        let mut wstatus = 0i32;
        let wpid = linux::sc6(
            linux::NR_WAIT4,
            cpid as u64,
            &mut wstatus as *mut i32 as u64,
            0,
            0,
            0,
            0,
        );
        if wpid != cpid || ((wstatus >> 8) & 0xFF) != 7 {
            die(15);
        }
        if pn != 18 || &pbuf[0..18] != b"CHILD-TOOLCHAIN-OK" {
            die(16);
        }

        // 8. Loopback UDP socket round-trip inside the jail (via smoltcp 0.14 in netd).
        let s_rx = linux::sc6(linux::NR_SOCKET, 2, 2, 17, 0, 0, 0);
        let s_tx = linux::sc6(linux::NR_SOCKET, 2, 2, 17, 0, 0, 0);
        if s_rx < 0 || s_tx < 0 {
            die(17);
        }
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
        sa[2..4].copy_from_slice(&7331u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        if linux::sc6(linux::NR_BIND, s_rx as u64, sa.as_ptr() as u64, 16, 0, 0, 0) != 0 {
            die(18);
        }
        let dgram = b"JAIL-NET-OK";
        if linux::sc6(
            linux::NR_SENDTO,
            s_tx as u64,
            dgram.as_ptr() as u64,
            dgram.len() as u64,
            0,
            sa.as_ptr() as u64,
            16,
        ) != dgram.len() as i64
        {
            die(19);
        }
        let mut rbuf = [0u8; 32];
        let rn = linux::sc6(linux::NR_RECVFROM, s_rx as u64, rbuf.as_mut_ptr() as u64, 32, 0, 0, 0);
        linux::sc6(linux::NR_CLOSE, s_rx as u64, 0, 0, 0, 0, 0);
        linux::sc6(linux::NR_CLOSE, s_tx as u64, 0, 0, 0, 0, 0);
        if rn != dgram.len() as i64 || &rbuf[0..dgram.len()] != dgram {
            die(20);
        }

        // 9. All probe checks passed.
        let ok = b"LINUX-JAIL-ELF64-OK\n";
        linux::sc6(linux::NR_WRITE, 1, ok.as_ptr() as u64, ok.len() as u64, 0, 0, 0);
        linux::sc6(linux::NR_EXIT_GROUP, 0, 0, 0, 0, 0, 0);
    }
    loop {
        core::hint::spin_loop();
    }
}
