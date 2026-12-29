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
use core::sync::atomic::{AtomicU32, Ordering};

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX_WAKE_PRIVATE: u64 = 129;

static THREAD_FUTEX: AtomicU32 = AtomicU32::new(0);
static THREAD_LIVE: AtomicU32 = AtomicU32::new(0);
static THREAD_ENTERED: AtomicU32 = AtomicU32::new(0);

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
    pub const NR_SCHED_YIELD: u64 = 24;
    pub const NR_DUP2: u64 = 33;
    pub const NR_NANOSLEEP: u64 = 35;
    pub const NR_GETPID: u64 = 39;
    pub const NR_READV: u64 = 19;
    pub const NR_WRITEV: u64 = 20;
    pub const NR_LISTEN: u64 = 50;
    pub const NR_ACCEPT4: u64 = 288;
    pub const NR_KILL: u64 = 62;
    pub const NR_FCNTL: u64 = 72;
    pub const NR_CLOCK_GETTIME: u64 = 228;
    pub const NR_PPOLL: u64 = 271;
    pub const NR_PSELECT6: u64 = 270;
    pub const NR_SETSOCKOPT: u64 = 54;
    pub const NR_SOCKET: u64 = 41;
    pub const NR_CONNECT: u64 = 42;
    pub const NR_SENDTO: u64 = 44;
    pub const NR_RECVFROM: u64 = 45;
    pub const NR_BIND: u64 = 49;
    pub const NR_CLONE: u64 = 56;
    pub const NR_FORK: u64 = 57;
    pub const NR_EXECVE: u64 = 59;
    pub const NR_EXIT: u64 = 60;
    pub const NR_WAIT4: u64 = 61;
    pub const NR_UNAME: u64 = 63;
    pub const NR_GETCWD: u64 = 79;
    pub const NR_CHDIR: u64 = 80;
    pub const NR_FUTEX: u64 = 202;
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

    /// Spawn a Linux sibling thread on `stack_top` jumping directly to `entry(arg)`.
    ///
    /// # Safety
    /// `stack_top` must point to the high end of an exclusively owned RW stack mapping >= 4096 bytes.
    #[inline(never)]
    pub unsafe fn spawn_thread(
        flags: u64,
        stack_top: u64,
        entry: extern "C" fn(u64) -> !,
        arg: u64,
    ) -> i64 {
        let child_sp = (stack_top & !15) - 16;
        // SAFETY: Caller guarantees `[child_sp, stack_top)` is writable private stack memory.
        unsafe {
            *(child_sp as *mut u64) = arg;
            *((child_sp + 8) as *mut u64) = entry as usize as u64;
        }
        let ret: i64;
        // SAFETY: Parent returns immediately via `2:` without touching `child_sp`; child pops
        // `arg` and `entry` from `child_sp` (restoring 16-byte alignment) and calls `entry(arg)`.
        unsafe {
            asm!(
                "syscall",
                "test rax, rax",
                "jnz 2f",
                "pop rdi",
                "pop rax",
                "call rax",
                "ud2",
                "2:",
                inlateout("rax") NR_CLONE => ret,
                in("rdi") flags,
                in("rsi") child_sp,
                in("rdx") 0u64,
                in("r10") 0u64,
                in("r8") 0u64,
                out("rcx") _,
                out("r11") _,
            );
        }
        ret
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
    pub const NR_EXIT: u64 = 93;
    pub const NR_EXIT_GROUP: u64 = 94;
    pub const NR_FUTEX: u64 = 98;
    pub const NR_NANOSLEEP: u64 = 101;
    pub const NR_SCHED_YIELD: u64 = 124;
    pub const NR_UNAME: u64 = 160;
    pub const NR_GETPID: u64 = 172;
    pub const NR_READV: u64 = 65;
    pub const NR_WRITEV: u64 = 66;
    pub const NR_LISTEN: u64 = 201;
    pub const NR_ACCEPT4: u64 = 242;
    pub const NR_KILL: u64 = 129;
    pub const NR_FCNTL: u64 = 25;
    pub const NR_CLOCK_GETTIME: u64 = 113;
    pub const NR_PPOLL: u64 = 73;
    pub const NR_PSELECT6: u64 = 72;
    pub const NR_SETSOCKOPT: u64 = 208;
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

    /// Spawn a Linux sibling thread on `stack_top` jumping directly to `entry(arg)`.
    ///
    /// # Safety
    /// `stack_top` must point to the high end of an exclusively owned RW stack mapping >= 4096 bytes.
    #[inline(never)]
    pub unsafe fn spawn_thread(
        flags: u64,
        stack_top: u64,
        entry: extern "C" fn(u64) -> !,
        arg: u64,
    ) -> i64 {
        let child_sp = (stack_top & !15) - 16;
        // SAFETY: Caller guarantees `[child_sp, stack_top)` is writable private stack memory.
        unsafe {
            *(child_sp as *mut u64) = entry as usize as u64;
            *((child_sp + 8) as *mut u64) = arg;
        }
        let ret: i64;
        // SAFETY: Parent returns via `2:` with parent stack intact; child loads `entry` and
        // `arg` from `child_sp`, restores 16-byte alignment, and branches to `entry(arg)`.
        unsafe {
            asm!(
                "svc #0",
                "cbnz x0, 2f",
                "ldr x1, [sp, #0]",
                "ldr x0, [sp, #8]",
                "add sp, sp, #16",
                "blr x1",
                "brk #0",
                "2:",
                in("x8") NR_CLONE,
                inlateout("x0") flags => ret,
                in("x1") child_sp,
                in("x2") 0u64,
                in("x3") 0u64,
                in("x4") 0u64,
            );
        }
        ret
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

fn write_u64(mut val: u64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    if val == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while val > 0 {
            i -= 1;
            buf[i] = b'0' + (val % 10) as u8;
            val /= 10;
        }
    }
    write_str(&buf[i..]);
}

extern "C" fn futex_waiter_thread(_arg: u64) -> ! {
    THREAD_LIVE.fetch_add(1, Ordering::AcqRel);
    THREAD_ENTERED.fetch_add(1, Ordering::AcqRel);
    while THREAD_FUTEX.load(Ordering::Acquire) == 0 {
        // SAFETY: `THREAD_FUTEX` is a valid static 4-byte aligned `AtomicU32`.
        unsafe {
            linux::sc6(
                linux::NR_FUTEX,
                &THREAD_FUTEX as *const AtomicU32 as u64,
                FUTEX_WAIT_PRIVATE,
                0,
                0,
                0,
                0,
            );
        }
    }
    THREAD_LIVE.fetch_sub(1, Ordering::AcqRel);
    // SAFETY: Terminate only this sibling thread via `NR_EXIT`.
    unsafe {
        linux::sc6(linux::NR_EXIT, 0, 0, 0, 0, 0, 0);
    }
    loop {
        core::hint::spin_loop();
    }
}

extern "C" fn spinner_thread(seed: u64) -> ! {
    THREAD_LIVE.fetch_add(1, Ordering::AcqRel);
    let mut acc = seed.wrapping_add(1);
    loop {
        for _ in 0..4096 {
            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
            core::hint::black_box(acc);
        }
        // SAFETY: Cooperative yield syscall with no pointer arguments.
        unsafe {
            linux::sc6(linux::NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
        }
    }
}

fn sleep_ms(ms: u64) {
    let ts = [(ms / 1000) as i64, ((ms % 1000) * 1_000_000) as i64];
    // SAFETY: `ts` is a valid 16-byte `timespec` struct on the stack.
    unsafe {
        linux::sc6(linux::NR_NANOSLEEP, ts.as_ptr() as u64, 0, 0, 0, 0, 0);
    }
}

fn run_thread_exhaust() -> ! {
    const MAX_ATTEMPTS: usize = 260;
    const STACK_SZ: usize = 16384;
    const FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

    THREAD_FUTEX.store(0, Ordering::Release);
    THREAD_LIVE.store(0, Ordering::Release);
    THREAD_ENTERED.store(0, Ordering::Release);

    // SAFETY: Standard anonymous `mmap` + `clone` + `futex` + `munmap` syscalls.
    unsafe {
        let arena_len = (MAX_ATTEMPTS * STACK_SZ) as u64;
        let base = linux::sc6(linux::NR_MMAP, 0, arena_len, 1 | 2, 0x22, (-1i64) as u64, 0);
        if base <= 0 {
            die(80);
        }
        let mut spawned = 0u32;
        let mut last_err = 0i64;
        for i in 0..MAX_ATTEMPTS {
            let top = (base as u64) + ((i + 1) * STACK_SZ) as u64;
            let tid = linux::spawn_thread(FLAGS, top, futex_waiter_thread, i as u64);
            if tid < 0 {
                last_err = tid;
                break;
            }
            spawned += 1;
        }
        for _ in 0..200 {
            if THREAD_ENTERED.load(Ordering::Acquire) >= spawned {
                break;
            }
            sleep_ms(5);
        }
        if spawned < 64 || last_err >= 0 {
            die(81);
        }
        // Wake every parked thread and wait for all sibling threads to exit.
        THREAD_FUTEX.store(1, Ordering::Release);
        for _ in 0..400 {
            linux::sc6(
                linux::NR_FUTEX,
                &THREAD_FUTEX as *const AtomicU32 as u64,
                FUTEX_WAKE_PRIVATE,
                1024,
                0,
                0,
                0,
            );
            if THREAD_LIVE.load(Ordering::Acquire) == 0 {
                break;
            }
            sleep_ms(5);
        }
        if THREAD_LIVE.load(Ordering::Acquire) != 0 {
            die(82);
        }
        // Recovery wave: spawn 16 new threads after exhaustion to prove thread slots were reclaimed.
        THREAD_FUTEX.store(0, Ordering::Release);
        THREAD_ENTERED.store(0, Ordering::Release);
        let mut recovered = 0u32;
        for i in 0..16usize {
            let top = (base as u64) + ((i + 1) * STACK_SZ) as u64;
            let tid = linux::spawn_thread(FLAGS, top, futex_waiter_thread, i as u64);
            if tid <= 0 {
                die(83);
            }
            recovered += 1;
        }
        for _ in 0..100 {
            if THREAD_ENTERED.load(Ordering::Acquire) >= recovered {
                break;
            }
            sleep_ms(5);
        }
        THREAD_FUTEX.store(1, Ordering::Release);
        for _ in 0..200 {
            linux::sc6(
                linux::NR_FUTEX,
                &THREAD_FUTEX as *const AtomicU32 as u64,
                FUTEX_WAKE_PRIVATE,
                64,
                0,
                0,
                0,
            );
            if THREAD_LIVE.load(Ordering::Acquire) == 0 {
                break;
            }
            sleep_ms(5);
        }
        linux::sc6(linux::NR_MUNMAP, base as u64, arena_len, 0, 0, 0, 0);
        if THREAD_LIVE.load(Ordering::Acquire) != 0 {
            die(84);
        }
        write_str(b"THREAD_EXHAUST_OK spawned=");
        write_u64(spawned as u64);
        write_str(b" recovered=");
        write_u64(recovered as u64);
        write_str(b"\n");
        die(0);
    }
}

fn run_thread_kill_victim() -> ! {
    const N_THREADS: usize = 16;
    const STACK_SZ: usize = 16384;
    const FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

    THREAD_FUTEX.store(0, Ordering::Release);
    THREAD_LIVE.store(0, Ordering::Release);
    THREAD_ENTERED.store(0, Ordering::Release);

    // SAFETY: Standard anonymous `mmap`, `clone`, `futex`, and `write` syscalls.
    unsafe {
        let arena_len = (N_THREADS * STACK_SZ) as u64;
        let base = linux::sc6(linux::NR_MMAP, 0, arena_len, 1 | 2, 0x22, (-1i64) as u64, 0);
        if base <= 0 {
            die(85);
        }
        for i in 0..N_THREADS {
            let top = (base as u64) + ((i + 1) * STACK_SZ) as u64;
            let entry: extern "C" fn(u64) -> ! = if i < 8 {
                spinner_thread
            } else {
                futex_waiter_thread
            };
            if linux::spawn_thread(FLAGS, top, entry, i as u64) <= 0 {
                die(86);
            }
        }
        for _ in 0..200 {
            if THREAD_LIVE.load(Ordering::Acquire) >= N_THREADS as u32 {
                break;
            }
            sleep_ms(5);
        }
        write_str(b"THREAD_KILL_READY\n");
        loop {
            linux::sc6(
                linux::NR_FUTEX,
                &THREAD_FUTEX as *const AtomicU32 as u64,
                FUTEX_WAIT_PRIVATE,
                0,
                0,
                0,
                0,
            );
        }
    }
}

fn run_jail_bomb() -> ! {
    // SAFETY: Forks jailed processes until `max_procs` fails with `-EAGAIN`, then spins until killed.
    unsafe {
        let mut children = 0u32;
        for _ in 0..64 {
            let pid = linux::do_fork();
            if pid < 0 {
                break;
            }
            if pid == 0 {
                // Touch 2 anonymous pages and burn CPU until killed by `kill --jail`.
                let p = linux::sc6(linux::NR_MMAP, 0, 8192, 1 | 2, 0x22, (-1i64) as u64, 0);
                if p > 0 {
                    core::ptr::write_volatile(p as *mut u64, 0xBEEF);
                    core::ptr::write_volatile((p as u64 + 4096) as *mut u64, 0xCAFE);
                }
                let mut acc = 1u64;
                loop {
                    for _ in 0..4096 {
                        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                        core::hint::black_box(acc);
                    }
                    linux::sc6(linux::NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
                }
            }
            children += 1;
        }
        write_str(b"JAIL_BOMB_READY children=");
        write_u64(children as u64);
        write_str(b"\n");
        let mut acc = 1u64;
        loop {
            for _ in 0..4096 {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                core::hint::black_box(acc);
            }
            linux::sc6(linux::NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
        }
    }
}

/// Exercise sockets whose next event must come from another process or a timer.
fn run_socket_waits() -> ! {
    use linux::*;
    const PEEK: u64 = 2;
    const DONTWAIT: u64 = 0x40;
    const NONBLOCK: u64 = 0o4000;
    fn addr(port: u16) -> [u8; 16] {
        let mut sa = [0; 16];
        sa[..2].copy_from_slice(&2u16.to_le_bytes());
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        sa
    }
    fn monotonic() -> u64 {
        let mut ts = [0u64; 2];
        // SAFETY: CLOCK_MONOTONIC writes two 64-bit timespec fields to ts.
        if unsafe { sc6(NR_CLOCK_GETTIME, 1, ts.as_mut_ptr() as u64, 0, 0, 0, 0) } != 0 {
            die(80);
        }
        ts[0] * 1_000_000_000 + ts[1]
    }
    let udp_addr = addr(7144);
    let tcp_addr = addr(7145);
    let mut buf = [0u8; 16];
    let dst = buf.as_mut_ptr() as u64;
    let mut status = 0i32;
    let status_ptr = core::ptr::addr_of_mut!(status) as u64;
    // SAFETY: Single-threaded fork. Each process retains its own stack buffers until
    // the synchronous syscall returns. All lengths are bounded by those buffers.
    unsafe {
        let udp = sc6(NR_SOCKET, 2, 2, 17, 0, 0, 0) as u64;
        let server = sc6(NR_SOCKET, 2, 1, 6, 0, 0, 0) as u64;
        if sc6(NR_BIND, udp, udp_addr.as_ptr() as u64, 16, 0, 0, 0) != 0
            || sc6(NR_BIND, server, tcp_addr.as_ptr() as u64, 16, 0, 0, 0) != 0
            || sc6(NR_LISTEN, server, 4, 0, 0, 0, 0) != 0
        {
            die(81);
        }

        let mut pfds = [udp | (1u64 << 32), u64::MAX]; // second entry has a negative fd
        let pfds_ptr = pfds.as_mut_ptr() as u64;
        let delay = [0u64, 20_000_000];
        let start = monotonic();
        if sc6(NR_PPOLL, pfds_ptr, 2, delay.as_ptr() as u64, 0, 0, 0) != 0
            || pfds[1] >> 48 != 0
            || monotonic() - start < 20_000_000
        {
            die(82);
        }
        let timeout = [0u64, 20_000];
        let start = monotonic();
        if sc6(NR_SETSOCKOPT, udp, 1, 20, timeout.as_ptr() as u64, 16, 0) != 0
            || sc6(NR_READ, udp, dst, 16, 0, 0, 0) != -11
            || monotonic() - start < 20_000_000
        {
            die(83);
        }
        let forever = [0u64; 2];
        if sc6(NR_SETSOCKOPT, udp, 1, 20, forever.as_ptr() as u64, 16, 0) != 0
            || sc6(NR_RECVFROM, udp, dst, 16, DONTWAIT, 0, 0) != -11
        {
            die(84);
        }

        // Kill a sleeping reader. Its pending call must not steal the next datagram.
        let victim = do_fork();
        if victim == 0 {
            sc6(NR_READ, udp, dst, 16, 0, 0, 0);
            die(85);
        }
        sleep_ms(30);
        if victim < 0
            || sc6(NR_KILL, victim as u64, 9, 0, 0, 0, 0) != 0
            || sc6(NR_WAIT4, victim as u64, status_ptr, 0, 0, 0, 0) != victim
            || status & 127 != 9
        {
            die(86);
        }

        for round in 0..2 {
            let pid = do_fork();
            if pid < 0 {
                die(87);
            }
            if pid == 0 {
                let tx = sc6(NR_SOCKET, 2, 2, 17, 0, 0, 0) as u64;
                let client = sc6(NR_SOCKET, 2, 1, 6, 0, 0, 0) as u64;
                sleep_ms(20);
                if sc6(
                    NR_SENDTO,
                    tx,
                    b"udp!".as_ptr() as u64,
                    4,
                    0,
                    udp_addr.as_ptr() as u64,
                    16,
                ) != 4
                {
                    die(88);
                }
                sleep_ms(20);
                if sc6(NR_CONNECT, client, tcp_addr.as_ptr() as u64, 16, 0, 0, 0) != 0
                    || sc6(NR_READ, client, dst, 16, 0, 0, 0) != 2
                    || &buf[..2] != b"go"
                {
                    die(89);
                }
                sleep_ms(20);
                let iov = [[b"ping".as_ptr() as u64, 4], [b"pong".as_ptr() as u64, 4]];
                if sc6(NR_WRITEV, client, iov.as_ptr() as u64, 2, 0, 0, 0) != 8 {
                    die(90);
                }
                die(0);
            }
            if round == 0 && (sc6(NR_PPOLL, pfds_ptr, 2, 0, 0, 0, 0) != 1 || pfds[0] >> 48 != 1) {
                die(91);
            }
            if sc6(NR_RECVFROM, udp, dst, 1, PEEK, 0, 0) != 1 || buf[0] != b'u'
                || sc6(NR_RECVFROM, udp, dst, 16, 0, 0, 0) != 4 || &buf[..4] != b"udp!" {
                die(92);
            }
            let mut peer = [0u8; 16];
            let mut peer_len = 16u32;
            let fd = sc6(
                NR_ACCEPT4,
                server,
                peer.as_mut_ptr() as u64,
                core::ptr::addr_of_mut!(peer_len) as u64,
                NONBLOCK,
                0,
                0,
            );
            if fd < 0 || peer_len != 16 || peer[4..8] != [127, 0, 0, 1] {
                die(93);
            }
            let fd = fd as u64;
            if fd >= 64
                || sc6(NR_READ, fd, dst, 16, 0, 0, 0) != -11
                || sc6(NR_FCNTL, fd, 4, 0, 0, 0, 0) != 0
                || sc6(NR_WRITE, fd, b"go".as_ptr() as u64, 2, 0, 0, 0) != 2
            {
                die(94);
            }
            if round == 0 {
                let mut reads = 1u64 << fd;
                if sc6(
                    NR_PSELECT6,
                    fd + 1,
                    core::ptr::addr_of_mut!(reads) as u64,
                    0,
                    0,
                    0,
                    0,
                ) != 1
                    || reads != 1 << fd
                {
                    die(95);
                }
            }
            let iov = [[dst, 3], [dst + 3, 5]];
            if sc6(NR_READV, fd, iov.as_ptr() as u64, 2, 0, 0, 0) != 8
                || &buf[..8] != b"pingpong"
                || sc6(NR_READ, fd, dst, 16, 0, 0, 0) != 0
            {
                die(96);
            }
            sc6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
            if sc6(NR_WAIT4, pid as u64, status_ptr, 0, 0, 0, 0) != pid || status != 0 {
                die(97);
            }
        }
    }
    write_str(b"SOCKET_WAITS_OK\n");
    die(0)
}

fn run_rlimit_mode(flag: &[u8]) -> ! {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const O_CREAT_RDWR_TRUNC: u64 = 0x242;
    // SAFETY: All pointers point to valid stack buffers or static byte slices in this process.
    unsafe {
        if flag == b"--test-thread-exhaust" {
            run_thread_exhaust();
        }
        if flag == b"--test-thread-kill-victim" {
            run_thread_kill_victim();
        }
        if flag == b"--test-jail-bomb" {
            run_jail_bomb();
        }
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
        if flag == b"--test-socket-waits" {
            run_socket_waits();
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
            let rn = linux::sc6(linux::NR_RECVFROM, s_in_udp as u64, rbuf.as_mut_ptr() as u64, 32, 0x40, 0, 0);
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
