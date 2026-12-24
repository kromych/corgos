# CorgOS Live Profiler Findings and Performance Optimization Roadmap

This document records findings from live two-console stack-backtrace profiling (`perf stacks` and `perf top` on secondary VirtIO-Console `tty1`) while running real workloads on Console 0, along with prioritized optimization opportunities grounded in the observed traces.

---

## 1. Profiling Methodology

Two workloads were profiled using the kernel sampling stack-backtrace profiler (`SYS_PERF_PROFILE`) from an independent secondary console (`--console2-port`):

1. **GCC C Compilation (`ARMv8.4-A` HVF, 4 CPUs, 2 GiB RAM, 200 Hz)**
   - Console 0 compiled five `git-2.48.1` C translation units (`diff.c`, `revision.c`, `pack-objects.c`, `builtin/log.c`, `builtin/pack-objects.c`) with `gcc -O2 -c` inside the `/linux` chroot jail.
   - Console 1 (`tty1`) ran `perf stacks 3 --hz 200 --top 10` followed by `perf top 2 --hz 200 --interval 1000`.
2. **Multi-CPU Stress Workload (`x86-64-v3` KVM on `xps-8930.local`, 4 CPUs, 512 MiB RAM, 100 Hz)**
   - Console 0 ran repeated `stresstest` iterations (fork/pipe/wait churn, concurrent ext2 I/O, UDP/TCP/ICMP networking).
   - Console 1 (`tty1`, forwarded over SSH `-L`) ran `perf stacks 2 --hz 100 --top 8` and `perf top 1 --hz 100 --interval 500`.

3. **Idle System and Bulk Encrypted `scp` / SFTP Transfers (`ARMv8.4-A` HVF, 4 CPUs, 200 Hz)**
   - Idle baseline: `perf stacks 3 --hz 200` and `perf stacks 1 --hz 200 --include-idle` with `sshd` idle on Console 0.
   - Default OpenSSH `scp` (SFTP v3 via `/bin/sftp_server`): 8 MiB upload to `/tmp` and 8 MiB download back (4x the 2 MiB SSH channel window), SHA-256 verified.
   - Legacy OpenSSH `scp -O` (via `/bin/scp`): 8 MiB upload to persistent `ext2` over VirtIO-Blk and 8 MiB download back, SHA-256 verified.

### Reproducing Locally

```bash
# Terminal 1: boot CorgOS with secondary VirtIO-Console on port 4444
python3 run.py -a aarch64 --accel --debug-pt-protect --reuse-disk --mem 2048M --console2-port 4444

# Terminal 2: connect to tty1 while Console 0 runs a build
nc 127.0.0.1 4444
# At `corgos[tty1]:/$`:
perf stacks 3 --hz 200 --top 10
perf top 10 --hz 200 --interval 1000
```

---

## 2. Observed Profile Data

### 2.1 Live `gcc -O2` Compilation (`ARMv8.4-A` HVF, 3011 ms @ 200 Hz)

- **Totals**: 161 samples, 62 busy (`38.5%`), 0 dropped (`53.2%` userspace, `46.7%` kernel).
- **Hot processes**:
  - `cc1`: `87.0%` (54 samples: 32 user, 22 kernel)
  - `posixd`: `6.4%` (4 samples: 0 user, 4 kernel)
  - `vfsd`: `6.4%` (4 samples: 1 user, 3 kernel)
- **Representative stacks**:
  - `35.4%` (22 samples, depth 6, `[cc1]`):
    ```text
    #0  kernel_start::arch::aarch64::send_resched_ipi+0x6c
    #1  kernel_start::sched::wake_thread+0x2d0
    #2  kernel_start::ipc::endpoint_send_or_call+0x530
    #3  kernel_start::syscall::dispatch+0x21c
    #4  arm64_rust_sync_handler+0xec
    #5  el0_sync_stub+0x84
    ```
  - `3.2%` (2 samples, depth 5, `[posixd]`):
    ```text
    #0  kernel_start::sched::get_thread+0x28
    #1  kernel_start::ipc::endpoint_send_or_call+0x5f8
    #2  kernel_start::syscall::sys_ipc_send_or_call+0x1b4
    #3  arm64_rust_sync_handler+0xec
    #4  el0_sync_stub+0x84
    ```
  - `53.2%` of busy samples (depths 14–16, `[cc1]`): deep userspace compiler stacks inside `cc1` (`0x693830..0x9d248c`).

### 2.2 Live `perf top` Window During Compilation (`ARMv8.4-A` HVF, 641 ms @ 200 Hz)

- **Totals**: 31 samples, 14 busy (`45.1%`), 0 dropped (`14.2%` user, `85.7%` kernel).
- **Hot processes**: `vfsd` `57.1%`, `posixd` `21.4%`, `cc1` `7.1%`, `perf` `7.1%`, `seriald` `7.1%`.
- **Representative stacks**:
  - `21.4%` (3 samples, depth 6, `[vfsd]`): `send_resched_ipi` <- `wake_thread` <- `endpoint_reply` <- `sys_ipc_reply`.
  - `14.2%` (2 samples, depth 7, `[vfsd]`):
    ```text
    #0  <kernel_start::mm::virt::AddressSpace>::shootdown_page+0x10
    #1  <kernel_start::mm::virt::AddressSpace>::unmap_user_range+0x398
    #2  kernel_start::sched::with_aspace
    #3  kernel_start::syscall::dispatch
    #4  arm64_rust_sync_handler+0xec
    #5  el0_sync_stub+0x84
    ```
  - `14.2%` (2 samples, depth 5, `[posixd]`): `yield_now` <- `maybe_preempt` <- `arm64_rust_sync_handler`.

### 2.3 Multi-CPU Fork/IPC Churn (`x86-64-v3` KVM, 2010 ms @ 100 Hz)

- **Representative stack** (depth 6, `[stresstest]`):
  ```text
  #0  kernel_start::arch::x86_64::send_tlb_ipi+0x61
  #1  <kernel_start::mm::virt::AddressSpace>::clone_for_fork+0xd44
  #2  kernel_start::sched::clone_aspace_for_fork+0xb5
  #3  kernel_start::syscall::dispatch+0xf10
  #4  x64_rust_syscall_handler+0x8d
  #5  x64_syscall_entry+0x52
  ```

### 2.4 Idle Baseline (`ARMv8.4-A` HVF, 200 Hz)

- Default `perf stacks 3 --hz 200`: `samples=113, busy=0 (0.0%)`, reports `(no non-idle stack samples captured in window)` because `/bin/perf` counts `PERF_FLAG_IDLE` samples in totals and filters them out of hot-function and stack tables.
- With `--include-idle` (`perf stacks 1 --hz 200 --include-idle`): `100.0%` (`38/38` samples, depth 1) in `[idle]` at `kernel_start::sched::enter_idle_loop+0xf4`. Idle CPUs remain halted (`hlt`/`wfi`) and only record a sample when the 250 ms periodic PMU timer fires.

### 2.5 Live 8 MiB `scp` Transfers (`ARMv8.4-A` HVF, 200 Hz)

- **Default OpenSSH `scp` (SFTP v3 `/bin/sftp_server`, `/tmp`)**:
  - Throughput: `11.21 MiB/s` upload (`0.71s`), `11.42 MiB/s` download (`0.70s`), SHA-256 verified.
  - Profile (`2021 ms`, `79` samples, `busy=5 (6.3%)`, `80.0%` user / `20.0%` kernel, `0` dropped):
    - `posixd` (`40.0%`): `PosixState::write_fd_bytes` and `arm64_rust_sync_handler`.
    - `netd` (`20.0%`): `VirtQueue::submit_chain` <- `netd::flush_tx_frames`.
    - `sshd` (`20.0%`): `corgos_net::ssh::SshServerSession::send_packet` <- `flush_channel_tx` <- `_start`.
    - `vfsd` (`20.0%`): `compiler_builtins::mem::memcpy` <- `__rust_realloc` <- `RawVecInner::finish_grow` (growing the `/tmp` byte buffer).
- **Legacy OpenSSH `scp -O` (`/bin/scp`, persistent `ext2` over VirtIO-Blk)**:
  - Throughput: `6.43 MiB/s` upload (`1.24s`), `7.31 MiB/s` download (`1.10s`), SHA-256 verified.
  - Profile (`2028 ms`, `82` samples, `busy=13 (15.8%)`, `61.5%` user / `38.4%` kernel, `0` dropped):
    - `netd` (`61.5%`): `38.4%` in `VirtQueue::submit_chain` (`flush_tx_frames` and `drain_rx_ring`), plus `syscall::dispatch` and `arm64_rust_sync_handler`.
    - `vfsd` (`23.0%`): `libcorgo::sys::ipc_call` <- `BlkIpcDevice` (ext2 block I/O) and `UserGlobalAlloc::alloc` <- `CacheInner` <- `ExtFs` (9-frame resolved stack).
    - `posixd` (`15.3%`): `AddressSpace::shootdown_page` <- `unmap_user_range` and `send_resched_ipi` <- `wake_thread` <- `endpoint_reply`.

---

## 3. Identified Bottlenecks and Optimization Roadmap

### Priority 1: Cross-CPU IPC Wakeup IPI Overhead (`~35%` of busy time)

- **Symptom**: `send_resched_ipi` inside `wake_thread` <- `endpoint_send_or_call` / `endpoint_reply` is the single largest kernel hotspot during compilation (`35.4%` in the 3s `cc1` window, `21.4%` in the `vfsd` window).
- **Root cause**: Every reflected Linux syscall (`openat`, `fstat`, `read`, `write`, `brk`, `mmap`, `close`) travels `cc1` (CPU 1/2) -> `posixd` (CPU 0) -> `vfsd` (CPU 3) -> `posixd` -> `cc1`. Each hop calls `wake_thread` on a different CPU, issuing a GICv3 SGI (`ICC_SGI1R_EL1`) or LAPIC ICR write. Under HVF/KVM, each SGI/IPI write traps to the hypervisor.
- **Target files**: `corgos/kernel/start/src/ipc.rs`, `corgos/kernel/start/src/sched.rs`, `corgos/user/servers/src/posix_state.rs`.
- **Optimizations**:
  1. **Direct IPC handoff on same-CPU calls**: When sender and receiver share a home CPU (or when a Linux build process is scheduled on the same CPU as `posixd`), perform direct context transfer inside `endpoint_send_or_call` and `endpoint_reply` without touching the ready queue or issuing an IPI.
  2. **Metadata and small-file caching in `posixd`**: `cc1` probes and reads hundreds of header files (`openat` + `fstat` + `read` + `close`). Caching positive/negative `stat` entries and small read-only header contents (invalidated on write/unlink/rename) removes two `posixd` <-> `vfsd` IPC round-trips per header lookup.
  3. **Fast-path kernel or vDSO handling for trivial Linux syscalls**: Handle high-frequency read-only syscalls (`clock_gettime`, `getpid`, `gettid`, simple `brk`/`mmap` queries) without full personality IPC reflection.

### Priority 2: Per-Request Shared-Memory Map/Unmap and TLB Shootdowns (`~14%` in `vfsd`, dominant in `fork`)

- **Symptom**: `AddressSpace::shootdown_page` <- `unmap_user_range` accounted for `14.2%` of busy samples in `vfsd`, and `send_tlb_ipi` <- `AddressSpace::clone_for_fork` appeared as the top hotspot during fork-heavy `stresstest` on `x86-64-v3`.
- **Root cause**:
  - `vfsd` and `posixd` map and unmap transient IPC shared-memory frames per file transfer, paying page-table edits (`PtWriteGuard` root switches in debug-pt-protect mode) plus per-page TLB shootdowns on every I/O request.
  - `AddressSpace::clone_for_fork` in `corgos/kernel/start/src/mm/virt.rs` issues per-page `shootdown_page` IPIs for each writable page converted to copy-on-write.
- **Target files**: `corgos/kernel/start/src/mm/virt.rs`, `corgos/user/servers/src/bin/vfsd.rs`, `corgos/user/servers/src/bin/posixd.rs`.
- **Optimizations**:
  1. **Persistent per-channel shared-memory rings**: Pre-map a fixed ring buffer once between `posixd` and `vfsd` (and between `vfsd` and `blkdevd`) at startup so file reads and writes copy data without calling `SYS_VM_MAP` or `SYS_VM_UNMAP`.
  2. **Batched TLB invalidation**: In `clone_for_fork` and `unmap_user_range`, if more than a small threshold of pages (for example > 8 pages) are modified, defer shootdowns and send a single `TlbShootdownAll` IPI (or rotate the address space's ASID on `ARMv8.4-A`) instead of N individual page IPIs.

### Priority 3: Global `THREADS` Lock and `Arc` Cloning on the IPC Hot Path (`~3.2%`)

- **Symptom**: `sched::get_thread` appeared directly inside `endpoint_send_or_call`.
- **Root cause**: Every `get_thread(tid)` call in `corgos/kernel/start/src/sched.rs` acquires the global `THREADS` `CheckedIrqMutex` and increments/decrements an `Arc<Thread>` reference count across CPUs.
- **Target files**: `corgos/kernel/start/src/sched.rs`, `corgos/kernel/start/src/ipc.rs`.
- **Optimization**: Keep `THREADS` as a fixed-size array of statically allocated, generation-tagged `Thread` slots (`MAX_THREADS = 256`) so hot-path lookups index directly without taking a global mutex or bouncing `Arc` reference counts across CPU caches (validating slot liveness via atomic state/generation).

### Priority 4: Multi-Core Build Parallelism and Server Concurrency

- **Symptom**: Overall CPU utilization during the single-threaded compile loop was `38.5%` across 4 CPUs. Running parallel builds (`make -j4`) can saturate all 4 cores in userspace `cc1`, but `posixd` and `vfsd` currently run single-threaded event loops, which will serialize parallel header lookups and page faults under `-j4`.
- **Target files**: `corgos/user/servers/src/bin/posixd.rs`, `corgos/user/servers/src/bin/vfsd.rs`.
- **Optimization**: Once persistent SHM and `stat` caching cut IPC frequency, allow concurrent worker threads in `posixd` (partitioned by process/fd table) or non-blocking pipelined `vfsd` requests so `make -j4` scales cleanly across all 4 CPUs.

### Priority 5: Profiler Symbol Resolution for Deep-Path Toolchain Binaries

- **Symptom**: In the `cc1` trace, kernel frames resolved to demangled Rust symbols, while `cc1` frames displayed raw virtual addresses (`cc1!0x6a3894`) because Debian places `cc1` under `/linux/usr/lib/gcc/<triple>/<ver>/cc1` rather than `/linux/usr/bin/cc1`, and Debian ships stripped compiler binaries by default.
- **Target files**: `corgos/user/apps/src/bin/perf.rs`, `corgos/user/servers/src/posix_state.rs`.
- **Optimization**: Record the full executable path (or expose a `/proc/<aspace_id>/exe` mapping from `posixd`) and widen `SymbolCache` search paths to include `/linux/usr/lib/gcc/*/*/` and `/linux/usr/libexec/`, plus support loading `.gnu_debuglink` / unstripped ELF binaries when present.

### Priority 6: Per-Frame VirtIO MMIO Doorbell Writes in `netd` (`38.4%` of `scp -O` busy samples)

- **Symptom**: `libcorgo::virtio::VirtQueue::submit_chain` called from `netd::flush_tx_frames` and `netd::drain_rx_ring` accounted for `38.4%` of busy samples during 8 MiB `scp -O` transfers.
- **Root cause**: `VirtQueue::submit_chain` writes the VirtIO queue-notify MMIO doorbell on every single Ethernet frame (~1500 B MTU, roughly 5,600 MMIO VM-exits per 8 MiB transfer) instead of batching descriptor ring updates and notifying once per burst.
- **Target files**: `corgos/user/libcorgo/src/virtio.rs`, `corgos/user/servers/src/bin/netd.rs`.
- **Optimization**: Split `submit_chain` into `enqueue_chain` + `notify()`, ringing the MMIO doorbell once after `flush_tx_frames` / `drain_rx_ring` finishes draining a burst. Pair with `tmpfs` pre-allocation/capacity growth in `vfsd` to eliminate repeated `realloc` copies observed during SFTP `/tmp` writes.

---

## 4. Verification Criteria for Future Optimization Work

When implementing any optimization above, measure before and after using the same two-console workload:

1. Wall-clock time to compile the 5 `git-2.48.1` C files (`diff.c`, `revision.c`, `pack-objects.c`, `builtin/log.c`, `builtin/pack-objects.c`) on `ARMv8.4-A` HVF and `x86-64-v3` KVM.
2. Kernel-vs-user sample ratio in `perf stacks 3 --hz 200` (goal: raise `cc1` userspace share from `53%` toward `85%+` and reduce `send_resched_ipi` from `35.4%` to `< 10%`).
3. `IPIS_TX`, `IPIS_RX`, and `CTX_SW` deltas reported by `perf stat` before and after the build.
4. Full pass of `tools/gate.py --mode push` (all formal proofs, 7-target Clippy, 100% `unsafe` safety documentation, live GDB/LLDB, and dual-arch SMP QEMU verification).
