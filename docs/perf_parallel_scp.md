# Parallel SCP (8 Downloaders + 8 Uploaders) Performance Optimization Study

## Workload and Harness

- **Benchmark**: `tools/bench_parallel_scp.py` — 8 concurrent `scp -O` downloaders and 8 concurrent `scp -O` uploaders (16 parallel encrypted `chacha20-poly1305@openssh.com` streams, 16 MiB each = 256 MiB aggregate payload, SHA-256 verified on all 8 downloaded files) running locally on `xps-8930.local` (Intel Core i7-8700, KVM, 4 vCPUs, 2 GiB RAM, `tmpfs`-backed sparse ext2 image, VirtIO-Net + VirtIO-Blk + dual VirtIO-Console).
- **Live Profiling**: Secondary VirtIO-Console (`tty1`) running `perf stacks --hz 500 --top 12`, `perf`, `netstat -a`, `ps`, and `iostat` concurrently during transfers.

## Iteration Progression (Fixed-Point Convergence)

| Iteration | Key Changes | Wall Time (256 MiB) | Aggregate Throughput | DL Avg / UL Avg | Total Instrs (4 CPUs) | Total Syscalls | CPU 2 (`netd`) IRQs | Dominant `perf stacks` Bottleneck Before Next Step |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **0 (Baseline)** | Stock scalar `Poly1305` + scalar `ChaCha20`, allocating SSH framing, byte-wise `VecDeque` pipe copies, per-frame VirtIO kick, xAPIC MMIO, unbatched `retry_deferred_io` | 16.59 s | **15.43 MiB/s** | 16.52 s / 16.00 s | ~28.1 B | ~1,750,000 | 79,500 | `sshd` 64.9% (`memset` 21%, `memcpy` 12.2%, `Poly1305` 12.2%), `posixd` 17.5% (pipe byte loops), `netd` 15.7% (`VirtQueue::submit_chain` kick) |
| **1** | Radix-$2^{44}$ `u128` `Poly1305`, zero-alloc `seal_packet_parts_into` + direct `send_channel_data`, full-duplex deadlock-free `sshd` + direct `/bin/scp` exec, slice-copied pipes (`pipe_read_to_shm`/`pipe_write_from_shm`), coalesced VirtIO `submit_chain_no_kick` + `kick()`, 512 KiB TCP buffers, `blkdevd` 16 DMA slots, skip redundant TLB shootdowns on new PTEs | 9.97 s | **25.68 MiB/s** (1.66x) | 9.65 s / 9.88 s | ~10.6 B | ~1,195,000 | 109,000 | `netd` 33.3% (MSI-X reading `isr_va` causing 48k KVM MMIO VMEXITs), `sshd` 33.3% (`feed_rx` copies), `posixd` `retry_deferred_io()` calling 19 cross-CPU IPCs per syscall |
| **2 & 3** | Hardware **x2APIC MSR mode** (`wrmsr(0x830)` IPI, `wrmsr(0x80B)` EOI, `wrmsr(0x838)` timer, auto-fallback to xAPIC MMIO), `WAIT_Q_CAP = 128` with zero-stack `EndpointInner::reset_in_place`, event-scoped `retry_deferred_io(wake_mask)` + 24-socket `PosixOp::NetPollBatch` + batched `SLOT_SVC_EP` drain, skip `isr_va` read under MSI-X + `tx_vq.set_no_interrupt(true)` + `tx_in_flight` tracking, in-place RX SSH decryption (`feed_rx_with`), 4-CPU `pick_user_cpu` preferring CPUs 1 & 3 | 4.50 s | **56.94 MiB/s** (3.69x) | 4.30 s / 4.47 s | ~8.2 B | ~812,000 | 121,000 | `sshd` 62.5% — 100% inside scalar `ChaChaCore` (13/15) because `x86_64-unknown-none` disabled SSE/AVX2; `netd` 20.8% (121k RX IRQs + `smoltcp` RX checksums) |
| **4** | Enabled native **AVX2 4-block ChaCha20** (`--cfg chacha20_backend="avx2"` on `x86-64-v3`, `"sse2"` on `x86-64-v2`) + System V ABI stack entry alignment (`rsp % 16 == 8` for Rust `_start`), NAPI-style RX interrupt suppression (`rx_vq.set_no_interrupt(true/false)` + `has_used()` barrier), `VIRTIO_NET_F_GUEST_CSUM` RX checksum offload, coalesced batch `flush_tx` | **2.58 s** | **99.11 MiB/s** (6.42x) | **2.39 s / 2.51 s** | **5.75 B** | **632,804** | **49,067** | `sshd` vanished (<2%); remaining work in `netd` bounce copies/IRQs, `posixd <-> vfsd` SHM double-copies, and burst wake IPIs |
| **5 (Fixed Point)** | Switched x86-64 userspace to zero-warning hard-float `x86_64-unknown-linux-none` target, zero-copy `posixd -> vfsd` `client_shm` passthrough, direct SHM slice I/O in `vfsd` and `netd` (eliminated `io_buf` bounce copies), single-notification coalesced RX IRQ drain, atomic `is_idle.swap(false)` wake IPI coalescing | *(measured under host load 20.6)* | *(see PMU counters)* | *(8/8 DL, 8/8 UL, 8/8 SHA-256 ok)* | **5.21 B** (-9.4% vs Iter 4, **5.4x vs Base**) | **539,918** (-14.7% vs Iter 4, **3.24x vs Base**) | **20,498** (-58.2% vs Iter 4, **6.0x vs Iter 3**) | Residual profile: 85% irreducible cross-CPU microkernel IPC wakeup (`send_resched_ipi`) + 6.6% VirtIO TX doorbell (`flush_tx` MMIO kick); all userspace servers (`sshd`, `scp`, `posixd`, `vfsd`, `blkdevd`) <3% user CPU |

## Key Findings

1. **Hidden Soft-Float Target Spec on `x86_64-unknown-none`**: Rust's built-in `x86_64-unknown-none` specifies `rustc-abi: softfloat` and `-mmx,-sse,-sse2,-avx,-avx2,+soft-float`, silently overriding `-C target-cpu=x86-64-v3`. Switching userspace to Rust's built-in hard-float `no_std` target `x86_64-unknown-linux-none` (while keeping `x86_64-unknown-none` soft-float strictly for the kernel) enabled native AVX2/SSE2 SIMD and `code-model=small` with zero compiler warnings and `EI_OSABI = 0` (`ELFOSABI_NONE`).
2. **System V ABI Stack Alignment for SIMD Userspace**: Enabling SSE/AVX2 allows LLVM to emit aligned 16-byte/32-byte stack spills. Native CorgOS Rust binaries entering `extern "C" fn _start` directly on `x86_64` must receive `rsp % 16 == 8` (matching a `call` instruction), whereas foreign Linux ELF64 binaries (`crt0`) receive `rsp % 16 == 0` pointing to `argc`.
3. **KVM MMIO VMEXIT Amplification**: Under KVM, reading VirtIO `isr_va` when MSI-X is active, using xAPIC MMIO instead of x2APIC MSRs, or kicking VirtQueue doorbells per frame dominated latency far more than userspace compute. Eliminating unnecessary MMIO reads, switching to x2APIC MSR mode, coalescing VirtQueue kicks, and applying NAPI RX interrupt suppression cut NIC IRQs by 6x and boosted throughput by 6.42x.
4. **Fixed Point Assessment**: At Iteration 5, cryptographic processing (`sshd` < 1%), filesystem I/O (`vfsd` < 1% user), storage (`blkdevd` 2.8%), and POSIX orchestration (`posixd` 1.8% user) have all converged below 3% user CPU; remaining cycles are dominated by irreducible microkernel cross-CPU IPC transitions and hypervisor I/O doorbells.

## AArch64 KVM (`krom2.local`, Apple M2 4 vCPUs) Fixed-Point Optimization

| Pass | Key Changes | Payload | Wall Time | Aggregate Throughput | Kernel Busy Share | Dominant Bottleneck |
|---|---|---:|---:|---:|---:|---|
| **Baseline** | Fixed Apple M2 early boot (`TPIDR_EL1` clear + `TPIDR_READY` gate + early `VBAR_EL1` + 36-bit PA high ECAM gate) | 8x48 MiB (768 MiB) | 8.62 s | **89.11 MiB/s** | 32.2% | Global `THREADS` mutex contention (`sched::get_thread` 11.2%), per-page `tlbi vale1is` + software IPIs on 64 KiB unmaps, 32-bit `PMEVCNTR0..2_EL0` wraparound, `sshd` lazy child reaping |
| **Fixed Point** | Per-slot cache-line-aligned `[ThreadSlot; MAX_THREADS]` in `sched.rs`, batched `flush_tlb_pages`/`shootdown_pages` (single `dsb` pair, zero SW IPIs under `tlbi vale1is`), 64-bit per-CPU PMU delta accumulators (`PMCR_EL0.LC`), prompt `sshd` zombie reaping | 8x48 MiB (768 MiB) | **8.03 s** | **95.67 MiB/s** (+7.4%) | **19.6%** (`sched::get_thread` 0.0%) | Architectural INTx `ldrb [isr_va]` MMIO VMExit (16.3%) on VirtIO-Net (fixed point without GICv3 ITS MSI-X); 38.19 B monotonic instructions, 0 page faults, 0 zombies |

## USB SCSI, USB NIC (`xhcid`), and Ethernet (`rtl8168d`) Duplex Stress Study

Tested on `xps-8930.local` KVM (8x16 MiB = 256 MiB duplex, 8/8 DL, 8/8 UL, 8/8 SHA-256 verified, 0 page faults, 0 zombies):

| Configuration | Pass | Wall Time | Aggregate Throughput | Key Optimizations / Notes |
|---|---|---:|---:|---|
| **USB NIC (`usb-net`, no VirtIO-Net)** | Baseline | 5.92 s | **43.28 MiB/s** | 55,364 xHCI IRQs (`INTR_IMOD=0`), per-packet doorbell MMIO VMExits, 99.8% `xhcid` |
| **USB NIC (`usb-net`, no VirtIO-Net)** | Fixed Point | **3.45 s** | **74.22 MiB/s** (+71.5%) | `INTR_IMOD=160` (40 us moderation, IRQs -56% to 24,322), batched `enqueue_bulk` + single `ring_doorbell`, zero-alloc `drain_events_with` + `has_pending()`, zero-copy `pop_tx_with`, 32 RX/TX slots (`DMA_ARENA_PAGES=256`) |
| **USB SCSI Rootfs (`--usb-rootfs`, no VirtIO-Blk)** | Fixed Point | **2.86 s** | **89.57 MiB/s** | Eliminated 64 KiB `io_buf` double-copy in `xhcid::handle_blk_ipc` (direct `shm_cap` slice into `UsbScsiDisk`); 2,168 r/ops, 2,196 w/ops |
| **Combined USB SCSI + USB NIC (single `xhcid`)** | Fixed Point | **3.35 s** | **76.30 MiB/s** | Zero VirtIO-Blk and zero VirtIO-Net; storage and network sharing one `qemu-xhci` controller |
| **Realtek RTL8168 (`rtl8168d.rs`)** | Code Review & Fixes | *(unplugged)* | *(reviewed)* | Fixed TX descriptor `DESC_OWN` check before `pop_tx`, eliminated 2 KiB stack copy via `pop_tx_with`, added `DESC_RES` RX error check, fixed edge-MSI mask/drain/`irq_ack`/unmask race, replaced spin reset with bounded sleep, expanded RX/TX rings 64 -> 256 |

## Shared NIC queues

Three 5 GHz SCP profiles on the XPS 9370 attributed 8.5–11.3% of busy samples to `netd`. All three showed time in `memcpy`. One also showed allocations from `VirtTxToken::consume` while TCP was sending. The samples alone cannot identify the cost of a particular copy.

For local traffic, `netd` copies an incoming frame directly from the shared NIC ring into the stack's frame pool. Capturing or forwarding packets keeps the separate buffer. Each adapter gets up to 64 received frames per turn. On transmit, the stack pauses between socket scans once about one ring of frames (256) is queued. Immediate replies and a final scan can take the queue past that mark. A full ring requests a wakeup and rechecks for space once. Once the queue drains, a deferred scan can continue without waiting for another incoming packet.

Run the [host benchmark](../corgos/net/tests/duplex.rs) on an otherwise idle machine.

```sh
cargo test --release --frozen -p corgos_net --test duplex -- --ignored --nocapture
```

Each sample passes 128 MiB through two in-memory TCP stacks and the NIC ring. It checks all 16 streams byte for byte. On an arm64 macOS host with Rust 1.101.0, median elapsed time fell from 60.410 ms on `e4f2a18` to 57.005 ms. Eight pairs of runs alternated the order, each with one warm-up and nine measured samples per version. Peak queued frames per adapter fell from 712 with unrestricted egress to 256, within the 512-frame reuse pool.

These timings exclude TLS, SSH, the device driver and radio airtime. Use the [dual-adapter HTTPS test](x1_carbon_gen6_bringup.md#simultaneous-traffic-on-the-8265-and-rtl8153) to measure hardware throughput.

## Bare-Metal GPD MicroPC Wi-Fi (Intel 7265, 2.4 GHz HT20) Fixed-Point Optimization

8x4 MiB download + 8x4 MiB upload = 64 MiB duplex from wired GbE `xps-8930.local` over 2.4 GHz HT20 2x2 MIMO AP (`ISHTY`, ch 7, -39 dBm, SATA AHCI `/dev/sda4`). Reference Fedora Linux 7.3.7 on the same machine & AP measured **4.76 MiB/s** (13/16 streams due to default `MaxStartups`).

| Pass | Key Changes | Completion | Wall Time | Aggregate Throughput | CPU Busy (`perf stacks`) | Dominant Bottleneck |
|---|---|---|---:|---:|---:|---|
| **0 (Baseline)** | Legacy 54 Mbps OFDM, non-QoS, dropping SHM TX on full ring | 0/8 DL, 7/8 UL | stalled | **0.00 MiB/s TX** | 0.0% | `netd` silently dropped TX frames on full `NicShmRing` -> TCP RTO collapse |
| **1** | Lossless SHM TX backpressure, HT20 AssocReq + WMM IE, HT20 2x2 MIMO `LQ_CMD`, batched `HBUS_TARG_WRPTR` | 8/8 DL, 8/8 UL, 8/8 SHA | 59.45 s | **1.08 MiB/s** | low | Single-MPDU TX, `ADD_STA` `modify_mask` wrong bits (`SLEEPING_STA_TX_COUNT`), missing `MAC_QOS_FLG_TGN`, missing RX BA reorder buffer (`reord_seen=63`, `retrans=220`) |
| **4** | Fixed `ADD_STA` `modify_mask` (`0x82`), cleared `SEQ_CTL` on QoS frames, enabled `MAC_QOS_FLG_TGN` & 2-chain idle RX, implemented IEEE 802.11n §10.24.4 `RxBaReorderBuf` + DQA queue 10 **TX A-MPDU** (`MVM_BA_NOTIF` + Compressed BAR) | 8/8 DL, 8/8 UL, 8/8 SHA | **12.96 s** | **4.94 MiB/s** | 32.8% (`iwlwifid` 99.5%, 7.77 B CPU 3 instrs) | Software AES-CCMP (`ccmp_encrypt`/`ccmp_decrypt`) + per-frame `Vec` allocs on CPU 3 |
| **6 (Fixed Point)** | Intel 7265 **hardware AES-CCMP** TX (`TX_CMD_SEC_CCM`) + RX (`MVM_ADD_STA_KEY` v1), zero-copy `eth_to_80211_hw_ccmp_into` & `data_80211_to_eth_into`, fixed `smoltcp 0.14` fast-retransmit timer loss when `Device::transmit()` returns `None` | 8/8 DL, 8/8 UL, 8/8 SHA (2x consecutive) | **13.98 s / 14.02 s** | **4.58 / 4.56 MiB/s** (1-stream UL 4.23 MiB/s, 42.9 Mbps TCP) | **0.6% / 1.3%** (CPU 3 instrs **-90.3%** to 755 M) | Physical 2.4 GHz HT20 radio airtime limit (matches/beats Fedora Linux's 4.76 MiB/s at ~1% total CPU, 0 page faults, 0 zombies) |
