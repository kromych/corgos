# Dell XPS 13 9370 (`krom-9370`) Bare-Metal Bringup Notes

For current deployments, follow the [dual-boot update and recovery procedure](bare_metal_update.md). Measurements below describe the revisions tested at the time.

## Bluetooth reference trial

The [Fedora pairing and tracing guide](bluetooth_linux.md) records the Dell and GPD tests on 29 December 2026. The Dell booted its default Fedora entry without changing the boot order. The internal Qualcomm radio stayed soft-blocked with its saved pairing intact. The two external radios paired with each other. The UB500 also paired with the GPD in both roles.

The Barrot on the external hub changed USB device numbers twice during background scanning. Check the physical port after a timeout, even if the HCI index is unchanged. Compare the USB interrupt length with the HCI event length before investigating the next command. A 33-byte transfer delivered a 32-byte advertising report on this machine.

## Target Hardware Summary

- **Platform**: Dell XPS 13 9370 (`192.168.1.32` in Fedora, Dell BIOS 1.21.0, AMI Aptio V EFI v2.4, Secure Boot disabled).
- **CPU**: Intel Core i7-8550U (4 cores / 8 hardware threads, `x86-64-v3`, 39-bit PA, 1 GiB pages, x2APIC, SMEP, SMAP, AVX2). Non-contiguous MADT LAPIC IDs: `0, 2, 4, 6, 1, 3, 5, 7`.
- **Memory**: 16 GiB RAM (`16,600,208 KiB` `MemTotal`), `MemoryOverwriteRequestControl = 0`.
- **Console / Input**:
  - No legacy 16550A serial UART.
  - Display: Intel UHD Graphics 620 (`[8086:5917]`), UEFI GOP `3840x2160` (`stride=3840`, BGRX, `PA=0x50000000`).
  - Keyboard: Standard PS/2 `i8042` (`0x60/0x64`, IOAPIC IRQ 1).
- **Watchdog and Reset**:
  - ACPI `WDAT` is absent; Intel PCH Overclocking Watchdog (`intel_oc_wdt`) at `PM1a_EVT_BLK + 0x54 = 0x1854` is present and unlocked (`LCK=0`).
  - ACPI `FADT` Reset Register: System I/O `0xB2` value `0x73` (plus `0xCF9` fallback).
- **PCIe Devices (`MCFG @ 0xE0000000`, buses `0x00..0xFF`)**:
  - `00:02.0` Intel UHD Graphics 620 `[8086:5917]`
  - `00:14.0` Intel Sunrise Point-LP xHCI 1.2 `[8086:9d2f]` (`BAR0=0xdc410000`, 18 ports, MSI)
  - `01:00.0` Realtek RTS525A PCIe Card Reader `[10ec:525a]`
  - `02:00.0` Qualcomm Atheros QCA6174 hw3.2 Wi-Fi `[168c:003e]` (Killer 1435 `1a56:143a`, `BAR0=0xdc000000`, MSI)
  - `6e:00.0` WD PC SN730 NVMe 512 GB `[15b7:5006]` (`BAR0=0xdc200000`, MSI-X 65 vectors). In disk order, p1 holds the 600 MiB FAT32 ESP, p2 holds 1 GiB of `/boot`, p3 holds 441.35 GiB of Fedora Btrfs, p5 holds 32 GiB of CorgOS ext2 and p4 holds the original 2 GiB CorgOS root.

## Boot Layout and Safety Controls

- CorgOS boot artifacts are installed under `/boot/efi/EFI/CORGOS/` (`bootx64.efi`, `corgos`, `corgos-boot-x86_64.ini`); the gzip-compressed userspace `initrd.tar.gz` is linked directly into the read-only `.initrd` ELF64 section of `corgos`.
- The active root is `/dev/nvme0n1p5` (`CorgOS-Root`, LBA 928911360 through 996020223). The INI selects its GPT PARTUUID with `root_part_guid`. The root carries local accounts, SSH keys, `/etc/wifi.conf` (mode `0600`), QCA6174 firmware and `/linux`.
- Keep `/dev/nvme0n1p4` (`CorgOS-Scratch`, LBA 996020224 through 1000214527) intact. Earlier test results below refer to this volume. To roll back from Fedora, verify the original root and restore its matching EFI backup including the p4 selector. Boot once and check the selected LBA range in `/proc/nvme`. Changes made on p5 stay on p5.
- UEFI boot entry `Boot0002* CorgOS` points to `\EFI\CORGOS\bootx64.efi`. `BootOrder` stays fixed at `0003,0001` (`Boot0003* Fedora` default). Unattended runs always use one-shot `efibootmgr -n 0002`.
- Both `boot_loader` and `kernel_start` arm `intel_oc_wdt` at `0x1854` (`watchdog_sec = 30`) so a firmware or kernel stall triggers a hardware reboot back into Fedora.
- `nvmed` exposes the selected root with partition-relative sectors. During the p5 trial, `/proc/nvme` reported p5 read/write and p1 through p4 unavailable.

The 32 GiB migration used a fresh ext2 filesystem with 4 KiB blocks, 256 groups of 32,768 blocks and 1,048,576 inodes. Growing the original layout in place would have required 745 block groups, above the startup checker's limit of 512. Fedora verified the restored files and permissions and read back the entire partition before the first boot. Startup `e2fsck` took 151 ms with zero errors and warnings. The four stress phases and 16-reader, 16-writer test passed. Fedora checked both unmounted roots before the trial timer was removed.

## NVMe queue checks

`nvmed` can submit up to 32 commands at once for a fragmented write or a transfer split by the controller's maximum transfer size. The first 16 go to SQ1. Only commands 17 through 32 use SQ2. Both queues share a completion queue, an interrupt and one driver CPU. The driver checks the submission queue and command ID for every completion. A timeout or unexpected completion takes the controller offline and keeps its DMA memory reserved until reboot.

The VFS can send up to 32 disjoint runs and 512 KiB per NVMe request. The driver accepts the same request after a restart even if it has only one queue available. In that case it submits up to 16 commands at a time. A wave is one group of commands submitted before waiting for completion. Check `io_submission_queues`, `io_waves`, `io_dual_waves`, `io_peak_commands` and `io_peak_batch_runs` in `/proc/nvme` before and after a workload.

For a reproducible comparison, build the x86-64 release and run `python3 tools/test_internal_storage.py --backend nvme --scatter-runs 7`. The test uses disposable GPT disks. QEMU's 32-entry queue limit exercises the fallback. Its default configuration allows both queues. Each `stresstest --scatter` run creates two files in a new `/stress_scatter` directory, alternates their allocations, then times 64 overwrites of one 256 KiB file and a final `fsync`. It verifies both files and normally removes them. The final run uses `--scatter keep` so a second boot can run `--scatter check` and verify every byte with a cold block cache.

| QEMU x86-64, 2 CPUs | Median time for 16 MiB in two trials | Total waves over 7 runs | Waves using SQ2 |
| --- | ---: | ---: | ---: |
| One SQ, 16 commands per wave | 654.9 ms, 233.8 ms | 3,191 | 0 |
| Two SQs, 32 commands per wave | 188.8 ms, 355.6 ms | 2,295 | 896 |

Both QEMU trials used 32 runs per request and produced the same wave counts, including setup and cleanup. Timings varied with host load and the order reversed between trials.

On the physical SN730, seven scatter runs on v0.2.4 (one queue) had a median of 105.3 ms. Two sets of seven on v0.2.5 (two queues) had medians of 99.0 and 99.9 ms. Both sets reached 32 commands per wave, with 896 waves using SQ2 out of 2,293 and 2,296 respectively. After a reboot through Fedora, the cold check matched both files. Fedora's offline `e2fsck -fn` also passed.

These releases differ in both the VFS batch size and the driver. The individual scatter times overlapped and one `stresstest --disk16 2048` run went from 371 to 471 ms. The counters confirm queue use. The timings do not establish a general throughput gain.

During [two parallel Linux clones and revision switches](corgit_development.md#two-full-linux-histories), `io_waves` rose from 3,137 to 2,961,267 while `io_dual_waves` stayed at 896. This workload never used SQ2. Check the request sizes reaching the driver before attributing checkout time to the number of queues.

## Root Cause and Fix: Linux Mount `"structure needs cleaning"` (`EUCLEAN`)

Mounting a CorgOS ext2 filesystem under Linux failed with `EUCLEAN` due to five metadata inconsistencies between `tools/mkext2.py`, `corgos/fs/src/ext4.rs`, and Linux `ext4`/`e2fsck`:

1. **`EXT2_FEATURE_INCOMPAT_FILETYPE` missing**: Directory entries stored `file_type` (`1=reg, 2=dir, 7=symlink`), while the superblock left `s_feature_incompat = 0`, causing `e2fsck` to reject non-zero `file_type` bytes.
2. **Backup superblocks and GDT copies**: `mkext2.py` set `EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER` (`0x0001`) without populating backup superblocks/GDTs at power-of-3/5/7 groups (`1, 3, 5, 7, 9, ...`), and `ext4.rs` only updated primary metadata.
3. **Trailing inode bitmap padding bits**: `mkext2.py` marked unused padding bits beyond `inodes_per_group` as `0` instead of `1`, triggering `Inode bitmap padding` errors in `e2fsck`.
4. **Directory link counts and cross-directory rename**: `ext4.rs::mkdir` and `unlink`/`rmdir` did not adjust parent `i_links_count` for `".."`, and cross-directory `rename` of a directory did not rewrite `".."` or transfer the parent link count.
5. **`ENOSPC` inode rollback**: When a volume reached 0 free blocks, `mkdir`, `create_file`, and `create_symlink` allocated an inode before failing block allocation or directory growth without freeing the inode, leaving an orphan bit in the inode bitmap.

After fixing `tools/mkext2.py` and `corgos/fs/src/ext4.rs` (with host regression tests in `corgos/fs/tests/host_fs_tests.rs`), `e2fsck -fn /dev/nvme0n1p4` exits `0` with zero errors and Linux `mount -t ext2 /dev/nvme0n1p4 /mnt/corgos` succeeds before and after every bare-metal stress run.

## Driver and Kernel Architecture Additions

1. **UEFI GOP Framebuffer Console (`corgos/abi/src/fbcon.rs`, `corgos/boot/logger`, `corgos/kernel/start/src/fbcon.rs`)**:
   - Clears the Dell BGRT splash logo via UEFI `gop.blt(BltOp::VideoFill)`, maintains a cached-RAM character cell grid (`FB_GRID`) for vertical scrolling without VRAM readbacks, renders 1:2 HiDPI glyphs (`16x32` on `3840x2160`), and keeps a centered alpha-blended Blue Merle Cardigan Welsh Corgi watermark behind text.
2. **PS/2 `i8042` Keyboard Input (`corgos/user/servers/src/bin/seriald.rs`)**:
   - IRQ 1 Set-1 scancode decoder for `SERIAL_GOP_FB`, routing output through `SYS_DEBUG_WRITE` to `fbcon` and `CONSOLE_RING`.
3. **NVMe 1.3/1.4 Storage Stack (`corgos/nvme`, `corgos/user/servers/src/bin/nvmed.rs`, `corgos/fs/src/{cache.rs,ext4.rs}`)**:
   - Full PCIe bridge walk (`MCFG`), MSI-X/MSI interrupt handling, SMART/Health log reporting in `/proc/nvme`, GPT `CorgOS-Scratch` write confinement, up to 512 KiB transfers with `MDTS` splitting, and QD=16 single-doorbell `PosixOp::BlkWriteBatch` (`io_lbas_batch`).
   - **x86-64 Coherent DMA Mapping (`corgos/kernel/start/src/syscall.rs`)**: `CapKind::DmaFrame` now maps Write-Back (`WB`) on `x86_64` (hardware cache-coherent PCIe DMA, preserving `UNCACHED` on `aarch64`), producing a 6.7x bare-metal SN730 NVMe speedup (`81.5 -> 543.5 MiB/s`).
   - **O(1) Write-Through Block Cache and Batched Ext2 Metadata**: Replaced `BTreeMap` cache indexing and full-cache dirty scans with a flat open-addressed power-of-2 table (backward-shift deletion) plus explicit `dirty_blks` tracking, 256 MiB cache sizing on >= 4 GiB systems, batched contiguous block-bitmap allocation, and single-read indirect-table run mapping in `ext4.rs`. Write-through `flush_dirty_blocks()` preserves crash durability without issuing per-write NAND `NVM_OP_FLUSH` barriers (flushed on `PosixOp::Sync` and 500 ms idle timer).
4. **Qualcomm Atheros QCA6174 hw3.2 802.11ac Wi-Fi (`corgos/wifi/src/ath10k/*`, `corgos/user/servers/src/bin/ath10kd.rs`)**:
   - Spawned by `init` on CPU 4 when PCI `[168c:003e]` is detected; loads `/lib/firmware/ath10k/QCA6174/hw3.0/{firmware-6.bin,board-2.bin}` over VFS IPC.
   - Executes QCA6174 cold+warm reset, Copy Engine `CE0..CE7` setup, PLL clock init, BMI + CE7 diagnostic segmented firmware download, HTC (with `HTC_FLAG_NEED_CREDIT_UPDATE`), WMI-TLV, and HTT-TLV bringup.
   - Negotiates 5 GHz 80 MHz VHT80 2x2 MIMO (`MODE_11AC_VHT80`, Tag 191/192 VHT Capabilities/Operation, `WMI_TLV_PEER_VHT | WMI_TLV_PEER_80MHZ`, intersected VHT MCS 0..9 map `0xFFFA`) and WPA2-PSK 4-way handshake with hardware AES-CCMP.
   - A dual-band network can also appear on channel 7 at 20 MHz. `ath10kd` waits for scan completion or six seconds and prefers 5 GHz VHT when the signal is usable. It keeps up to four compatible candidates for a bounded retry. A configured PSK requires WPA2-Personal with CCMP. Check the selected channel and bandwidth in `dmesg` without disclosing the network name or access point address.
   - Data path uses a 1024-entry HTT RX ring (`fill=511`), 256-slot HTT TX pool, zero-copy `eth_to_nwifi_tx_into` / `extract_rx_eth_frame_into`, batched CE4 doorbell kicks, zero-drop TX capacity pre-checks, and `NicShmRing::tx_blocked` wakeup signaling to `netd`.
   - Hot-plug link promotion uses `CorgosNetStack::activate_external_link(mac)` so pre-bound `sshd` listeners on port 22 survive Wi-Fi association.
5. **1:1 Physical-Mode UEFI Runtime Crash Persistence (`corgos/boot/loader/src/paging.rs`, `corgos/kernel/start/src/crash.rs`)**:
   - Writes kernel panics, daemon crash escalations, and `reboot --save-log` tails to UEFI SPI flash NVRAM (`CorgosLog0..3`).
6. **Multi-CPU Scheduling and Runtime Fixes**:
   - Fixed `pick_user_cpu` in `posix_state.rs` to distribute workloads across all 8 CPUs (`0..7`), separated daemon CPU assignments (`posixd` CPU 0, `nvmed` CPU 1, `netd` CPU 2, `vfsd` CPU 3, `ath10kd` CPU 4), raised `SYS_VM_READ`/`SYS_VM_WRITE` kernel bounce limit to 256 KiB with full-slice looping in `libcorgo::sys`, updated `libcorgo::rt::user_panic` to send `PosixOp::Exit(101)` before `thread_exit`, and gated `sshd` per-session console logs behind `-v`/`--verbose` to avoid 4K GOP framebuffer scroll stalls under concurrent SSH load.

## 16x16 Duplex Stress and Performance Tuning Results

### KVM Reference Progression (`xps-8930.local`, 8 vCPU, 4 GiB RAM, 1 GiB NVMe, VirtIO-Net)

| Workload | Baseline #1 | Wave 1 | Wave 2 (KVM) | Wave 2 + Storage Batching | Total Gain |
|---|---|---|---|---|---|
| **16x16 NVMe Disk** (128 MiB W + 384 MiB R) | 178.8 MiB/s | 413.2 MiB/s | 533.8 MiB/s | **785.2 MiB/s** (196.3 W / 588.9 R, 652 ms) | **4.39x** |
| **16x16 HTTPS TLS 1.3** (128 MiB RX + 128 MiB TX) | 271.7 MiB/s | 306.5 MiB/s | **316.4 MiB/s** | 307.6 MiB/s (153.8 / 153.8, 2.58 Gbps) | **1.16x** |
| **16x16 SCP `-O`** (256 MiB DL + 256 MiB UL) | 47.36 MiB/s | 117.54 MiB/s | 123.67 MiB/s | **152.02 MiB/s** (3.37 s, 16/16 SHA-256) | **3.21x** |
| **Post-stress `e2fsck -fn`** | 0 errors | 0 errors | 0 errors | **0 errors** | Pass |

### Bare-Metal `krom-9370` Progression (i7-8550U 8T, 16 GiB RAM, WD PC SN730 NVMe, QCA6174 5 GHz Wi-Fi ch 153)

Peer host on LAN: `xps-8930.local` (`192.168.1.42`, GbE). Hardware baselines measured on the same laptop under Fedora 45 (`iw dev wlp2s0 link`: `780-866.7 MBit/s VHT-MCS 8/9 80 MHz short GI NSS 2`, `-48..-53 dBm`):
- Fedora raw direct NVMe read (`dd bs=256K iflag=direct`): `1.9 GB/s`
- Fedora unencrypted 16x16 duplex TCP over Wi-Fi (`krom-9370` <-> `192.168.1.42`): **`53.71 MiB/s` (`450.5 Mbps`)**

| Workload | Initial Bare-Metal (UC DMA / HT20) | Baseline #1 (WB DMA / HT20) | Wave 1 (VHT80 + O(1) Cache) | Wave 2 (Fixed Point) | Share of HW Limit / Gain |
|---|---|---|---|---|---|
| **16x16 SN730 NVMe Disk** (256 MiB W + 768 MiB R, write-through durable) | 76.9 MiB/s | 511.7 MiB/s (2001 ms) | 694.2 MiB/s (1475 ms) | **744.1 MiB/s** (186.0 W / 558.1 R, 1376 ms) | **9.68x** over initial |
| **16x16 HTTPS TLS 1.3 over 5 GHz Wi-Fi** (32 MiB RX + 32 MiB TX) | -- | 11.9 MiB/s (99.8 Mbps) | 48.6 MiB/s (407.7 Mbps) | **53.8 MiB/s (451.3 Mbps)** (26.9 / 26.9, 1189 ms) | **100.2%** of Fedora raw TCP ceiling (**4.52x**) |
| **16x16 SCP `-O` over 5 GHz Wi-Fi <-> SN730 NVMe** (64 MiB DL + 64 MiB UL) | -- | 7.27 MiB/s (61.0 Mbps) | 16.74 MiB/s (140.4 Mbps) | **50.89 MiB/s (426.9 Mbps)** (2.52 s, 16/16 SHA-256) | **94.8%** of Fedora raw TCP ceiling (**7.00x**) |
| **Post-stress `e2fsck -fn /dev/nvme0n1p4` + Linux `mount`** | 0 errors | 0 errors | 0 errors | **0 errors (`LINUX_MOUNT_OK`)** | Pass |

### Parallel SCP on channel 153

With six uploads and six downloads of 3072 KiB each, the median aggregate rate over three runs was 378.73 Mbit/s on `2954c62` and 382.85 Mbit/s on `75554be`. Each run verified all 36 MiB. The ranges overlapped. A 997 Hz stack sample on the updated build attributed 25% of busy samples to `sshd`, 24% to `posixd`, 24% to `netd` and 13% to `ath10kd`. See the [SCP procedure](stress_scp.md) and the [two-way video measurements](snout_testing.md#measure-two-machines-on-a-lan).

### Choosing a band on the QCA6174

On `2954c62`, selecting the separate 5 GHz network in `/etc/wifi.conf` changed the link from channel 7 at 20 MHz to channel 153 at 80 MHz. After reboot, check `sudo dmesg | grep ath10kd` for the selected channel, `bw=80 MHz` and `vht=true`. The driver only considers access points matching the configured SSID.

The [concurrent SCP test](stress_scp.md) ran six uploads and six downloads with 3072 KiB per file on the same LAN peer. Each run verified 36 MiB byte for byte. Combined payload throughput was 51.51 Mbit/s in one 2.4 GHz run and 327.99, 328.63 and 346.16 Mbit/s in three 5 GHz runs. These short transfers include SSH setup and use the RAM filesystem. The earlier 16×16 test used NVMe.

## Simultaneous Resource Exhaustion and Throughput Verification (`stresstest --combo`)

Runs five resource-exhaustion suites concurrently with continuous 8x8 duplex NVMe disk loops, continuous 8x8 duplex TLS 1.3 HTTPS loops, and a 256 MiB burst-allocation SIGKILL reclaim test:

- **Bare-metal `krom-9370` (8 CPUs, 16 GiB RAM, Wave 2)**:
  - `[EXHAUST 1/5 PASS]`: `kill` semantics (`PID 1` `-EPERM`, spinner/pipe/sleeper SIGKILL in 25 ms, `/bin/kill` CLI).
  - `[EXHAUST 2/5 PASS]`: Process storm reached kernel cap (`peak=233, err=-11, killed=116, exited=117, recovered=12`).
  - `[EXHAUST 3/5 PASS]`: Foreign Linux `clone()` thread storm (`spawned=208, recovered=16`) + 17-thread SIGKILL teardown.
  - `[EXHAUST 4/5 PASS]`: FD exhaustion (`-EMFILE`), 16 pipes, 16 bound sockets, and 63 MiB RAM reclaimed on SIGKILL.
  - `[EXHAUST 5/5 PASS]`: Confined jail fork-bomb (`max_procs=12`) terminated via `/bin/kill --jail` and `/bin/jail kill`.
  - `[COMBO-MEM]`: Reclaimed 256 MiB burst allocation on SIGKILL during active I/O.
  - `[COMBO-DISK]`: 10 overlapping 8x8 rounds (640 MiB total) at **952 MiB/s** (`238 MiB/s` W + `714 MiB/s` R).
  - `[COMBO-HTTPS]`: Overlapping 8x8 TLS 1.3 rounds over QCA6174 80 MHz Wi-Fi (up to **54 MiB/s / 453 Mbps**).
  - Final telemetry: `page_faults=0`, `free_ram=15516 MiB` (0 MiB net leak vs start `15516 MiB`), `smart_media_errors=0`, `e2fsck -fn /dev/nvme0n1p4` = 0 errors.

## Embedded Compressed Initrd and Boot CPU/Memory Limits (`max_cpus`, `max_mem_mib`)

- **Kernel-Linked Compressed Initrd**: `run.py::build_arch` compiles userspace servers before `kernel_start`, packs a deterministic USTAR archive, compresses it with gzip level 9 (`mtime=0`; `1720 KiB -> 665 KiB` on `x86_64`, `2550 KiB -> 729 KiB` on `aarch64`), and passes `CORGOS_EMBEDDED_INITRD` to `corgos/kernel/start/build.rs`. `build/kernel.lds` places `.initrd` inside the read-only `:rodata` `PT_LOAD` segment (strict W^X). At boot, `kernel_start::boot_user` decompresses the gzip stream via `miniz_oxide` directly into contiguous physical pages, validates RFC 1952 IEEE CRC32 and `ISIZE`, and updates `BootInfo` before mapping the archive read-only into `/init`. Optional external `initrd.tar.gz` / `initrd.tar` ESP files remain supported as an override (used by diskless Live ISO media).
- **Boot `.ini` Resource Limits**: `corgos-boot-<arch>.ini` accepts optional `max_cpus = <N>` and `max_mem_mib = <M>` keys. `boot_loader` caps the physical pages handed to `DefaultPageBitmap` (while keeping upper-half HHDM mapped over full physical RAM for UEFI/ACPI structures), and `kernel_start` clamps online CPUs on both `x86_64` (`INIT`/`SIPI`) and `aarch64` (PSCI `CPU_ON`).
- **1-CPU and Memory-Cap Verification**:
  - **KVM (`xps-8930.local`, `x86-64-v3`)**:
    - `-smp 4 -m 4096M` with `max_cpus = 1`, `max_mem_mib = 512`, `--debug-pt-protect`: booted `1/1` CPU, `512 MiB` RAM, embedded `.initrd` (`665 KiB -> 1720 KiB`, CRC32 ok); `posixtest` 8/8, `stresstest` 4/4, `stresstest --exhaust` 5/5, and `stresstest --disk16 1024` (`752.9 MiB/s`) passed (`pf=0`).
    - Native `-smp 1 -m 1024M` with `max_mem_mib = 256`: `stresstest --combo` passed (`62,385` context switches, `pf=0`, full RAM reclaim to `233 MiB`).
  - **ARMv8.4-A (`aarch64` HVF)**: `-smp 4 -m 512M` with `max_cpus = 1`, `max_mem_mib = 256`, `--debug-pt-protect`: booted `1/1` CPU, `256 MiB` RAM, embedded `.initrd` (`729 KiB -> 2550 KiB`, CRC32 ok); `posixtest` 8/8 and `stresstest` 4/4 passed (`pf=0`).
  - **Bare-Metal `krom-9370` (8T / 16 GiB capped via `max_cpus = 1`, `max_mem_mib = 512`, no standalone `initrd.tar` on ESP)**:
    - Kernel logged `max_cpus=1 (detected=8 -> active=1), max_mem_mib=512`, `Online CPUs: 1/1 (usable RAM: 512 MiB)`, and `Decompressed embedded .initrd: 665 KiB -> 1720 KiB (CRC32 ok)`.
    - All 8 hardware daemons (`seriald`, `blkdevd`, `xhcid`, `nvmed`, `vfsd`, `ath10kd`, `netd`, `posixd`) operated on CPU 0 over WD PC SN730 NVMe and QCA6174 5 GHz VHT80 Wi-Fi (`192.168.1.23`).
    - Results on 1 physical CPU + 512 MiB RAM: `posixtest` 8/8 PASS, `stresstest` 4/4 PASS, 16x16 SN730 NVMe `630.5 MiB/s` (`157.6 W / 472.9 R`), 16x16 HTTPS TLS 1.3 `50.4 MiB/s` (`422.8 Mbps`), 16x16 SCP `-O` `41.83 MiB/s` (`350.9 Mbps`, 16/16 SHA-256), `stresstest --combo` PASS (`190,671` context switches, `219 MiB` burst reclaim, `pf=0`), and post-reboot `e2fsck -fn /dev/nvme0n1p4` = 0 errors.

## Nested USB 2.0/3.2 External Hubs and Live `/proc/usb` (`lsusb`)

- **Root Causes Fixed**:
  - Real Intel Sunrise Point-LP xHCI (`00:14.0`, `8086:9d2f`) root ports require ~250 ms after `HCRST` + `PORTSC.PP` before asserting `PORTSC.CCS`; `xhcid` previously scanned root ports ~1 ms after reset, ignored runtime `PortChange` events, and published `/proc/usb` once via a 150 ms startup race.
  - `xhci_hcd` and `xhcid` lacked USB Hub Class (`0x09`) cascading (`USB_DESC_HUB` `0x29` / `USB_DESC_SS_HUB` `0x2A`, `SET_HUB_DEPTH`, xHCI Hub Slot Context `Hub`/`MTT`/`TTT`/`Number of Ports`, 20-bit `Route String`, High-Speed Transaction Translator slot/port inheritance, and spec-compliant Interrupt endpoint `Interval` + `Average TRB Length <= Max ESIT Payload`).
  - `init` now passes up to two PCIe xHCI controllers (`SLOT_HW_REG1`/`SLOT_HW_IRQ1`), `vfsd` serves `/proc/usb` live via `PosixOp::BlkProcInfo` on demand (and lists `usb` in `/proc`), and `netd` promotes higher-priority link-up NICs (`eth0`/`wlan0`) over an unconfigured `usb0` dongle without carrier.
- **Bare-Metal `krom-9370` Verification (`00:14.0`, 2-tier nested USB 3.2 + USB 2.1 hubs)**:
  - `lsusb` enumerated all 8 attached devices across both root-hub speeds:
    - `05e3:0626` `[5000M]` GenesysLogic USB3.1 Hub (`[port 13]`) -> `0bda:0411` `[5000M]` Generic USB3.2 Hub (`[port 13.1]`) -> `0bda:8153` `[5000M]` Realtek USB LAN (`[port 13.1.2]`, `CDC-ECM-NIC`) and `090c:1000` `[5000M]` Samsung Flash Drive (`[port 13.1.4]`, `MassStorage-SCSI`).
    - `05e3:0610` `[480M]` GenesysLogic USB2.1 Hub (`[port 1]`) -> `0bda:5411` `[480M]` Generic USB2.1 Hub (`[port 1.1]`), plus `0bda:58f4` (`[port 5]`, `Video`) and `0489:e0a2` (`[port 7]`, `Bluetooth`).
  - `lsblk` listed `usb0` (`29.8G`, `/dev/usb0`); read-only `dd if=/dev/usb0 bs=512 count=4` matched Linux `/dev/sda` SHA-256 (`64d8c018...91b3df`) bit-for-bit.
  - `netd` switched from unconfigured `usb0` (`standby`) to `wlan0` (`192.168.1.23`, DHCPv4 + SNTP + 4/4 ICMP replies to `192.168.1.42`); post-boot `e2fsck -fn /dev/nvme0n1p4` exited `0`.

## Integrated camera

The Realtek `0bda:58f4` Integrated Webcam HD appeared on bus 1 port 5 at 480 Mbit/s. Use [`snout --list`](snout.md) to identify its current slot. On `d0ffc09` the UVC 1.5 camera offered four MJPEG and six YUY2 modes at 30 fps. The first photo worked. Two later attempts ten seconds apart logged `Activate failed (err=-110)` before frame reception.

Repeated captures succeeded on the physical 9370 with `2954c62`. The driver logged `SET_INTERFACE(1, 7) completed in 129ms` on a successful capture. The previous 100 ms limit would have expired before that request completed. The USB service now allows up to one second for activation while it handles other devices. It verifies that the endpoint is disabled before reusing its DMA buffers.

To check for a regression, take consecutive photos at the active console with different unused filenames. If a restart fails, check `sudo dmesg | grep Camera` for the alternate setting, activation time, deadline status and cleanup result.

## Parallel Multi-GiB ISO Downloads to USB 3.0 Flash Drive (`/dev/usb0`)

- **In-OS Formatting & Secondary Mount**:
  - `corgos/fs/src/mkfs.rs` (`#![forbid(unsafe_code)]`) + `/bin/mkfs` formats raw block devices as rev-1 4 KiB-block ext2 with multi-block Group Descriptor Tables, `SPARSE_SUPER`, `FILETYPE`, `LARGE_FILE` (> 4 GiB files), and GPT primary/backup signature clearing.
  - `vfsd` supports secondary read/write ext2/3/4 block mounts (`/dev/usb0`, `/dev/nvme0n1`) with 2 MiB write-back batching, `Drop` SHM cleanup in `BlkIpcDevice`, `EXDEV` cross-mount checks, and `PosixOp::BlkFlush` (`SCSI SYNCHRONIZE CACHE (10)`) in `xhcid`.
- **Bare-Metal `krom-9370` Verification (2026-12-25, QCA6174 80 MHz VHT80 Wi-Fi -> 2-tier USB 3.2 hubs -> 29.9 GiB Samsung Flash Drive)**:
  - Formatted `/dev/usb0` (`30,594 MiB`, 240 block groups, 2 GDT blocks) in-OS (`mkfs /dev/usb0 CORGOS-USB`) in `~1.1s` and mounted read/write at `/mnt/usb`.
  - Downloaded both ISOs in parallel over HTTPS TLS 1.3 (`pkgget --fetch ... & ; pkgget --fetch ... & ; wait`) with on-disk SHA-256 readback verification:
    - `Fedora-Workstation-Live-45-1.4.x86_64.iso`: `2,925,092,864` bytes (`2.79 GiB`), SHA-256 `68338c6bfe4f0d64151f2e47efe9f44a8855ad05b460e56b844fb3fa2c9a3beb`.
    - `ubuntu-26.04.1-desktop-amd64.iso`: `6,482,409,472` bytes (`6.04 GiB`, triple-indirect + 64-bit `i_size_high`), SHA-256 `601e30fbf5d97759367c632e2c33630665039b7e2158fd068403da3ccf1bda1f`.
  - Total elapsed time (format + mount + 9.41 GB parallel HTTPS download + 9.41 GB on-disk SHA-256 readback + unmount): `1,416s` (`23m36s`), average CPU utilization `3.2%` (`96.7%` idle across 8 CPUs), `usb0` telemetry `148,212` reads / `172,120` writes (`9,196,424` KiB read, `9,339,268` KiB written, `13,090 KiB/s` combined), `615 MiB` used RAM (no leaks).
  - Independent Fedora Linux verification on `/dev/sda`:
    - `e2fsck -fn /dev/sda` exited `0` (`CORGOS-USB: 12/245760 files (0.0% non-contiguous), 2307196/7832080 blocks`).
    - Read-only `mount -t ext2 -o ro /dev/sda` + `sha256sum` matched both upstream official SHA-256 digests bit-for-bit.
    - Post-boot `e2fsck -fn /dev/nvme0n1p4` exited `0`.

## xHCI Hub Interrupt IN Hotplug (`lsusb` Stall Fix) and `Ctrl+C` SIGINT

- **Root Causes Fixed**:
  - `lsusb` previously triggered `PosixOp::BlkProcInfo` three times per invocation (`Open`, `Read(0)`, `Read(EOF)`), and `xhcid` synchronously polled every port of every nested hub over EP0 (`GET_PORT_STATUS`) on each call (~48 control transfers per `lsusb`).
  - `XhciController::drain_events_with(false)` did not clear `IMAN.IP` / `USBSTS.EINT` when an Event TRB arrived after `irq_ack`, stalling edge-triggered Intel PCH xHCI PCI MSI delivery.
  - EP0 Control TDs (`Setup` + `[Data]` + `Status`) could straddle the Producer Ring Link TRB on wrap without `TRB_TYPE_NOOP` padding or `TRB_FLAG_CHAIN` propagation, and timed-out EP0 transfers left EP0 wedged without `Stop Endpoint` + `Set TR Dequeue` recovery.
  - `Ctrl+C` (`SIGINT`) previously inspected only `fds[0]` and killed a single PID per console, missing redirected pipelines, multi-process foreground trees (`sh -c ...`), `;`-chained commands, and secondary consoles.
- **Implementation**:
  - `xhci_hcd`: padded Control TDs across ring wraps via `ProducerRing::ensure_contiguous`, propagated `TRB_FLAG_CHAIN` on Link TRBs, added `submit_stop_endpoint`, and cleared `IMAN.IP`/`USBSTS.EINT` on any late event drained in `drain_events_with`.
  - `xhcid`: armed per-hub Interrupt IN status-change transfers (`ActiveHub.intr_dci`) so downstream plug/unplug events wake `xhcid` via xHCI interrupts while `lsusb` reads the cached topology with zero synchronous USB bus polling; added status-TRB matching and EP0 `Stop`/`Reset` + `Set TR Dequeue` recovery.
  - `seriald` / `posixd` / `sh`: separated left/right PS/2 modifier state, routed per-VT and secondary-console `SIGINT` notification bits (`WAKE_SIGINT_VT_BASE_BIT + vt`, `WAKE_SIGINT_SEC_BIT`), killed the full foreground job tree (waited child, pipe siblings, redirected commands, and descendants) while sparing shells and background jobs, and aborted `;`-chained commands and `/etc/rc.sh` on `SIGINT`.
- **Verification**:
  - **KVM (`xps-8930.local`, two nested USB hubs + `usb-storage`)**: 25 consecutive `lsusb` calls completed in `0.12s` (`4.8 ms/call`); live QEMU `device_add` and `device_del` behind hub tier 2 were detected via Hub Interrupt IN; `Ctrl+C` terminated `cat ; echo SHOULD_NOT_RUN` (without running the chained `echo`), `dd if=/dev/zero bs=4096 < /dev/null | cat > /dev/null`, and `sh -c "cat"` with zero leaked processes while leaving background `cat /dev/zero > /dev/null &` alive.
  - **Bare-Metal `krom-9370` (Intel PCH xHCI `00:14.0`, 11 real devices across 4 nested USB 3.2/2.1 hubs)**: 25 consecutive `lsusb` calls plus `lsblk`, `dmesg`, `sync`, and `reboot --save-log` completed in `187 ms` (`2.572s -> 2.759s` boot uptime) with identical 11-device output across all 25 runs, zero EP0 errors, and post-boot `e2fsck -fn /dev/nvme0n1p4` exit code `0`.

## Intel UHD 620 (Gen9.5) 2D Graphics Driver & Wayland Desktop

- **Hardware**: PCI `00:02.0` Intel Kaby Lake-R GT2 UHD Graphics 620 (`8086:5917`, rev 07), BAR0 `0xdb000000` (16 MiB `GTTMMADR`), BAR2 `0x50000000` (256 MiB `GMADR`), MSI cap `0xac`, 4K eDP `3840x2160` landscape panel (`scale = 2` HiDPI -> `1920x1080` logical desktop).
- **Driver & Compositor (`gfxd` + `corgos/gfx`)**:
  - Preserves UEFI-trained eDP link, DPLL, CDCLK, and backlight (no GPU reset).
  - Probes active display Pipe A via `PLANE_CTL_1A` (`0x70180` bit 31) and `PLANE_SIZE_1A` (`0x70190`), accommodating eDP where `TRANS_EDP_CONF` (`0x7F008`) is active while `PIPE_A_CONF` (`0x70008`) reads `0`.
  - Enables Display Engine VBlank MSI on `MSI_IRQ_GFX = 136` (`MASTER_IRQ` `0x44200`, `DE_PIPE_A_IMR/IIR/IER` `0x44404..0x4440C`).
  - Maps 4 physically contiguous uncached DMA pages (16 KiB) into BAR0 GGTT (`0x800000`) for a 2x HiDPI 64x64 ARGB8888 hardware cursor plane (`CUR_CTL`/`CUR_BASE`/`CUR_POS`), carving 32 non-overlapping Display Data Buffer blocks from `PLANE_BUF_CFG_1A` (`0x01bd0000`) -> `CUR_BUF_CFG_A` + `CUR_WM_A_0` (`0x80008008`) across a VBlank boundary (eliminating Gen9 Pipe A FIFO underruns, with automatic software-cursor fallback if an underrun ever occurs), and presents only changed pixels via a cached-RAM diff blitter.
  - Exposes Wayland-style capability IPC on `CAP_GFX_ENDPOINT = 7` (`wl_shm` Frame buffers, `wl_surface` atomic damage+commit, `wl_seat` notification-driven PS/2 keyboard/AUX mouse + USB HID input, `wl_data_device` global clipboard, `WL_OP_CAPTURE_SCREENSHOT` for compositor & direct BAR2 VRAM PNG capture via `/bin/screenshot`) and `/proc/gfx`.
- **Bare-Metal Verification (`9370-gen9-ddb-shot`)**:
  - `[gfxd] Intel UHD 620 (KBL-R) (8086:5917) pipe=A phys=3840x2160 logical=1920x1080 scale=2 rot=0 hw_cursor=yes vblank_irq=yes fb_mapped=yes plane_ddb=0x01bd0000`
  - `/proc/gfx` verified live hardware VBlank MSI interrupts (`vblank_count: 150 -> 377`), `fifo_underruns: 0`, hardware frame counter (`pipe_frmcount: 698 -> 964`), and RAM diff blitter (`vram_px: 8643956` across 6 frames = 1 full 4K frame + ~0.8%/frame incremental).
  - `/bin/desktop --smoke --frames 6 --hold-ms 2500 --screenshot /var/log/xps_comp.png --vram-shot /var/log/xps_vram.png`: `PASS`, compositor PNG and physical BAR2 VRAM readback PNG matched byte-for-byte (`1920x1080`, `43,536 B`), plus `/bin/screenshot --vram` captured the restored `fbcon` screen (`23,859 B`).
  - Post-reboot `e2fsck -fn /dev/nvme0n1p4` exited `0`, `BootOrder: 0003,0001,0004` preserved.
- **Desktop Color Themes & USB-C DisplayPort Alt Mode External Output Switching**:
  - Added 5 live desktop color themes (`slate`, `amber`, `nord`, `forest`, `paper`) switchable via topbar pill, `F3`, Start Menu, or `desktop --theme <name>`.
  - Added Intel Gen9.5 PCH HPD MSI (`SDEISR/IMR/IIR/IER` + `SHOTPLUG_CTL` for DDI B `DP-1` and DDI C `DP-2`, routed from XPS 13 9370's USB-C PD / Alpine Ridge Alt Mode controllers), DP AUX DPCD + I2C-over-AUX EDID probing, SKL/KBL `DPLL1` (`LCPLL2_CTL`) clocking, full CR/EQ DisplayPort 1.2 link training (`kbl_u_trans_dp`), Pipe B scanout + GGTT mapping, integrated eDP Pipe A + backlight (`SBLC_PWM_CTL1` / `PP_CONTROL`) suspend on external lock and automatic restore on disconnect, `fbcon` live reconfiguration (`SYS_CONSOLE_LOG` op 7), Wayland `INPUT_DISPLAY_CHANGED` resize, and `/bin/display`.
  - Bare-metal verified: `display status` reported `Intel UHD 620 (KBL-R) (8086:5917)`, `Max External Pixel Clock: 539500 kHz`, `HPD Live: 0x0 (DDI-B=low, DDI-C=low)`, `Policy: auto-switch-external`; `desktop --theme paper` and `--theme amber` passed with `vblank_count: 150 -> 463`, `fifo_underruns: 0`, byte-for-byte compositor vs BAR2 VRAM PNG match (`44,658 B`), and `e2fsck -fn /dev/nvme0n1p4` exit `0`.

## Prior Hardware Verification Retained

- **Emergency Watchdog Recovery (`test_hang = true`, `watchdog_sec = 15`)**: `intel_oc_wdt` expired (`OC_WDT_CTL` `0x0000203b -> 0x0080203b`) and returned control to Fedora (`Boot0003`).
- **Durable Kernel Panic (`test_panic = true`, `panic_reboot = true`)**: Saved panic backtrace and console tail to UEFI NVRAM `CorgosLog0` across hardware reset.
- **Resilience Suite (`--test-resilience`)**: All 4 daemon kills (`seriald`, `blkdevd`, `vfsd`, `netd`) + kernel panic reboot passed with 0 data loss.

## USB-C, Thunderbolt 3 (Alpine Ridge), and External Hub Findings (2026-12-25)

### Physical Port Topology

- **Right-side USB-C port (`Bus 1`)**: Intel Sunrise Point-LP PCH xHCI `00:14.0` (`8086:9d2f`), root ports `HS01` (Port 1, USB 2.0) and `SS01` (Port 13, USB 3.0), behind TI TPS6598x PD / ACPI UCSI (`_SB.UBTC` / `USBC000`).
- **Front-left and rear-left USB-C ports (`Bus 2`)**: Intel JHL6540 Alpine Ridge Thunderbolt 3 xHCI (`8086:15d4`, 4 ports, USB 2.0 + USB 3.1 10 Gbps) behind PCH PCIe Root Port `00:1c.4` (`RP05`, `8086:9d14`, `bus 03..6d`, `mem 0xac000000..0xda0fffff`) -> upstream switch `03:00.0` (`8086:15d3`) -> downstream switch `04:02.0` -> xHCI endpoint `07:00.0` (`8086:15d4`). Front-left maps to Bus 2 ports 1/3; rear-left maps to Bus 2 ports 2/4.

### Fixes Implemented and Verified

1. **SuperSpeed unplug `SS.Inactive` disconnect handling (`corgos/user/servers/src/bin/xhcid.rs`, `corgos/usb/src/hub.rs`)**: Required `CCS=1` / `PORT_STAT_CONNECTION=1` before issuing Warm Port Resets on root ports and external USB 3.x hubs so unplugged SuperSpeed ports transitioning through `PLS=6` (`SS.Inactive`, `psc=0x004202c0`) disconnect in `<1 ms` instead of stalling in warm resets.
2. **SCSI empty card-reader fast-exit (`corgos/usb/src/msc_scsi.rs`)**: Exited `UsbScsiDisk::init()` with `sector_count = 0` after two consecutive SCSI `NOT READY / MEDIUM NOT PRESENT` (`SK=0x02, ASC=0x3A`) sense replies (~100 ms instead of ~4.5 s), avoiding stalls on docks with empty SD card slots (e.g. Norelsys `NS1081`, `2537:1081`).
3. **Dell-safe ACPI EC initialization (`corgos/user/servers/src/bin/init.rs`)**: Left `FADT.SMI_CMD` (`SCI_EN`) untouched on platforms without a full AML/SCI/GPE dispatcher so Dell SMM/HDA audio (`audiod`) initialization never stalls at boot.
4. **PCIe Native Hotplug MSI and Alpine Ridge RTD3 recovery (`corgos/user/libcorgo/src/pci.rs`, `init.rs`, `xhcid.rs`)**: Armed standard PCIe Native Hotplug MSI on `00:1c.4` (`hp_irq=141`, clearing Intel PCH `MPC.HPCE`/`HPME` to route hotplug via MSI), with scoped least-privilege ECAM capabilities (`SLOT_HW_REG2` 4 KiB Root Port page, `SLOT_HW_REG3` subordinate buses `03..0a`), zero-leak D3cold teardown (`force_offline_teardown`), and `PCIE2TBT_OS_UP` + switch/BAR0/MSI restore (`bringup_tbt_xhci_under_root_port`).

### Working vs. Tabled Behavior

- **Right-side USB-C port (`00:14.0`, Bus 1)**: Verified reliable across repeated unplug/replug cycles with a pre-assembled 2-tier VIA Labs USB-C dock (`2109:0817` + `2109:2817` + `0bda:8153` RTL8153 + `2537:1081` NS1081 + nested `1a40:0101` hub + `05ac:024f` BY Tech Air75 + `046d:c548` Logitech USB Receiver + `2109:8888` Billboard), reclaiming all slots and DMA pages (`179/768`).
- **DisplayPort Alt Mode (`BenQ PD2705U`)**: Verified reliable across all USB-C ports (`DDI-B` and `DDI-C`).
- **Sabrent `0bda:9210` USB 3.1 NVMe enclosure**: Verified at `10000M` (10 Gbps) on Bus 2 when Alpine Ridge is online.
- **GenesysLogic `05e3:0626`/`0610` bus-powered hub (hardware quirk)**: Fails USB-C CC/VBUS negotiation on XPS 13 9370 when any downstream device (keyboard or mouse dongle) is already plugged into the hub at attach. Reproduced identically under Fedora 45 (Linux 7.3, zero xHCI connect events and `ucsi_acpi USBC000:00: GET_CONNECTOR_STATUS failed (-110)`). Works when plugged in empty first, then attaching peripherals.
- **Alpine Ridge (`00:1c.4 -> 8086:15d4`) repeated D3cold cycles (tabled)**: Cold-wake from D3cold via PCIe Native Hotplug MSI recovers both front-left (`ports 1/3`) and rear-left (`ports 2/4`) ports for initial and several subsequent cycles, but after repeated D3cold sleep/wake cycles or rapid replugs Alpine Ridge firmware stops exposing `07:00.0` (`no xHCI endpoint found under bus 03`) despite `00:1c.4` reporting `DLLLA=1` (`lnk=0x7043`). Full deterministic control over Alpine Ridge RTD3 power state on this Dell BIOS requires ACPI `_OSC` hotplug handoff, Intel Thunderbolt Force Power WMI (`_SB.WTBT`, GUID `86CCFD48-205E-4A77-9C48-2021CBEDE341` -> `_SB.TBFP` PCH/I2C GPIO), and a full userspace ACPI/AML + SCI/GPE/UCSI daemon (`acpid`). Further investigation on left-side Alpine Ridge hotplug is tabled until/unless a userspace `acpid` AML subsystem is added; use the right-side PCH USB-C port (`00:14.0`) for frequent USB hub replugging on this laptop.
