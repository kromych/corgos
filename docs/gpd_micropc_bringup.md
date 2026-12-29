# GPD MicroPC Bare-Metal Bringup Notes

For current deployments, follow the [dual-boot update and recovery procedure](bare_metal_update.md). Measurements below describe the revisions tested at the time.

This document records the bare-metal bringup of CorgOS (`x86-64-v2`) on a GPD MicroPC, including hardware discovery, dual-boot recovery via ACPI `WDAT`, partition isolation, optional storage and network drivers (SATA AHCI, Realtek RTL8168 GbE, Intel Wireless-AC 7265 Wi-Fi), firmware quirks encountered during bringup, and live verification results.

## Bluetooth reference trial

On 29 December 2026 the Fedora console responded on COM2 at 115200 8N1. Run `ip -br -4 addr` there to find the current Wi-Fi lease. Check the model before making changes. Use **x86-64-v2** for CorgOS on this machine.

The [Linux Bluetooth reference](bluetooth_linux.md) records three radios. The Intel `8087:0a2a` on port 1-4 used a legacy `.bseq` firmware patch. The X1's `8087:0a2b` firmware loader covers a different controller. The GPD Intel paired with its own UB500, then with the Dell UB500 as both central and peripheral. A separate GPD beacon exposed the Barrot's extra byte at the Dell USB boundary. These observations used Fedora.

## 1. Hardware Profile

| Component | Details |
| :--- | :--- |
| Host platform | GPD MicroPC (Intel Gemini Lake, AMI Aptio V 4.15 UEFI) |
| CPU | Intel Celeron N4100 (Goldmont Plus, 4 cores, `x86-64-v2`, lacks AVX/AVX2/BMI1/BMI2/FMA/LZCNT) |
| CPU features | 1 GiB pages, 39-bit PA, x2APIC, SMEP, SMAP, PM-Timer I/O `0x408`, hardware PMU |
| MADT LAPIC IDs | Non-contiguous: `0, 2, 4, 6` (4/4 online under CorgOS SMP) |
| Usable RAM | 7,849 MiB usable (8,016 MiB total reported by UEFI memory map) |
| IOAPIC | Single PCH IOAPIC with 120 redirection entries (`GSI 0..119`) |
| Serial console | 16550A `COM2` (`0x2F8`, ISA edge-triggered `IRQ 3`), `115200 8N1`, wired to host via Prolific PL2303 USB-serial (`/dev/cu.usbserial-8330`) |
| Watchdog | Intel Gemini Lake TCO exposed via ACPI `WDAT` (260 bytes, 8 instruction entries, 600 ms/tick; ports `0x0460`/`0x0464`/`0x0468`/`0x0470`) |
| PCIe ECAM | ACPI `MCFG` base `0x00e0000000` (buses `0..=4` scanned) |
| Storage | PCIe `00:12.0` Intel SATA AHCI (`8086:31e3`), BAR5 `0xa1335000`, 32-bit MSI cap `0x80`, SATA port 0 (`CAP=0xe536ff01`, `S64A=1`) |
| Wi-Fi | PCIe `01:00.0` Intel Dual Band Wireless-AC 7265 (`8086:095a`, rev 59, subsys `8086:9010`, `HW_REV=0x210`), BAR0 `0xa1200000`, 64-bit MSI cap `0xd0`, factory MAC `f8:e4:e3:51:2d:ea` |
| Ethernet | PCIe `02:00.0` Realtek RTL8168h/8111h GbE (`10ec:8168`, rev 15, XID 541), BAR2 `0xa1104000`, 64-bit MSI cap `0x50`, MAC `00:9e:9f:33:00:11` |

## 2. Safe Partition Layout (`CorgOS-Scratch`)

Fedora's GPT partitions (`/dev/sda1` ESP, `/dev/sda2` ext4 `/boot`, `/dev/sda3` btrfs root) remain untouched. A backup of the original GPT was saved to `/root/sda-gpt-backup.sfdisk` on Fedora, btrfs on `/dev/sda3` was shrunk online (to 100.66 GiB, leaving ~83 GiB free), and a dedicated 16.0 GiB scratch partition was provisioned at the end of `/dev/sda` (initially 2.0 GiB during initial bringup, later expanded to 16.0 GiB for multi-GiB ISO stress testing):

- Device: `/dev/sda4`
- LBA range: `216514560..=250068991` (`33,554,432` sectors = `16.0 GiB`)
- GPT `PARTLABEL`: `CorgOS-Scratch`
- GPT `PARTTYPE` GUID: `434F5247-4F53-5343-5241-544348000001`
- Filesystem: ext2 (`mkfs.ext2 -b 4096 -I 128 -O filetype,sparse_super,large_file -L CORGOS_SCRATCH`)
- Contents: `x86-64-v2` CorgOS rootfs (`/bin/*`, `/etc/kernel.syms`, `/etc/syms/*.syms`, `/linux/*`), decompressed Intel firmware (`/lib/firmware/iwlwifi-7265D-29.ucode`, 1,036,312 bytes), and local-only `/etc/wifi.conf` (never committed to git).

The userspace SATA AHCI driver (`ahcid`) reads and CRC32-verifies the GPT via `corgos/fs/src/gpt.rs` (zero `unsafe`), locates `CorgOS-Scratch` by partition type GUID and label, and clamps every read/write LBA strictly to `[216514560, 250068991]`, preventing CorgOS from touching any Fedora partition.

## 3. Dual-Boot & Emergency Watchdog Recovery

### Boot Chainload Architecture
- AMI Aptio V 4.15 ignores UEFI `BootNext` (silently clears it and boots `Boot0001* Fedora`).
- Solution: Added a GRUB2 chainload entry `'CorgOS-BareMetal'` in `/etc/grub.d/40_custom` pointing to `\EFI\CORGOS\BOOTX64.EFI`, while keeping Fedora as the default `saved_entry`.
- CorgOS is launched one-shot via `grub2-reboot 'CorgOS-BareMetal' && reboot`. GRUB clears `next_entry` on `/boot` before chainloading `BOOTX64.EFI`, so any reset, panic, or watchdog expiration automatically returns to Fedora.

### Hardware Watchdog (`WDAT`) & Unattended Safety Timer
- `corgos/abi/src/acpi.rs` parses ACPI `WDAT` tables (accounting for `WatchdogHeaderLength = 32` spanning offsets `36..68` with the 4-byte entry count at `36 + hdr_len - 4 = 64` and entries starting at offset `68`).
- `boot_loader` arms the Intel TCO hardware watchdog *before* calling `ExitBootServices` and refreshes it again right before jumping to `kernel_start`.
- `kernel_start` (`corgos/kernel/start/src/wdat.rs`) periodically pets the watchdog from the BSP tick handler, triggers an immediate hardware reset on kernel panic, and supports an optional `auto_reboot_sec` config key in `corgos-boot-x86_64.ini` for unattended test runs.
- Final production `/boot/efi/EFI/CORGOS/corgos-boot-x86_64.ini`:
  ```ini
  revision = "gpd-baremetal-bringup"
  log_device = com2
  log_level = info
  watchdog_sec = 30
  ```

### Verified Emergency Recovery Tests (Hardware)
1. **Hang recovery (`test_hang = true`, `watchdog_sec = 10`)**: `boot_loader` armed `WDAT` (`16 ticks x 600ms`), exited UEFI Boot Services, executed `cli; hlt` at `16.02s`, and the Intel TCO hardware timer physically reset the GPD MicroPC back to `fedora login: root` at `71.89s`.
2. **Panic recovery (`test_panic = true`, `watchdog_sec = 20`)**: Booted into upper-half `kernel_start`, activated `[wdat]`, triggered a deliberate panic at `16.01s`, immediately pulsed hardware reset at `16.02s`, and returned to `fedora login: root` at `61.58s`.
3. **Unattended timeout recovery (`auto_reboot_sec = 90`)**: Verified during live bringup when a test stalled waiting on a hardcoded gateway IP; `[wdat] auto_reboot_sec limit reached; triggering hardware reset...` returned to Fedora without manual intervention.

## 4. `x86-64-v2` Target & Build Support

- Added `target/sysroot-x64-v2` and `target/sysroot-user-x64-v2` in `tools/build_sysroot.py` and `--x86-v2` in `run.py` (`-C target-cpu=x86-64-v2`).
- Preserved `x86-64-v3` as the default build target and ensured `llvm-objdump -d` detects zero `x86-64-v3` opcodes (`v*`, `andn`, `bextr`, `blsi`, `blsmsk`, `blsr`, `bzhi`, `mulx`, `pdep`, `pext`, `rorx`, `sarx`, `shlx`, `shrx`, `tzcnt`, `lzcnt`, `movbe`) across `boot_loader.efi`, `kernel_start`, `init`, `seriald`, `ahcid`, `rtl8168d`, `iwlwifid`, `netd`, and `sh`.
- Verified `x86-64-v2` under QEMU with an emulated Celeron N4100 feature mask (`Haswell-v2,-avx,-avx2,-bmi1,-bmi2,-fma,-f16c,-movbe,-abm,-tsc-deadline,-pcid,-invpcid`), passing 8/8 `posixtest` and 4/4 `stresstest`.

## 5. Hardware Driver Loading Model

`init` scans ACPI `MCFG` PCIe ECAM buses `0..=4` and spawns device drivers strictly on demand:

- **Storage (`ahcid`)**: Spawned only when a SATA AHCI controller is present and VirtIO-Blk is absent. Uses 32-bit PCI MSI (`irq=128`, routed to CPU 1 LAPIC `2`) and confines all I/O to `CorgOS-Scratch`.
- **Ethernet (`rtl8168d`)**: Spawned only when Realtek `10ec:8168` is present and VirtIO-Net is absent. Maps BAR2 (`0xa1104000`), binds 64-bit PCI MSI (`irq=129`, CPU 2 LAPIC `4`), sets up 64-entry 64-bit RX/TX descriptor rings, and bridges raw 802.3 frames to `netd` over a lock-free 1,028 KiB shared-memory ring (`256` RX + `256` TX 2 KiB slots, `corgos/user/servers/src/nic_ring.rs`).
- **Wi-Fi (`iwlwifid` + `corgos/wifi`)**: Spawned only when Intel `8086:095a` is present and VirtIO-Net is absent. Maps BAR0 (`0xa1200000`), binds 64-bit PCI MSI (`irq=132`, CPU 3 LAPIC `6`), loads `/lib/firmware/iwlwifi-7265D-29.ucode` and `/etc/wifi.conf` over `vfsd` IPC, boots INIT and RUNTIME MVM API 29 firmware, replays 15 `PHY_DB` RF calibrations, scans via LMAC offload, completes 802.11 Open Auth + Assoc + WPA2-PSK 4-way handshake with `#![forbid(unsafe_code)]` software AES-CCMP (`corgos/wifi`), and bridges 802.3 frames to `netd` over `NicShmRing`.
- **Network stack (`netd`)**: Keeps the QEMU VirtIO-Net fast path intact when VirtIO-Net is present; on bare metal, monitors `NIC0` (`rtl8168d`) and `NIC1` (`iwlwifid`) and activates `smoltcp` (DHCPv4 + DNS + SNTP + TCP/UDP/ICMP) on whichever NIC driver reports link-up and a valid hardware MAC.

## 6. Key Quirks & Bugs Resolved During Bringup

1. **AMI Aptio V `ExitBootServices` hang**: Passing custom `MemoryType >= 0x8000_0000` to `AllocatePool`/`exit_boot_services` hung AMI firmware. Fixed by using standard `MemoryType::LOADER_DATA`, `boot::exit_boot_services(None)`, non-exclusive `OpenProtocolAttributes::GetProtocol`, and re-initializing COM2 after exiting Boot Services.
2. **16550A SuperIO COM2 probe (`support/poll_uart`)**: Aggressive loopback probing failed on real COM2 hardware, and baud writes used 16-bit I/O. Fixed to LSR/IIR/SCR probe plus two 8-bit `outp8` writes and bounded THRE waits.
3. **120-pin PCH IOAPIC vs MSI IRQ collision**: The GPD MicroPC IOAPIC covers `GSI 0..119`, so legacy MSI assignments `< 120` collided with IOAPIC pins. Reserved dedicated MSI IRQ numbers `>= 128` (`vectors 0xA0..0xDF`) in `corgos/kernel/start/src/arch/x86_64/mod.rs` and `init.rs`.
4. **16550A COM2 edge-triggered IRQ 3 latch (`seriald`)**: During interactive typing, COM2's `INTR` line could remain asserted across IOAPIC mask/unmask so no new rising edge fired. Fixed in `seriald.rs` (`rearm_edge_irq`) by draining `IIR` and pulsing `IER` `0 -> active_ier` after `irq_ack`.
5. **Ext2 `i_dtime` consistency (`corgos/fs/src/ext4.rs`)**: Real `e2fsck` checks after bare-metal writes and unlinks caught stale `i_dtime` on reused inodes and zero `i_dtime` on deleted inodes. Fixed `write_inode` and `free_inode` to maintain `i_dtime` accurately (`0` when live, non-zero when deleted).
6. **Intel 7265D-29 MVM bringup details (`corgos/wifi` + `iwlwifid`)**:
   - Parsed `IWL_UCODE_TLV_PHY_SKU` (TLV 23, `0x00330018`), `IWL_UCODE_TLV_DEF_CALIB` (TLV 22), `IWL_UCODE_TLV_FLAGS` (TLV 18, `DW_BC_TABLE`), `IWL_UCODE_TLV_API_CHANGES_SET` (TLV 29), `IWL_UCODE_TLV_ENABLED_CAPABILITIES` (TLV 30, `DQA_SUPPORT` + `LAR_SUPPORT`), and `IWL_UCODE_TLV_N_SCAN_CHANNELS` (TLV 31, `40`).
   - Used exact 7000-series FH RX/TX (`0x1BC0`/`0x1BC4`/`0x1BC8`), SCD SRAM/DRAM (`0xA02C00`..`0xA02E54`), `LMPM_CHICK_EXTENDED_ADDR_SPACE` for `0x40000..=0x57FFF` firmware sections, 20 KiB SCD byte-count table (`31 x 320 x 2 B`), and 4 KiB command slots for `PHY_DB` replay (up to 3,452 bytes).
   - Kept `APMG_PCIDEV_STT_VAL_L1_ACT_DIS` set and `CSR_GIO_REG_VAL_L0S_ENABLED` cleared because the GPD MicroPC root port runs with `LnkCtl: ASPM Disabled`; toggling L1-Active caused PCIe `UnxCmplt`/`0xffffffff` reads.
   - Aligned every MVM struct size to 7265D-29 ABI (`PHY_CONTEXT_CMD` = 36 B, `BINDING_CONTEXT_CMD` = 24 B with `MAX_MACS_IN_BINDING = 3`, `TIME_EVENT_CMD` = 36 B, `MAC_CONTEXT_CMD` = 148 B, `ADD_STA` v7 = 44 B, `TX_CMD` v6 = 56 B), used native `LMAC` offload scanning (`0x51`/`0x52`), fixed `IWM_RATE_MCS_CCK_POS` (`1 << 9`), and split TX TFDs into `TB0 = 16 B`, `TB1 = header`, `TB2 = body`.
7. **Dynamic gateway in `posixtest`**: Replaced the hardcoded QEMU `10.0.2.2` gateway in Test 6/8 with `posix::net_gateway()` so ICMP echo verification runs against the live DHCPv4 gateway (`192.168.1.1` on Wi-Fi, `10.0.2.2` in QEMU).
8. **Missing `cld` in x86-64 IDT interrupt entry (`corgos/kernel/start/src/arch/x86_64/trap.S`)**: Caught live on bare-metal CPU 3 during the Fedora ISO download (`Kernel #PF on CPU 3: rip=0x000000ff80026dc8 cr2=0x000000ff80026dc8 err=0x10`). x86-64 IDT interrupt gates preserve `RFLAGS.DF`; when an Intel 7265 MSI preempted a userspace backward `memmove` (`DF=1`), `ipc::notification_signal`'s `memcpy` (`rep movsb`) copied 4 bytes backwards across bytes 5..7 of its own return address (`0xffffffff80026dc8` -> `0x000000ff80026dc8`). Fixed by adding `cld` at the top of `x64_isr_common` (and defensively in `x64_syscall_entry`; `iretq` restores the interrupted `RFLAGS.DF`).
9. **Intel 7265D bare-metal Smart FIFO, edge-MSI drain, coalesced RX cleanup, and TX rate scaling (`iwlwifid` + `corgos/wifi`)**:
   - Passing `SF_FULL_ON` (`1`) with zero watermarks/timeouts caused 5.19 s RX packet-burst stalls (`ping` RTT `5189 ms`). Fixed by populating full watermarks/timeouts in `build_sf_cfg_cmd` and configuring `SF_INIT_OFF` (`3`, Smart FIFO disabled) plus `MVM_MAC_PM_POWER_TABLE` (`0xA9`, CAM always-awake + 10 s keepalive), `MVM_LQ_CMD` (`0x4E`, 54..6 Mbps OFDM retry table with `TX_CMD_FLG_STA_RATE`), and `CSR_HOST_INT_TIMEOUT_LOW` (`0x08` = 256 us).
   - Eliminated edge-MSI lost wakeups in `service_irq()` with a masked drain loop plus post-unmask re-check (`closed_rb_num` / `CSR_INT`) and cleared all consumed bytes in reused 4 KiB coalesced RX DMA slots.
   - Replaced byte-wise AES-128 with `const fn` T-tables and cached `Aes128EncKey` in `corgos/wifi/src/crypto.rs` (`#![forbid(unsafe_code)]`), widened `NicShmRing` to 256 slots (`512 KiB` RX + `512 KiB` TX), and expanded `iwlwifid` data TX DMA pool to 128 x 2 KiB slots with `MVM_TX_CMD` in-flight tracking.
   - Live bare-metal ping RTT dropped from `5,189 ms` to `1.81 / 2.40 / 2.92 ms` (`3-4 ms` SNTP RTT).
10. **Ext2 large files (> 4 GiB) and 64 KiB batched DMA (`corgos/fs`, `ahcid`, `blkdevd`, `vfsd`, `posixd`, `netd`, `pkgget`)**:
   - Fixed a duplicated `i_dtime` write inside `free_block()` in `corgos/fs/src/ext4.rs`, added triple-indirect (`i_block[14]`) read/write/truncate/free support up to 16 TiB with automatic `EXT2_FEATURE_RO_COMPAT_LARGE_FILE` (`0x0002`), added per-group allocation cursors and batched metadata flushes, and coalesced up to 16 contiguous 4 KiB blocks (`64 KiB`) per DMA command across `CachedBlockDevice`, `BlkIpcDevice`, `ahcid`, `blkdevd`, `vfsd`, and `posixd`.
   - Eliminated per-record heap churn in `TlsHttpStream` (`corgos/net/src/http.rs`) and added HTTP `Range` resume, 64 KiB write buffering, and post-download on-disk readback SHA-256 verification to `/bin/pkgget`.

## 7. Live Bare-Metal Verification Results

Golden verification boot on GPD MicroPC (`COM2` serial console, 2026-12-24):

- **Boot & SMP**: `Booting CorgOS/x86_64-v2`, 4/4 CPUs online (`LAPIC 0, 2, 4, 6`), `7849 MiB` usable RAM, PM-Timer calibration (`0x408`: `TSC=1094400 kHz`, `LAPIC=1200 ticks/ms`), recursive page tables active, hardware ACPI `WDAT` watchdog active (`30s`).
- **Hardware drivers**:
  - `ahcid`: CPU 1, `irq=128` (MSI), confined to GPT `CorgOS-Scratch` (`LBA 216514560..=250068991`, `16384 MiB`).
  - `rtl8168d`: CPU 2, `irq=129` (MSI), `MAC=00:9e:9f:33:00:11`, `link=down`.
  - `iwlwifid`: CPU 3, `irq=132` (MSI), `HW_REV=0x210`, `rfkill_ok=true`, `Factory MAC=f8:e4:e3:51:2d:ea`.
- **Wi-Fi, DHCPv4, DNS, and SNTP**:
  - `INIT boot: alive_ok=true scd_base=0x80d700`, `INIT calibrations: complete=true phy_db_blobs=15 mac_known=true`.
  - `RUNTIME boot: alive_ok=true scd_base=0x80b700`, `Replayed 15/15 PHY_DB sections (max_len=3452)`.
  - `RUNTIME init: phy=true bt=true dqa=true aux=true phyctx=true pwr=true mcc=true txq=true bf=true`.
  - `Assoc ctx: sta=true mac=true sf_off=true pm=true lq=true mcast=true quota=true`.
  - LMAC scan found AP on 2.4 GHz channel 7 (`wpa2=true`), completed 802.11 Open Auth, Association, and WPA2-PSK 4-way handshake with AES-CCMP.
  - `netd` acquired DHCPv4 lease `IP=192.168.1.22 gw=192.168.1.1 dns=192.168.1.1`; host ICMP echo RTT `1.81 / 2.40 / 2.92 ms`.
  - `ntpdate` synchronized live wall time over Internet SNTPv4 (`162.159.200.123`, `offset=44us`, `rtt=4.2ms`, `stratum=3`).
- **End-to-end POSIX suite (`posixtest`)**: **`[POSIXTEST] ALL 8/8 SUITES PASSED`** on bare-metal hardware, including periodic hardware PMU telemetry + stack profiler (`samples=32`, `max_depth=6`), persistent ext2 storage over SATA AHCI, SMP `fork/pipe/poll/execve/waitpid`, W^X + stack guards, live Wi-Fi UDP/TCP/ICMP ping (`icmp_replies=1`), Foreign Linux ELF64 jail confinement/rlimits/firewall, and self-hosting git topological DAG.

## 8. Multi-GiB ISO Download Stress Test (KVM & Bare-Metal GPD MicroPC)

Both official Fedora and Ubuntu ISOs were downloaded inside CorgOS over live TLS 1.3 (`rustls` + `smoltcp`), written to ext2 (`large_file` + triple-indirect blocks for `> 4 GiB`), verified by full on-disk readback SHA-256 inside CorgOS, and independently cross-checked on Linux with `e2fsck -fn` and `sha256sum`:

| Target | ISO Image | Exact Size | Download Time & Rate | CorgOS Disk Readback SHA-256 | Linux `e2fsck -fn` & `sha256sum` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| KVM QEMU (`xps-8930.local`, VirtIO-Net/Blk) | Fedora 45 Workstation Live (`302` CDN redirect) | `2,925,092,864` B (`2.72 GiB`) | `186.7 s` (`14.93 MiB/s`, peak `40.65 MiB/s`, 0 retries) | `25.1 s` (`111 MiB/s`), `match=true` (`68338c6b...a3beb`) | 0 errors, exact SHA-256 match |
| KVM QEMU (`xps-8930.local`, VirtIO-Net/Blk) | Ubuntu 24.04.5.1 Desktop (`> 4 GiB` TIND) | `6,250,332,160` B (`5.82 GiB`) | `526.3 s` (`11.32 MiB/s`, peak `40.08 MiB/s`, 0 retries) | `64.2 s` (`92.7 MiB/s`), `match=true` (`4da4a0c9...f85a7`) | 0 errors, `1,527,454` blocks, exact SHA-256 match |
| Bare-Metal GPD MicroPC (Intel 7265 Wi-Fi + SATA AHCI `/dev/sda4`) | Fedora 45 Workstation Live (`302` CDN redirect) | `2,925,092,864` B (`2.72 GiB`) | `2008.8 s` (`1.38 MiB/s`, 0 retries) | `117.7 s` (`23.68 MiB/s`), `match=true` (`68338c6b...a3beb`) | 0 errors, exact SHA-256 match |
| Bare-Metal GPD MicroPC (Intel 7265 Wi-Fi + SATA AHCI `/dev/sda4`) | Ubuntu 24.04.5.1 Desktop (`> 4 GiB` TIND) | `6,250,332,160` B (`5.82 GiB`) | `4498.2 s` (`1.32 MiB/s`, 0 retries) | `253.5 s` (`23.50 MiB/s`), `match=true` (`4da4a0c9...f85a7`) | 0 errors, `1,527,454` blocks, exact SHA-256 match |

- **Bare-metal GPD MicroPC 1h55m sustained run telemetry (`perf`)**: `HW_PMU=yes` across all 4 cores, `110,244` samples total, `315,717,516` syscalls, `25,640,947` IPC calls, `9,483,546` hardware IRQs (`9,132,845` Intel 7265 Wi-Fi MSIs on CPU 3, `284,825` SATA AHCI MSIs on CPU 1, `65,876` COM2 IRQs on CPU 0), `150,008,585` context switches, and `0` page faults (`PF=0` on all 4 CPUs).
- **Post-reboot Fedora verification**: After `sync && reboot` returned to Fedora, `e2fsck 1.47.4 -fn /dev/sda4` reported zero errors (`62/1048576 files, 2287900/4194304 blocks`), and mounting `/dev/sda4` read-only on Linux produced identical `sha256sum` digests for both `/fedora.iso` and `/ubuntu.iso`.

## 9. 8x8 Parallel SCP Wi-Fi Hardware-Limit Optimization

Following the multi-GiB single-stream ISO downloads, `iwlwifid` and `corgos/wifi` were upgraded to full 802.11n HT20 2x2 MIMO with hardware acceleration and verified under 8x4 MiB download + 8x4 MiB upload (64 MiB duplex) over 2.4 GHz channel 7 (`ISHTY`):

- **802.11n HT20 2x2 MIMO + WMM**: Advertised HT Capabilities (Tag 45, MCS 0..15, Short GI 20 MHz, 64 KiB max A-MPDU) and WMM IE (Tag 221), fixed `ADD_STA` `modify_mask` (`IWM_STA_MODIFY_TID_DISABLE_TX | IWM_STA_MODIFY_QUEUES`), enabled `IWM_MAC_QOS_FLG_TGN` and dual-chain idle RX, cleared `TX_CMD_FLG_SEQ_CTL` on QoS frames, and aligned `LQ_CMD` `mimo_delim` and retry fallbacks with OpenBSD `if_iwm`.
- **RX & TX A-MPDU Block Ack**: Added IEEE 802.11n §10.24.4 per-TID 64-slot `RxBaReorderBuf` (eliminating TCP reordering and congestion-window collapse from single-queue 7265 RX A-MPDUs: `reord_seen` dropped `63 -> 0`, 1-stream UL jumped `1.57 -> 4.23 MiB/s`) and DQA queue 10 TX A-MPDU (`ADDBA Request/Response`, `MVM_SCD_QUEUE_CFG`, `MVM_BA_NOTIF`, and Compressed BAR recovery; hardware transmits up to 31-frame MCS 15/14 SGI aggregates).
- **Hardware AES-CCMP Offload & Zero-Copy**: Installed pairwise PTK via `MVM_ADD_STA_KEY` (64-byte v1 layout) for silicon RX decryption and set `TX_CMD_SEC_CCM` + `TX_CMD.key` for silicon TX encryption, paired with zero-copy `NicShmRing::pop_tx_with`, stack-framed 802.11 builders, and fixing a `smoltcp 0.14` deadlock where returning `None` from `Device::transmit()` cleared `Timer::FastRetransmit` before `emit()?`.
- **Result**: Sustained **4.56–4.94 MiB/s** aggregate across all 16 concurrent encrypted `scp` streams (8/8 DL, 8/8 UL, 8/8 SHA-256 verified, 0 zombies, 0 page faults), matching/exceeding Fedora Linux's `4.76 MiB/s` on the exact same machine and AP while reducing total CPU busy time from `32.8%` to **`0.6–1.3%`** (`iwlwifid` CPU 3 instructions reduced **10.3x**, from `7.77 B` to `755 M`).

## 10. Intel UHD 600 (Gen9LP) 2D Graphics Driver (CW90), USB HID Input & Wayland Desktop

- **Hardware**:
  - PCI `00:02.0` Intel Gemini Lake GT1 UHD Graphics 600 (`8086:3185`, rev 03), BAR0 `0xa0000000` (16 MiB `GTTMMADR`), BAR2 `0x90000000` (256 MiB `GMADR`), 32-bit MSI cap `0xac`, native `720x1280` portrait MIPI-DSI panel rotated **90° clockwise (`FB_ROTATE_CW90`)** into `1280x720` landscape.
  - Built-in composite USB HID `6080:8061` (`AMR-4630`): interface 0 Boot Keyboard (`EP 0x81`, Interrupt IN) and interface 1 Report-ID-1 relative mouse/touchpad (`[0x01, buttons, dx, dy, wheel]`, `EP 0x82`, Interrupt IN).
- **Driver & Compositor (`gfxd`, `xhcid`, `corgos/gfx`, `/bin/desktop`)**:
  - `boot_loader` resolves `display_rotate = auto` (`720 < 1280`) to `FB_ROTATE_CW90` for both kernel `fbcon` and `gfxd`.
  - `gfxd` probes active Pipe A via `PLANE_CTL_1A` (`0x70180` = `0x84000000`, `720x1280` linear), enables VBlank + FIFO-underrun MSI on `MSI_IRQ_GFX = 136`, carves 32 non-overlapping DDB blocks from `PLANE_BUF_CFG_1A` (`0x01fd0000`) into `CUR_BUF_CFG_A` + `CUR_WM_A_0` (`0x80008008`) across a VBlank boundary, pre-rotates the 64x64 ARGB hardware cursor bitmap 90° CW with signed `CUR_POS` transform `(phys_w - 64 - ly, lx)`, and presents only changed 8x8 tiles via a cached-RAM diff CW90 blitter.
  - `xhcid` binds both interfaces of `6080:8061` (`iface=0, ep=0x81, dci=3` Keyboard and `iface=1, ep=0x82, dci=5` Report-ID Mouse) via xHCI Interrupt IN into the shared lock-free `InputShmRing`.
  - Verified `x86-64-v2` release build contains `0` `x86-64-v3` opcodes (`corgos`, `gfxd`, `desktop`, `screenshot`).
- **Bare-Metal Verification (`gpd-gen9-ddb-shot`, one-shot `grub2-reboot CorgOS-BareMetal`)**:
  - `[gfxd] Intel UHD 600 (GLK) (8086:3185) pipe=A phys=720x1280 logical=1280x720 scale=1 rot=CW90 hw_cursor=yes vblank_irq=yes fb_mapped=yes plane_ddb=0x01fd0000`
  - `[xhcid] Bus 1 port 3 slot 2: USB HID Keyboard bound (iface=0, ep=0x81, dci=3)` and `USB HID Mouse bound (iface=1, ep=0x82, dci=5)`.
  - `/proc/gfx` verified live hardware VBlank MSI interrupts (`vblank_count: 146 -> 401`), `fifo_underruns: 0`, hardware frame counter (`pipe_frmcount: 659 -> 921`), and 8x8 tile diff blitter (`vram_px: 1027136` across 6 frames = 1 full frame + ~2.2%/frame incremental).
  - `/bin/desktop --smoke --frames 6 --hold-ms 2500 --screenshot /var/log/gpd_comp.png --vram-shot /var/log/gpd_vram.png`: `PASS`, compositor PNG and direct BAR2 CW90 VRAM readback PNG matched byte-for-byte (`1280x720`, `28,572 B`), plus `/bin/screenshot --vram` captured the restored rotated `fbcon` console (`58,310 B`).
  - Post-reboot `e2fsck -fn /dev/sda4` exited `0`, default Fedora GRUB boot preserved.
- **Desktop Color Themes & External HDMI Output Switching**:
  - Added 5 live desktop color themes (`slate`, `amber`, `nord`, `forest`, `paper`) switchable via topbar pill, `F3`, Start Menu, or `desktop --theme <name>`.
  - Added Gemini Lake Display Engine HPD MSI (`GEN8_DE_PORT_ISR/IMR/IIR/IER` + inverted `SHOTPLUG_CTL` `0x00001818` matching GPD VBT for DDI B `HDMI-A-1` and DDI C `DP-1`), GMBUS pin 1 I2C EDID probing, GLK `DPIO_PHY1`->`PHY0`/`PHY2` RCOMP calibration, exact fractional `PORT_PLL` HDMI divider solver (`100 MHz` refclk), Pipe B linear scanout + AVI InfoFrame + GGTT mapping, integrated MIPI-DSI Pipe A + backlight (`BXT_BLC_PWM_CTL0`/`DUTY0`) suspend on external lock and automatic restore on disconnect, `fbcon` live reconfiguration (`Deg0` on HDMI <-> `CW90` on integrated DSI), Wayland `INPUT_DISPLAY_CHANGED` resize, and `/bin/display`.
  - Bare-metal verified (`x86-64-v2`, `0` v3 opcodes across `corgos`, `gfxd`, `desktop`, `display`, `screenshot`, `sh`): `display status` reported `Intel UHD 600 (GLK) (8086:3185)`, `Max External Pixel Clock: 340000 kHz`, `HPD Live: 0x0 (DDI-B=low, DDI-C=low)`, `Policy: auto-switch-external`; `desktop --theme forest` and `--theme paper` passed with `vblank_count: 45 -> 409`, `fifo_underruns: 0`, byte-for-byte compositor vs BAR2 CW90 VRAM PNG match (`29,547 B`), and `e2fsck -fn /dev/sda4` exit `0`.

## 11. Built-in Keyboard & `Fn+Space` Backlight Fix (`ACPI EC ECF2.KBCD`)

- **Root Cause**: Disassembling the live GPD MicroPC DSDT revealed that `Device (H_EC)` (`PNP0C09`, I/O ports `0x62`/`0x66`) exposes `OperationRegion (ECF2, EmbeddedControl, 0, 0xFF)` with a keyboard-disable field `KBCD` at EC RAM offset `0x11`. Firmware boots with `KBCD = 0x03`, which keeps the built-in keyboard matrix and `Fn+Space` LED backlight disabled even though `6080:8061` enumerates on USB (`iface 0` keyboard / `iface 1` touchpad). Under Linux, `BAT0._BIF` clears `KBCD` to `0x00` during battery initialization.
- **Fix (`corgos/abi/src/acpi.rs`, `corgos/user/servers/src/bin/init.rs`)**: Added static DSDT `PNP0C09` EC port and `KBCD` field discovery (`discover_dsdt_ec`) plus scoped temporary `IoPort` capability initialization in `init_acpi_and_ec()` that drains EC queries and clears `KBCD` (`0x11`) to `0x00` only when the platform DSDT defines `KBCD` (leaving `FADT.SMI_CMD` untouched).
- **Verification**: Live `dmesg` confirmed `[init] ACPI EC (0x62/0x66) sts=0x00 q_drained=0 ECWR=Some(3) KBCD[0x11] Some(3) -> Some(0) (wr=true)`. Built-in keyboard typing, `Fn+Space` backlight toggle, touchpad/buttons, and rear USB-A hotplug (`BY Tech Air75` and `Logitech USB Receiver`) all verified working on bare metal.
