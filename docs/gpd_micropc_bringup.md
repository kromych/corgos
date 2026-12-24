# GPD MicroPC Bare-Metal Bringup Notes

This document records the bare-metal bringup of CorgOS (`x86-64-v2`) on a GPD MicroPC, including hardware discovery, dual-boot recovery via ACPI `WDAT`, partition isolation, demand-loaded storage and network drivers (SATA AHCI, Realtek RTL8168 GbE, Intel Wireless-AC 7265 Wi-Fi), firmware quirks encountered during bringup, and live verification results.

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

Fedora's GPT partitions (`/dev/sda1` ESP, `/dev/sda2` ext4 `/boot`, `/dev/sda3` btrfs root) remain untouched. A backup of the original GPT was saved to `/root/sda-gpt-backup.sfdisk` on Fedora, btrfs on `/dev/sda3` was shrunk online, and a dedicated 2.0 GiB scratch partition was created at the end of `/dev/sda`:

- Device: `/dev/sda4`
- LBA range: `245874688..=250068991` (`4,194,304` sectors = `2.0 GiB`)
- GPT `PARTLABEL`: `CorgOS-Scratch`
- GPT `PARTTYPE` GUID: `434F5247-4F53-5343-5241-544348000001`
- Filesystem: ext2 (`mkfs.ext2 -b 4096 -I 128 -O filetype,sparse_super,large_file -L CORGOS_SCRATCH`)
- Contents: `x86-64-v2` CorgOS rootfs (`/bin/*`, `/etc/kernel.syms`, `/etc/syms/*.syms`, `/linux/*`), decompressed Intel firmware (`/lib/firmware/iwlwifi-7265D-29.ucode`, 1,036,312 bytes), and local-only `/etc/wifi.conf` (never committed to git).

The userspace SATA AHCI driver (`ahcid`) reads and CRC32-verifies the GPT via `corgos/fs/src/gpt.rs` (zero `unsafe`), locates `CorgOS-Scratch` by partition type GUID and label, and clamps every read/write LBA strictly to `[245874688, 250068991]`, preventing CorgOS from touching any Fedora partition.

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
2. **Panic recovery (`test_panic = true`, `watchdog_sec = 20`)**: Booted into upper-half `kernel_start`, activated `[wdat]`, triggered a deliberate panic at `16.01s`, immediately pulsed hardware reset at `16.02s`, and returned cleanly to `fedora login: root` at `61.58s`.
3. **Unattended timeout recovery (`auto_reboot_sec = 90`)**: Verified during live bringup when a test stalled waiting on a hardcoded gateway IP; `[wdat] auto_reboot_sec limit reached; triggering hardware reset...` returned cleanly to Fedora without manual intervention.

## 4. `x86-64-v2` Target & Build Support

- Added `target/sysroot-x64-v2` and `target/sysroot-user-x64-v2` in `tools/build_sysroot.py` and `--x86-v2` in `run.py` (`-C target-cpu=x86-64-v2`).
- Preserved `x86-64-v3` as the default build target and ensured `llvm-objdump -d` detects zero `x86-64-v3` opcodes (`v*`, `andn`, `bextr`, `blsi`, `blsmsk`, `blsr`, `bzhi`, `mulx`, `pdep`, `pext`, `rorx`, `sarx`, `shlx`, `shrx`, `tzcnt`, `lzcnt`, `movbe`) across `boot_loader.efi`, `kernel_start`, `init`, `seriald`, `ahcid`, `rtl8168d`, `iwlwifid`, `netd`, and `sh`.
- Verified `x86-64-v2` under QEMU with an emulated Celeron N4100 feature mask (`Haswell-v2,-avx,-avx2,-bmi1,-bmi2,-fma,-f16c,-movbe,-abm,-tsc-deadline,-pcid,-invpcid`), passing 8/8 `posixtest` and 4/4 `stresstest`.

## 5. Demand-Loaded Driver Model

`init` scans ACPI `MCFG` PCIe ECAM buses `0..=4` and spawns device drivers strictly on demand:

- **Storage (`ahcid`)**: Spawned only when a SATA AHCI controller is present and VirtIO-Blk is absent. Uses 32-bit PCI MSI (`irq=128`, routed to CPU 1 LAPIC `2`) and confines all I/O to `CorgOS-Scratch`.
- **Ethernet (`rtl8168d`)**: Spawned only when Realtek `10ec:8168` is present and VirtIO-Net is absent. Maps BAR2 (`0xa1104000`), binds 64-bit PCI MSI (`irq=129`, CPU 2 LAPIC `4`), sets up 64-entry 64-bit RX/TX descriptor rings, and bridges raw 802.3 frames to `netd` over a lock-free 128 KiB shared-memory ring (`corgos/user/servers/src/nic_ring.rs`).
- **Wi-Fi (`iwlwifid` + `corgos/wifi`)**: Spawned only when Intel `8086:095a` is present and VirtIO-Net is absent. Maps BAR0 (`0xa1200000`), binds 64-bit PCI MSI (`irq=132`, CPU 3 LAPIC `6`), loads `/lib/firmware/iwlwifi-7265D-29.ucode` and `/etc/wifi.conf` over `vfsd` IPC, boots INIT and RUNTIME MVM API 29 firmware, replays 15 `PHY_DB` RF calibrations, scans via LMAC offload, completes 802.11 Open Auth + Assoc + WPA2-PSK 4-way handshake with `#![forbid(unsafe_code)]` software AES-CCMP (`corgos/wifi`), and bridges 802.3 frames to `netd` over `NicShmRing`.
- **Network stack (`netd`)**: Keeps the QEMU VirtIO-Net fast path intact when VirtIO-Net is present; on bare metal, monitors `NIC0` (`rtl8168d`) and `NIC1` (`iwlwifid`) and activates `smoltcp` (DHCPv4 + DNS + SNTP + TCP/UDP/ICMP) on whichever demand-loaded driver reports link-up and a valid hardware MAC.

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

## 7. Live Bare-Metal Verification Results

Golden verification boot on GPD MicroPC (`COM2` serial console, 2026-12-24):

- **Boot & SMP**: `Booting CorgOS/x86_64-v2`, 4/4 CPUs online (`LAPIC 0, 2, 4, 6`), `7849 MiB` usable RAM, recursive page tables active, hardware ACPI `WDAT` watchdog active (`30s`).
- **Demand-loaded drivers**:
  - `ahcid`: CPU 1, `irq=128` (MSI), confined to GPT `CorgOS-Scratch` (`LBA 245874688..=250068991`, `2048 MiB`).
  - `rtl8168d`: CPU 2, `irq=129` (MSI), `MAC=00:9e:9f:33:00:11`, `link=down`.
  - `iwlwifid`: CPU 3, `irq=132` (MSI), `HW_REV=0x210`, `rfkill_ok=true`, `Factory MAC=f8:e4:e3:51:2d:ea`.
- **Wi-Fi, DHCPv4, DNS, and SNTP**:
  - `INIT boot: alive_ok=true scd_base=0x80d700`, `INIT calibrations: complete=true phy_db_blobs=15 mac_known=true`.
  - `RUNTIME boot: alive_ok=true scd_base=0x80b700`, `Replayed 15/15 PHY_DB sections (max_len=3452)`.
  - `RUNTIME init: phy=true bt=true dqa=true aux=true phyctx=true pwr=true mcc=true txq=true bf=true`.
  - LMAC scan found AP on 2.4 GHz channel 7 (`wpa2=true`), completed 802.11 Open Auth, Association (`AID=20`), and WPA2-PSK 4-way handshake with AES-CCMP.
  - `netd` acquired DHCPv4 lease `IP=192.168.1.22 gw=192.168.1.1 dns=192.168.1.1`.
  - `ntpdate` synchronized live wall time over Internet SNTPv4 (`162.159.200.1`, `offset=34ms`, `rtt=577ms`, `stratum=3`; earlier run also verified Stratum-1 `216.239.35.0`).
- **End-to-end POSIX suite (`posixtest`)**: **`[POSIXTEST] ALL 8/8 SUITES PASSED`** on bare-metal hardware, including periodic hardware PMU telemetry + stack profiler (`samples=32`, `max_depth=6`), persistent ext2 storage over SATA AHCI, SMP `fork/pipe/poll/execve/waitpid`, W^X + stack guards, live Wi-Fi UDP/TCP/ICMP ping (`icmp_replies=1`), Foreign Linux ELF64 jail confinement/rlimits/firewall, and self-hosting git topological DAG.
- **Hardware PMU telemetry (`perf`)**: `HW_PMU=yes` across all 4 cores (`119` samples/core, `0` page faults).
- **Post-reboot filesystem check**: After `reboot` returned cleanly to Fedora, `e2fsck -fn /dev/sda4` passed with zero errors (`60/131072 files, 6211/524288 blocks`).
