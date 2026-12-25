# Dell XPS 13 9370 (`krom-9370`) Bare-Metal Bringup Notes

## Target Hardware Summary

- **Platform**: Dell XPS 13 9370 (`192.168.1.32`, Dell BIOS 1.21.0, AMI Aptio V EFI v2.4, Secure Boot disabled).
- **CPU**: Intel Core i7-8550U (4 cores / 8 hardware threads, `x86-64-v3`, 39-bit PA, 1 GiB pages, x2APIC, SMEP, SMAP, AVX2). Non-contiguous MADT LAPIC IDs: `0, 2, 4, 6, 1, 3, 5, 7`.
- **Memory**: 16 GiB RAM (`15,870 MiB` usable reported by CorgOS; `16,600,208 KiB` `MemTotal`), `MemoryOverwriteRequestControl = 0`.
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
  - `02:00.0` Qualcomm Atheros QCA6174 hw3.2 Wi-Fi `[168c:003e]` (`BAR0=0xdc000000`, MSI)
  - `6e:00.0` WD PC SN730 NVMe 512 GB `[15b7:5006]` (`BAR0=0xdc200000`, MSI-X 65 vectors). Internal disk carries three GPT partitions (`nvme0n1p1` 600 MiB FAT32 ESP, `nvme0n1p2` 1 GiB `/boot`, `nvme0n1p3` 475.4 GiB btrfs) with no unallocated space.

## Boot Layout and Safety Controls

- CorgOS files are installed under `/boot/efi/EFI/CORGOS/` (`bootx64.efi`, `corgos`, `initrd.tar`, `corgos-boot-x86_64.ini`) using an embedded 16 MiB `live_rootfs.img` ext2 RAM disk so internal NVMe partitions remain untouched.
- UEFI boot entry `Boot0002* CorgOS` points to `\EFI\CORGOS\bootx64.efi`. `BootOrder` stays fixed at `0003,0001` (`Boot0003* Fedora` default). Unattended runs always use one-shot `efibootmgr -n 0002`.
- Both `boot_loader` and `kernel_start` arm `intel_oc_wdt` at `0x1854` (`watchdog_sec = 30`) so a firmware or kernel stall triggers a hardware reboot back into Fedora.
- `nvmed` operates in read-only probe mode unless a GPT partition explicitly labeled `CorgOS-Scratch` is found; all write requests return `-EROFS`.

## Software Additions for `krom-9370`

1. **UEFI GOP Framebuffer Console (`corgos/abi/src/fbcon.rs`, `corgos/boot/logger`, `corgos/kernel/start/src/fbcon.rs`)**:
   - Calls UEFI `gop.blt(BltOp::VideoFill)` to erase the Dell BGRT splash logo, clears all `0..height` pixel rows, and renders a centered alpha-blended Blue Merle Cardigan Welsh Corgi watermark behind the text.
   - Uses rectangular 1:2 aspect-ratio integer scaling (`sx=2, sy=4` on `3840x2160` -> `16x32` glyphs, `18x36` cells, `213x60` console) instead of square blocks.
   - Fixed a post-`ExitBootServices` logging bug in `boot_logger` where `LogOutput::Stdout` called `boot::get_handle_for_protocol` because `uefi::table::system_table_raw()` remains `Some` after `ExitBootServices`.
2. **PS/2 `i8042` Keyboard Input (`corgos/user/servers/src/bin/seriald.rs`)**:
   - Event-driven IRQ 1 Set-1 scancode decoder for `SERIAL_GOP_FB`, routing output through `SYS_DEBUG_WRITE` to `fbcon` and `CONSOLE_RING`.
   - `arch/x86_64/mod.rs` skips auto-claiming `00:14.0` xHCI for USB3 DbC when GOP framebuffer console is active (`log_device = fb`), leaving xHCI available to `xhcid`.
3. **Full PCIe Bridge Walk and Read-Only NVMe 1.3/1.4 Driver (`corgos/nvme`, `corgos/user/servers/src/bin/nvmed.rs`, `init.rs`)**:
   - BFS enumeration over multi-function Type-1 PCI-to-PCI bridges up to `MCFG.end_bus` with per-bus 1 MiB ECAM mapping discovered `02:00.0` (QCA6174) and `6e:00.0` (SN730 NVMe).
   - `nvmed` depends on `vfsd` in the supervision DAG, initializes Admin + I/O queues over MSI-X, executes `Identify Controller` and `Identify Namespace 1`, parses GPT headers read-only, refuses writes without `CorgOS-Scratch`, and publishes `/proc/nvme` before signaling readiness.
4. **1:1 Physical-Mode UEFI Runtime `SetVariable` Crash Persistence (`corgos/boot/loader/src/paging.rs`, `corgos/kernel/start/src/crash.rs`)**:
   - `boot_loader` builds a dedicated `efi_rt_pt_phys` page table mapping `0..4 GiB` 1:1 (marking UEFI MMIO regions uncached) without calling `SetVirtualAddressMap`.
   - On fatal panics, fatal daemon escalations, or `reboot --save-log`, `kernel_start` syncs live upper-half PML4 entries `256..512`, switches temporarily to `efi_rt_pt_phys` with interrupts disabled, and writes formatted crash/boot logs to UEFI SPI flash NVRAM (`CorgosLog0..3` under vendor GUID `7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031`), surviving warm resets, cold resets, and power loss.

## Bare-Metal Verification Results

### 1. Emergency Watchdog Recovery (`test_hang = true`, `watchdog_sec = 15`)
- `boot_loader` armed `intel_oc_wdt` at `0x1854` and halted with interrupts disabled.
- Hardware watchdog triggered a physical reset and returned to Fedora (`Boot0003`).
- `OC_WDT_CTL` at `0x1854` transitioned from `0x0000203b` to `0x0080203b` (`OC_WDT_NO_ICCSURV_STS = 1`), confirming hardware watchdog expiration.

### 2. Full System Bringup and Test Suite (`log_device = fb`, `watchdog_sec = 30`)
Recovered from `/sys/firmware/efi/efivars/CorgosLog0..2` (`8,715` bytes console tail, `uptime_ms=7551` including 5s display delay):
- `ISA`: `x86-64-v3`, `8/8` CPUs online with hardware APIC IDs `0, 2, 4, 6, 1, 3, 5, 7`, `TSC=1991999 kHz` (matching Linux PM-timer/TSC calibration to 1 kHz).
- `GOP`: `3840x2160` (`stride=3840`, `fmt=2`, `PA=0x0050000000`).
- `Hardware PMU`: active (`HW_PMU=yes`) on all 8 hardware threads (`perf` reported real cycle and retired instruction counts across CPUs 0..7).
- `NVMe`: `PC SN730 NVMe WDC 512GB`, serial `21304P802192`, firmware `11170012`, `1,000,215,216 LBAs x 512B` (`476 GiB`), 3 GPT partitions detected, writes refused (`scratch_partition: absent`), `/proc/nvme` populated.
- `xHCI`: Intel `8086:9d2f` online on CPU 1 (`irq=133, ports=18, slots=16, ctx=32B`).
- `Daemons`: 7/7 daemons `ready` (`seriald`, `blkdevd`, `xhcid`, `vfsd`, `netd`, `nvmed`, `posixd`) in dependency order with 0 restarts.
- `posixtest`: `ALL 8/8 SUITES PASSED` (including stack profiler `samples=33`, foreign Linux ELF64 chroot jail, memory/disk/network/CPU rlimits, and firewall).
- `stresstest`: `ALL 4/4 MULTI-CPU STRESS PHASES PASSED` (`cpus=8/8, ctx_switches=7729, page_faults=0, free_ram=15842 MiB`).
- Warm-reboot DRAM `CrashStore` recovery also succeeded on bare metal (`Previous boot crash recovered: seq=2 kind=boot_log`).

### 3. Bare-Metal Durable Kernel Panic Verification (`test_panic = true`, `panic_reboot = true`)
Recovered from `/sys/firmware/efi/efivars/CorgosLog0` (826 bytes; trailing `CorgosLog1..2` automatically cleared):
- `kind=kernel_panic`, `seq=5`, `cpu=0`, `exit=-1`
- Kernel stack backtrace captured: `0xffffffff8003d87f 0xffffffff8002c927 0xffffffff8004689c`
- Panic message and console tail preserved intact across hardware reset back into Fedora.

## Remaining Work for `krom-9370`

- **Wi-Fi (`02:00.0` Qualcomm Atheros QCA6174 hw3.2)**: Device is enumerated by `init`; a dedicated `ath10kd` userspace driver loading `firmware-6.bin` / `board-2.bin` (or an external USB-C Ethernet adapter supported by existing `xhcid` CDC-ECM/RNDIS) is needed for bare-metal networking.
- **Persistent NVMe Storage**: Creating a dedicated `CorgOS-Scratch` GPT partition (if space is ever freed on `nvme0n1`) will automatically unlock bounded read/write NVMe storage in `nvmed`.
