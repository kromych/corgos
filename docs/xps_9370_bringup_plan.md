# Dell XPS 13 9370 Bare-Metal Bringup Plan

This document analyzes the hardware of the **Dell XPS 13 9370** (2018, Intel 8th-Gen Kaby Lake-R) against CorgOS's current capabilities and details the exact drivers, firmware settings, safety rails, and phased bringup checklist needed to boot and operate CorgOS on the machine.

## 1. Hardware Inventory and CorgOS Readiness Matrix

| Subsystem | Dell XPS 13 9370 Hardware | Current CorgOS Status | Action Required for Bringup |
|---|---|---|---|
| **CPU / ISA** | Intel Core i5-8250U / i7-8550U (Kaby Lake-R, 4C/8T, AVX2, BMI1/2, FMA, x2APIC, SMEP, SMAP, invariant TSC) | **Ready** — native `x86-64-v3` build + x2APIC MSR mode + ACPI MADT non-contiguous LAPIC IDs | None; verify `MAX_CPUS >= 8` (currently 8 in `percpu.rs` / `init.rs`) and HT sibling AP startup |
| **UEFI Firmware** | Insyde/Dell UEFI 2.x (64-bit, GOP framebuffer, ACPI 2.0 XSDT/MCFG/MADT/FADT/DMAR) | **Ready** — `boot_loader.efi` supports UEFI 2.x + ACPI 2.0 + RTC | Disable Secure Boot (or enroll MOK); verify `DMAR` / VT-d Pre-Boot DMA Protection state |
| **Debug Console** | No legacy 16550A COM1 port; Intel Sunrise Point-LP xHCI (`8086:9D2F`, PCI `00:14.0`) with **USB3 DbC** (`xECP ID = 0x0A`) on right-side USB-C port | **Kernel ready** (`corgos/usb/src/dbc.rs`, `kernel/start/src/arch/x86_64/xhci_dbc.rs`, GDB stub); userspace TTY pending | Add `SERIAL_XHCI_DBC` forwarding in `seriald` + UEFI GOP framebuffer console (`fbcon`) for standalone screen output |
| **Display** | Intel UHD Graphics 620 (`8086:5917`), eDP panel (`1920x1080` or `3840x2160` 4K) | **Missing** (serial/VirtIO-Console only) | Capture UEFI GOP linear framebuffer in `boot_loader` -> `BootInfo`, render early panic + userspace `fbcond` console (with 2x font scaling on 4K) |
| **Keyboard / Input** | Built-in PS/2-emulated i8042 keyboard (`0x60/0x64`, IRQ 1); external USB-C HID keyboards; I2C Precision Touchpad (`8086:9D60/9D61`) | **Missing** | Implement `ps2kbdd` (IRQ 1 i8042 Set 1 scancodes) and/or USB HID boot-protocol keyboard endpoint in `xhcid` |
| **USB Host** | Intel Sunrise Point-LP xHCI (`8086:9D2F`, `00:14.0`, 64-byte contexts `CSZ=1`, scratchpad buffers) + Alpine Ridge Thunderbolt 3 xHCI | **Ready** — `xhcid` supports `CSZ=1` 64-byte contexts, scratchpads, BIOS handoff, MSI/MSI-X, USB Mass Storage SCSI/BOT, and USB NICs | Verify right-side PCH xHCI port (`00:14.0`) works without Thunderbolt firmware init; note DbC and host-mode `xhcid` cannot share the exact same xHCI controller simultaneously |
| **Live Boot Storage** | USB-C flash drive (USB 3.1 Gen 1/2) | **Ready** — `corgos-live-x86_64.img` boots UEFI GPT ESP + mounts GPT `CorgOS-Root` ext2 directly via `xhcid` + `vfsd` | Zero-risk Phase 1 bringup without touching internal SSD |
| **Internal Storage** | M.2 PCIe 3.0 x4 **NVMe SSD** (PCI class `01:08:02`, behind PCIe Root Port) | **Missing** (`blkdevd` VirtIO-Blk and `ahcid` SATA only) | Switch BIOS SATA Operation from **RAID On** to **AHCI/NVMe**; implement demand-loaded `nvmed` driver confined to GPT `CorgOS-Scratch` partition |
| **Wired Networking** | USB-C Ethernet dongle (CDC-ECM, CDC-NCM, or Dell/Realtek **RTL8152/RTL8153** `0bda:8153`) | **Ready** — `xhcid` + `netd` (`usb0`) supports CDC-ECM, CDC-NCM, and RTL8152/8153 with DHCPv4/DNS/SNTP/SSH | Test RTL8153 OCP PHY init sequence (`PLA_RCR` / `PLA_CR` / link-up enable) against a real Dell USB-C dongle |
| **Built-in Wi-Fi** | Killer 1435 (**Qualcomm Atheros QCA6174**, PCIe `168c:003e`, soldered) | **Missing** (`iwlwifid` supports Intel 7265 only) | Implement demand-loaded `ath10kd` server (Copy Engine DMA rings, BMI firmware load of `firmware-6.bin` + `board-2.bin`, HTC/WMI/HTT) reusing `corgos/wifi` 802.11 + WPA2-PSK/CCMP |
| **Power / Reset / Watchdog** | ACPI FADT Reset Reg + S5 `_S5_` shutdown + Intel Sunrise Point-LP **iTCO** watchdog + ACPI WDAT | **Partial** (`WDAT` parsed; `SYS_POWEROFF` uses QEMU/ACPI ports) | Add real ACPI FADT Reset Reg / `0xCF9` warm reset and ACPI PM1a_CNT S5 shutdown (`_S5_` AML parse or UEFI `ResetSystem` fallback) + iTCO watchdog arming |
| **PCIe Topology** | NVMe, QCA6174, and Thunderbolt bridges sit on secondary buses behind PCIe Root Ports | **Partial** (`init.rs` scans fixed buses `0..=4`) | Walk Type-1 PCIe bridge `Secondary..=Subordinate` bus numbers (or scan up to `MCFG.end_bus`) and cap ECAM mapping dynamically |

## 2. Critical Bare-Metal Prerequisites Before First Boot

### 2.1 BIOS / UEFI Configuration (F2 Setup)
1. **System Configuration -> SATA Operation**: Change from `RAID On` (Intel RST) to `AHCI` so the internal NVMe SSD exposes standard PCI class `01:08:02` (switch existing Linux/Windows installation safely first if dual-booting).
2. **Secure Boot -> Secure Boot Enable**: Set to `Disabled`.
3. **POST Behavior -> Fastboot**: Set to `Thorough` during bringup so UEFI initializes USB-C/xHCI ports and enumerates bootable USB flash drives reliably.
4. **Virtualization Support -> VT for Direct I/O (VT-d)**: Keep `Disabled` during Phase 1–2 bringup until CorgOS either leaves DMAR translation disabled or installs an identity-mapped VT-d root/context table. (Verify `DMAR` table presence and `GSTS.TES` bit 31 in early boot logs.)
5. **Thunderbolt Configuration**: Keep "Enable Thunderbolt Boot Support" disabled for Phase 1 and plug the bootable USB-C flash drive + Ethernet dongle into the **right-side USB-C port** (directly wired to Intel PCH xHCI `00:14.0`, requiring zero Thunderbolt connection manager initialization).

### 2.2 Safe Dual-Boot Recovery (Same Principle as GPD Micro Bringup)
- Never overwrite the default UEFI boot entry. Install CorgOS either on a removable USB-C flash drive (`corgos-live-x86_64.img`) or in `\EFI\CORGOS\BOOTX64.EFI` booted one-shot via `efibootmgr --bootnext <id>` from Fedora/Linux.
- Ensure a hardware watchdog (ACPI `WDAT` or Intel Sunrise Point-LP iTCO at `PMBASE + 0x60`) reboots back to the default OS automatically within 60 seconds if early bringup hangs before userspace initializes.
- Any internal NVMe write driver (`nvmed`) must strictly enforce GPT partition confinement to a dedicated `CorgOS-Scratch` partition (identical to `ahcid`'s refusal to touch any other partition).

## 3. Required New Components (Ordered by Bringup Priority)

### Priority 1: Visible Standalone Console (GOP Framebuffer + i8042 Keyboard)
Because the XPS 13 9370 has no physical UART and using USB3 DbC occupies the PCH xHCI controller (`00:14.0`, conflicting with host-mode `xhcid` unless a second Thunderbolt xHCI controller is active), a local screen + keyboard console is essential:
1. **`boot_loader` GOP capture**: Populate `framebuffer_phys`, `width`, `height`, `stride`, and `pixel_format` in `corgos_abi::boot::BootInfo` before `ExitBootServices`.
2. **Early kernel framebuffer log & panic sink**: Map the GOP framebuffer write-combining (PAT WC or UC) in upper-half HHDM so early boot messages and panic stack traces render immediately on the laptop display (using 2x integer pixel scaling when `width >= 2560` for the 4K panel).
3. **`fbcond` + `ps2kbdd` (or extended `seriald`)**: Map GOP + IRQ 1 i8042 (`0x60/0x64`) into userspace to expose `/dev/console` on the laptop's built-in screen and keyboard.
4. **Optional DbC userspace TTY**: Wire `SERIAL_XHCI_DBC` into `seriald` for headless remote debugging over a USB3 SuperSpeed crossover cable whenever `xhcid` is not claiming the PCH xHCI controller.

### Priority 2: Bare-Metal Power, Reset, and Realtek RTL8153 Bringup
1. **ACPI Reset & S5 Poweroff**: Implement FADT `ResetReg` + PCI `0xCF9` reset in `SYS_REBOOT`, and ACPI PM1a control block `SLP_TYPa | SLP_EN` (parsed from DSDT `_S5_`) in `SYS_POWEROFF` so `reboot` and `poweroff` cleanly shut down real hardware.
2. **RTL8152/RTL8153 PHY/MAC Activation**: Extend `xhcid`'s `Rtl8152` bind path with the minimal Realtek OCP register bringup sequence (exit power-cut/ALDPS, enable RX/TX in `PLA_CR`, configure `PLA_RCR` accept broadcast/unicast/multicast, and enable `PLA_FMC` + `USB_RX_BUF_TH` aggregation) so real Dell USB-C Gigabit Ethernet adapters pass traffic immediately over `usb0`.
3. **xHCI Host vs DbC Coordination**: Check `USB3 DbC` `DCCTRL.DCE` before `xhcid` resets `00:14.0`; if the kernel console is actively using DbC on that controller, skip resetting it in `xhcid` and bind only secondary xHCI controllers (e.g. Alpine Ridge Thunderbolt xHCI).

### Priority 3: PCIe Bridge Enumeration + `nvmed` (Internal NVMe SSD)
1. **Full PCIe Bus Walk**: Extend `corgos/user/libcorgo/src/pci.rs::scan_ecam_buses` to honor ACPI `MCFG` `end_bus` (up to bus 64) and map ECAM windows on demand per populated bridge bus so downstream NVMe (`bus 1..N`) and Wi-Fi endpoints are always discovered.
2. **`corgos/nvme` (`no_std`, host-testable) + `nvmed` server**:
   - BAR0 register abstraction (`MmioSpace`): `CAP`, `VS`, `CC`, `CSTS`, `AQA`, `ASQ`, `ACQ`, and Doorbell stride (`4 << CAP.DSTRD`).
   - Admin Queue bringup (`CC.EN = 0 -> CSTS.RDY = 0 -> program AQA/ASQ/ACQ -> CC.EN = 1 -> CSTS.RDY = 1`), `Identify Controller` (CNS=1), `Identify Namespace 1` (CNS=0, LBA format / sector size), `Create I/O Completion Queue`, `Create I/O Submission Queue`.
   - MSI-X interrupt binding (`SYS_EVENT_WAIT`), PRP1/PRP2 DMA for 64 KiB `NVM Read` / `NVM Write`, and strict GPT `CorgOS-Scratch` partition enforcement.

### Priority 4: Built-in Qualcomm QCA6174 Wi-Fi (`ath10kd`)
- Demand-loaded when PCIe `168c:003e` is detected.
- Implements Copy Engine (CE0–CE7) DMA rings, BMI firmware upload from `/lib/firmware/ath10k/QCA6174/hw3.0/` (`firmware-6.bin`, `board-2.bin`), HTC endpoint setup, WMI scan/vdev/peer commands, and HTT TX/RX frames bridged into CorgOS's existing `corgos/wifi` 802.11 + WPA2-PSK/CCMP stack and `netd`'s `SLOT_NIC1_*` SHM ring.

## 4. Phased Bringup Procedure

### Phase 0: Host and QEMU Pre-Validation (Zero Risk)
1. Build the x86-64-v3 USB flash image:
   ```bash
   python3 tools/build_live_media.py -a x86_64
   ```
2. Verify in QEMU with `-device qemu-xhci -device usb-storage` + `-device usb-net --no-virtio-net` that UEFI boots `corgos-live-x86_64.img`, mounts `/dev/usb0` ext2 rootfs, acquires DHCPv4 on `usb0`, and passes `posixtest`.

### Phase 1: First Bare-Metal Boot from USB-C Flash Drive (Read-Only Internal Disk)
1. Flash `target/media/corgos-live-x86_64.img` to a USB-C flash drive (`dd if=target/media/corgos-live-x86_64.img of=/dev/sdX bs=4M status=progress conv=fsync`).
2. Plug into the right-side USB-C port (PCH xHCI `00:14.0`), press F12 at Dell logo, select the USB drive.
3. Confirm via GOP framebuffer console (or DbC on alternate controller):
   - All 8 logical CPUs (4C/8T) come online with x2APIC MSR mode and hardware PMU (`perf` shows `HW_PMU=yes`).
   - `lspci` lists `00:14.0` Intel xHCI, `8086:5917` UHD 620, NVMe controller, and `168c:003e` QCA6174.
   - `lsusb` and `lsblk` show the USB-C flash drive mounted at `/` (`usb0`).
   - `poweroff` / `reboot` cleanly reset the laptop.

### Phase 2: Wired Networking + Remote SSH Stress Test
1. Attach a USB-C hub with the boot flash drive and a CDC-ECM/NCM or Realtek RTL8153 Ethernet dongle.
2. Verify `ip addr` shows `usb0` with a DHCPv4 lease, `ping` reaches the LAN gateway, `date` syncs via SNTP, and `sshd` accepts remote `ssh`/`scp` sessions from a workstation.
3. Run `perf stacks` and `stresstest` over SSH to validate SMP stability, AVX2 user XSAVE/XRSTOR, and thermals on bare metal.

### Phase 3: Internal NVMe `CorgOS-Scratch` Partition
1. Shrink existing partition in Linux to create a dedicated 16+ GiB GPT partition labeled `CorgOS-Scratch` formatted as ext2/ext4.
2. Enable `nvmed` and verify `lsblk`, `iostat`, and multi-GiB `scp` transfers against `/dev/nvme0n1pX` while confirming `nvmed` refuses all I/O outside `CorgOS-Scratch`.

### Phase 4: Native QCA6174 Wi-Fi (`ath10kd`)
1. Stage `firmware-6.bin` and `board-2.bin` into `/lib/firmware/ath10k/QCA6174/hw3.0/`.
2. Bring up `ath10kd`, associate over WPA2-PSK, verify `ip addr`, `ping`, and sustained TLS/ISO downloads via `pkgget` / `scp`.
