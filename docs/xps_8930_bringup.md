# Dell XPS 8930 Headless Bringup Preparation (USB3 DbC + Event-Driven UDP Netconsole)

This note documents the kernel, bootloader, and userspace infrastructure implemented and verified for bringing up CorgOS on headless x86-64-v3 desktops without legacy serial ports (such as the Dell XPS 8930).

## 1. Platform Requirements Addressed

1. **High 64-bit PCIe MMIO window (`KERNEL_MMIO_BASE`)**
   - Intel Z370 / 200-series desktops place 64-bit xHCI BAR0 above 4 GiB (e.g., `0x2fff010000`, ~192 GiB).
   - `corgos/boot/loader/src/paging.rs` now maps up to 512 GiB (bounded by CPU physical address width) under `KERNEL_MMIO_BASE` using a single 1 GiB-page PDPT when 1 GiB pages are supported.
   - `corgos/kernel/start/src/arch/x86_64/xhci_dbc.rs` scans PCIe buses `0..=4` and validates `bar_phys` against the active MMIO window.

2. **USB3 Debug Capability (DbC) Console + `xhcid` Isolation**
   - Configured via `log_device = dbc` in `corgos-boot-x86_64.ini`, or activated automatically whenever legacy COM1 (`0x3F8`) is absent.
   - Upon host enumeration (`DCCTRL.DCR`), `xhci_dbc::write_bytes` replays retained early-boot bytes from the kernel 64 KiB `CONSOLE_RING` so the remote debug host receives logs from line 1.
   - `corgos/user/servers/src/bin/init.rs` inspects live `SysInfo::serial_kind` / `serial_base` and skips binding `xhcid` to the xHCI BAR0 owned by kernel DbC so `USBCMD.HCRST` cannot reset an active DbC session. Secondary xHCI controllers (e.g. ASMedia ASM1142 on bus 3) remain available to `xhcid`.

3. **Event-Driven UDP Netconsole (Zero Polling)**
   - `corgos/kernel/start/src/console.rs` mirrors all kernel, driver, and headless `seriald` output (`hw_present == 0`) into a 64 KiB `CONSOLE_RING` and signals a bound kernel `Notification` whenever bytes arrive.
   - `SYS_CONSOLE_LOG` (syscall 72, gated on `PerfReader` or `CpuControl`) exposes `console_log_read` and `console_log_bind`.
   - Configured via `netconsole = "<host-ip>:<port>"` (quoted in `corgos-boot-x86_64.ini`, default port `6666`).
   - `netd` (`NetConsoleStreamer`) binds a notification into its `SYS_EVENT_WAIT` set, primes ARP once DHCP completes, replays the full early-boot ring buffer 60 ms later, and streams live chunks strictly on notification wakeup.
   - Verified end-to-end on `x86_64` KVM (`--netconsole 10.0.2.2:16666`): 2,107 bytes captured over UDP from kernel boot banner through DHCPv4, `/bin/sh`, and SNTP sync.

4. **Hardware Watchdog & Multi-Core Support**
   - `corgos/abi/src/acpi.rs` parses FADT `PM1a_EVT_BLK` (offset 56).
   - `corgos/kernel/start/src/wdat.rs` falls back to the Intel Overclocking Watchdog (`INT3F0D` at `PM1a_EVT_BLK + 0x54`) when ACPI `WDAT` is absent and `watchdog_sec > 0`, reloading bit 31 (`INTEL_OC_WDT_RLD`) from CPU 0's periodic timer tick.
   - `corgos/user/servers/src/bin/init.rs` expands the MADT LAPIC table from 8 to 64 CPUs to support 12-thread CPUs (such as Intel Core i7-8700).

## 2. Boot Configuration Template (`corgos-boot-x86_64.ini`)

```ini
revision = "xps-8930"
log_device = dbc
log_level = info
netconsole = "192.168.1.9:6666"
watchdog_sec = 45
auto_reboot_sec = 180
```

## 3. Host-Side Console Listeners

- **UDP Netconsole listener** (on host `192.168.1.9`):
  ```bash
  python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 6666)); print("listening :6666"); [print(s.recvfrom(4096)[0].decode("utf-8","replace"), end="", flush=True) for _ in iter(int, 1)]'
  ```
- **USB3 DbC listener** (Linux debug host connected via USB3 A-to-A crossover debug cable):
  ```bash
  # Kernel exposes DbC device (1d6b:0010) as /dev/ttyUSB0 via usb_debug driver
  stty -F /dev/ttyUSB0 raw -echo && cat /dev/ttyUSB0
  ```
- **Non-destructive rootfs option**: embed `live_rootfs.img` inside `initrd.tar` (built by `tools/build_live_media.py`) so `init` mounts an in-RAM ext2 rootfs without touching existing Linux partitions, and boot one-shot via `sudo grub2-reboot "CorgOS-BareMetal" && sudo reboot`.
