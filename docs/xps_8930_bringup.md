# Dell XPS 8930 bring-up

Start with the Ethernet cable in the **Realtek** port, a monitor and a USB keyboard. Leave Fedora first in the boot order and use F12 for one RAM USB boot. Keep a supported USB Ethernet adapter nearby. Neither internal disk has a CorgOS partition.

The inventory below comes from a read-only inspection of `xps-8930.local` on 2026-12-26 under Fedora 45, Linux `7.3.10-300.fc45.x86_64`. The machine was running headless. The KVM results elsewhere in this repository used virtual devices. A physical CorgOS boot on this desktop is still pending.

## Network adapters

| Fedora device | Hardware | First CorgOS boot |
| --- | --- | --- |
| `enp2s0`, `02:00.0` | Realtek RTL8168F/8111F, `10ec:8168` rev 09, XID `0x480`, subsystem `10ec:0123` | Active 1000 Mb/s link and default DHCP route on Fedora. Expect `rtl8168d` and `rtl8168-eth0`. Verify link and traffic on this revision. |
| `enp5s0`, `05:00.0` | Killer E2400 Gigabit Ethernet, `1969:e0a1` rev 10, subsystem `1028:0859` | No carrier at inspection. Fedora uses `alx`, which declares no external firmware. CorgOS needs a driver for this controller. |
| `wlp4s0`, `04:00.0` | Dell Wireless DW1810, Qualcomm Atheros QCA9377 hw1.1, `168c:0042` rev 31, subsystem `1028:1810` | Fedora loaded `ath10k_pci` with MSI. Wi-Fi was down. The current CorgOS `ath10kd` matches the QCA6174 (`168c:003e`) only. |

### What is new on this machine

* **RTL8168F.** The [GPD MicroPC](gpd_micropc_bringup.md) has the same PCI device ID but an RTL8168H with XID `0x541`. The F takes the older path through [rtl8168d](../corgos/user/servers/src/bin/rtl8168d.rs). Its 64-bit BAR2 sits above 4 GiB. Fedora uses MSI-X and loads `rtl_nic/rtl8168f-1.fw` version 0.0.5. The CorgOS driver does not apply that PHY patch yet. Test both a cold start and a warm reboot from Fedora. Record the XID, link speed, DHCP lease, RX/TX counters and reconnect behavior. A ready daemon alone does not confirm link.
* **Two wired ports.** The [supervisor](../corgos/user/servers/src/bin/init.rs) currently registers one physical PCI Ethernet interface. To use the Killer and Realtek together, add an independent driver, interrupt and packet rings for the second port. Test a cable on each port separately, then both together. Check default route selection and what happens when the preferred cable is removed.
* **QCA9377.** Fedora reports target `0x05020001`, firmware API 6 `WLAN.TF.2.1-00021-QCARMSWP-1`, board API 2, WMI 4 and HTT 3. Use `ath10k/QCA9377/hw1.0/{firmware-6.bin,board-2.bin}` even though the silicon identifies as hw1.1. The [host test](../corgos/wifi/tests/host_firmware.rs) selects the 8,124-byte Dell board entry by the full PCI and subsystem IDs. Add target-specific reset and firmware initialization before enabling the device. The XPS 9370 board data is for a different radio.

The [pinned firmware and notices](../vendor/Readme.md#network-firmware) are included in new x86-64 builds under `/lib/firmware`. The Realtek patch, Qualcomm firmware and board archive match the decompressed Fedora files by SHA-256. The published v0.2.1 images predate these additions. Packaging the files alone does not enable either driver path.

## Platform and storage

| Component | Fedora inventory and checks for CorgOS |
| --- | --- |
| Firmware | Dell board `0DF42J`, BIOS 1.1.23 dated 2022-03-21, AMI UEFI 2.6, Secure Boot disabled. Fedora was `Boot0000`, first and current. No pending BootNext or CorgOS firmware entry was listed. Recheck before a trial. |
| CPU and memory | Core i7-8700, 6 cores and 12 threads, microcode `0xfa`, 32 GiB RAM. Use x86-64-v3. Check 12 online CPUs and SMT-aware IRQ placement. The CPU supports 1 GiB pages and 39 physical address bits. The [loader](../corgos/boot/loader/src/paging.rs) can map high PCI BARs in its 512 GiB MMIO window. |
| SATA | Intel Z370 AHCI `00:17.0`, `8086:a282`, Samsung 860 PRO 1 TB. Fedora's ESP is `/dev/sda1` and its ext4 root is `/dev/sda2`. |
| NVMe | Samsung 960 EVO 1 TB, `71:00.0`, `144d:a804`. Fedora's ext4 `/home` occupies `/dev/nvme0n1p1`. Confirm the PCI bridge walk reaches bus `0x71` (113) and `nvmed` sees namespace 1. Both SSDs use 512-byte logical sectors. |
| USB | Intel `00:14.0` (`8086:a2af`, high BAR0) hosts Linux buses 1 and 2, including the Alcor reader `058f:6366` and Bluetooth `0cf3:e009`. ASMedia ASM1142 `03:00.0` (`1b21:1242`) hosts buses 3 and 4. Check both controllers in `xhcid`. An empty reader may enumerate without a usable disk. |
| Display | UHD 630 `8086:3e92`. Fedora reported DisplayPort and both HDMI outputs disconnected. Attach a monitor before powering on. Check UEFI GOP, text login and desktop on the boot output before trying hotplug. The current Gen9 code assumes an internal panel and has limited HDMI switching support. |
| Audio | Intel HDA `8086:a2f0` with Realtek ALC3861 (`10ec:0899`) and Intel HDMI (`8086:280b`). Look for `intel_hda` in `/proc/audio` and test an analog jack. The virtual sink can also report ready. |

## First physical boot and recovery

1. Check for active KVM guests and other work before interrupting this host. In Fedora, confirm the machine, route, disk layout and boot order with `hostname`, `ip route`, `lsblk -f` and `efibootmgr`. Stop on a pending one-shot boot or unexpected default. Do not assume the MicroPC's GRUB entry exists here.
2. Build the RAM USB image on the development machine. Verify the removable drive's identity, back it up, write the whole `ram/corgos-ram-x86_64.img` to that device and compare the written bytes before ejecting. The ordinary release `.img` keeps its root on USB. See the [RAM USB procedure](x1_carbon_gen6_bringup.md#live-boot-and-recovery) for subsequent A/B trials.

   ```sh
   python3 tools/build_live_media.py -a x86_64 --ram-usb --out-dir target/xps-8930
   (cd target/xps-8930/ram && shasum -a 256 -c corgos-ram-x86_64.img.sha256)
   ```

3. Use F12 to boot the UEFI USB device once. Keep the internal ESP, SSDs and firmware defaults unchanged. The RAM image requests a 30-second watchdog and uses `log_device = fb`. The [builder](../tools/build_live_media.py) covers each slot's `live.ini`, kernel and initrd with a CRC. A standalone `corgos-boot-x86_64.ini` cannot override that slot.
4. Sign in locally as `corgi` with Enter at the password prompt. Verify `/dev/ram0 / ext2` before testing. Internal controllers may still enumerate. Leave Fedora volumes unmounted and do not run the installer. Check the startup filesystem report, service restart counts and the kernel's watchdog message.

   ```sh
   uname -a
   uptime
   cat /proc/mounts
   sudo cat /proc/e2fsck
   cat /proc/daemons
   sudo dmesg
   lspci
   lsusb
   ip link
   ip addr
   ip route
   cat /proc/audio
   free -v
   ```

5. Check connectivity to a known LAN peer in both cold and warm boot trials. Check the RAM system's SSH host key at its console before connecting. If the Realtek fails, try a USB RTL8153 adapter and check the interface counters and route again. Keep the same monitor and keyboard available until recovery is proven.
6. Run `sudo sync` and `sudo reboot`. Remove the stick on reset. Verify Fedora, its filesystems, the original network route and the boot order. If the shell stalls, try Ctrl+Alt+Del. Be prepared for a local power cycle if a hang precedes watchdog activation or the kernel continues feeding it.

Fedora reported an active 60-second `intel_oc_wdt` and an inactive `iTCO_wdt`. ACPI lists `INT3F0D` without a `WDAT` table. CorgOS tries the [Intel OC fallback](../corgos/kernel/start/src/wdat.rs) after loading the configuration. Look for `[wdat] Intel OC hardware watchdog active` and check the timeout. Fedora's watchdog state cannot confirm coverage in CorgOS. The standard RAM image has no forced reboot deadline.

## Headless diagnostics

* **Serial.** Fedora found a 16550A on COM1 at `0x3f8`, IRQ 4. Verify that the connector is accessible before relying on it. With a GOP console or a working serial probe the kernel can skip automatic USB debug setup.
* **USB 3 Debug Capability (DbC).** Try `log_device = dbc` only with a suitable debug cable and a second host. Identify the enumerated port there before starting a listener. An active DbC controller is reserved from `xhcid` even with no debug host attached. Map the physical ports in Fedora with `lsusb -t` and put the keyboard and USB Ethernet on the other controller. Treat DbC as diagnostic output. Its replay is bounded and it does not provide an interactive login. Set `console_log = true` only on a trusted diagnostic link for full live kernel output.
* **UDP netconsole.** [netd](../corgos/user/servers/src/bin/netd.rs) binds the first interface, waits for carrier and DHCP, then primes ARP. The 256 KiB kernel ring and UDP delivery are best effort. If Realtek registers but never links, SSH over USB may work while netconsole stays silent. KVM previously delivered 2,107 bytes with VirtIO-Net and `--netconsole 10.0.2.2:16666`. The physical path remains untested.

For a later diagnostic build on an isolated LAN, use a trusted receiver and replace the example address below. UDP diagnostics are unencrypted. These settings belong in the generated slot configuration **before** CRC calculation. The forced reset is for a temporary RAM trial only and can interrupt writes. Keep boot-log collection and debugger waits off. Reboot normally before the deadline.

```ini
log_device = fb
log_level = info
netconsole = "192.0.2.10:6666"
watchdog_sec = 30
panic_reboot = true
auto_reboot_sec = 180
```

On the receiver, bind to its LAN address and display each datagram without interpreting terminal control sequences.

```sh
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("192.0.2.10", 6666))
    while True:
        data, peer = sock.recvfrom(4096)
        print(peer[0], repr(data), flush=True)
PY
```

## QEMU verification

Build `b572168` booted from the RAM USB image under QEMU with OVMF, six cores, two threads per core and two virtual xHCI controllers. All 12 CPUs came online. The local `corgi` login reached a shell, `/dev/ram0` was the root, the startup filesystem check reported zero errors and warnings, and all eight services were ready with zero restarts. The guest had no NIC and no usable hardware watchdog. The two physical Ethernet links, Wi-Fi, watchdog and desktop outputs still need hardware tests.
