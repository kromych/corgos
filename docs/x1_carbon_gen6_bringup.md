# ThinkPad X1 Carbon Gen 6 bring-up

The tested Lenovo 20KG0022US runs Windows on the internal NVMe drive. Leave the firmware boot order alone. Use F12 to select the UEFI USB device if Windows Boot Manager comes first. On this unit USB HDD already precedes Windows Boot Manager. With the stick connected, a reboot starts CorgOS again. The [Fedora and GRUB procedure](bare_metal_update.md) applies to the other test machines.

## Bluetooth diagnostics

For the [Linux comparison](bluetooth_linux.md), select a separate Linux live USB with F12. The existing CorgOS RAM stick and Windows entry provide no Linux boot target. Keep wired networking and both dongles available. The integrated Intel `8087:0a2b` needs its own cold-start trace. Check the secure download result and boot notification in the Intel driver before relying on HCI monitor output. The GPD's legacy `.bseq` patch does not exercise that path.

## Live boot and recovery

The release USB image keeps its root on the flash drive. For this machine use the RAM USB image. A fresh image contains one GPT partition with the EFI loader, kernel and compressed Live root. An older release stick refreshed with just the RAM image’s EFI partition retains its original second partition. The RAM boot leaves that filesystem unused. The RAM root disappears on reset. The installer and raw storage utilities are still present. Do not run an install, format a disk or mount the Windows volume for writing during bring-up.

The 0.3.0 trial on the Samsung stick used a single slot. Its 48 MiB EFI partition fits the compressed 52 MiB RAM root and kernel, but lacks space for a second full payload. Keep a separate recovery image. The trial booted with Ethernet, Intel 8265 Wi-Fi and three Bluetooth controllers visible. The Windows volume stayed unmounted.

Build an x86-64-v3 image in a separate output directory. Keep the image, its SHA-256 file and the payload directory printed by the builder together.

```sh
python3 tools/build_live_media.py -a x86_64 --ram-usb --out-dir target/x1-base
(cd target/x1-base/ram && shasum -a 256 -c corgos-ram-x86_64.img.sha256)
```

Once that build has booted on the machine, use its payload directory as A when building a trial. Replace the example path with the actual directory containing `slot.json`, `corgos` and `initrd.tar.gz`.

```sh
python3 tools/build_live_media.py -a x86_64 --out-dir target/x1-trial \
    --recovery-slot target/x1-base/ram/x86_64-REVISION-DIGEST
(cd target/x1-trial/ram && shasum -a 256 -c corgos-ab-x86_64.img.sha256)
```

1. Keep a separate, tested single-slot image. Both slots share the new EFI loader and FAT32 volume. A second stick also protects against a failed rewrite or broken loader.
2. Verify the removable device by capacity, USB identity and partition layout before writing. The `.img` is a whole-disk image and replaces the partition table. The `.esp` is just the FAT32 partition. Never write either to the internal drive. For an existing diagnostic stick, an ESP-only refresh requires an exact size match and a backup. Check the written bytes by reading them back, then eject the stick.
3. Boot the USB device. At the menu press **B** within five seconds to try the new system once. Enter or no key selects **A**. A single-slot image skips the menu. Confirm the revision on the login banner or with `uname -a`.
4. If the trial hangs, allow the watchdog to reset the machine. The boot configuration requests a 30-second hardware watchdog. A responsive kernel can continue feeding it even when a service stalls. Try Ctrl+Alt+Del from the keyboard. On the next USB boot let A start. Remove the stick to boot Windows.
5. Confirm `/dev/ram0 / ext2` in `/proc/mounts`. A new RAM boot may have a different SSH host key. Verify the machine and its key locally before trusting the new key.

The loader reads all files from the volume that launched it. The builder checks the recovery target, boot ABI and file hashes. The loader checks the selected configuration, kernel and initrd together with CRC32 before handing off to the kernel. A failed B read or checksum falls back to A. CRC32 detects copy errors. Use trusted images and verify the distribution hashes separately.

The keyboard menu keeps no state. For one unattended trial, the builder prints an optional command to run as host root on the test machine, `efivar set CorgosLiveTrial --hex XXXXXXXX`, using B's eight-digit CRC from `live.ini`. Verify the image and stick first. Read the variable back with `efivar get CorgosLiveTrial -g corgos`. Cancel a pending request with `efivar delete CorgosLiveTrial -g corgos`. A RAM USB loader with one-shot support consumes this CorgOS vendor variable before opening either slot. It automatically selects B only after confirming deletion and matching the CRC. A mismatched request leaves the keyboard menu available. A failed trial leaves A as the next default.

The v0.2.5 trial updated the stick while the X1 was running from RAM. The update checked AC power, the USB identity and size, both GPT copies, the original EFI partition and the unused USB root. It wrote only changed regions of the unmounted 48 MiB EFI partition, flushed the device, then verified the full EFI partition and rechecked both GPTs and the USB root. An interrupted write can damage both slots. Keep a verified recovery image off the stick.

Slot B booted `1d842d2` and consumed the trial request. Slot A stayed at `b757842` as the default. The internal Windows SSD remained read-only. RTL8153 Ethernet and Intel 8265 Wi-Fi each obtained a DHCP lease after the Wi-Fi profile was restored in RAM. The camera enumerated, and the CPU and scatter tests passed on the RAM root.

RAM USB skips boot-log collection and ESP crash archival. CorgOS can still use its own UEFI crash and reboot variables. [UEFI BootNext](https://uefi.org/specs/UEFI/2.10/03_Boot_Manager.html) selects a firmware boot entry once. Both slots use the same entry, so there is no need to modify BootNext, BootOrder, Windows BCD or the internal ESP.

## Physical boot record

| Build | Observation |
| --- | --- |
| `1177158` (v0.2.0) | The keyboard echoed input without a login prompt. |
| `8b79ca8` | The visible milestones stopped at `waiting for gfxd audiod`. Ctrl+Alt+Del rebooted it. The next boot recovered `shutdown_sync_failed` after 228,548 ms from UEFI. |
| `d39e98a` | Live RAM boot reached login. Nine daemons were ready with zero restarts. The desktop, keyboard, USB Ethernet and SSH worked. |

The working boot included the one-shot timer fix, bounded dependency waits for text login and HDA firmware stream shutdown before reset. The run did not isolate a single cause of the earlier stall. On the working boot, audio was ready at 0.662 s, graphics at 0.701 s, xHCI at 2.865 s, networking and VFS at 2.909 s, and the shell and SSH at 2.922 s and 2.923 s. The 44 MiB ext2 RAM root passed the startup check with zero errors and warnings. Both memory accounting deltas were zero.

### Unattended USB trial

With the RTL8153 hub plugged in at power-on, the loader from `8423130` selected B (`b757842`) once over A (`d39e98a`). The original stick's 48 MiB EFI partition was backed up, replaced and read back. Both GPTs and the unused 44 MiB USB root matched the originals. The internal NVMe device remained `ro-raw`. Firmware still reported USB HDD first and Windows Boot Manager second. B returned `EFI_NOT_FOUND` for `CorgosLiveTrial`. The next unattended boot into A was tested under OVMF.

The Ethernet link came up at 4.405 s, xHCI was ready at 4.716 s and POSIX at 4.775 s. SSH returned after about 20 seconds offline. The 30-second Intel watchdog was active. The previous UEFI record reported an orderly reboot of `d39e98a` after 4,293,475 ms, including CPU, interrupt, memory, I/O and network counters. The RAM root check reported zero errors and warnings.

Eight runs of `stresstest` passed all four phases on eight logical CPUs with zero reported page faults. All nine daemons stayed ready with zero restarts. Frame and DMA counts stayed at 909 and 1,694 pages, respectively. Both memory accounting deltas stayed zero. OS memory rose from 130.5 to 133.6 MiB on the first run and by another 76 KiB over the next four. The final three runs with profiling added 32 KiB. The measurements cover a short run. Stack snapshots resolved user frames, and `perf stacks 3` resolved kernel frames by image offset. Panel vblank counts advanced with zero FIFO underruns.

## Hardware observed on this unit

| Component | Observation |
| --- | --- |
| Processor and RAM | Core i7-8550U, CPUID `000806ea`, microcode `000000ea`, eight logical CPUs online, 16,161 MiB usable. Intel OC watchdog active. |
| Graphics | `00:02.0 8086:5917`, UHD Graphics 620. GOP 1920×1080 with stride 1920. Gen9 pipe A drove the internal panel with vblank interrupts. Desktop scale changed from 2 to 1. |
| Audio | `00:1f.3 8086:9d71`, Realtek ALC285 `10ec:0285`. Speaker pin 0x14, headphone pin 0x21, DAC 0x02, 48 kHz stereo 16-bit. Codec discovery and silent decoding verified. Speaker output still needs a listening test. |
| Internal disk | `04:00.0 17aa:0006`, Lenovo LENSE30512GMSP34MEAT3TA, 476.9 GiB. No matching CorgOS root. The driver reported read-only raw access. |
| USB | PCH `00:14.0 8086:9d2f` with 18 ports and Thunderbolt `3b:00.0 8086:15d4` with four. The `090c:1000` flash drive was bus 1 port 14, 29.8 GiB. |
| Ethernet | RTL8153 `0bda:8153` through a VIA `2109:0817` USB 3 hub on bus 2 port 3.3. The RTL8152 driver brought up DHCP, mDNS, DNS, time sync and SSH. Built-in Intel `00:1f.6 8086:15d8` remains unbound. |
| Wireless | `02:00.0 8086:24fd`, Intel Wireless-AC 8265/8275. Bluetooth `8087:0a2b` enumerated separately. |
| Other USB | Camera `5986:2115` and `06cb:009a` enumerated. The `0bda:0328` reader on port 15 timed out during SCSI probe after 1,003 ms. The external `2537:1081` bridge separately reported no media. |

### Physical camera inventory

On `c9468b9`, [Snout](snout.md) read the `5986:2115` camera as UVC 1.0, 480 Mbit/s, bus 1 slot 7. Interface 1 advertised 11 isochronous settings on endpoint `0x81`, from 192 to 3060 bytes per service interval. The camera advertised nine MJPEG and nine YUY2 modes. These include 640×480 MJPEG and 320×240 YUY2 at 30 fps. The shutter can stay closed for enumeration. The slot can change on another boot.

Root SSH requests for an absent test selector failed the active-console check for JPEG on `c9468b9` and PNG on `49a21ad`. Neither created a file. To check the sensor, run `snout --list` at the physical console, open the shutter, then try `snout --capture photo.jpg` and `view photo.jpg` from an ordinary account. On `49a21ad` or later also try `snout --capture photo.png` for the smaller YUY2 mode. Watch the camera light and check that it turns off. Keep the USB Ethernet adapter attached to exercise concurrent traffic. A mode listing alone does not verify a captured picture.

## Follow-up checks

Run these as root on the Live system. Keep the full log, firmware tables and network identifiers private.

```sh
uname -a
cat /proc/mounts
cat /proc/e2fsck
dmesg | grep previous
free -v
cat /proc/gfx
cat /proc/audio
cat /proc/usb
acpi battery
bark --list
```

* **Battery.** Build `d39e98a` reported no battery. On `b757842`, `acpi battery` and `/proc/battery` agreed on AC power and charging at 79% and 12,467 mV. Later samples reached 82% and 12,554 mV. It checks the controller, ports, bank selector and field layout before selecting the BAT0 telemetry bank. Compare percent, voltage and charging state with AC connected and disconnected. An unavailable sample includes a reason. The capacity units can vary, so the desktop uses the remaining-to-full ratio.
* **Audio.** On B, `bark --list` found all four tracks in the image. Each `bark --bench` completed in 24–31 ms without playback. Listen at low volume to check the speaker and headphone routes.
* **Networking.** Keep the RTL8153 attached for recovery. The 8265 [firmware startup test](#intel-wireless-ac-8265) stops after listening. The [station driver](#station-trial) supplies an interface to `netd` after WPA2 authorization.
* **Card reader.** On B the `0bda:0328` reader again timed out after 1,002 ms during SCSI initialization. This does not establish whether a card was present. Log the failing SCSI command and transfer phase, then compare cold boots with and without a card. The separate Norelsys device reported no media.
* **Display and USB.** Try a 30 Hz external screen, switch back to the integrated panel, and check the console on another VT. Reconnect the external hub with network traffic active. Compare `free -v` and the display and USB reports before and after. Preserve the Intel port settling period and the dock's AUX retry behavior. Repeated unrelated interrupts must leave a due timer armed.

## Intel Wireless-AC 8265

The 8265 needs a different firmware image and load sequence from the GPD's 7265D. The X1 uses [API 36](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/cfg/8000.c) and a [two-processor upload](https://codebrowser.dev/linux/linux/drivers/net/wireless/intel/iwlwifi/pcie/gen1_2/trans.c.html#715). The pinned linux-firmware release is `20251021`, version `36.c8e8e144.0`. The driver checks the 2,432,528-byte image and its SHA-256 before using it. The loading test needs no Wi-Fi credentials.

Keep a working recovery slot and an independent wired connection. Substitute the tested payload directory for the example. These commands build files locally and leave the stick alone.

```sh
cargo test --release --frozen -p corgos_wifi approved_8265_api36_upload_plan
python3 tools/build_live_media.py -a x86_64 --out-dir target/iwl-media \
    --recovery-slot target/x1-base/ram/x86_64-REVISION-DIGEST --iwl8265-probe
(cd target/iwl-media/ram && shasum -a 256 -c corgos-ab-x86_64.img.sha256)
```

The builder adds `iwl8265_probe = true` only to B's `live.ini`. It includes the firmware and license in the new root, leaving A's payload unchanged. Slot A uses station mode. After a trial check `uname -a`, `dmesg | grep 8265`, `cat /proc/daemons`, `free -v` and `ip route`.

The probe follows Intel's [two-stage startup](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireless/intel/iwlwifi/mvm/fw.c). Look for `INIT ALIVE`, the NVM summary and the number of calibration blocks. After a confirmed stop with PCI DMA disabled, the driver loads the runtime image on fresh rings. Look for `RUNTIME ALIVE`, `paging enabled`, `PHY configured` and a second confirmed stop. An unconfirmed stop keeps DMA pages pinned until reboot. If a stage fails, record the stage, opcode and section.

Before the second stop the driver can listen once on channels 1, 6 and 11. It requires location-aware regulation and checks each channel against both the NVM and the card's current regulatory profile. A completed passive scan reports the number of channels requested and the number of valid beacons received. Multiple beacons can come from the same access point. No names or addresses are logged. The probe sends no probe requests, does not associate and leaves DHCP to the wired interface.

### Physical trial results

On `eaea077`, firmware `36.c8e8e144` completed 11 upload chunks and reached `INIT ALIVE` with the radio enabled. The first NVM read failed because the card did not echo the section number. With command sequence and offset matching in `c9468b9`, the driver reached optional section 11, which returned status `0x0100` and the requested length. Both trials stopped the card and disabled PCI DMA. The wired default route remained on `usb0`. The second boot had ten ready daemons with no restarts, 1694 DMA pages and zero accounting deltas.

On `49a21ad`, the driver used the verified hardware address when the optional override was unavailable. NVM version `0x101b` reported antenna mask `0x33` and 46 channels. Calibration produced 17 blocks in 62 ms. Runtime firmware started, enabled paging, replayed all 17 blocks and configured the PHY. The passive sweep heard **12 beacons on three channels**. The same access point can send several beacons. INIT stopped after 136 ms and runtime after 484 ms. Both stops confirmed PCI DMA disabled. The system returned to 1694 DMA pages. All ten daemons stayed ready with zero restarts. The filesystem check was clean and the internal NVMe drive remained read-only.

### Station trial

Both A and B enable the 8265 station by default on x86-64 media with network firmware. This also applies to the standard ISO, USB and installed system. A reused recovery payload must already contain the driver and firmware. Keep the RTL8153 attached while checking Wi-Fi. Use `--iwl8265-probe` only for a diagnostic boot of B. It replaces station mode for that slot.

After boot, use `sudo nano /etc/wifi.conf` on the RAM root. Give the `[iwl8265]` section an `ssid` and a `psk` as described in `man 5 wifi.conf`. Keep the file root-owned with mode `0600`. Never include it in the USB image. The driver waits for a valid WPA2-Personal profile before starting DMA and checks again every three seconds. It reads the profile again on reconnect.

Check `sudo dmesg | grep 8265`, `ip addr` and `ip route`. The probe shuts down after listening. Station mode publishes the link to `netd` after WPA2 authorization. Confirm a DHCP lease on `wlan0` separately from `usb0`. A failed DMA stop pins the buffers until reboot.

With a trusted TLS test peer, run `sudo stresstest --https8 https://192.0.2.10:8443 128 --nic usb0 --nic wlan0` using the peer's actual IP address. Requiring both interfaces prevents a wired-only result when the radio is down. Compare each interface alone with the simultaneous run. The 8265 uses a 20 MHz channel and software CCMP. For protected unicast data the driver tries higher OFDM and HT20 rates common to the beacon and association response. Failed transmissions or excessive retries lower the rate.

After an HT association with WMM, the access point can request immediate Block Ack for incoming traffic. The driver authenticates each MPDU, buffers up to 64 frames per traffic identifier and waits up to 40 ms for gaps. Outgoing data still uses single MPDUs. During sustained transfers check the 8265 TX reports in `sudo dmesg`. The `rx_ba` and `ba_refused` counts track agreements started and requests declined. The `ba_frames` count tracks incoming protected frames processed under an agreement, and `ba_timeouts` counts releases after a gap expired. An agreement alone does not establish how many frames the access point aggregated.

On `c0e8697` the ThinkPad started `usb0` and SSH with no profile present. After provisioning the RAM root, INIT and runtime completed. A firmware regulatory update (notification `0xc9`) interrupted the passive sweep. Both station TX queues were empty and the driver confirmed PCI DMA was off. No Wi-Fi lease was obtained.

Five consecutive wired-only HTTPS runs used eight simultaneous downloads and eight uploads, each 8 MiB. Median payload rates were **588.1 Mbit/s RX** and **531.1 Mbit/s TX**. Each run transferred 64 MiB each way. All 80 requests completed, and the frame and DMA page counts stayed constant between runs. The rates include the TLS handshake and the path through the LAN peer.

On `ca1ef23` the firmware refreshed the regulatory profile and the station selected channel 7. The driver then rejected the association time event. On `2ff5b2d` the driver matched the event identifier with a successful start notification. WPA2 authorization completed and DHCP assigned separate addresses to `wlan0` and `usb0`. The TLS peer saw all eight uploads and eight downloads from each address. No Wi-Fi profile, benchmark certificate or test host key was installed on the persistent root.

On `3f603c8` a 5 GHz profile for the network used by the [XPS 9370 on channel 153](xps_9370_bringup.md#choosing-a-band-on-the-qca6174) produced no match in two scans. Both `NVM station channels` and `eligible channels` listed only channels 1 through 11. Check these lists before investigating authentication. The driver never attempted WPA2 on channel 153. Restoring the 2.4 GHz profile in RAM during retry brought up `wlan0` on channel 7 without a reboot. Both adapters received DHCP leases.

On `5ec7b51` the station included valid 20 MHz channels in its passive scan even when the NVM did not permit active probing. It still required firmware regulatory approval before transmission. On `154e0ff` channel 153 appeared in all three scans. Only the third captured a matching beacon. The station completed WPA2, obtained a lease and negotiated receive Block Ack. The 130 Mbit/s figure in the boot log is a transmit rate ceiling. It does not measure payload throughput.

### Simultaneous traffic on the 8265 and RTL8153

The table shows median HTTPS payload rates in Mbit/s across three runs per row. Each interface used eight uploads and eight downloads. Sizes are per worker. All 32 transfers started together. The first two rows compare the same workload. Larger Ethernet transfers keep the faster adapter busy longer.

| Build | Ethernet / Wi-Fi KiB | Ethernet RX | Ethernet TX | Wi-Fi RX | Wi-Fi TX |
|---|---:|---:|---:|---:|---:|
| `2ff5b2d` fixed rate | 512 / 512 | 416.8 | 144.3 | 3.0 | 3.3 |
| `3f603c8` adaptive | 512 / 512 | 469.9 | 117.8 | 8.4 | 9.0 |
| `3f603c8` adaptive | 32768 / 512 | 661.4 | 779.0 | 7.5 | 8.2 |
| `154e0ff` HT20, channel 153 | 8192 / 512 | 813.2 | 508.5 | 45.2 | 17.2 |
| `067a534` shorter interrupt delay, warm link | 8192 / 512 | 805.1 | 552.9 | 45.5 | 16.7 |
| `54e9631` batched TX notifications | 8192 / 512 | 799.7 | 584.3 | 46.0 | 17.0 |
| `54e9631` batched TX notifications | 32768 / 2048 | 868.3 | 792.1 | 57.0 | 20.5 |

For the 512 KiB Ethernet transfers, connection setup takes a large share of the test time. To repeat the longer simultaneous workload, run `sudo stresstest --https8 https://192.0.2.10:8443 2048 --nic usb0=32768 --nic wlan0` with the address of your trusted test peer. The 8265 currently supports HT20 and single-frame transmission. Wider channels and VHT are still open work.

The [SCP test](stress_scp.md) ran three uploads and three downloads per interface, with 4096 KiB files over Ethernet and 128 KiB over Wi-Fi. All 24.75 MiB matched. All ten daemons stayed ready with zero restarts. Frame and DMA allocations remained at 1167 and 2159 pages respectively, and both memory accounting deltas were zero.

Stack samples on `3f603c8` frequently landed in Wi-Fi transmit and completion processing. Earlier wired-only samples on `2ff5b2d` often landed in `netd`, including kernel page release and mapping work. Frequent context switches could postpone sampling in these builds. Repeat the profile on a build with the scheduler deadline fix before comparing percentages.

On `154e0ff` a separate Wi-Fi-only run with 2048 KiB per worker reached 49.6 Mbit/s RX and 19.7 Mbit/s TX. In a 15-second sample of mixed and wireless transfers, `perf stacks 15 --hz 997` attributed 48% of busy samples to `iwlwifid`. Two device status reads in the service loop accounted for about half of those samples. The comparison with earlier runs also changes band and access point conditions.

On `067a534` the driver reduced the interrupt delay after WPA2 authorization, checked for late completions before sleeping and limited waits to 2 ms with TX outstanding. In the same Wi-Fi-only workload, the warmed link reached 52.2 Mbit/s RX and 20.7 Mbit/s TX. Total system interrupts rose from 7,559 to 12,965 during these runs. On `54e9631` the driver also publishes up to 32 queued data descriptors with one register write. This does not aggregate frames over the air.

The three longer runs on `54e9631` completed all 96 transfers. A separate Ethernet-only run with 32768 KiB per worker reached 925.8 Mbit/s RX and 825.0 Mbit/s TX. The final 8265 report during the test showed 85,283 acknowledged frames, two failed transmissions, two receive Block Ack agreements, zero receive drops and zero reorder timeouts. All ten services stayed ready with zero restarts. Both memory accounting deltas in `free -v` were zero.

## Regression tests

`python3 tools/test_live_install.py` boots both RAM slots under OVMF. The test sets the one-shot request in a separate Live ISO boot, starts B unattended, checks that the variable is gone and starts A unattended with the same firmware store. It also tries B from the keyboard, checks the next default boot and corrupts B's compressed archive to exercise recovery to A. Each run must mount the RAM root and leave a separate disk byte-for-byte unchanged.
