# Dell XPS 13 9370 regression plan

The [bring-up record](xps_9370_bringup.md) covers the working console, input, watchdog, NVMe, wired network and Wi-Fi. For an existing installation, follow the [dual-boot update and recovery procedure](bare_metal_update.md). The machine already has two CorgOS roots.

## Before a trial

- Verify the [boot layout](xps_9370_bringup.md#boot-layout-and-safety-controls) against the live GPT and `root_part_guid`. The recorded active root is the 32 GiB `CorgOS-Root` on p5. Preserve the original 2 GiB `CorgOS-Scratch` on p4 for rollback.
- Preserve Fedora as the default boot entry. Check recovery access and the Intel watchdog before using a one-shot boot.
- Run the [installation checks](release_030.md#installation-checks) against disposable disks. On the laptop, inspect the installer’s disk and partition list without committing an installation. Updating the installed system needs no repartitioning.

## After boot

| Area | Regression check |
| --- | --- |
| Console and input | Check the 3840×2160 GOP display and built-in i8042 keyboard before relying on USB or SSH. Switch consoles and confirm input follows the active login. |
| NVMe | Compare the selected range in `/proc/nvme` with the intended GPT partition. Check that the installed system exposes only the selected root through `nvmed`. Review filesystem checks and startup logs. |
| USB and Ethernet | Use the right-side USB-C port for the RTL8153 recovery path. Verify DHCP and SSH. Check that hot-plugging another USB device leaves wired access usable. |
| Wi-Fi | Record the [QCA6174 band and channel width](xps_9370_bringup.md#choosing-a-band-on-the-qca6174) and verify transfers over the wireless interface. Keep the Ethernet recovery path available. |
| Bluetooth | Identify the integrated Qualcomm controller and each dongle before the [radio tests](bluetooth_plan.md#release-criteria-for-030). Record native results separately from the [Fedora reference](bluetooth_linux.md). |

Record the build, selected partition, peripheral topology and any regression. Confirm the next normal boot still reaches Fedora.
