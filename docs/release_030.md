# CorgOS 0.3.0 release requirements

Track the candidate in the [v0.3.0 milestone](https://github.com/kromych/corgos/milestone/2). Bluetooth and installation on internal disks are the headline changes. The candidate includes PawPost for desktop and terminal mail, Howl recording and Intel 8265 Wi-Fi enabled by default in both Live RAM boot slots. Native Bluetooth playback in Bark and headset recording in Howl remain release requirements.

## What must pass

| Area | Acceptance criteria |
| --- | --- |
| [Bluetooth controllers and input](https://github.com/kromych/corgos/issues/84) | Run the host models, both guest architectures and software controllers before testing hardware. Identify integrated radios and dongles. Verify cold and warm firmware startup, scan, pairing, encrypted reads, reconnect and detach. Check keyboard and mouse access from the active console. |
| [Concurrent radios](https://github.com/kromych/corgos/issues/88) | Exercise all 15 pairs from the six-radio set and run disjoint pairs simultaneously. Record stalls, timeouts and recovery. Check USB progress and Wi-Fi on both bands. |
| [Bark playback](https://github.com/kromych/corgos/issues/93) | Demonstrate mixed stereo playback over A2DP with SBC on a physical headset. Check pause, resume, routing, disconnect and resource release. Playback must leave the microphone closed. |
| [Howl recording](https://github.com/kromych/corgos/issues/94) | Capture the selected headset microphone over HFP with explicit consent. Check WAV and MP3 playback, stop, cancellation, automatic revocation and profile switching. Verify duplex transport before qualifying Snout calls. |
| [PawPost](https://github.com/kromych/corgos/issues/92) | [Verify](pawpost_testing.md#reproduce-the-checks) both clients against local TLS fixtures. Save, reply and send binary attachments. Test cancellation, conflicts and uncertain delivery. Report authenticated provider tests separately from TLS handshakes. |
| [Installation](https://github.com/kromych/corgos/issues/90) | Exercise AHCI, NVMe, VirtIO and USB. Verify explicit placement, passwords, aborts, loader preservation, both GPT copies, GUID-pinned boot and unrelated partitions. Check the disk list on laptops without changing their contents. |
| [ThinkPad Wi-Fi](https://github.com/kromych/corgos/issues/91) | Verify both RAM slots, persistent media and the optional diagnostic probe. On the X1, test Ethernet with no profile, then wireless association, reconnect and concurrent traffic. |

## Local playback and Bluetooth access

Use a standard build for the local login and SSH checks. Run the following on the x86-64 binaries and repeat the audio, microphone and Bluetooth tests with `-a aarch64` on the matching build.

```sh
python3 tools/test_audio.py
python3 tools/test_mic.py
python3 tools/test_bark_doom.py --mix-only
python3 tools/test_bluetooth.py -a x86_64 --daemon
python3 tools/test_mail.py -a x86_64 --skip-build
python3 tools/test_ssh_login.py -a x86_64
```

Verify playback as an ordinary local user, including two players on different consoles and real PCM submission from the desktop. Check that the user can adjust volume and operate Bluetooth in the foreground. Remote root must be unable to do either with a standard image. Repeat the SSH check with a separate [lab image](bluetooth_linux.md#optional-ssh-access-in-test-images), then rebuild and retest without the flag. Both variants must keep capture and wireless input activation local.

The [Sony trial](bluetooth_linux.md#sony-wh-1000xm4-on-the-dell) establishes the Linux reference for profile switching. Keep the native A2DP and HFP checks open until CorgOS drives the radio.

## Installation checks

Run from the repository root with the x86-64 UEFI firmware files available. These tests use temporary QEMU disks. On Linux with KVM, append `--kvm` to the three test commands.

```sh
python3 tools/build_live_media.py -a x86_64
python3 tools/test_internal_install.py
python3 tools/test_internal_storage.py
python3 tools/test_live_install.py --skip-build
```

Repeat the release checks on a single integrated revision. Record the build, controller and firmware versions, and any missing hardware coverage. Merge and tag only after CI and the release requirements pass.

## Laptop checks on 343e303

Both machines booted the x86-64-v3 candidate after [CI passed](https://github.com/kromych/corgos/actions/runs/52656186017). A private source checkout had restricted access to the bundled manuals. The test images use mode `0755` for the four manual directories and `0644` for the 105 pages. The executables and file contents matched the original build.

- **Dell XPS 13 9370.** The [existing installation](bare_metal_update.md) passed a full 32 GiB readback and a timed trial. The offline check verified both build jails, home directories, account settings and the separate rollback partition. The second boot passed with the trial timer removed and Fedora still first in the normal boot order.
- **ThinkPad X1 Carbon Gen 6.** The [single-slot USB](x1_carbon_gen6_bringup.md#live-boot-and-recovery) passed full EFI partition readback. The partition tables and second partition matched their originals. Ethernet and Wi-Fi came up after reboot. All 105 manual pages had the expected permissions.

These checks exercised updates to existing media. Fresh installation and partition placement have separate QEMU tests. Both laptops listed three Bluetooth controllers and enforced the console access rules. See the [radio test results](bluetooth_plan.md#candidate-results) for the pairing coverage.
