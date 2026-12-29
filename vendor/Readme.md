# Rust dependencies

Cargo reads registry packages from `crates/`. Each directory contains the source, notices, and checksum manifest supplied by `cargo vendor`. The local `aynid` engine lives outside that directory. The `valuable` 0.1.1 archive omits its MIT notice, so [a copy](licenses/valuable-0.1.1-LICENSE) comes from the [upstream revision recorded in the package](https://github.com/tokio-rs/valuable/blob/9efc29b6e58cef28f6566a47aa7e142a55fead77/LICENSE).

## Refresh the sources

From the repository root, use a temporary working directory for the online update so Cargo reads the registry without the local source override. Review the lockfile before replacing the generated tree. For a single crate, add `-p NAME` to `cargo update`.

```sh
root="$PWD"
scratch="$(mktemp -d)"
(cd "$scratch" && cargo update --manifest-path "$root/Cargo.toml")
rmdir "$scratch"
git diff -- Cargo.lock
```

After reviewing the changes, run the following commands from the repository root. The refresh script removes an SSH private key shipped as test data in `pem-rfc7468` 1.0.0. Its line-width test uses inert text with the same wrapping. Only the test and its file checksums change. The library code and registry archive checksum stay intact.

```sh
python3 tools/vendor_crates.py
python3 tools/gate.py --mode commit
git add Cargo.lock vendor/crates
```

Commit manifest changes and any additional notices with the corresponding update. To confirm that a checkout needs no registry cache, run the gate with `CARGO_HOME` set to an empty directory and the Rust toolchain already installed.

## Matrix devices

The default `matrix-device` feature uses [vodozemac 0.11.2](matrix/vodozemac/) and [matrix-pickle 0.2.3](matrix/matrix-pickle/) under [Apache-2.0](matrix/vodozemac/LICENSE). The same terms cover the matrix-pickle-derive 0.2.3 proc macro. [base64 0.23.1](matrix/base64/) offers [MIT](matrix/base64/LICENSE-MIT) and [Apache-2.0](matrix/base64/LICENSE-APACHE). The registry package r-efi 7.2.0 also offers the Apache-2.0 option.

Run `python3 tools/vendor_matrix.py` to reproduce these three library subsets. Pass `--cache DIR` to use local crate archives. The script checks the archive SHA-256 values, omits upstream programs and test fixtures, applies [the freestanding build patch](../tools/matrix-no-std.patch) and checks the resulting source digest. The patch uses core, alloc, no_std_io2 and a keyed hash table. It seeds rand's StdRng through getrandom, backed by the kernel random source on CorgOS. The device library uses the upstream signing and Olm APIs for device authentication and key delivery. Megolm protects call notifications and declines in encrypted rooms.

The registry refresh also removes test vectors and benchmarks containing key fixtures from ed25519, ed25519-dalek, hpke and x25519-dalek. Verify both trees with `python3 tools/check_vendor.py`. Run `cargo test --frozen -p corgos_matrix_device` after any change.

## Network firmware

The x86-64 images carry unmodified files from [linux-firmware 20251021](https://gitlab.com/kernel-firmware/linux-firmware/-/tree/20251021). See its [WHENCE](https://gitlab.com/kernel-firmware/linux-firmware/-/blob/20251021/WHENCE) for the mapping between devices, versions and licenses. The separate terms below apply to these files.

| Device | Files in `firmware/` | Terms |
| --- | --- | --- |
| Intel Wireless-AC 7265D and 8265 | `iwlwifi-7265D-29.ucode` and `iwlwifi-8265-36.ucode` from upstream `intel/iwlwifi/` | [Intel](firmware/LICENCE.iwlwifi_firmware) |
| Qualcomm Atheros QCA6174 hw3.2 | `ath10k/QCA6174/hw3.0/firmware-6.bin` and `board-2.bin` | [Qualcomm Atheros](firmware/LICENSE.QualcommAtheros_ath10k) and [firmware notices](firmware/ath10k/QCA6174/hw3.0/notice_ath10k_firmware-6.txt) |
| Qualcomm Atheros QCA9377 hw1.1 | `ath10k/QCA9377/hw1.0/firmware-6.bin` and `board-2.bin` | [Qualcomm Atheros](firmware/LICENSE.QualcommAtheros_ath10k) and [firmware notices](firmware/ath10k/QCA9377/hw1.0/notice_ath10k_firmware-6.txt) |
| Realtek RTL8168F Ethernet, XID `0x480` | `rtl_nic/rtl8168f-1.fw` | [Realtek](firmware/LICENSE.r8169) |

The [XPS 8930](../docs/xps_8930_bringup.md) uses the PCIe QCA9377 API 6 image and a Dell board record in the API 2 archive. Both Qualcomm devices use identical upstream notice text. The Realtek file is a PHY patch. CorgOS packages these files for bring-up. The drivers still need support for the QCA9377 radio and for applying the RTL8168F patch.

Keep the binaries unchanged and distribute the notices with them. The Qualcomm Atheros files are for use only with Qualcomm Atheros chipsets. The builder and commit gate verify each size and SHA-256 in [wifi_firmware.py](../tools/wifi_firmware.py). When updating a release, check the notices as well as the binaries and run the host Wi-Fi and Live installation tests. The 8265 driver also checks its specific release before DMA.

### USB Bluetooth firmware

[bluetooth.json](firmware/bluetooth.json) records the upstream release, paths, byte counts and SHA-256 digests of the Bluetooth files, including the shared Qualcomm Atheros license. The x86-64 builder verifies the manifest and each input before compiling embedded firmware. Development and Live images include the corresponding notices in `/usr/share/licenses/corgos`. The Live builder also installs the manifest, firmware and notices in `/lib/firmware` unless `--no-network-firmware` is set. This option leaves embedded firmware and its notices intact. ARM images omit this bundle.

| USB device | Required controller information | Files relative to `firmware/` | Terms |
| --- | --- | --- | --- |
| [ThinkPad X1 Carbon Gen 6](../docs/x1_carbon_gen6_bringup.md), `8087:0a2b` | Intel platform `0x37`, variant and device revision `11/5` or `12/16` in decimal | Matching `intel/ibt-11-5` or `intel/ibt-12-16` pair with `.sfi` and `.ddc` extensions | [Intel Bluetooth](firmware/LICENCE.ibt_firmware) |
| [Dell XPS 13 9370](../docs/xps_9370_bringup.md), `0489:e0a2` | QCA Rome with standard NVM and ROM `00000200`, `00000201`, `00000300` or `00000302` in hex | `qca/rampatch_usb_<ROM>.bin` and `qca/nvm_usb_<ROM>.bin` | [Qualcomm Atheros](firmware/LICENSE.QualcommAtheros_ath10k) and [Bluetooth notices](firmware/qca/NOTICE.txt) |
| TP-Link UB500, `2357:0604` | RTL8761BU, manufacturer 93, HCI and LMP versions `0a`, revision `000b`, subversion `8761`, ROM 0 or 1, project 14, key ID 0 | `rtl_bt/rtl8761bu_fw.bin` and `rtl_bt/rtl8761bu_config.bin` | [Realtek](firmware/LICENCE.rtlwifi_firmware.txt) |

The [Intel and Qualcomm selector](../corgos/usb/src/bt_firmware.rs) requires a single matching revision report. It returns no files for unknown revisions, ambiguous reports or boards that need regional or board-specific configuration. The [Intel](https://codebrowser.dev/linux/linux/drivers/bluetooth/btintel.c.html#2035) and [QCA](https://codebrowser.dev/linux/linux/drivers/bluetooth/btusb.c.html#3297) driver references describe the revision fields.

The [Realtek loader](../corgos/usb/src/bt_realtek.rs) follows the [Linux Realtek Bluetooth driver](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/bluetooth/btrtl.c) for the USB transport. Select the current USB device before probing. A probe only reads version, ROM and project information. Explicit programming selects the corresponding patch from the pinned project 14 image, appends the USB configuration in transit and checks the firmware version after transfer. It skips a controller already reporting `dfc6d922` and refuses other firmware revisions. The two upstream files are distributed unchanged. Run `cargo test --release --frozen -p corgos_usb bt_realtek` to replay both ROMs offline.

For updates, take each file unmodified from the same path in the pinned linux-firmware release. Check WHENCE, include all required notices, refresh the manifest and pin its byte count and SHA-256 in [wifi_firmware.py](../tools/wifi_firmware.py). Run `python3 tools/test_wifi_firmware.py` and `cargo test --frozen -p corgos_usb bt_firmware` offline. The [Live installation test](../tools/test_live_install.py) checks file ownership, permissions and digests on the Live and installed systems.

## Snout media libraries

Snout builds freestanding C sources with Clang and archives the objects with LLVM's `llvm-ar` (the Rust `llvm-tools` component) or the system archiver. Builds and tests work offline. The compressed files in [rtc](rtc/) contain source and headers only. Each upstream notice is distributed alongside the bundle and copied into `/usr/share/licenses/corgos/` in boot images.

| Library | Use | Terms |
| --- | --- | --- |
| [Mbed TLS 3.6.8](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8) | DTLS 1.2 with ephemeral P-256 certificates, SRTP provider and GCM frame protection | [Apache-2.0 option](rtc/mbedtls-3.6.8-LICENSE) |
| [libSRTP 2.8.3](https://github.com/cisco/libsrtp/tree/v2.8.3) | SRTP and SRTCP | [BSD](rtc/libsrtp-2.8.3-LICENSE) |
| [libvpx 1.17.0](https://github.com/webmproject/libvpx/tree/v1.17.0) | Generic, single-threaded VP8 encoding and decoding | [BSD](rtc/libvpx-1.17.0-LICENSE), [patent grant](rtc/libvpx-1.17.0-PATENTS) |
| [Opus 1.6.1](https://opus-codec.org/) | Fixed-point voice encoding and audio decoding | [BSD](rtc/opus-1.6.1-LICENSE) |

Run `python3 tools/vendor_rtc.py` and `python3 tools/vendor_opus.py` to refresh the source subsets from the exact upstream releases. The scripts verify the original archives and omit programs, keys and test data. Review the generated file lists, generated configuration, notices and compressed SHA-256 values against `tools/rtc_sources.py` and `tools/opus_sources.py`. The build and the commit gate verify the packaged digests. Run the host codec tests and both guest builds after changes.
