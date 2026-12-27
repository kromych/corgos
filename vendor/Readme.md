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

## Wi-Fi firmware

The x86-64 images carry unmodified files from [linux-firmware 20251021](https://gitlab.com/kernel-firmware/linux-firmware/-/tree/20251021). See its [WHENCE](https://gitlab.com/kernel-firmware/linux-firmware/-/blob/20251021/WHENCE) for the mapping between devices, versions and licenses. The separate terms below apply to these files.

| Device | Files in `firmware/` | Terms |
| --- | --- | --- |
| Intel Wireless-AC 7265D and 8265 | `iwlwifi-7265D-29.ucode` and `iwlwifi-8265-36.ucode` from upstream `intel/iwlwifi/` | [Intel](firmware/LICENCE.iwlwifi_firmware) |
| Qualcomm Atheros QCA6174 hw3.2 | `ath10k/QCA6174/hw3.0/firmware-6.bin` and `board-2.bin` | [Qualcomm Atheros](firmware/LICENSE.QualcommAtheros_ath10k) and [firmware notices](firmware/ath10k/QCA6174/hw3.0/notice_ath10k_firmware-6.txt) |

Keep the binaries unchanged and distribute the notices with them. The Qualcomm Atheros files are for use only with Qualcomm Atheros chipsets. The builder and commit gate verify each size and SHA-256 in [wifi_firmware.py](../tools/wifi_firmware.py). When updating a release, check the notices as well as the binaries and run the host Wi-Fi and Live installation tests. The 8265 driver also checks its specific release before DMA.
