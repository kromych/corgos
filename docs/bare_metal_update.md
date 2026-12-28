# Updating a dual-boot CorgOS installation

These steps apply to the [Dell XPS 13 9370](xps_9370_bringup.md) and [GPD MicroPC](gpd_micropc_bringup.md). Keep Fedora first in firmware and in GRUB. Test one updated machine at a time. A change to BootInfo, the syscall ABI or the userspace executable format can require replacing the loader, kernel, embedded initrd and user programs together.

| Machine | Build | Fedora recovery | One-shot CorgOS boot | CorgOS root as seen from Fedora |
| --- | --- | --- | --- | --- |
| XPS 9370 | x86-64-v3 | Boot0003, Intel OC watchdog | `efibootmgr -n 0002` | `/dev/nvme0n1p5`, 32 GiB, CorgOS GPT type |
| GPD MicroPC | x86-64-v2 | Boot0001, ACPI WDAT | `grub2-reboot 'CorgOS-BareMetal'` | `/dev/sda4`, 16 GiB, CorgOS GPT type |

The identifiers above describe these installations. Verify the current values before using them. The GPD firmware can ignore UEFI BootNext.

The XPS keeps its original 2 GiB root on p4 for rollback. The [XPS boot layout](xps_9370_bringup.md#boot-layout-and-safety-controls) explains how to distinguish the two. Check the configured `root_part_guid` against the actual GPT before an update. Both filesystems contain a valid installation and the partition numbers are out of disk order.

For the Windows [ThinkPad X1 Carbon Gen 6](x1_carbon_gen6_bringup.md), use a removable Live RAM image with F12. Leave the internal drive and firmware boot order alone.

## Before writing

1. Run the commit checks and boot the exact release files in disposable QEMU images. Use the matching instruction set. Check installation, both internal drivers and the interactive console separately. Keep the manifest with the SHA-256 of each file.
2. In CorgOS, check the host, uptime, daemon status and root mount. Finish outstanding work, run `sync` and use `reboot` to return to Linux. Avoid `--save-log` during a one-shot trial since it can rearm BootNext.
3. In Fedora, check the SSH host key, power, free space, `efibootmgr`, `grub2-editenv - list` and the chainloader path. Stop on a pending one-shot entry or an unexpected default. Save the boot settings and a GPT dump.
4. Match the ESP and root by PARTUUID, partition type, label, exact byte size, 512-byte logical sectors and filesystem. Check that the root is unmounted. The old GPT name `CorgOS-Scratch` denotes real persistent data on both laptops. Run Linux `e2fsck -fn` on the unmounted root and stop if it reports errors.
5. Save a root-only copy of `EFI/CORGOS` and a complete root partition image on a different filesystem. Compare every byte against the originals and record checksums. These backups contain private keys and user data. Keep them together through the final boot.

## Candidate and trial

1. Use a working copy of the root backup. Mount it with `nodev,nosuid,noexec`. Preserve local accounts, SSH keys, Wi-Fi, firmware and startup files. Check that each destination is a regular file with one link under trusted directories. Install the release binaries, symbols and manuals together. The startup checker runs in `vfsd` from the kernel's embedded initrd. Replacing `/bin/e2fsck` alone leaves that checker unchanged. Archive any obsolete fixed-address CorgOS binaries privately. Servers now start from the embedded initrd. Keep the Linux probe under `/linux/bin`.
2. Match the image builder's modes. Set root-only apps and `/etc/syms` to `0700`, symbol files to `0600` and ordinary apps to `0755`, all owned by root. The startup checker runs before account provisioning. If present, `/etc/rc.sh` should be root-owned, single-link and mode `0644` or `0755`. SSH starts independently of console login.
3. Preserve the machine-specific display and log settings. Set a single `root_part_guid` to the actual root PARTUUID. Check the INI for valid syntax, no NULs and at most 4096 bytes. The loader reads the configuration before arming the hardware watchdog. Use `watchdog_sec = 30`, `panic_reboot = true` and a temporary `auto_reboot_sec = 420`. Keep debugger waits, fault injection and boot-log collection off. A kernel timer can force a reset even when userspace hangs and the kernel is still petting the watchdog.
4. Verify the hashes, unmount the copy and run `e2fsck -fn` again. Revalidate hardware identity, unmounted state and unchanged originals. Stage and compare the new loader, kernel and INI under `EFI/CORGOS`. Update only the designated root partition. Compare it to the complete working image before replacing the staged EFI files at their final names. Leave the partition table, Fedora and `EFI/BOOT` untouched.
5. Verify the files after syncing. Request a single boot using the table above, read the one-shot setting back and reboot. Keep enough time for an orderly shutdown before the timer expires.

## Acceptance and recovery

Check `uname -a`, `uptime`, `e2fsck`, `dmesg`, `/proc/mounts` and `/proc/daemons`. Confirm the hardware watchdog and trial timer, the persistent root, the previous shutdown counters, device placement and a clean permission scan. Check `/proc/stacks`, `perf stacks 2`, `iostat`, and `free -v` before and after load.

Run `sudo e2fsck` from an administrator account or read `/proc/e2fsck` as root. Both show the same read-only startup report. Require `status=clean errors=0 warnings=0` before removing the trial timer. If the scan reports `incomplete`, record the warning, inode count, reads and elapsed time. A zero error count alone says nothing about the unscanned part of the tree. Keep the recovery boot available and check the unmounted root in Fedora.

Verify that `/stress_io` and `/stress_d16` are unused. Run `stresstest` and `stresstest --disk16 2048` serially. Check each result and cleanup before repeating. Older shells can interpret `&&` as background execution. Run the complete account-modifying POSIX suite only on disposable roots. Use `posixtest --layout-1` with a shell that propagates exit status for a non-persistent ASLR check.

Sync and reboot into Fedora. Recheck the unmounted filesystem, file hashes, modes, boot order and GPT. After a successful trial remove only the temporary timer, keep the hardware watchdog enabled, sync, verify and boot once more. Check the recorded previous uptime and counters after this boot.

On failure, allow the one-shot entry to clear and return to Fedora. Keep the failing image and logs for diagnosis. Verify the machine, partition and backup checksums before restoring the matching root and EFI set with the root unmounted. Repeat the byte comparison and offline check. If firmware never reached the watchdog, local intervention may be needed. A timed reset cannot guarantee filesystem consistency.

If SSH reports a changed host key, stop before sending credentials. Reach Fedora through its own pinned identity. Compare the backed-up public key fingerprint to the original CorgOS pin and verify the private file against the clean backup without printing it. Keep a separate, verified image of the failed trial even when the offline check reports errors. Recover from the last verified clean copy and preserve user data before trying another boot. Leave the client pin unchanged. An unreadable or mismatched host key now stops the listener at startup.
