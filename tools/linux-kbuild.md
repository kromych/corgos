# Linux kernel build in a CorgOS jail

Run these commands from a CorgOS checkout on a case-sensitive filesystem with symlink support. The guest is x86-64. Fixture preparation needs Python 3.10 or newer, Git for reading the tree, and an existing Linux checkout containing commit `a10a019dd4c7c57bef6b8dda962c8881ad220af2` (7.3.0-rc3). To make that checkout with Corgit from a local, trusted, fully packed mirror, follow [the packed clone instructions](../docs/corgit.md#full-history-from-a-local-mirror) and check out the pinned revision.

## Prepare once

Set `LINUX_SOURCE` to the Linux checkout. The output directory must be new. The first command fetches only missing Alpine 3.22 x86-64 packages from the official main mirror. For offline use, omit `--fetch` and supply the populated cache with `--cache PATH`. By default the cache is the `apk` directory next to the fixture.

```sh
fixture=target/kernel-fixtures/linux
python3 tools/test_linux_kernel.py --source "$LINUX_SOURCE" --prepare "$fixture" --fetch
```

The harness validates every APK against `tools/linux-kbuild-apks.json`. It checks the pinned Git tree and each working-tree blob, copies the tracked files into `root/src`, and preserves executable modes and symlinks. It omits Git object databases, packfiles, and untracked output. It extracts the selected tools without running package scripts. All guest binaries stay inside the guest.

The resulting `root/` is about 1.8 GB across 106,084 inodes. `manifest.json` records the precise counts and package digests. `register.tar` contains the commit identifier used to register this preloaded root. Treat these as local test assets and keep them outside version control.

New fixtures include GNU diff for the `diff -I` comparisons in objtool. The harness checks that option through the guest shell. It also accepts the previous pinned fixture, whose BusyBox diff can produce spurious header mismatch warnings during objtool builds.

## Run in QEMU

Build CorgOS release artifacts first. Each invocation creates a fresh 4 GiB disk and a network-denied jail. QEMU runs with 1,536 MiB of RAM and restricted user networking.

```sh
python3 run.py --build-only -r -a x86_64
python3 tools/test_linux_kernel.py --fixture "$fixture" --stage fixdep
```

The stages are cumulative. The default `smoke` compiles, links and runs a C program that checks vectored pipe reads and writes. It also reads the 290,938-byte Linux UAPI `bpf.h` with `read`, `pread` and `readv`, checking data, offsets and EOF across the 256 KiB VFS transfer boundary. Prepare a fresh fixture for this check if yours predates it. The harness checks the Linux version through the kernel Makefile. `fixdep` builds the Kbuild host helper and checks its dependency file. It also runs Bison on the Kconfig grammar and checks both generated files to catch premature EOF on the m4 pipe.

`config` runs `tinyconfig` and checks the x86-64 and size options. `object` builds `init/main.o`. To link `vmlinux` and verify the result, run the final stage. Allow extra time on an emulated CPU.

```sh
python3 tools/test_linux_kernel.py --fixture "$fixture" --stage kernel --timeout 86400
```

The harness checks the ELF class, type and machine and prints the SHA-256 digest. It also decodes the signed relative addresses in `__ex_table`, verifies their order and checks that `main_extable_sort_needed` is zero. These checks cover the linked file on disk. They do not boot Linux.

The pinned Linux `sorttable` host tool expects changes to a writable shared mapping to reach the file. The CorgOS Linux ABI lacks that write-back path. The harness relinks Kbuild's original `sorttable.o` and `elf-parse.o` with [a small I/O adapter](linux-sorttable-io.c) inside the jail. It maps the whole file privately and writes the result back with `pwrite` at unmap time. This changes only the host executable in the build tree. Linux sources, the sorting algorithm, `fixdep` and `objtool` stay unmodified.

In QEMU these three Make targets run in the background. The harness polls `jail inspect` every 15 seconds so long compiles remain observable without changing the console lock settings. After the jail goes idle, it prints the last 32 lines of the target log and checks the exit status recorded in a fresh directory under `/tmp` inside the jail. The default wall-clock timeout is 14,400 seconds per target or command. Use `--timeout SECONDS` for slower emulation.

## Repeat on a prepared system

Use a fresh, dedicated jail directory. Copy `root/` as `/jails/kb/` and `register.tar` as `/linux/register.tar` with modes and symlinks preserved. Reserve at least 4 GiB and 150,000 free inodes before copying. Register the prepared jail as an administrator on the target.

```sh
jail create kb /linux/register.tar --net-none
```

Supply a local executable that connects to the expected host using a pinned SSH host key. It receives one argument containing the entire remote command. It must forward standard output unchanged and return the SSH exit status. Keep the target address, key and login details outside the repository. The harness does not provision hardware, transfer files or choose an SSH server.

```sh
python3 tools/test_linux_kernel.py --fixture "$fixture" --stage fixdep --remote "$REMOTE_EXE"
```

With `--remote`, Make runs in the foreground over SSH. The jail must already be registered and the wrapper must run with permission to execute `jail exec` and `jail inspect`. Set `--jail NAME` when using a different jail name. Existing build products in the remote jail may be reused by Make. Start from a fresh fixture when measuring a clean build.
