# Inspecting and testing jails

Run the following commands as root on the CorgOS host. Replace `one` with a registered jail name.

```sh
cat /proc/jails
jail stat one
jail inspect one
jail fw show one
```

Opening `/proc/jails` captures one table ordered by jail ID. Open it again for current data. `PROCS` counts live processes, `CPU_MS` accumulates CPU time, `MEM_BYTES` tracks charged memory and `DISK_BYTES` counts the logical length of named regular files. Hard links within a tree count once. `TX_BYTES` and `RX_BYTES` count application data. `FILTERED` counts denied network operations. Names use `\xNN` escapes for whitespace, backslashes and non-ASCII bytes.

`jail inspect` adds limits, peak memory and process charges, PID, parent PID, effective UID, executable, guest ABI and open socket endpoints. Peaks cover the lifetime of the jail, including earlier jobs. Compare idle memory and process counts before and after each build. A compiler can finish and release all its memory while leaving object files on disk.

The most recent 32 allow and deny decisions include the matching rule number or default action. Bind denials identify the local port. The history contains no payloads. Policy changes clear the history because rule numbers can change. Totals and hit counts for retained rules survive edits.

## Two local services

Start with two separate roots containing Alpine BusyBox and BusyBox Extras and an `/etc/message` file in each. The jails share the host IPv4 stack and port space. Choose an unused port. No virtual network interface is created.

```sh
jail exec two /bin/busybox-extras httpd -f -p 18081 -h /etc &
jail inspect two
jail exec one /bin/busybox wget -O /tmp/result http://127.0.0.1:18081/message
jail exec one /bin/busybox cat /tmp/result
```

In a disposable jail with an empty, default-allow rule table, block the next outgoing connection to that port. Rules apply in order. Read the decision, remove the newly added rule and stop the test service.

```sh
jail fw add one deny out tcp 127.0.0.1/32 18081
jail exec one /bin/busybox wget -O /tmp/blocked http://127.0.0.1:18081/message
jail inspect one
jail fw del one 0
jail kill two -9
```

## Reproduce in QEMU

The first run downloads pinned packages and release archives. Omit `--fetch` to reuse them offline. The fixtures stay outside distribution images.

```sh
python3 tools/test_jails.py --fetch
python3 tools/test_freebsd_jails.py --fetch
```

Both suites run on x86-64 and AArch64. Alpine tests cover file changes, HTTP in both directions, the Linux port of OpenBSD netcat over TCP and UDP, quotas, policy changes, counters and cleanup. FreeBSD tests run release binaries with the FreeBSD dynamic linker. They exercise shell builtins, make recipes, exit status, directory and file operations, and a TCP transfer between two copies of FreeBSD netcat.

## Kernel build checks

The [README capture](../Readme.md) shows builds in progress on a Dell XPS 13 9370 running CorgOS `cc3b235`. The Linux jail runs GCC with x86-64 `tinyconfig` and the FreeBSD jail runs Clang with amd64 `GENERIC` and modules disabled. Both jails deny network access. The separate Corgit clone runs on the host. The builds use sources staged before launch.

For that capture, two Linux host tools needed local adjustments. `fixdep` retried short reads and `objtool` could run its checks without classifying stack overflows. The kernel sources were unchanged. On the same machine at `95791c1`, stock `fixdep` and `objtool` rebuilt `init/main.o` with the same SHA-256 digest as in QEMU. Guest `/proc/self/maps` lists the main executable's code segments and the reserved main stack. It omits shared libraries and later mappings.

Use the [Linux fixture instructions](../tools/linux-kbuild.md) to prepare a pinned Corgit checkout and the Alpine toolchain. For FreeBSD, the default test configures GENERIC, compiles one kernel translation unit and performs a relocatable link. Request the full kernel separately.

```sh
python3 tools/test_freebsd_kernel.py --fetch
python3 tools/test_freebsd_kernel.py --no-build --wait4
python3 tools/test_freebsd_kernel.py --no-build --buildkernel --timeout 86400
python3 tools/test_linux_kernel.py --fixture target/kernel-fixtures/linux --stage kernel --timeout 86400
```

The full builds can take hours under emulation. The examples allow 24 hours for a long Make invocation. Both QEMU fixtures disable jail networking. Linux uses an [I/O adapter for the host sorting tool](../tools/linux-kbuild.md#run-in-qemu) and verifies the sorted exception table in the linked `vmlinux`.

The FreeBSD probe runs `make all` in the new directory created by `config` for GENERIC. It builds the kernel without loadable modules, using LLVM tools and single-threaded LLD. On amd64 it compiles a private copy of `wc` from source without Casper. The threaded `ctfmerge` step needs additional ABI support, so the probe disables CTF and keeps DWARF in `kernel.debug`. The harness prints the kernel's SHA-256 digest and checks its ELF header, `mi_startup` symbol, debug link and debug information.

Use `free -v`, `uptime`, `iostat` and repeated opens of `/proc/jails` alongside the build. Compare CPU and disk counters with the starting values. After Make and the verification tools exit, both the process count and memory charge should return to zero. The completed objects and kernel files remain charged to disk.

For Linux and FreeBSD `wait4`, the scheduler measures CPU time at timer ticks and context switches. The result includes earlier images of the same process and its reaped children. CorgOS reports that total in `ru_utime`. It has no separate kernel time measurement, so `ru_stime` and unmeasured resource fields are zero. Use `jail inspect` for peak jail memory and process counts. The optional `--wait4` probe checks CPU accounting and retries after a failed result copy. With `--exec`, first put [the probe source](../tools/freebsd_wait4.c) at `/tmp/freebsd_wait4.c` in the FreeBSD jail.

The guest ABIs implement a subset of FreeBSD 14.4 and Linux. FreeBSD signal delivery and process creation remain partial. Tools that need Casper services, including the tested FreeBSD `wc` and `head`, need additional support. The guest kernel being built is a compilation target. CorgOS remains the running kernel.
