# CorgOS

CorgOS is an upper-half Rust microkernel operating system with POSIX userspace and confined Linux ELF64 jail support. It targets x86-64-v3, x86-64-v2, and ARMv8.4-A hardware over UEFI firmware. Device drivers, filesystems, networking, graphics, audio, and POSIX services execute as isolated userspace daemons communicating through capability-gated endpoints and asynchronous notifications.

![CorgOS 2D Desktop with Bark Music Player on Dell XPS 13 9370](docs/screenshots/desktop.png)

![CorgOS btop System Monitor showing eight logical CPUs on a Dell XPS 13 9370](docs/screenshots/btop.png)

![CorgOS Console Utilities and Hardware Fetch](docs/screenshots/console.png)

![CorgOS Matrix and Cardigan Corgi Screensaver](docs/screenshots/screensaver.png)

![CorgOS Lode Runner and Tetris Terminal Games](docs/screenshots/games.png)

![CorgOS aynid gameplay on Intel UHD 620](docs/screenshots/doom.png)

## User Manual

### Booting Live Media

Release builds produce UEFI-only Live ISO images and GPT USB flash images for x86-64-v3, x86-64-v2, and ARMv8.4-A. Write the USB image directly to a removable drive with `dd` or boot the ISO from UEFI firmware with Secure Boot disabled. The Live ISO uses an in-memory ext2 root filesystem. Changes to that root disappear on reboot, while storage drivers keep target disks accessible for inspection and installation. The USB flash image mounts its second GPT partition as a persistent ext2 root filesystem.

### Installing to Disk

The `/bin/install` utility requires a writable raw GPT disk with 512-byte logical sectors and a partition entry array of at most 256 KiB. Use a VirtIO block device or USB mass storage device. AHCI exposes only a `CorgOS-Scratch` partition, and NVMe limits writes to that partition or operates read-only when it is absent.

Prepare a FAT32 EFI System Partition (ESP) and at least 64 MiB for the root filesystem, either in one unallocated gap or in an existing Linux/CorgOS partition. The installer checks the boot files and available ESP space before changing the GPT or formatting the root. Allow space for the kernel, two copies of the EFI loader, the boot INI, and 2 MiB of headroom. The installer does not shrink or resize partitions.

**Back up the target disk and its EFI loader first.** Installation formats the selected root as ext2 and always replaces the architecture's fallback loader at `/EFI/BOOT/BOOTX64.EFI` on x86-64 or `/EFI/BOOT/BOOTAA64.EFI` on ARM64. The installer also writes the loader, kernel, and boot INI under `/EFI/CORGOS/`.

Inspect candidate disks, existing partitions, and unallocated space before writing anything.

```sh
install --list
```

Run `install` with no arguments for interactive selection or choose one of the following commands. To create a new `CorgOS-Root` partition in the largest unallocated gap on `/dev/vda`, omit `--root-part`.

```sh
install --disk /dev/vda --hostname workstation
```

Alternatively, to use partition 1 as the ESP and **erase and reformat existing partition 2** as the root, specify both partition numbers.

```sh
install --disk /dev/vda --esp-part 1 --root-part 2 --hostname workstation
```

The installed INI records the selected GPT partition GUID in `root_part_guid`. When this setting is present, the loader uses the kernel’s bundled initrd and VFS requires a matching root. Update the UEFI loader and kernel together for BootInfo version 2.

After installation finishes, remove the Live medium and select the target disk in UEFI firmware. The installer leaves the firmware boot order unchanged.

### Consoles, Shortcuts, and Shell

CorgOS provides nine UTF-8 virtual text consoles switched with `Alt+1` through `Alt+9`, rendering ASCII, Latin-1 Supplement, Cyrillic, Greek, box drawing, Braille, Katakana, and mathematical/UI symbols with RFC 3629 validation (`U+FFFD` replacement).

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `Alt+1` .. `Alt+9` | Console | Switch active virtual terminal (`tty1` through `tty9`) |
| `Ctrl++` / `Ctrl+=` | Console and Desktop | Zoom font or desktop UI scale up (up to 4x) |
| `Ctrl+-` | Console and Desktop | Zoom font or desktop UI scale down (to 1x) |
| `Ctrl+0` | Console and Desktop | Restore automatic display scaling |
| `Alt++` / `Alt+-` | Global | Increase or decrease master audio volume by 5% |
| `Alt+=` | Global | Toggle master audio mute |
| `Ctrl+Alt+Del` | Global | Flush filesystems via `vfsd` and trigger platform reboot |
| `Ctrl+Alt+Backspace` | Desktop | Emergency release graphics mode back to console |
| `Tab` | Shell (`/bin/sh`) | Autocomplete builtins, `/bin` commands, and file/directory paths |
| `Up` / `Down` (`Ctrl+P`/`N`) | Shell (`/bin/sh`) | Navigate command history while preserving current draft |
| `Left` / `Right` / `Home` / `End` | Shell (`/bin/sh`) | Move cursor across UTF-8 characters (`Ctrl+A`/`E`/`B`/`F`) |
| `Ctrl+W` / `Ctrl+U` / `Ctrl+K` | Shell (`/bin/sh`) | Delete previous word, erase to start, or erase to end of line |
| `Ctrl+L` | Shell (`/bin/sh`) | Clear terminal screen and redraw prompt |
| `Ctrl+C` / `Ctrl+Z` / `Ctrl+D` | Shell (`/bin/sh`) | Send `SIGINT`, suspend foreground job (`SIGTSTP`), or send EOF |
| `F1` / `Alt+Space` | Desktop | Open or close Program Start menu |
| `F2` / `F3` / `F4` | Desktop | Cycle focused window, switch color theme, or save `/tmp/screenshot.png` |
| `Ctrl+C` / `Ctrl+X` / `Ctrl+V` | Desktop | Copy, cut, or paste text and files via Wayland clipboard |
| `Ctrl+Q` | Desktop | Exit desktop back to virtual console |

The interactive UTF-8 shell `/bin/sh` supports Tab autocompletion, command pipelines (`|`), redirection (`<`, `>`, `>>`), sequencing (`;`), background jobs (`&`), job control (`jobs`, `fg`, `bg`, `Ctrl+Z`, `Ctrl+C`), command history (`history`, `Up`, `Down`, `!!`, `!<n>`), and startup execution of `/etc/rc.sh`. Manual pages for all included tools are installed under `/usr/share/man` and viewed with `man`.

```sh
man ls
man -k install
man --list
```

### Desktop, Audio, and Games

Run `desktop` on a framebuffer console to start the 2D compositor with a file explorer, notes editor, command runner, system monitor, live connected-devices window with hotplug notifications, battery indicator (displayed only when an ACPI battery is present), and the Bark MP3 player. Select color themes with `--theme` using `slate`, `amber`, `nord`, `forest`, or `paper`, or adjust desktop scale dynamically with `Ctrl++`, `Ctrl+-`, `Ctrl+0`, or `display scale <1..4|auto>`. Capture PNG screenshots of the compositor backbuffer with `screenshot` or hardware VRAM with `screenshot --vram`. Adjust Intel HDA playback level with `volume` or play MP3 files in the console with `bark`.

Three terminal games run over both the local console and SSH PTY sessions. Launch `minesweeper` with `--easy`, `--medium`, or `--hard`. Launch `tetris` for a 10x20 7-bag SRS board with ghost piece and hold slot. Launch `loderunner` for multi-level brick digging, ladders, ropes, gold collection, and pursuing guards. Run `screensaver` for the Matrix rain and Cardigan Corgi animation or configure automatic idle activation in the shell with `screensaver -t 180`.

Run `aynid` to play Doom when an IWAD such as `freedoom1.wad` is present under `/usr/share/doom/`. Live images omit IWADs and sample MP3 files. For QEMU, `run.py` copies MP3 files from `assets/music/` and accepts `--doom-wad <path>` to include an IWAD.

### System Administration, Time, and Networking

Network drivers support VirtIO-Net, Realtek RTL8168 Ethernet, USB CDC-ECM adapters, Intel 7265D Wi-Fi, and Qualcomm QCA6174 Wi-Fi. Wi-Fi requires `/etc/wifi.conf` and device firmware under `/lib/firmware/`. Live images omit both. Intel 7265D uses `iwlwifi-7265D-29.ucode`. QCA6174 uses `firmware-6.bin` and `board-2.bin` or `board.bin` under `ath10k/QCA6174/hw3.0/`.

Inspect interfaces and routes with `ip`, capture packets with `tcpdump`, inspect sockets with `netstat`, test reachability with `ping`, inspect hardware with `lspci`, `lsusb`, and `lsblk`, and monitor live CPU, memory, NVMe SMART, and process metrics with `btop`. Set the system hostname with `hostname` and update dynamic DNS records with `ddns`.

The SSH-2 server `sshd` starts automatically on port 22 with NIST P-256 key exchange (`ecdh-sha2-nistp256`) and ChaCha20-Poly1305 encryption. Remote connections support interactive PTYs, window resize events, `scp`, and SFTP. Connect outbound with `ssh` and `scp`.

System time synchronizes over SNTP with `ntpdate`. Time zones are configured in `/etc/timezone` using IANA names or `/etc/localtime` TZif binary files. Query or update the timezone with `date` or detect location and timezone with `geoip`.

```sh
date --tz America/Los_Angeles
date --set-tz Europe/Berlin
geoip --set-tz
```

Standard text, firmware, and inspection utilities include `find`, `grep`, `xxd`, `ls`, `cat`, `more`, `less`, `du`, `tree`, `dd`, `iso`, `mkfs`, `mount`, `umount`, `free`, `uptime`, `iostat`, `ps`, `kill`, `dmesg`, `acpi`, `efivar`, `fetch`, `cowsay`, and `sysctl`.

### Included Commands

| Category | Commands |
| :--- | :--- |
| Shell and documentation | `sh`, `clear`, `sleep`, `echo`, `man`, `uname`, `fetch`, `cowsay` |
| Files and text | `ls`, `cat`, `more`, `less`, `mkdir`, `rm`, `stat`, `find`, `grep`, `xxd`, `du`, `tree` |
| Storage and installation | `lsblk`, `mount`, `umount`, `mkfs`, `e2fsck`, `dd`, `iso`, `iostat`, `install` |
| Hardware and firmware | `lspci`, `lsusb`, `acpi`, `efivar`, `dmesg`, `display` |
| Processes and telemetry | `ps`, `kill`, `free`, `uptime`, `perf`, `btop`, `sysctl` |
| Users and security | `id`, `whoami`, `chmod`, `chown`, `useradd`, `passwd`, `su`, `ulimit`, `jail` |
| Networking and SSH | `ip`, `ping`, `netstat`, `tcpdump`, `hostname`, `ddns`, `ssh`, `sshd`, `scp`, `sftp_server` |
| Time and location | `date`, `ntpdate`, `geoip` |
| Graphics, audio, and games | `desktop`, `screenshot`, `screensaver`, `volume`, `bark`, `aynid`, `minesweeper`, `tetris`, `loderunner` |
| Packages and self-hosting | `pkgget`, `buildgit` |
| Power and verification | `reboot`, `poweroff`, `shutdown`, `posixtest`, `stresstest`, `/linux/bin/linux_elf_probe` |

### Users, Limits, PKI, and Jails

Manage accounts and permissions with `useradd`, `passwd`, `su`, `id`, `whoami`, `chmod`, and `chown`. CorgOS stores salted PBKDF2-HMAC-SHA256 password hashes in `/etc/shadow` with mode `0600`. Configure per-UID process, open file, memory, file size, and CPU limits in `/etc/limits.conf` or via `ulimit`.

TLS CA bundles reside under `/etc/ssl/certs` and `/etc/pki/tls/certs` with mode `0644`, and X.509 Certificate Revocation Lists load from `/etc/ssl/crl.pem`, `/etc/ssl/crls.pem`, and `/etc/pki/tls/crl.pem`. HTTPS utilities (`pkgget`, `ddns`, `geoip`, `jail`) check the certificate chain, SAN hostname, validity dates, and loaded revocation lists by default. They reject untrusted endpoints unless `-k` or `--insecure` is supplied explicitly. The `pkgget` options `--ca` and `--crl` require readable, valid PEM files.

Private key directories `/etc/ssh`, `/etc/ssl/private`, and `/etc/pki/tls/private` are restricted to mode `0700` owned by root. The `sshd` daemon (mode `0700`, root only) prevents duplicate listeners by binding the requested port. Its PID file `/var/run/sshd.pid` (or `/var/run/sshd-PORT.pid` for other ports) is advisory. On first boot, `sshd` generates a unique CSPRNG ECDSA P-256 host key at `/etc/ssh/ssh_host_ecdsa_key` (`0600`) and refuses private keys with permissive modes or mismatched ownership. The `ssh` client enforces the same `0600` checks on identity files.

Core microkernel servers start from the initrd outside the POSIX PID table and require the `ServerBootConfig` capability page supplied by `/init`. Regular users cannot start or kill system daemons or `sshd`.

Inspect UEFI Runtime NVRAM variables with `efivar list`, `efivar info`, and `efivar boot`. Host root (`CapRights::CONTROL`) can update them with `efivar set`, `efivar delete`, `efivar bootnext <XXXX|clear>`, and `efivar bootorder <XXXX,...>`. `BootNext` requests a one-time boot of a four-digit hexadecimal entry such as `0002`. Some firmware ignores it, including the [GPD MicroPC firmware](docs/gpd_micropc_bringup.md).

Create confined Linux ELF64 jails from `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, or `.tar.zst` root archives with `jail`, attaching memory, CPU, disk, bandwidth, and packet filter rules. When a user account has its `/etc/passwd` home directory inside a jail root (such as `/linux/home/<user>` or `/jails/<name>/home/<user>`), login attaches the process to the jail, remaps its working directory and `HOME` into the jail namespace, strips host capabilities, and confines path and symlink resolution to the jail.

### Filesystems

Use `mount <source> <mountpoint>` to mount a filesystem. The ext driver requires 4 KiB blocks and 32-bit block addresses. It reads and writes block-mapped ext2 and ext3 files without replaying or updating the ext3 journal. Ext4 extent trees are read-only.

On every boot, including after a panic or an unclean shutdown, `vfsd` checks the root before account setup and before it starts serving requests. The read-only check covers classic 4 KiB ext2 allocation maps, inode and block references, directory entries, reachability, link counts, and the owners and permissions of system paths. It checks the directory entries themselves without following symlinks. The check also runs when `vfsd` restarts.

```sh
e2fsck                    # Show the latest startup report
cat /proc/e2fsck          # Same report after the dmesg ring wraps
e2fsck -n /tmp/data.img   # Check an offline ext2 image
e2fsck --root /tmp/os.img # Include the CorgOS root permission checks
```

The report includes counts, elapsed time at startup, and up to 32 diagnostics. `dmesg` logs the startup result. The command exits with 0 for a completed check without errors (warnings are possible), 4 for errors, 8 for an incomplete or unavailable check, and 16 for invalid arguments. An unsupported layout, a failed read, or a scan limit gives an incomplete result. The startup budget is 16,384 metadata reads and three seconds, checked between batches of reads. A blocked device request can exceed that time.

Startup continues after the check. CorgOS does not repair the filesystem or replay a journal. If it reports structural errors, stop writes and check a backup of the unmounted volume from Linux before attempting repairs.

CorgOS also mounts FAT32 volumes (read/write with LFN support), ISO 9660 images and discs with Rock Ridge extensions, and read-only NTFS, HFS+, APFS, and OS/2 HPFS volumes.

## Developer Manual

### Build Host Setup

Install LLVM/Clang, LLD, Python 3, QEMU, and Rust stable with the `clippy` and `rust-src` components plus the UEFI and bare-metal targets.

On Ubuntu or Debian:

```sh
sudo apt-get install clang llvm clang-tools lld qemu-system
```

On Fedora:

```sh
sudo dnf install clang llvm clang-tools lld qemu-system
```

On macOS:

```sh
brew install llvm lld qemu
```

Install the Rust targets:

```sh
rustup component add clippy rust-src
rustup target add x86_64-unknown-uefi aarch64-unknown-uefi x86_64-unknown-none aarch64-unknown-none aarch64-unknown-none-softfloat
```

Clone the repository with submodules:

```sh
git clone --recurse-submodules https://github.com/kromych/corgos
```

### Workspace Layout

The Cargo workspace separates hardware-independent logic into host-testable `no_std` libraries (`corgos/abi`, `corgos/fs`, `corgos/net`, `corgos/usb`, `corgos/wifi`, `corgos/nvme`, `corgos/audio`, `corgos/gfx`, `corgos/pkg`, `corgos/gdb`, `corgos/elf_posix`, and `support/*`) so protocols, parsers, filesystems, and allocators run under host `cargo test` and fuzz suites before booting in QEMU. Bounded protocol models, bit-vector proofs, and concurrency tests live under `formal/`. The UEFI loader lives in `corgos/boot/loader`, the upper-half microkernel in `corgos/kernel/start`, core daemons in `corgos/user/servers`, user libraries in `corgos/user/libcorgo` and `corgos/user/libposix`, and CLI applications in `corgos/user/apps`. Manual pages live in `data/man/` and are regenerated by `tools/gen_manpages.py`.

### Building, Running, and Media Generation

Use `run.py -a` to build and boot one target under QEMU. The `-b` option builds both architectures without launching QEMU.

```sh
./run.py -a x86_64 -r
./run.py -a x86_64 -r --x86-v2
./run.py -a aarch64 -r
./run.py -b -r
```

Build UEFI Live ISO and GPT USB flash images with SHA-256 manifests under `target/media/`:

```sh
python3 tools/build_live_media.py -a x86_64
python3 tools/build_live_media.py -a x86_64 --x86-v2
python3 tools/build_live_media.py -a aarch64
```

Run the Live media and USB hotplug tests separately in QEMU. They use disposable disks to verify installer preflight, fallback loader replacement, GPT root selection, standalone UEFI boot, and USB unplug during I/O.

```sh
python3 tools/test_live_install.py
python3 tools/usb_hotplug_stress.py
```

### Verification Gates and Coding Standards

Enable the repository hooks once per clone with `python3 tools/gate.py --install-hooks`. The hooks run the commit and push gates automatically. To run either gate manually, use its corresponding command.

```sh
python3 tools/gate.py --mode commit
python3 tools/gate.py --mode push
```

The commit gate runs `tools/check_limits.py`, `cargo clippy -- -D warnings` across all seven target configurations (host crates and tests, x86_64 and aarch64 UEFI bootloaders, x86-64-v3 and ARMv8.4-A kernels, and x86-64-v3 and ARMv8.4-A userspace), host unit and fuzz suites, formal verification, the package extractor self-test, and manual page coverage checks.

The push gate adds dual-architecture QEMU verification and GDB/LLDB stub validation, with optional Linux KVM acceleration via `CORGOS_KVM_HOST`. It skips these live checks if either QEMU executable is missing from `PATH` or `CORGOS_SKIP_QEMU_GATE=1` is set.

The bounded protocol models in `formal/` check invariants and deadlocks. Progress checks verify that every reachable model state has a path to completion, even when unrelated work could continue indefinitely. This establishes possible progress within the model. Time bounds and starvation under arbitrary schedules remain outside the guarantee. Hosted tests also exercise the kernel's capability table, object lifetimes, and IPC directly.

Replay the hosted IPC, TCP, DNS and storage fault tests with a fixed seed. They exercise delayed cancellation, dropped, reordered and duplicate packets, canceled DNS lookups, failed metadata reads, partial writes and failed flushes. The crash archive model also checks rotation and retries after a lost reply.

```sh
CORGOS_CHAOS_SEED=167 cargo test --locked --release --offline -p corgos_formal -p corgos_net -p corgos_fs chaos_
```

Project source and configuration files stay at or below 200,000 bytes and functions stay at or below 500 lines. Library crates enforce `#![forbid(unsafe_code)]` where possible, and `unsafe` items require a `// SAFETY:` comment or `# Safety` documentation. Runtime drivers use interrupts and notification capabilities via `SYS_EVENT_WAIT` to avoid busy-polling hardware.

### Bare-Metal Verification

For a dual-boot test, keep Linux as the default and use a one-shot boot into CorgOS. The [XPS 13 9370](docs/xps_9370_bringup.md) uses UEFI `BootNext`. The [GPD MicroPC](docs/gpd_micropc_bringup.md) uses a one-shot GRUB entry. Both use `watchdog_sec = 30`. A temporary `auto_reboot_sec` also bounds the test if the kernel keeps refreshing the watchdog but userspace stops responding.

On an idle system with a writable test root, check that `/stress_io` is unused before running `stresstest`. The file I/O phase creates and removes files there. Compare the frame and DMA page counts and memory accounting deltas before and after the run.

```sh
dmesg
free -v
stresstest
perf stacks
free -v
iostat
```

### Debugging and Profiling

Set `wait_for_start = true` in the boot INI to stop in the kernel's boot-time debugger over a serial UART or supported x86-64 USB xHCI Debug Capability (DbC). Under QEMU, run `./run.py -a x86_64 --gdb-port 1234` and connect from GDB with `target remote 127.0.0.1:1234`. Use `--qemu-gdb 1234` for QEMU's own debugger stub.

Inspect hardware performance counters and sampled kernel and userspace stacks with `perf top` and `perf stacks` on any console, including secondary virtual consoles. Bring-up procedures and bare-metal measurements for target hardware are documented in [gpd_micropc_bringup.md](docs/gpd_micropc_bringup.md), [xps_9370_bringup.md](docs/xps_9370_bringup.md), [xps_8930_bringup.md](docs/xps_8930_bringup.md), and [perf_analysis.md](docs/perf_analysis.md).

## Technical Reference

### Kernel Architecture

The microkernel executes in the upper half above `0xFFFF_8000_0000_0000` with strict `W^X` section permissions (RX text, RO rodata, RW data). Page tables are accessed through recursive mapping and are mapped read-only outside explicit update scopes when debug page-table protection is active. Every kernel stack and user stack is bracketed by unmapped overflow and underflow guard pages. Hardware exceptions on x86_64 switch onto dedicated IST fault stacks.

Each CPU owns a run queue, physical page magazine, timer queue, and PMU sample ring. On bare-metal Intel processors supporting `MONITOR`/`MWAIT` and ARAT, the kernel selects an advertised idle hint up to C8 (`0x40`). It requests `EPP=0x90` and `IA32_ENERGY_PERF_BIAS=9` where supported. The idle perf timer runs at 1 Hz. Virtualized x86-64 CPUs use `sti; hlt`.

### Virtual Address Space Layout

| Region | Start Address | End / Size | Purpose |
| :--- | :--- | :--- | :--- |
| User null guard | `0x0000_0000_0000_0000` | `64 KiB` | Unmapped null dereference trap |
| User ELF image | `0x0000_0000_0040_0000` | Dynamic | Position-fixed or PIE ELF64 segments |
| User heap | `0x0000_0000_4000_0000` | `31 GiB` | Per-process allocator arena |
| User mmap | `0x0000_0010_0000_0000` | `0x0000_6FFF_FFFF_FFFF` | Shared memory, DMA, and anonymous maps |
| User stack | `0x0000_7FFF_FFDF_F000` | `2 MiB` | Guarded below and above (`USER_STACK_TOP = 0x7FFF_FFFF_F000`) |
| Kernel HHDM | `0xFFFF_8000_0000_0000` | `1 TiB` | Direct physical memory map (64 GiB physical memory limit) |
| Kernel MMIO | `0xFFFF_9000_0000_0000` | `1 TiB` | Uncached device register windows |
| Kernel per-CPU | `0xFFFF_A000_0000_0000` | `1 TiB` | Per-CPU state and boot stacks |
| Kernel heap | `0xFFFF_B000_0000_0000` | `1 TiB` | Kernel dynamic allocator |
| Kernel stacks | `0xFFFF_C000_0000_0000` | `1 TiB` | Guarded 64 KiB slots for 32 KiB thread stacks and 16 KiB fault/IST stacks |
| Kernel FB WC | `0xFFFF_D000_0000_0000` | `1 TiB` | Write-combining framebuffer window |
| Kernel image | `0xFFFF_FFFF_8000_0000` | Top 2 GiB | Upper-half kernel ELF text, rodata, data, and `.initrd` |

### Capability Model and System Calls

Per-address-space capability tables assign explicit rights to kernel resources (`READ`, `WRITE`, `EXEC`, `SEND`, `RECV`, `SIGNAL`, `WAIT`, `MAP`, `GRANT`, `DERIVE`, `REVOKE`, `CONTROL`). `SYS_CAP_DERIVE` can restrict the rights of a derived capability. `SYS_CAP_REVOKE` requires `REVOKE` and removes descendants only in the caller's capability table. Copies transferred to other address spaces remain valid.

| Range | Syscalls | Function |
| :--- | :--- | :--- |
| `1..=5` | `IPC_CALL`, `SEND`, `RECV`, `REPLY_RECV`, `REPLY` | Synchronous endpoint IPC with capability transfer |
| `10..=13` | `NOTIFY_SIGNAL`, `WAIT`, `WAIT_TIMEOUT`, `EVENT_WAIT` | Asynchronous notifications and multiplexed waiting |
| `20..=24` | `CAP_CREATE`, `DERIVE`, `COPY`, `DELETE`, `REVOKE` | Capability lifecycle and delegation |
| `30..=38` | `VM_MAP`, `UNMAP`, `PROTECT`, `CLONE`, `DMA_ALLOC`, `FRAME_ALLOC`, `FRAME_PHYS`, `VM_READ`, `VM_WRITE` | Virtual memory, physical frames, and DMA allocation |
| `40..=49` | `THREAD_SPAWN`, `EXIT`, `YIELD`, `SLEEP_NS`, `SET_AFFINITY`, `SELF`, `SET_TLS`, `SET_REGS`, `FORK`, `PERSONALITY_BIND` | Thread scheduling, fork, and Linux personality traps |
| `50..=55` | `IRQ_BIND`, `IRQ_ACK`, `MMIO_MAP`, `IOPORT_IN`, `IOPORT_OUT`, `ASPACE_SET_TLS` | Userspace device interrupt and register access |
| `60..=65` | `PERF_READ`, `SYSINFO`, `CLOCK_NS`, `DEBUG_WRITE`, `SHUTDOWN`, `BOOT_INFO_MAP` | Hardware PMU counters, clocks, boot info, power control |
| `66..=78` | `CLOCK_REALTIME`, `CLOCK_SET`, `JAIL_CONFIG`, `ASPACE_SET_JAIL`, `PERF_PROFILE`, `ASPACE_KILL`, `CONSOLE_LOG`, `ASPACE_WATCH`, `CRASH_LOG`, `ASPACE_INSPECT`, `MEM_STATS`, `ACPI_TABLE`, `EFI_VAR` | Wall clock, jails, stack profiling, log ring, crash store, core inspection, memory accounting, ACPI tables, and UEFI Runtime NVRAM |

### Daemon Supervision and Driver Model

The root process `init` enumerates PCIe/ECAM bridges and ACPI tables, mints scoped MMIO, IO port, and MSI/MSI-X/IOAPIC IRQ capabilities for each discovered device, validates the daemon dependency DAG, and starts services strictly after their dependencies signal readiness.

Hardware services include `seriald` (VirtIO console, 16550A UART, PL011, or PS/2 keyboard), primary storage (`blkdevd` or `ahcid`), `xhcid` (USB 3.x host, hubs, HID, SCSI mass storage, CDC-ECM), `nvmed` (PCIe NVMe 1.4 with GPT scratch confinement), `gfxd` (Intel Gen9 2D acceleration, HDMI/USB-C hotplug, Wayland-style compositor), `audiod` (Intel HDA), and network link drivers (`rtl8168d`, `iwlwifid`, `ath10kd`).

`vfsd` serves disk filesystems, tmpfs, devfs, and procfs. `netd` provides smoltcp TCP/IP, DHCPv4, DNS, mDNS, SNTP, packet capture, and jail traffic filtering. `posixd` manages POSIX processes, pipes, PTYs, authentication, per-user limits, jail confinement, Linux syscall translation, and ELF core dumps.

Each daemon has a `Restart` or `PanicReboot` policy. Only the primary block service (`blkdevd` or `ahcid`) triggers a cascading restart of its dependents. Crash archival is best effort. The kernel can preserve a crash record in reserved RAM across a warm reset. The supervisor attempts to save reports to `/var/log/corgos-crash.log` and publish the latest report at `/proc/last_crash`. The crash log rotates at 256 KiB and keeps one previous generation in `/var/log/corgos-crash.log.1`. User process faults can produce ELF64 core files under `/var/cores/`, limited to 8 MiB per dump, 32 files and 64 MiB in total.

`/tmp` allows 1,024 entries and charges whole 16 KiB chunks against a 32 MiB data limit. Each address space can issue up to 256 debug writes or 32 KiB including timestamp overhead per second. The first write after suppression reports the dropped counts. Kernel panic output bypasses this limit.

Run `dmesg | grep previous` to see the preceding CorgOS reboot reason, uptime, CPU and memory usage, interrupts, block I/O and network totals. Orderly shutdown samples processes and memory before teardown, then network and storage counters just before the final sync. Device counters cover the current driver lifetime. The private 256-byte record in `/.corgos-boot` survives a boot into Linux. The disk summary is also available at `/proc/previous_boot`.

A running system periodically saves a smaller checkpoint without waking idle CPUs. After an unexpected reset, `last_sample_ms` gives the last observed uptime. A retained panic record can supply the actual crash time and kernel counters. If RAM is lost, the loader can recover a one-shot `CorgosLastBoot` UEFI variable written on a fatal event, a requested boot log, or a failed shutdown save. The loader checks its checksum and boot generation. Periodic samples never write NVRAM. An abrupt loss of power can leave only the checkpoint. Forced shutdown with `--no-sync` skips the final snapshot.

### Boot Configuration

The UEFI loader reads `EFI\CORGOS\corgos-boot-x86_64.ini` or `EFI\CORGOS\corgos-boot-aarch64.ini` (falling back to the ESP root) before mapping the upper-half kernel ELF64 binary. Without `root_part_guid`, the loader can pass an external `initrd.tar.gz` or `initrd.tar` to the kernel. The Live ISO uses this override to supply its RAM root. USB images and installed systems pin their root by GUID and use the kernel’s embedded `.initrd`. The kernel decompresses gzip archives and maps the initrd read-only into `/init`.

```ini
revision = "v0.1.0"
log_device = com1
log_level = info
wait_for_start = false
watchdog_sec = 30
panic_reboot = false
max_cpus = 8
max_mem_mib = 4096
```

Supported `log_device` targets include `com1`, `com2`, `fb`, and `dbc` (xHCI Debug Capability). For the ARMv8.4-A QEMU UART, use `log_device = "pl011@9000000"`. To stream logs over UDP, add a quoted IPv4 address and port such as `netconsole = "10.0.2.2:16666"`.

`watchdog_sec` requests a watchdog timeout in seconds. The loader sets a minimum of 15 seconds for the UEFI watchdog. Hardware watchdog support after boot requires x86-64 with ACPI WDAT or an unlocked Intel OC watchdog. CorgOS leaves the watchdog unconfigured by default. For unattended tests, `auto_reboot_sec` requests a timed reboot.

With `collect_boot_log = true`, the loader tries to set `BootNext` to the current UEFI boot entry. On the next invocation it clears the one-shot request and attempts to archive `EFI\CORGOS\boot.log` and, for a crash, `EFI\CORGOS\crash.log` on the ESP. This depends on firmware support, retained crash data, and a writable ESP.

### Virtual Filesystem Interfaces

`/proc` exposes runtime telemetry and configuration read-only to authorized callers: `/proc/perf` (per-CPU hardware PMU counters and busy/idle milliseconds), `/proc/profile` (sampled kernel and userspace stack traces), `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/time`, `/proc/mounts`, `/proc/blk`, `/proc/iostat`, `/proc/nvme` (SMART/Health), `/proc/usb`, `/proc/gfx` (display pipeline and hotplug state), `/proc/audio`, `/proc/uefi`, `/proc/acpi` (firmware table inventory), `/proc/efi` (UEFI Runtime NVRAM storage and variable inventory), `/proc/battery` (ACPI EC battery telemetry when present), and `/proc/dmesg` (mode `0400`, root only). `/dev` exposes `/dev/console`, `/dev/ttyS0`, `/dev/tty1` through `/dev/tty9`, `/dev/null`, `/dev/zero`, and discovered block devices (`/dev/vda`, `/dev/sda`, `/dev/nvme0n1`, `/dev/usb0` through `/dev/usb7`).

### Origin Notes

Early serial port, self-relocation, and page-table routines drew inspiration from [aarch64-lab](https://github.com/kromych/aarch64-lab) and ToyOS (my never released old OS project).
