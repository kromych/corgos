# CorgOS

CorgOS is an upper-half Rust microkernel operating system with POSIX userspace and confined Linux ELF64 jail support. It targets x86-64-v3, x86-64-v2, and ARMv8.4-A hardware over UEFI firmware. Device drivers, filesystems, networking, graphics, audio, and POSIX services execute as isolated userspace daemons communicating through capability-gated endpoints and asynchronous notifications.

![CorgOS 2D Desktop with Bark Music Player on Dell XPS 13 9370](docs/screenshots/desktop.png)

![CorgOS btop System Monitor on 8-core Intel UHD 620](docs/screenshots/btop.png)

![CorgOS Console Utilities and Hardware Fetch](docs/screenshots/console.png)

![CorgOS Matrix and Cardigan Corgi Screensaver](docs/screenshots/screensaver.png)

![CorgOS Lode Runner and Tetris Terminal Games](docs/screenshots/games.png)

![CorgOS Freedoom Running on Intel UHD 620](docs/screenshots/doom.png)

## User Manual

### Booting Live Media

Release builds produce UEFI-only Live ISO images and GPT USB flash images for x86-64-v3, x86-64-v2, and ARMv8.4-A. Write the USB image directly to a removable drive with `dd` or boot the ISO from UEFI firmware with Secure Boot disabled. The Live ISO boots from an in-memory ext2 root filesystem and keeps physical storage controllers unbound so target disks remain accessible for inspection and installation. The USB flash image mounts its second GPT partition as a persistent ext2 root filesystem.

### Installing to Disk

The `/bin/install` utility installs CorgOS from Live media onto UEFI systems using GPT disks. Partition shrinking and resizing are absent by design. Prepare a GPT disk beforehand with an existing FAT32 EFI System Partition holding at least 20 MiB of free space and either a pre-created Linux filesystem partition or at least 64 MiB of unallocated GPT space.

Inspect candidate disks, existing partitions, and unallocated space before writing anything.

```sh
install --list
```

Run an interactive installation by invoking `install` with no arguments or specify the target explicitly. Omitting `--root-part` allocates one new `CorgOS-Root` GPT partition inside the largest existing unallocated gap while leaving all other partitions untouched. Passing `--default-boot` replaces `/EFI/BOOT/BOOTX64.EFI` when another loader already occupies that path. Without `--default-boot`, the installer places the CorgOS loader and kernel under `/EFI/CORGOS/` and writes `/EFI/BOOT/BOOTX64.EFI` only if that path is empty.

```sh
install --disk /dev/vda --hostname workstation --yes
install --disk /dev/vda --esp-part 1 --root-part 2 --hostname workstation --yes
```

After installation finishes, remove the Live medium and reboot into UEFI firmware.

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

Three terminal games run over both the local console and SSH PTY sessions. Launch `minesweeper` with `--easy`, `--medium`, or `--hard`. Launch `tetris` for a 10x20 7-bag SRS board with ghost piece and hold slot. Launch `loderunner` for multi-level brick digging, ladders, ropes, gold collection, and pursuing guards. Run `aynid` to play Doom when an IWAD such as `freedoom1.wad` is present under `/usr/share/doom/`. Run `screensaver` for the Matrix rain and Cardigan Corgi animation or configure automatic idle activation in the shell with `screensaver -t 180`.

### System Administration, Time, and Networking

Network interfaces bring up automatically over VirtIO-Net, Realtek RTL8168 Ethernet, Intel 7265D and 8265 Wi-Fi, Qualcomm QCA6174 Wi-Fi, and USB CDC-ECM or RNDIS adapters. Inspect interfaces and routes with `ip`, capture packets with `tcpdump`, inspect sockets with `netstat`, test reachability with `ping`, inspect hardware with `lspci`, `lsusb`, and `lsblk`, and monitor live CPU, memory, NVMe SMART, and process metrics with `btop`. Set the system hostname with `hostname` and update dynamic DNS records with `ddns`.

The SSH-2 server `sshd` starts automatically on port 22 with Curve25519/NIST P-256 key exchange and ChaCha20-Poly1305 encryption. Remote connections support interactive PTYs, window resize events, `scp`, and SFTP. Connect outbound with `ssh` and `scp`.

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
| Storage and installation | `lsblk`, `mount`, `umount`, `mkfs`, `dd`, `iso`, `iostat`, `install` |
| Hardware and firmware | `lspci`, `lsusb`, `acpi`, `efivar`, `dmesg`, `display` |
| Processes and telemetry | `ps`, `kill`, `free`, `uptime`, `perf`, `btop`, `sysctl` |
| Users and security | `id`, `whoami`, `chmod`, `chown`, `useradd`, `passwd`, `su`, `ulimit`, `jail` |
| Networking and SSH | `ip`, `ping`, `netstat`, `tcpdump`, `hostname`, `ddns`, `ssh`, `sshd`, `scp`, `sftp_server` |
| Time and location | `date`, `ntpdate`, `geoip` |
| Graphics, audio, and games | `desktop`, `screenshot`, `screensaver`, `volume`, `bark`, `aynid`, `minesweeper`, `tetris`, `loderunner` |
| Packages and self-hosting | `pkgget`, `buildgit` |
| Power and verification | `reboot`, `poweroff`, `shutdown`, `posixtest`, `stresstest`, `linux_elf_probe` |

### Users, Limits, PKI, and Jails

Manage accounts and permissions with `useradd`, `passwd`, `su`, `id`, `whoami`, `chmod`, and `chown`. Account passwords are stored as salted SHA-256 digests in `/etc/shadow` with mode `0600`. Configure per-UID process, open file, memory, file size, and CPU limits in `/etc/limits.conf` or via `ulimit`.

TLS CA bundles reside under `/etc/ssl/certs` and `/etc/pki/tls/certs` with mode `0644`, and X.509 Certificate Revocation Lists load from `/etc/ssl/crl.pem`, `/etc/ssl/crls.pem`, and `/etc/pki/tls/crl.pem`. HTTPS utilities (`pkgget`, `ddns`, `geoip`, `jail`) enforce strict chain, SAN hostname, validity-date, and CRL revocation checks by default and reject untrusted endpoints unless `-k` or `--insecure` is supplied explicitly. Private key directories `/etc/ssh`, `/etc/ssl/private`, and `/etc/pki/tls/private` are restricted to mode `0700` owned by root. On first boot, `sshd` (installed mode `0700`, root only, single-instance guarded by `/var/run/sshd.pid`) generates a unique CSPRNG ECDSA P-256 host key at `/etc/ssh/ssh_host_ecdsa_key` (`0600`) and refuses private keys with permissive modes or mismatched ownership. Core microkernel servers reside only in the kernel-embedded initrd outside the POSIX PID table and refuse startup without `/init`'s `ServerBootConfig` capability page. Regular users cannot start or kill system daemons or `sshd`. The `ssh` client enforces the same `0600` checks on identity files.

UEFI Runtime NVRAM variables can be inspected with `efivar list`, `efivar info`, and `efivar boot`, and updated by host root (`CapRights::CONTROL`) with `efivar set`, `efivar delete`, `efivar bootnext <XXXX|clear>`, and `efivar bootorder <XXXX,...>`.

Create confined Linux ELF64 jails from `.tar.gz`, `.tar.bz2`, or `.tar.xz` root archives with `jail`, attaching memory, CPU, disk, bandwidth, and packet filter rules. Whenever a user account has its `/etc/passwd` home directory inside a jail root (such as `/linux/home/<user>` or `/jails/<name>/home/<user>`), login automatically attaches that process to the jail, remaps its working directory and `HOME` into the jail namespace, strips host capabilities, and blocks all path and symlink traversal outside the jail boundary.

### Filesystems

CorgOS mounts ext2, ext3, and ext4 partitions (read/write for block-mapped ext2/ext3 and read-only for ext4 extent trees), FAT32 volumes (read/write with LFN support), ISO 9660 images and discs with Rock Ridge extensions, and read-only NTFS, HFS+, APFS, and OS/2 HPFS volumes via `mount <source> <mountpoint>`.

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

The Cargo workspace separates hardware-independent logic into host-testable `no_std` libraries (`corgos/abi`, `corgos/fs`, `corgos/net`, `corgos/usb`, `corgos/wifi`, `corgos/nvme`, `corgos/audio`, `corgos/gfx`, `corgos/pkg`, `corgos/gdb`, `corgos/elf_posix`, and `support/*`) so protocols, parsers, filesystems, and allocators run under host `cargo test` and fuzz suites before booting in QEMU. Formal state-machine proofs live under `formal/`. The UEFI loader lives in `corgos/boot/loader`, the upper-half microkernel in `corgos/kernel/start`, core daemons in `corgos/user/servers`, user libraries in `corgos/user/libcorgo` and `corgos/user/libposix`, and CLI applications in `corgos/user/apps`. Manual pages live in `data/man/` and are regenerated by `tools/gen_manpages.py`.

### Building, Running, and Media Generation

Build and boot CorgOS under QEMU with `run.py`.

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

Run the end-to-end Live ISO UEFI installer test in QEMU (verifying the no-shrink safety guard, GPT installation into unallocated space, and standalone UEFI boot of the installed disk):

```sh
python3 tools/test_live_install.py
```

### Verification Gates and Coding Standards

Repository hooks enforce `tools/gate.py` on every commit and push.

```sh
python3 tools/gate.py --mode commit
python3 tools/gate.py --mode push
```

The commit gate runs `tools/check_limits.py`, `cargo clippy -D warnings` across all seven target configurations (host crates and tests, x86_64 and aarch64 UEFI bootloaders, x86-64-v3 and ARMv8.4-A kernels, and x86-64-v3 and ARMv8.4-A userspace), host unit and fuzz suites, formal proofs, and the package extractor self-test. The push gate additionally executes the dual-architecture QEMU verification suite and GDB stub validation (optionally accelerated on a Linux KVM host via `CORGOS_KVM_HOST`).

All project files stay at or below 200,000 bytes and all functions stay at or below 500 lines. Library crates enforce `#![forbid(unsafe_code)]` where possible, and every `unsafe` block, function, trait, or impl carries an adjacent `// SAFETY:` proof comment. Runtime hardware busy-polling loops are forbidden. Drivers sleep on interrupts and notification capabilities via `SYS_EVENT_WAIT`.

### Debugging and Profiling

Attach GDB to the in-kernel `gdb_stub` over serial or USB xHCI Debug Capability (DbC) by setting `gdb_wait = true` in the boot ini or launching QEMU with `./run.py -a x86_64 --gdb`. Hardware performance counters and kernel/userspace stack sampling run periodically without blocking execution and are inspected live via `perf top` and `perf stacks` on any console (including secondary virtual consoles). Bring-up procedures and bare-metal measurements for target hardware are documented in [gpd_micropc_bringup.md](docs/gpd_micropc_bringup.md), [xps_9370_bringup.md](docs/xps_9370_bringup.md), [xps_8930_bringup.md](docs/xps_8930_bringup.md), and [perf_analysis.md](docs/perf_analysis.md).

## Technical Reference

### Kernel Architecture

The microkernel executes in the upper half above `0xFFFF_8000_0000_0000` with strict `W^X` section permissions (RX text, RO rodata, RW data). Page tables are accessed through recursive mapping and are mapped read-only outside explicit update scopes when debug page-table protection is active. Every kernel stack and user stack is bracketed by unmapped overflow and underflow guard pages. Hardware exceptions on x86_64 switch onto dedicated IST fault stacks.

Each CPU owns an independent per-CPU run queue, lock-free physical page magazine, timer queue, and PMU sample ring. On bare-metal Intel processors supporting `MONITOR`/`MWAIT` and ARAT, idle cores enter C-states up to C8 (`0x40`) with Intel HWP energy preference bias (`EPP=0x90`, `IA32_ENERGY_PERF_BIAS=9`) and drop idle perf timer cadence to 1 Hz. Hypervisor environments use `sti; hlt`.

### Virtual Address Space Layout

| Region | Start Address | End / Size | Purpose |
| :--- | :--- | :--- | :--- |
| User null guard | `0x0000_0000_0000_0000` | `64 KiB` | Unmapped null dereference trap |
| User ELF image | `0x0000_0000_0040_0000` | Dynamic | Position-fixed or PIE ELF64 segments |
| User heap | `0x0000_0000_4000_0000` | `31 GiB` | Per-process allocator arena |
| User mmap | `0x0000_0010_0000_0000` | `112 TiB` | Shared memory, DMA, and anonymous maps |
| User stack | `0x0000_7FFF_FFDF_F000` | `2 MiB` | Guarded below and above (`USER_STACK_TOP = 0x7FFF_FFFF_F000`) |
| Kernel HHDM | `0xFFFF_8000_0000_0000` | `1 TiB` | Direct physical memory map |
| Kernel MMIO | `0xFFFF_9000_0000_0000` | `1 TiB` | Uncached device register windows |
| Kernel per-CPU | `0xFFFF_A000_0000_0000` | `1 TiB` | Per-CPU state and boot stacks |
| Kernel heap | `0xFFFF_B000_0000_0000` | `1 TiB` | Kernel dynamic allocator |
| Kernel stacks | `0xFFFF_C000_0000_0000` | `1 TiB` | Hardware-guarded 64 KiB thread and IST stacks |
| Kernel FB WC | `0xFFFF_D000_0000_0000` | `1 TiB` | Write-combining framebuffer window |
| Kernel image | `0xFFFF_FFFF_8000_0000` | Top 2 GiB | Upper-half kernel ELF text, rodata, data, and `.initrd` |

### Capability Model and System Calls

Kernel resources are referenced exclusively through per-address-space capability tables with explicit rights masks (`READ`, `WRITE`, `EXEC`, `SEND`, `RECV`, `SIGNAL`, `WAIT`, `DERIVE`, `GRANT`, `CONTROL`). Capabilities support attenuation via `SYS_CAP_DERIVE` and cascading revocation via `SYS_CAP_REVOKE`.

| Range | Syscalls | Function |
| :--- | :--- | :--- |
| `1..=5` | `IPC_CALL`, `SEND`, `RECV`, `REPLY_RECV`, `REPLY` | Synchronous endpoint IPC with capability transfer |
| `10..=13` | `NOTIFY_SIGNAL`, `WAIT`, `WAIT_TIMEOUT`, `EVENT_WAIT` | Asynchronous notifications and multiplexed waiting |
| `20..=24` | `CAP_CREATE`, `DERIVE`, `COPY`, `DELETE`, `REVOKE` | Capability lifecycle and delegation |
| `30..=38` | `VM_MAP`, `UNMAP`, `PROTECT`, `CLONE`, `DMA_ALLOC`, `FRAME_ALLOC`, `FRAME_PHYS`, `VM_READ`, `VM_WRITE` | Virtual memory, physical frames, and DMA allocation |
| `40..=49` | `THREAD_SPAWN`, `EXIT`, `YIELD`, `SLEEP_NS`, `SET_AFFINITY`, `SELF`, `SET_TLS`, `SET_REGS`, `FORK`, `PERSONALITY_BIND` | Thread scheduling, fork, and Linux personality traps |
| `50..=55` | `IRQ_BIND`, `IRQ_ACK`, `MMIO_MAP`, `IOPORT_IN`, `IOPORT_OUT`, `ASPACE_SET_TLS` | Userspace device interrupt and register access |
| `60..=65` | `PERF_READ`, `SYSINFO`, `CLOCK_NS`, `DEBUG_WRITE`, `SHUTDOWN`, `BOOT_INFO_MAP` | Hardware PMU counters, clocks, boot info, power control |
| `66..=78` | `PERF_PROFILE`, `CLOCK_REALTIME`, `CLOCK_SET`, `JAIL_CONFIG`, `ASPACE_SET_JAIL`, `ASPACE_KILL`, `CONSOLE_LOG`, `ASPACE_WATCH`, `CRASH_LOG`, `ASPACE_INSPECT`, `MEM_STATS`, `ACPI_TABLE`, `EFI_VAR` | Stack profiling, wall clock, jails, log ring, crash store, core inspection, memory accounting, ACPI tables, and UEFI Runtime NVRAM |

### Daemon Supervision and Driver Model

The root process `init` enumerates PCIe/ECAM bridges and ACPI tables, mints scoped MMIO, IO port, and MSI/MSI-X/IOAPIC IRQ capabilities for each discovered device, validates the daemon dependency DAG, and starts services strictly after their dependencies signal readiness.

Typical hardware startup order progresses from `seriald` (VirtIO console, 16550A UART, PL011, or PS/2 keyboard), primary storage (`blkdevd` or `ahcid`), `xhcid` (USB 3.x host, hubs, HID, SCSI mass storage, CDC-ECM/RNDIS), `nvmed` (PCIe NVMe 1.4 with GPT scratch confinement), `gfxd` (Intel Gen9 2D acceleration, HDMI/USB-C hotplug, Wayland compositor), `audiod` (Intel HDA), `vfsd` (ext2/3/4, FAT32, ISO 9660, NTFS, HFS+, APFS, HPFS, tmpfs, devfs, procfs), network link drivers (`rtl8168d`, `iwlwifid`, `ath10kd`), `netd` (smoltcp TCP/IP, DHCPv4, DNS, mDNS, SNTP, packet capture, jail traffic filter), to `posixd` (POSIX processes, pipes, PTYs, authentication, per-user limits, jail confinement, Linux syscall translation, and ELF core dumps).

Each daemon carries an explicit supervision policy (`Restart` with cascade on storage changes, or `PanicReboot` for fatal core services). Unhandled faults and panics write a durable crash record into reserved physical crash store memory and `/var/log/corgos-crash.log` while user process faults generate ELF64 core files under `/var/cores/`.

### Boot Configuration

The UEFI loader reads `EFI\CORGOS\corgos-boot-x86_64.ini` or `EFI\CORGOS\corgos-boot-aarch64.ini` (falling back to the ESP root) before mapping the upper-half kernel ELF64 binary and decompressing its linked `.initrd` section (or an external `initrd.tar.gz` override on Live ISO media).

```ini
revision = "v0.1.0"
log_device = com1
log_level = info
wait_for_start = false
walk_page_tables = false
watchdog_seconds = 30
panic_reboot = false
max_cpus = 8
max_mem_mib = 4096
```

Supported `log_device` targets include `com1`, `com2`, `fb`, `dbc` (xHCI Debug Capability), and `pl011@9000000` on ARMv8.4-A. Optional keys `netconsole_ip` and `netconsole_port` forward kernel logs over UDP.

### Virtual Filesystem Interfaces

`/proc` exposes runtime telemetry and configuration read-only to authorized callers: `/proc/perf` (per-CPU hardware PMU counters and busy/idle milliseconds), `/proc/profile` (sampled kernel and userspace stack traces), `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/time`, `/proc/mounts`, `/proc/blk`, `/proc/iostat`, `/proc/nvme` (SMART/Health), `/proc/usb`, `/proc/gfx` (display pipeline and hotplug state), `/proc/audio`, `/proc/uefi`, `/proc/acpi` (firmware table inventory), `/proc/efi` (UEFI Runtime NVRAM storage and variable inventory), `/proc/battery` (ACPI EC battery telemetry when present), and `/proc/dmesg` (mode `0400`, root only). `/dev` exposes `/dev/console`, `/dev/ttyS0`, `/dev/tty1` through `/dev/tty9`, `/dev/null`, `/dev/zero`, and discovered block devices (`/dev/vda`, `/dev/sda`, `/dev/nvme0n1`, `/dev/usb0` through `/dev/usb7`).

### Origin Notes

Early serial port, self-relocation, and page-table routines drew inspiration from [aarch64-lab](https://github.com/kromych/aarch64-lab) and ToyOS (my never released old OS project).
