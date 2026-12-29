# CorgOS

CorgOS is a multi-user operating system built around a microkernel. It boots via UEFI on x86-64-v3, x86-64-v2 and ARMv8.4-A hardware. It supports processes, pipes, PTYs, sockets, job control and confined Linux and FreeBSD ELF64 programs. Drivers, filesystems, networking, graphics, audio and process management run in user space. These services communicate through capability-controlled endpoints and asynchronous notifications.

Security starts with a separate address space for each process. The microkernel runs in ring 0 on x86-64 and at EL1 on Arm. CorgOS [randomizes address layouts](#virtual-address-space-layout) at boot for the kernel and at launch for user programs. [Capabilities](#capability-model-and-system-calls) control access to resources, and per-user limits bound their use. [Audit logs](#users-limits-pki-and-jails) record login attempts, privileged program launches and limit violations. [Adversarial tests](docs/reliability_review.md) check permission boundaries and recovery from interrupted operations.

As host root, you can [sample kernel and user call stacks](#debugging-and-profiling) with `perf stacks` and capture packets with `tcpdump`. When a process crashes, look for an ELF64 core dump in `/var/cores`. After a warm reboot, check `/proc/last_crash` for the latest available crash report. On a fatal error, CorgOS can also save the reboot reason, uptime and system counters in UEFI NVRAM for the next boot.

![Six tmux panes on a Dell XPS 13 9370 showing Corgit, btop with wlan0, perf stacks, Linux and FreeBSD kernel builds in separate jails, and Sniff reading LKML](docs/screenshots/tmux.webp)

Captured over SSH on a Dell XPS 13 9370 running CorgOS 0.2.9. In the bottom row of this [tmux session](#terminal-sessions), GCC builds Linux and Clang builds FreeBSD in [separate jails](docs/jails.md), alongside Sniff reading the [Linux Kernel Mailing List archive](https://www.spinics.net/lists/kernel/). Above them, Corgit indexes a shallow Linux clone from GitHub, `btop` shows traffic on `wlan0` and `perf stacks` shows a sample of the running system.

<details>
<summary>Video calls, desktop, hardware, console and game screenshots</summary>

![Both ends of a Snout video call with a corgi in daylight on one console and a corgi at night on the other](docs/screenshots/snout.png)

Both consoles show the other side of a [two-way Snout call](docs/snout.md#two-way-video). Simulated cameras sent 320×240 MJPEG frames over TLS 1.3. Each console measured 30 fps at the time of capture.

![CorgOS Picture Viewer and Calendar on the Nord desktop in QEMU](docs/screenshots/workspace.png)

![CorgOS 2D Desktop with Bark Music Player on Dell XPS 13 9370](docs/screenshots/desktop.png)

![CorgOS btop System Monitor showing eight logical CPUs on a Dell XPS 13 9370](docs/screenshots/btop.png)

![CorgOS Console Utilities and Hardware Fetch](docs/screenshots/console.png)

![CorgOS Matrix and Cardigan Corgi Screensaver](docs/screenshots/screensaver.png)

![CorgOS Lode Runner and Tetris Terminal Games](docs/screenshots/games.png)

![CorgOS aynid gameplay on Intel UHD 620](docs/screenshots/doom.png)

</details>

## Table of Contents

- **[User Manual](#user-manual)**
  - [Booting Live Media](#booting-live-media)
  - [Installing to Disk](#installing-to-disk)
  - [Consoles, Shortcuts, and Shell](#consoles-shortcuts-and-shell)
  - [Terminal Sessions](#terminal-sessions)
  - [Desktop, Audio, and Games](#desktop-audio-and-games)
  - [Matrix and Element Calls](#matrix-and-element-calls)
  - [System Administration, Time, and Networking](#system-administration-time-and-networking)
  - [Web Browser](#web-browser)
  - [Feeds, Chat, and Mail](#feeds-chat-and-mail)
  - [DNS and network throughput](#dns-and-network-throughput)
  - [Included Commands](#included-commands)
  - [Users, Limits, PKI, and Jails](#users-limits-pki-and-jails)
  - [System Diagnostics and Recovery](#system-diagnostics-and-recovery)
  - [Filesystems](#filesystems)
- **[Developer Manual](#developer-manual)**
  - [Build Host Setup](#build-host-setup)
  - [Workspace Layout](#workspace-layout)
  - [Development plans](#development-plans)
  - [Building, Running, and Media Generation](#building-running-and-media-generation)
  - [Verification Gates and Coding Standards](#verification-gates-and-coding-standards)
  - [Bare-Metal Verification](#bare-metal-verification)
  - [Debugging and Profiling](#debugging-and-profiling)
- **[Technical Reference](#technical-reference)**
  - [Kernel Architecture](#kernel-architecture)
  - [Virtual Address Space Layout](#virtual-address-space-layout)
  - [Capability Model and System Calls](#capability-model-and-system-calls)
  - [Daemon Supervision and Driver Model](#daemon-supervision-and-driver-model)
  - [Boot Configuration](#boot-configuration)
  - [Virtual Filesystem Interfaces](#virtual-filesystem-interfaces)
  - [Origin Notes](#origin-notes)
- **[License](#license)**

## User Manual

### Booting Live Media

Download a [CorgOS release](https://github.com/kromych/corgos/releases/latest) and its matching `.sha256` file. The links below follow the latest release.

| CPU | Live ISO | USB image |
|---|---|---|
| x86-64-v3 | [ISO](https://github.com/kromych/corgos/releases/latest/download/corgos-live-x86_64.iso) | [IMG](https://github.com/kromych/corgos/releases/latest/download/corgos-live-x86_64.img) |
| x86-64-v2 | [ISO](https://github.com/kromych/corgos/releases/latest/download/corgos-live-x86_64-v2.iso) | [IMG](https://github.com/kromych/corgos/releases/latest/download/corgos-live-x86_64-v2.img) |
| ARMv8.4-A | [ISO](https://github.com/kromych/corgos/releases/latest/download/corgos-live-aarch64.iso) | [IMG](https://github.com/kromych/corgos/releases/latest/download/corgos-live-aarch64.img) |

Verify the download in the directory containing both files. For the x86-64-v3 ISO, run `sha256sum -c corgos-live-x86_64.iso.sha256`.

Release builds produce UEFI-only Live ISO images and GPT USB flash images for x86-64-v3, x86-64-v2, and ARMv8.4-A. Write the USB image directly to a removable drive with `dd` or boot the ISO from UEFI firmware with Secure Boot disabled. The Live ISO uses an in-memory ext2 root filesystem. Changes to that root disappear on reboot, while storage drivers keep target disks accessible for inspection and installation. The USB flash image mounts its second GPT partition as a persistent ext2 root filesystem.

On the local console, sign in as `corgi` and press **Enter** at the password prompt. The Live and QEMU test images give this account a private home and passwordless `sudo` on the console. Anyone at that console can administer the system. Use `id` to check your account and `sudo install --list` to inspect disks.

For a USB session with a temporary root, build a [RAM USB image](docs/x1_carbon_gen6_bringup.md#live-boot-and-recovery). With two slots, press **B** at boot or use the builder's one-time `CorgosLiveTrial` request to try the new build unattended. The next USB boot defaults to the recovery build. The selector leaves the firmware boot order unchanged.

### Installing to Disk

Use `install` with a VirtIO or USB mass storage disk. It requires GPT, 512-byte logical sectors and a partition entry array of at most 256 KiB. Installation to internal AHCI and NVMe disks is not supported yet.

Prepare a FAT32 EFI System Partition (ESP) and at least 64 MiB for the root filesystem, either in one unallocated gap or in an existing Linux/CorgOS partition. The installer checks the boot files and available ESP space before changing the GPT or formatting the root. It does not shrink or resize partitions.

**Back up the target disk and its EFI loaders first.** Installation formats the selected root as ext2. It writes the loader, kernel and boot INI under `/EFI/CORGOS/`. By default it also replaces the fallback loader at `/EFI/BOOT/BOOTX64.EFI` on x86-64 or `/EFI/BOOT/BOOTAA64.EFI` on ARM64.

Inspect candidate disks, existing partitions, and unallocated space before writing anything.

```sh
sudo install --list
```

Run `sudo install` for interactive selection. The installer asks for a username, primary group and password before writing the disk. Press **Enter** at the group prompt to use the username. The new user owns a private home and can run `sudo` with their own password. Direct root password login is locked when you create this account.

You can supply the names with `--user` and `--group`. Enter the password twice on the terminal. The installer starts with fresh accounts and home directories and leaves Live credentials, host keys and the passwordless policy behind.

To create a new `CorgOS-Root` partition in the largest unallocated gap on `/dev/vda`, omit `--root-part`.

```sh
sudo install --disk /dev/vda --hostname workstation --user sam --group staff
```

Alternatively, to use partition 1 as the ESP and **erase and reformat existing partition 2** as the root, specify both partition numbers.

```sh
sudo install --disk /dev/vda --esp-part 1 --root-part 2 --hostname workstation
```

For a disk shared with Windows or GRUB, add `--shared-esp` to leave the fallback loader in place. The following command still **erases partition 2**.

```sh
sudo install --disk /dev/vda --esp-part 1 --root-part 2 --shared-esp
```

Leaving the username empty creates a root-only installation. With `--yes`, the installer skips disk confirmation and optional questions. It still asks for a password if you specify `--user`. Without `--user`, sign in as `root` with `corgos` after installation and immediately run `passwd`.

`install --list` and the confirmation screen look for common EFI filenames and report Windows Boot Manager or GRUB when found. Detection is advisory and does not select the installation mode. The installer leaves the firmware boot order, Windows boot configuration and GRUB menu unchanged.

After installation, remove the Live medium. For the default installation, select the target disk in UEFI firmware. With `--shared-esp`, select `/EFI/CORGOS/BOOTX64.EFI` or `/EFI/CORGOS/BOOTAA64.EFI` in the firmware file browser or chainload it from GRUB. For example, with GRUB's root set to the target ESP on x86-64, run `chainloader /EFI/CORGOS/BOOTX64.EFI` followed by `boot`.

The installed INI identifies the root partition by its GPT GUID (`root_part_guid`). If the selected filesystem is missing, CorgOS leaves persistent storage unmounted. Keep the UEFI loader, kernel, initrd and userspace together when upgrading.

### Consoles, Shortcuts, and Shell

CorgOS provides nine UTF-8 virtual text consoles switched with `Alt+1` through `Alt+9`, rendering ASCII, Latin-1 Supplement, Cyrillic, Greek, box drawing, Braille, Katakana, and mathematical/UI symbols with RFC 3629 validation (`U+FFFD` replacement).

Interactive consoles prompt for a login and password by default. Use the [Live account](#booting-live-media) on installation media or your [installed account](#installing-to-disk) on disk. Live media also accept `root` with password `corgos`. The primary console runs the trusted `/etc/rc.sh` once before login. Use `exit` to return to the login prompt. SSH sessions authenticate separately.

The console banner identifies the architecture, hostname, release, Git revision and terminal before each login. Run `uname -a` for the same build information from a shell. `uname -r` prints the release and `uname -v` prints the revision. The kernel records both in `dmesg` and the shutdown record. A previous build without these fields appears as `unknown`.

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `Alt+1` .. `Alt+9` | Console | Switch active virtual terminal (`tty1` through `tty9`) |
| `Ctrl++` / `Ctrl+=` | Console and Desktop | Zoom font or desktop UI scale up (up to 4x) |
| `Ctrl+-` | Console and Desktop | Zoom font or desktop UI scale down (to 1x) |
| `Ctrl+0` | Console and Desktop | Restore automatic display scaling |
| `Alt++` / `Alt+-` | Global | Increase or decrease master audio volume by 5% |
| `Alt+=` | Global | Toggle master audio mute |
| `Ctrl+Alt+Del` | Global | Request a filesystem sync and reboot. If the sync fails or takes more than 10 seconds, record `shutdown_sync_failed` and reset. |
| `Ctrl+Alt+Backspace` | Desktop | Emergency release graphics mode back to console |
| `Tab` | Shell (`/bin/sh`) | Autocomplete builtins, `/bin` commands, and file/directory paths |
| `Up` / `Down` (`Ctrl+P`/`N`) | Shell (`/bin/sh`) | Navigate command history while preserving current draft |
| `Left` / `Right` / `Home` / `End` | Shell (`/bin/sh`) | Move cursor across UTF-8 characters (`Ctrl+A`/`E`/`B`/`F`) |
| `Ctrl+W` / `Ctrl+U` / `Ctrl+K` | Shell (`/bin/sh`) | Delete previous word, erase to start, or erase to end of line |
| `Ctrl+L` | Shell (`/bin/sh`) | Clear terminal screen and redraw prompt |
| `Ctrl+C` / `Ctrl+Z` / `Ctrl+D` | Shell (`/bin/sh`) | Send `SIGINT`, suspend foreground job (`SIGTSTP`), or send EOF |
| `F1` / `Alt+Space` | Desktop | Open or close Program Start menu |
| `F2` / `F3` / `F4` | Desktop | Cycle focused window, switch color theme, or save a new `/root/screenshot.png` as root |
| `Ctrl+C` / `Ctrl+X` / `Ctrl+V` | Desktop | Copy, cut, or paste text and files via Wayland clipboard |
| `Ctrl+Q` | Desktop | Exit desktop back to virtual console |

The interactive UTF-8 shell `/bin/sh` supports Tab autocompletion, command pipelines (`|`), redirection (`<`, `>`, `>>`), sequencing (`;`), conditional execution (`&&` and `||`), background jobs (`&`), job control (`jobs`, `fg`, `bg`, `Ctrl+Z`, `Ctrl+C`), command history (`history`, `Up`, `Down`, `!!`, `!<n>`), and startup execution of `/etc/rc.sh`. Manual pages for all included tools are installed under `/usr/share/man` and viewed with `man`.

```sh
man ls
man -k install
man --list
```

The shell reports a missing command with status 127. A command that exists but cannot run returns 126. For root-only tools such as `dmesg`, the shell and desktop show that root is required. Use `sudo dmesg` if your account has permission.

Edit UTF-8 files up to 1 MiB with `nano [file]`. The editor highlights configuration files, C, shell scripts, Python, and Lua. Use `Ctrl+W` to search, `Ctrl+K` to cut a line, `Ctrl+U` to paste, `Ctrl+S` to save, `Ctrl+O` to write under another name, and `Ctrl+X` to exit. It checks for changes on disk before replacing a file.

Password-protected sessions on the primary console lock after ten minutes without input. The lock covers the foreground application and desktop. Type the original login password and press Enter to resume. A program can keep running and writing to the hidden console while locked. Switching consoles requires unlocking first. Each console has its own idle timer. SSH sessions and the secondary serial port are independent.

Use `sysctl hw.console.lock_sec` to check the timeout. For five minutes, run `sudo sysctl -w hw.console.lock_sec=300`. The range is 5 to 86400 seconds. Zero disables future automatic locks. It does not unlock a session. To keep the setting across boots, put `sysctl -w hw.console.lock_sec=300` in `/etc/rc.sh`. The passwordless Live and test login for `corgi` can blank the screen but cannot lock it.

### Terminal Sessions

Run `tmux new -s work` under your own account on the console or over SSH. No `sudo` is needed. Press `Ctrl+B`, release it and press `d` to detach. Reconnect with `tmux attach -t work` after logging in again. The shell keeps its working directory and running programs, even if the SSH connection drops before you detach.

To start a separate session in the background, use `-d`. After attaching, detach again before the final command.

```sh
tmux new -d -s build
tmux ls
tmux attach -t build
tmux kill-session -t build
```

Each session starts one `tmuxd` under your account. The daemon keeps up to eight shell windows and the last 64 KiB of output per window. Use `Ctrl+B` followed by `c` to create a window, `n` or `p` to switch, `0` through `7` to select one, `&` to close it, or `?` for help. One client can attach at a time. Resizing its terminal updates all windows, including those in the background. The process server checks the user and jail before handing out the two private pipes. Sessions live in memory until the last window closes, the session is killed or the system restarts.

Press `Ctrl+B` then `g` for four windows in two columns, or `Ctrl+B` then `G` for six windows in three columns. Press the same keys again to return to one window. Both grids need at least 16 rows and 33 characters per column. Smaller terminals show only the selected window. Use `Ctrl+B` then `c` to fill the grid. The highlighted window receives your keystrokes. Selecting a window on another page brings its group into view.

To monitor Wi-Fi in one window, run `btop --interface wlan0 --private`. The network panel shows the interface name and traffic rates while hiding IP, gateway and MAC addresses. Press `n` to switch interfaces.

### Desktop, Audio, and Games

Log in on the active local console and run `desktop` in the foreground as your own user. The top panel shows the account name on a light background. A scarlet name means the desktop is running as root. File Explorer opens in your home directory for an ordinary login. Notes defaults to `~/notes.txt` for that account. Each user has a separate theme in `~/.desktop.theme`.

SSH, `tmux`, background jobs and `/etc/rc.sh` cannot take over the screen. Switching virtual consoles releases the desktop and returns the keyboard to the text console. Host root is required for `aynid`, screen capture, display output changes and system-wide scaling. Root can also run `display status` over SSH.

The desktop includes a file explorer, notes editor, command runner, system monitor, live connected-devices window with hotplug notifications, battery indicator when an ACPI battery is present, the Sniff web browser, Snout Camera and the Bark MP3 player. CPU performance counters and Bark playback require root. Ordinary users can listen and speak in Snout calls on the active console. Select a theme with `--theme` using `slate`, `amber`, `nord`, `forest`, or `paper`. Use `Ctrl++`, `Ctrl+-` and `Ctrl+0` for text size in Notes and the command runner. As root, adjust the desktop scale with `display scale <1..4|auto>`, capture PNG screenshots with `screenshot` or `screenshot --vram`, adjust Intel HDA playback level with `volume` or play MP3 files in the console with `bark`.

Click the clock or select Calendar from the Start menu. Use `Left` and `Right` to browse months and `Home` to return to today. The desktop clock and calendar use the same local time as `date` and `cal`. Changes from `geoip --set-tz` or `date --set-tz ZONE` appear on the next clock update. Run `cal 2 2024` for one month or `cal 2026` for a year.

Open a PNG or JPEG in File Explorer or run `desktop --calendar --view /path/to/picture.png`. The terminal viewer works as an ordinary user and uses 256 colors and half-block characters. Use `view --sixel FILE` over SSH if the receiving terminal supports SIXEL. Both viewers accept JPEG and non-interlaced 8-bit PNG images up to 16 MiB, 8192 pixels per side and 8,388,608 pixels total.

```sh
screenshot --vram /tmp/console.png
view --info /tmp/console.png
view /tmp/console.png
```

Three terminal games run over both the local console and SSH PTY sessions. Launch `minesweeper` with `--easy`, `--medium`, or `--hard`. Launch `tetris` for a 10x20 7-bag SRS board with ghost piece and hold slot. Launch `loderunner` for multi-level brick digging, ladders, ropes, gold collection, and pursuing guards.

Run `screensaver` for the Matrix rain and Cardigan Corgi animation on the console, over SSH or in `tmux`. Only an idle shell directly on the active console starts it automatically. Use `screensaver -t` to check the effective timeout, `screensaver -t 180` to set three minutes for this shell, or `screensaver off` to disable it. Use `screensaver -t default` to follow `hw.console.screensaver_sec` again. The system default is 300 seconds.

The automatic saver runs for five seconds at up to five frames per second, then clears the console and waits for input. On battery power it skips the animation. This stops the redraws while leaving the panel backlight on. Running `screensaver` yourself keeps the animation going until you press a key. Disabling the saver leaves the console lock timer in effect.

Use an 80x24 terminal or larger for the full controls. The three games and `bark` update in place over SSH and on the local console. Press `Ctrl+L` to repaint the screen or `q` to return to the shell.

Open [Snout Camera](docs/snout.md#desktop-camera) from Start or run `desktop --snout`. The camera starts off. Press **P** to preview and **S** to save the displayed JPEG privately in your home directory. Press **Esc** or switch windows to stop the camera.

Run [`snout --list`](docs/snout.md) to inspect USB camera modes without starting a stream. At the active local console, use `snout --capture photo.jpg` to save a private still from a compatible USB 2.0 MJPEG camera. Open the photo with `view photo.jpg`. For a small uncompressed YUY2 stream, use `snout --capture photo.png` and `view photo.png`.

Run [`snout --preview`](docs/snout.md#preview-before-saving) to frame a photo. Press **S** to save the displayed frame and exit or **Q** to quit without saving. The preview requests at most two frames per second for one minute. The camera light can blink between frames.

For a [two-way video call on a LAN](docs/snout.md#video-calls-on-a-lan), run `snout --identity snout.key` on each CorgOS console. Exchange the displayed fingerprints over a trusted channel. Start `--answer` on one console and `--call` on the other. Both people confirm locally before TLS 1.3 authenticates both devices and the cameras start. Snout targets 30 fps and shows the measured rate. Press **Q** to hang up or the call ends after one minute. For one-way snapshots use `--receive` and `--send`.

For [direct voice calls](docs/snout.md#direct-voice-calls), use `snout --voice-answer` and `snout --voice-call` with the same verified fingerprints. Press **M** and enter the local challenge to talk. Use headphones to avoid echo.

For [unencrypted two-way video](docs/snout.md#unencrypted-calls-on-one-subnet) on a trusted subnet, select **LAN** in Snout Camera or use `snout --lan-call` and `snout --lan-answer`. Enter the other machine’s IPv4 address and the same port at both ends. Both users confirm on the console. **UNENCRYPTED** stays visible during the call. Others on the network could view or alter the video.

Live ISO and USB images include four CorgOS MP3 tracks in `/usr/share/music/`. The installer copies them to the new system. Run `bark --list` to see the playlist or open Bark on the desktop. For QEMU, `run.py` also copies additional MP3 files from `assets/music/`.

Up to eight audio inputs can play together. Each Bark process has its own queue. Volume and mute are shared. Run `sudo cat /proc/audio` to check `active_inputs` and `mixed_frames`. The latter counts frames with nonzero samples from at least two inputs while unmuted.

For a private voice note with Howl, run `howl --seconds 10 note.wav` or `snout --record --seconds 15 note.mp3` on the active local console. The original `record` command also works. Enter the displayed four digits to start. [Voice recordings](docs/snout.md#voice-notes) require a supported HDA input.

Run `aynid` to play Doom when an IWAD such as `freedoom1.wad` is present under `/usr/share/doom/`. Live images omit IWADs. For QEMU, `run.py` accepts `--doom-wad <path>` to include one.

### Matrix and Element Calls

[Snout](docs/snout.md#matrix-room-calls) can join, ring and answer one-to-one calls with Element Web. It supports VP8 video and Opus voice, including audio-only calls. If the other person mutes their camera, Snout clears the picture and keeps playing audio.

For an encrypted call, join the room with your Matrix account first. On a homeserver that allows password sign-in, run these commands from your home directory on the active console. Substitute your homeserver, account, peer and the peer’s Element device ID.

```sh
matrix chat.example.org device matrix login @alice:example.org
matrix chat.example.org device matrix init
matrix chat.example.org device matrix verify @bob:example.org BOBSDEVICE
```

Compare both fingerprints with the other person over an independent channel before confirming. Keep the new `~/matrix` directory private. Use a dedicated device because Snout consumes its incoming device messages. Room members can see who joined the call.

Open **Start > Snout Camera** and press **M**. Enter the homeserver and room ID. Use **F5** to choose **Join**, **Wait** or **Ring** and press **Enter**. The desktop switches to the console for confirmation and returns when you hang up. You can also [ring or wait from the shell](docs/snout.md#ring-or-answer-in-an-encrypted-room). To join an existing call, run

```sh
snout --matrix-join-secure chat.example.org --token matrix/session matrix '!room:example.org'
```

Both capture devices start off. Press **C**, then **Y** to share the camera. Press **M** and enter the displayed code to speak. The microphone prompt stops an active camera. You can speak and listen at the same time. Press **M** again to mute. Use headphones to avoid echo. Each grant lasts up to 60 seconds. Press **Q** to hang up.

The default mode requires a verified device and end-to-end encrypted media. **F6** selects [unencrypted rooms](docs/snout.md#join-wait-or-ring-in-an-unencrypted-room) using `~/matrix.token`. The media server can access those calls and Snout keeps physical capture off. Both modes need a LiveKit server reachable over secure WebSockets and UDP at the same IPv4 address. See [supported deployments](docs/snout.md#supported-deployments) for the tested versions and limits.

### System Administration, Time, and Networking

Network drivers support VirtIO-Net, Realtek RTL8168 Ethernet, USB RTL8153 and CDC-ECM adapters, and Intel 7265D and Qualcomm QCA6174 Wi-Fi. The x86-64 Live images include Wi-Fi firmware for the [GPD MicroPC](docs/gpd_micropc_bringup.md), [Dell XPS 13 9370](docs/xps_9370_bringup.md) and [Lenovo ThinkPad X1 Carbon 6th Gen](docs/x1_carbon_gen6_bringup.md). The ThinkPad’s [Intel 8265 station driver](docs/x1_carbon_gen6_bringup.md#station-trial) is experimental and disabled by default.

On a persistent root filesystem, run `sudo nano /etc/wifi.conf` and enter your network name and WPA2 passphrase in the editor. This keeps the passphrase out of shell history.

```ini
ssid=Your network name
psk=Your passphrase
```

Save with `Ctrl+S` and exit with `Ctrl+X`. The file holds the passphrase in plain text. Keep it owned by root with mode `0600`. Anyone with passwordless `sudo`, including the Live console user, can read it. The installer skips this file. Configure Wi-Fi on the installed system.

For a disk used with different adapters, put each pair under its card model. Use `[iwl7265]` for the GPD, `[qca6174]` for the XPS 9370 and `[iwl8265]` for the experimental ThinkPad station driver.

```ini
[qca6174]
ssid=Office
psk=Office passphrase

[iwl8265]
ssid=Home
psk=Home passphrase
```

An unlisted card stays idle unless you supply a complete `[default]` section or a pair before the first section. Each section needs both settings. Older releases only understand the flat format. Update the driver before using sections.

The driver reads the file at startup. After booting back into CorgOS, check `wlan0` with `ip addr`. Use `sudo dmesg | grep ath10kd` on the XPS 9370 or `sudo dmesg | grep iwlwifid` on the MicroPC for driver messages. See `man 5 wifi.conf` for the file format.

On the [XPS 8930](docs/xps_8930_bringup.md), try the Realtek Ethernet port first. The x86-64 builder includes its RTL8168F PHY patch and QCA9377 firmware for bring-up. The Realtek driver does not yet load the patch. The QCA9377 and Killer E2400 still need driver support.

On the ThinkPad, the [8265 probe](docs/x1_carbon_gen6_bringup.md#intel-wireless-ac-8265) tests firmware startup, calibration and passive listening. The experimental [station mode](docs/x1_carbon_gen6_bringup.md#station-trial) can join WPA2-Personal networks on 2.4 and 5 GHz in a Live RAM trial. It supports HT20 and receive Block Ack. Build an x86-64 trial with `--recovery-slot <payload-directory> --iwl8265-station`, keep Ethernet connected for recovery and provision the profile after boot. Normal boots leave this card inactive.

Inspect interfaces and routes with `ip`, capture packets with `tcpdump`, inspect sockets with `netstat`, test reachability with `ping`, inspect hardware with `lspci`, `lsusb`, and `lsblk`, and monitor live CPU, memory, NVMe SMART, and process metrics with `btop`. Set the system hostname with `hostname` and update dynamic DNS records with `ddns`.

Try `btctl selftest` for a Bluetooth Low Energy demonstration with a software controller. Use `sudo btctl status` to check the local service or `sudo btctl daemon-selftest` to exercise it without a radio. Use `lsbth` for a passive list and `sudo lsbth -v` for known HCI and firmware parameters and timing. Run `sudo btctl controllers` to [list compatible built-in controllers and USB dongles](docs/bluetooth_usb.md#selecting-a-controller) without starting a scan. The [firmware guide](docs/bluetooth_usb.md#probing-and-initializing-firmware) covers `probe` and `initialize` for supported controllers. Host root can control up to three radios with `btctl -a 1`, `-a 2` and `-a 3`. The [two-host test](docs/bluetooth_pairing.md) covers Numeric Comparison and reconnecting with a temporary bond. For desktop input, [authorize a paired keyboard or mouse at the local console](docs/bluetooth_pairing.md#desktop-input). See `man btctl` and the [Bluetooth validation notes](docs/bluetooth_plan.md) for hardware and pairing limitations.

The SSH-2 server `sshd` starts automatically on port 22 with NIST P-256 key exchange (`ecdh-sha2-nistp256`) and ChaCha20-Poly1305 encryption. Remote connections support interactive PTYs and window resize events. Transfer files from another computer using SFTP or `scp -O`. Use `ssh` for outbound sessions.

Corgit, `ssh` and `sshd` rotate session keys after 1 GiB of combined traffic or one hour with an open channel. A peer can request an earlier exchange. The shell or transfer continues on the same channel. The client checks the original host key again on every exchange.

System time synchronizes over SNTP with `ntpdate`. Time zones are configured in `/etc/timezone` using IANA names or `/etc/localtime` TZif binary files. Query or update the timezone with `date` or detect location and timezone with `geoip`.

```sh
date --tz America/Los_Angeles
date --set-tz Europe/Berlin
geoip --set-tz
```

As root, use `dmesg | more` or `dmesg | less` on the console, over interactive SSH, or in a `tmux` window. Space advances a page and `q` returns to the shell. Use `Ctrl+L` to repaint the display in either pager, `man` or `btop`. Without a terminal, both pagers pass the text through.

Standard text, firmware, and inspection utilities include `find`, `grep`, `xxd`, `ls`, `cat`, `more`, `less`, `du`, `tree`, `dd`, `iso`, `mkfs`, `mount`, `umount`, `free`, `uptime`, `iostat`, `ps`, `kill`, `dmesg`, `acpi`, `efivar`, `fetch`, `cowsay`, and `sysctl`.

### Web Browser

Open Sniff from the desktop Start menu or run `desktop --browser`. On the console and over SSH, run `sniff` for the start page or give it an HTTPS address.

```sh
sniff https://example.org/
sniff --dump saved.html | more
```

Press `g` to enter an address. Use `Tab` or `p` to select the next or previous link and `Enter` to follow it. On the desktop you can also click links and scroll with the wheel. Press `Space` for the next page, `b` to go back, `Esc` to cancel a transfer and `q` to close. The last four pages stay in memory.

Try `sniff google.com` or enter a full HTTPS address. A matching local file takes precedence over a bare hostname. Sniff follows up to eight HTTPS redirects, verifies each destination and opens relative links from the final page. Use `sniff --mobile phoronix.com` or press **m** in either view to request a mobile page. Some sites return the same HTML in both modes. Sniff reads up to 2 MiB per page, displays up to 128 KiB of ASCII text and keeps up to 256 links. It skips scripts and styles, reads image descriptions and sends no cookies or form data.

Sniff removes links to common ad networks and links marked as sponsored. Their labels remain as plain text. Press **a** to switch views without another request, or use `sniff --show-ads` to keep all links. A page that needs JavaScript may show little text. See `man sniff` for more controls.

### Feeds, Chat, and Mail

Use `feeds` for headlines, `irc` for a live chat session and `matrix` to read or send messages in a room. The clients verify the server certificate and hostname. Check the clock with `date` before connecting. Outbound TCP handshakes time out after 15 seconds. DNS resolution and subsequent transfers have separate waits. After the last descriptor closes, TCP allows up to 30 seconds for the peer to acknowledge remaining data before freeing the buffers. Open connections have no such idle timeout.

```sh
feeds -n 10 hn
feeds reddit rust
feeds https://example.org/news.xml
feeds --opml subscriptions.opml
feeds --token /home/alice/x.token x 123456
irc irc.example.org alice '#corgos'
matrix chat.example.org --token /home/alice/matrix.token rooms
matrix chat.example.org --token /home/alice/matrix.token read '!room:example.org'
matrix chat.example.org --token /home/alice/matrix.token calls '!room:example.org'
```

`feeds` reads RSS, Atom and saved X API JSON. `--opml` lists subscriptions without fetching them. Feed documents and Matrix downloads are limited to 512 KiB. Live services may require API access or limit requests. Store each X or Matrix bearer token in a separate file you own with one link and mode `0400` or `0600`. Use a private directory on the root ext filesystem or in `/tmp`. The token must fit in 4096 bytes. `vfsd` checks ownership, links, mode and size on the file it reads. The clients take the file path on the command line and refuse redirects.

IRC uses TLS on port 6697 by default. Type `/help` for commands. SASL is unavailable. Matrix takes the homeserver address directly. Use `send` in place of `read` to type one line for a plaintext room. After reading your line, the client checks the room state and refuses to send if the room is encrypted or the state check fails. Encrypted chat messages appear as placeholders. [Snout calls](#matrix-and-element-calls) support end-to-end encrypted media.

Use `calls` or [`snout --matrix-calls`](docs/snout.md#inspect-a-room-without-joining) to list participants and check LiveKit availability in an unencrypted room without joining its call.

Choose **PawPost** from Start, run `desktop --pawpost`, or use `pawpost tui` on the console or over SSH. Both interactive clients open the newest 50 messages without marking them as read. They display plain text and let you save or send binary attachments. A valid system clock and trusted TLS certificate are required.

Press F2 at sign-in for mailbox.org, Gmail or iCloud, or enter the IMAP and SMTP servers yourself. Use an app password authorized for both hosts. The password stays in the current session. See the [mail guide](docs/mail.md) for server settings, attachment limits and supported authentication.

The original `mail` and `desktop --mail` commands still work. One-shot commands prompt on a terminal. They use IMAP LOGIN on port 993 and SMTP AUTH PLAIN on port 465 over implicit TLS. Append `:PORT` to override either port. Use `list` to find the UID. The CLI reads raw messages up to 256 KiB and sends a single UTF-8 text file up to 256 KiB.

```sh
pawpost list imap.example.org alice
pawpost read imap.example.org alice 42
pawpost send smtp.example.org alice alice@example.org bob@example.org 'Test message' /home/alice/note.txt
```

The [mail plan](docs/mail_031.md) covers the design and further work.

![CorgOS console showing a detached session, leap day, feeds and Matrix messages from offline test files](docs/screenshots/terminal.png)

### DNS and network throughput

Use `nslookup example.org` for an address or `nslookup -type=MX example.org` for mail servers. An optional final IPv4 address selects a specific DNS server.

To measure one TCP stream between two machines, run `iperf -s -1` on the receiver and `iperf -c 192.0.2.1 -t 10` on the sender, substituting the receiver's address. Add `-R` on the client to reverse direction. Either side can use the standard iperf3 program. The CorgOS shell accepts `iperf3`, `ipperf` and `nslokkup` as aliases.

### Included Commands

| Category | Commands |
| :--- | :--- |
| Shell and documentation | `sh`, `nano`, `tmux`, `tmuxd`, `clear`, `sleep`, `echo`, `man`, `uname`, `fetch`, `cowsay` |
| Files and text | `ls`, `cat`, `more`, `less`, `mkdir`, `rm`, `stat`, `find`, `grep`, `xxd`, `du`, `tree` |
| Storage and installation | `lsblk`, `mount`, `umount`, `mkfs`, `e2fsck`, `dd`, `iso`, `iostat`, `install` |
| Hardware and firmware | `lspci`, `lsusb`, `lsbth`, `btctl`, `snout`, `acpi`, `efivar`, `dmesg`, `display` |
| Processes and telemetry | `ps`, `kill`, `free`, `uptime`, `perf`, `btop`, `sysctl` |
| Users and security | `id`, `whoami`, `chmod`, `chown`, `useradd`, `passwd`, `su`, `sudo`, `ulimit`, `jail` |
| Networking and SSH | `ip`, `ping`, `nslookup`, `iperf`, `netstat`, `tcpdump`, `hostname`, `ddns`, `ssh`, `sshd`, `scp`, `sftp_server` |
| Web, feeds, chat, and mail | `sniff`, `feeds`, `irc`, `matrix`, `pawpost` (`mail`) |
| Time and location | `cal`, `date`, `ntpdate`, `geoip` |
| Graphics, audio, and games | `desktop`, `view`, `screenshot`, `screensaver`, `volume`, `bark`, `howl` (`record`), `aynid`, `minesweeper`, `tetris`, `loderunner` |
| Packages and self-hosting | `pkgget`, `buildgit`, [`corgit`](docs/corgit.md) |
| Power and verification | `reboot`, `poweroff`, `shutdown`, `stresstest`, `/linux/bin/linux_elf_probe` |

[Corgit](docs/corgit.md) works with local repositories and Git servers over HTTPS or SSH. Inspect history with `log` and `show`, review working and staged changes with `status` and `diff`, then commit the index. Corgit tracks upstream branches, fetches incremental updates, switches branches, tags releases, merges and rebases linear history. Use [`--resolve`](docs/corgit.md#resolve-conflicts) to inspect and resolve conflicting files before changing the worktree. Use `reflog` to find an earlier tip and `--force-with-lease=OID` to replace a known remote tip.

Corgit can index a pack as it arrives and resolve independent deltas on several CPUs. For a smaller HTTPS clone, use [`--depth 1` for the latest revision or `--filter=blob:none` to skip historical file contents](docs/corgit.md#smaller-https-clones).

Use [`clone --recurse`](docs/corgit.md#clone-with-submodules) to check out pinned submodules such as CorgOS's `edk2-uefi`. Each successful clone reports the total time, network pack bytes, logical writes, checkout size and counts of files, refs and submodules.

In a filtered clone, Corgit can write verified files while the next batch downloads. It reuses data decoded during indexing and keeps the checkout index private until all batches succeed. Later, `show`, `cat-file`, `checkout` and `switch` can retrieve missing files from an anonymous HTTPS origin. Use `fetch --deepen 5` to add five generations of history or `fetch --unshallow` to retrieve the remaining history.

The [parallel checkout test](docs/corgit.md#two-parallel-linux-checkouts) clones the first Linux commit twice over HTTPS as `corgi`. The [full-history test](docs/corgit.md#two-full-linux-histories) runs two clones from a packed mirror or over loopback HTTPS, checks out a tag and switches both repositories back to the original branch.

### Users, Limits, PKI, and Jails

Manage accounts and permissions with `useradd`, `passwd`, `su`, `id`, `whoami`, `chmod`, and `chown`. CorgOS stores salted PBKDF2-HMAC-SHA256 password hashes in `/etc/shadow` with mode `0600`. Configure per-UID process, open file, memory, file size, and CPU limits in `/etc/limits.conf` or via `ulimit`.

List authorized accounts explicitly in the `sudo` group in `/etc/group`, for example `sudo:x:27:alice,bob` with an unused group ID. Run `sudo command [args...]` with a command in `/bin` or an absolute path. On installed systems each invocation asks a non-root caller for their own password on a terminal. Only a local `corgi` console session on Live or test images can skip the password. The exception requires the root-owned `/etc/corgi-live` marker and a locked password entry. It does not apply to SSH or `su`. The process server starts that command with a clean environment and root credentials. Jailed processes cannot use `sudo`.

TLS CA bundles reside under `/etc/ssl/certs` and `/etc/pki/tls/certs` with mode `0644`, and X.509 Certificate Revocation Lists load from `/etc/ssl/crl.pem`, `/etc/ssl/crls.pem`, and `/etc/pki/tls/crl.pem`. HTTPS utilities (`pkgget`, `ddns`, `geoip`, `jail`) check the certificate chain, SAN hostname, validity dates, and loaded revocation lists by default. They reject untrusted endpoints unless `-k` or `--insecure` is supplied explicitly. The `pkgget` options `--ca` and `--crl` require readable, valid PEM files.

Private key directories `/etc/ssh`, `/etc/ssl/private`, and `/etc/pki/tls/private` are restricted to mode `0700` owned by root. The `sshd` daemon (mode `0700`, root only) prevents duplicate listeners by binding the requested port. Its PID file `/var/run/sshd.pid` (or `/var/run/sshd-PORT.pid` for other ports) is advisory. On first boot, `sshd` generates a unique CSPRNG ECDSA P-256 host key at `/etc/ssh/ssh_host_ecdsa_key` (`0600`) and refuses private keys with permissive modes or mismatched ownership. The `ssh` client enforces the same `0600` checks on identity files.

Core microkernel servers start from the initrd outside the regular process table and require the `ServerBootConfig` capability page supplied by `/init`. Regular users cannot start or kill system daemons or `sshd`.

As host root, inspect UEFI Runtime NVRAM variables with `efivar list`, `efivar info`, and `efivar boot`. Host root (`CapRights::CONTROL`) can update them with `efivar set`, `efivar delete`, `efivar bootnext <XXXX|clear>`, and `efivar bootorder <XXXX,...>`. `BootNext` requests a one-time boot of a four-digit hexadecimal entry such as `0002`. Some firmware ignores it, including the [GPD MicroPC firmware](docs/gpd_micropc_bringup.md).

Create confined Linux and FreeBSD ELF64 jails from `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, or `.tar.zst` root archives with `jail`, attaching memory, CPU, disk, bandwidth, and packet filter rules. When a user account has its `/etc/passwd` home directory inside a jail root (such as `/linux/home/<user>` or `/jails/<name>/home/<user>`), login attaches the process to the jail, remaps its working directory and `HOME` into the jail namespace, strips host capabilities, and confines path and symlink resolution to the jail.

See [inspecting and testing jails](docs/jails.md) for network policy examples, live resource counters and kernel builds.

### System Diagnostics and Recovery

Use these commands as host root on a running system.

| Command | Report |
| :--- | :--- |
| `dmesg \| grep previous` | Previous build, reboot reason, uptime and last counters |
| `dmesg --logins` | Successful and failed logins since boot |
| `dmesg --exec` | Successful program starts with effective UID 0 |
| `dmesg --limits` | Per-user file size, open file and process limit denials |
| `e2fsck` | Review the startup filesystem and permission checks |
| `free -v` | Memory use by allocation class |
| `cat /proc/jails` | All jails, process counts, CPU time, memory, disk, traffic and filtered operations |
| `jail inspect NAME` | One jail’s limits, processes, sockets, rule hits and recent network decisions |
| `cat /proc/stacks` | Snapshot each processor now |
| `perf stacks 3` | Sample over three seconds |
| `iostat` | Block I/O counters |

`/proc/stacks` requests a snapshot from each online processor. Each entry gives the CPU and its state, with the thread and frames when available. An idle, offline or unresponsive CPU is identified in the report. Reads within 100 ms may reuse the same snapshot. The periodic profiler can remain off.

User frames keep the original PC and include the image-relative address (`rva`) or interpreter offset (`interp_rva`) when available. The snapshot captures the load addresses before an address space can be reused. A matching private map in `/etc/syms/` adds `module!function+offset`. Keep each program and its map from the same build. If a map is missing or fails validation, `/proc/stacks` still shows the numeric frames.

The image builder checks generated maps against the reader limits of 4,096 symbols and 256 KiB per map. Both `/proc/stacks` and `perf stacks` use bounded caches and account for return addresses at function boundaries.

Kernel frames in `/proc/stacks`, `perf` and crash records use offsets from the kernel image base. Frames outside kernel text show `out-of-image`. A missing or mismatched map leaves the offset marked `[unresolved]`. Save the private `/etc/kernel.syms` before upgrading. Run `python3 tools/symbolize_crash.py crash.log path/to/kernel.syms` on the build host to resolve a saved crash. You can supply several maps. The tool checks the recorded Git revision, architecture, CPU target and GNU build ID for each crash.

Only host root can read kernel logs, core dumps, firmware tables, UEFI variables, GPU registers in `/proc/gfx`, NVMe identity and partition data, stack samples and symbol maps, capture packets, or take screenshots. The kernel checks the diagnostic capability on direct calls. Dropping privileges also closes private file descriptors and ends active packet captures. The protected programs are `acpi`, `dmesg`, `e2fsck`, `efivar`, `perf`, `screenshot`, `sshd`, and `tcpdump`.

Host root can review console logins and unlock attempts, SSH authentication, `su` and `sudo` with `dmesg --logins`. The report includes totals and keeps the latest 128 successes and 128 failures separately. SSH clients can offer several keys before authenticating. The last 32 declined unsigned offers appear with `result=declined` and `method=key-offer` in a separate count. Each entry includes a sequence number, Unix time, result, account and source. SSH records include the peer and authentication method for shells, remote commands and file transfers. The process server keeps this history in memory, separate from the kernel log. It disappears on restart. Passwords and keys stay out of the report.

`dmesg --exec` shows a separate total and the last 256 programs the process server started with effective UID 0. It records the time, PID, parent PID, original login UID, jail ID, executable path and, when different, the resolved image. A command run through `sudo` retains the caller's login UID. Paths use percent escapes and show `[truncated]` past 192 encoded bytes. Arguments, environment variables, shell built-ins and forks without a new executable are excluded. Reading the history starts `dmesg` and records that launch too.

`dmesg --limits` counts denied writes, descriptor allocations and forks that hit a per-user limit. Repeated attempts by the same UID against the same resource and limit share one entry for 60 seconds from the first denial. Each entry gives the first and last times in milliseconds since boot, the count and the most recent request, PID and program name. For `file_bytes`, the request is the attempted end offset in bytes. The total includes groups older than the 64 retained. These three histories are private to host root and reset when the process server restarts.

A noisy process has a per-second debug output budget. The next accepted message reports suppressed writes. Panic output stays available. Limits on temporary files, core storage and per-user resources also apply during normal operation. See [Daemon Supervision and Driver Model](#daemon-supervision-and-driver-model) for the limits and reboot record.

### Filesystems

Use `mount <source> <mountpoint>` to mount a filesystem. The ext driver requires 4 KiB blocks and 32-bit block addresses. It reads and writes block-mapped ext2 and ext3 files without replaying or updating the ext3 journal. Ext4 extent trees are read-only.

On every boot, including after a panic or an unclean shutdown, `vfsd` checks the root before account setup and before it starts serving requests. The read-only check covers classic 4 KiB ext2 allocation maps, inode and block references, directory entries, reachability, link counts, and the owners and permissions of system paths. It checks the directory entries themselves without following symlinks. The check also runs when `vfsd` restarts.

| Command | Report |
| :--- | :--- |
| `e2fsck` | Show the latest startup report |
| `cat /proc/e2fsck` | Same report after the dmesg ring wraps |
| `e2fsck -n /tmp/data.img` | Check an offline ext2 image |
| `e2fsck --root /tmp/os.img` | Include the CorgOS root permission checks |

The report includes counts, elapsed time at startup, and up to 32 diagnostics. `dmesg` logs the startup result. The command exits with 0 for a completed check without errors (warnings are possible), 4 for errors, 8 for an incomplete or unavailable check, and 16 for invalid arguments. An unsupported layout, a failed read, or a scan limit gives an incomplete result.

The startup check reads up to 98,304 metadata blocks and checks a ten-second deadline between batches. A blocked device request can exceed that time. The checker can examine up to 393,216 allocated user inodes, 524,288 directory entries and 8 MiB of names. Large source checkouts can reach these limits. An incomplete report identifies the limit and shows how far the check got.

Startup continues after the check. If the checker finds structural damage or cannot read metadata, the root stays read-only until remount. Look for `ro` in `/proc/mounts` and the reason in `/proc/e2fsck`. Permission findings, warnings and an expired scan budget alone leave the root writable. CorgOS does not repair the filesystem or replay a journal. Check a backup of the unmounted volume from Linux before attempting repairs.

Before reporting an orderly shutdown, CorgOS flushes user data, writes the shutdown summary and flushes again. If the first flush fails, the disk keeps its earlier checkpoint. A failed flush is reported as `shutdown_sync_failed` in the UEFI fallback when available. A reset during a write can still leave an ext2 volume inconsistent.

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

The repository includes the registry packages in `Cargo.lock` under `vendor/crates`. The [Matrix device libraries](vendor/Readme.md#matrix-devices) and [native media sources](vendor/Readme.md#snout-media-libraries) are also vendored. Building Snout and running its host tests require `clang` and `ar`. With the toolchain and firmware installed, builds and tests run with `--frozen` and need no crates.io cache. The [dependency update instructions](vendor/Readme.md) cover refreshing the sources and verifying their checksums.

### Workspace Layout

The Cargo workspace separates hardware-independent logic into host-testable `no_std` libraries (`corgos/abi`, `corgos/fs`, `corgos/net`, `corgos/matrix_device`, `corgos/rtc`, `corgos/usb`, `corgos/wifi`, `corgos/nvme`, `corgos/audio`, `corgos/gfx`, `corgos/pkg`, `corgos/gdb` and `support/*`) so protocols, parsers, filesystems, and allocators run under host `cargo test` and fuzz suites before booting in QEMU. Bounded protocol models, bit-vector proofs, and concurrency tests live under `formal/`. The UEFI loader lives in `corgos/boot/loader`, the upper-half microkernel in `corgos/kernel/start`, core daemons in `corgos/user/servers`, user libraries under `corgos/user` and CLI applications in `corgos/user/apps`. Manual pages live in `data/man/` and are regenerated by `tools/gen_manpages.py`.

The planned system Rust compiler is [badc](https://github.com/kromych/badc) once its Rust frontend, currently on `exp/rust`, is ready. The current build uses `rustc` and the installed `rust-src` component.

### Development plans

- [Cloud storage and desktop mail](docs/cloud_and_desktop_mail.md) covers provider support, shared desktop work and acceptance tests.
- [Bluetooth and nearby file sharing](docs/bluetooth_plan.md) describes the Low Energy host, `btctl selftest`, software controller tests, firmware and remaining hardware work.

### Building, Running, and Media Generation

Use `run.py -a` to build and boot one target under QEMU. The `-b` option builds both architectures without launching QEMU.

```sh
./run.py -a x86_64 -r
./run.py -a x86_64 -r --x86-v2
./run.py -a aarch64 -r
./run.py -b -r
```

Add `--kernel-lto` to link the release kernel with fat LTO and one codegen unit. The loader and userspace keep their usual build settings. Inlining can change which functions appear as separate stack frames. Keep the matching kernel ELF and symbol map for each build.

Run `python3 tools/verify_all.py --amd-only` to check the CPU vendor, page protections, process and file operations, and SMP stress results on four emulated AMD EPYC Rome CPUs. QEMU reports optional features it cannot emulate, including hardware performance counters. To see the guest console, run the same test directly.

```sh
./run.py -a x86_64 --cpu-model EPYC-Rome-v2 --smp 4 --debug-pt-protect --kernel-lto --test --timeout 120 --disk-img target/amd.img
```

Build UEFI Live ISO and GPT USB flash images with SHA-256 manifests under `target/media/`:

```sh
python3 tools/build_live_media.py -a x86_64
python3 tools/build_live_media.py -a x86_64 --x86-v2
python3 tools/build_live_media.py -a aarch64
python3 tools/check_live_media.py target/media
```

For a RAM USB build, use `python3 tools/build_live_media.py -a x86_64 --ram-usb --out-dir target/x1-base`. Keep the output separate from the release set. The [ThinkPad guide](docs/x1_carbon_gen6_bringup.md) covers building and checking a two-slot image with `--recovery-slot`.

The x86-64 builder verifies and copies the [vendored network firmware and notices](vendor/Readme.md#network-firmware) into `/lib/firmware/`. It builds offline. Pass `--no-network-firmware` to omit these files. The older `--no-wifi-firmware` flag does the same. ARM images omit them by default.

CI keeps each target's images and checksums as Actions artifacts for 14 days. Pushing a version tag matching the Cargo workspace version publishes all three targets together on [GitHub Releases](https://github.com/kromych/corgos/releases).

The installer keeps its loader, kernel and boot configuration in the root-only `/usr/share/corgos-boot` directory. With `--skip-build`, the media builder checks the CPU target, Git revision and file hashes against the last completed release build. Rebuild after switching CPU targets or updating the checkout.

Run the installation, storage and console tests separately in QEMU. They run `sudo install` as `corgi`, boot the installed system with a new password and group, and use disposable disks to verify installer preflight, fallback loader handling, standalone UEFI boot, USB unplug during I/O, login, `sudo`, restricted command diagnostics, private Wi-Fi configuration in `nano`, ordinary user `tmux` sessions and processor snapshots. The internal storage test uses an existing x86-64 release build. It boots AHCI and NVMe disks by label and by GUID, writes to the selected root, and checks every sector outside it for changes. It checks both bus traces for a flush after the final write. With a missing GUID it verifies that the whole disk stays unchanged. The GUID tests reopen each disk after parallel I/O and verify the startup filesystem report, persisted contents and previous build. The SSH test uses an ephemeral client key and a loopback-only guest. It checks login and execution records, pagers on a resized terminal, and reattaching to a tmux session after losing the SSH connection.

```sh
python3 tools/test_bluetooth.py --daemon
python3 tools/test_live_install.py
python3 tools/test_internal_storage.py
python3 tools/usb_hotplug_stress.py
python3 tools/test_console.py -a x86_64
python3 tools/test_console.py -a aarch64 --accel
python3 tools/test_ssh_login.py -a aarch64 --accel
python3 tools/test_ssh_login.py -a x86_64
python3 tools/test_https8.py -a x86_64
python3 tools/test_https8.py -a x86_64 --usb-net
python3 tools/test_https8.py -a aarch64 --accel
python3 tools/test_userland.py
```

Use the release binaries for these audio and network checks. The mixing test needs FFmpeg and a local Freedoom IWAD containing `DEMO1`. Bark plays a calibration tone on tty1. On tty2 a second player plays a different tone, then DOOM runs with sound effects. The test checks the mixer counters and the captured HDA waveform for both pairs. The network test uses loopback DNS fixtures and a local `iperf3` executable for both client and server tests. Add `-a aarch64` to test ARM64.

```sh
python3 tools/test_bark_doom.py --wad /path/to/freedoom1.wad
python3 tools/test_net_tools.py
```

The SSH and desktop tests use the release binaries from `./run.py -b -r`. The SSH test pins the disposable guest host key and checks incremental updates, idle output, resize and quit in `bark` and all three terminal games. It also exercises `btop` and `screensaver` in a small window, scrolls a manual page and piped logs, resizes a pager inside `tmux` and reattaches after a disconnect. The desktop test runs with the network disabled. It starts the desktop as `corgi` and root, checks capture restrictions and pre-login and background refusals, switches away from a running desktop with a USB keyboard, compares the clock with `date` after an offline GeoIP lookup and reopens the saved desktop PNG. Run it again with `--ps2` for a PS/2 keyboard and UART console. Use `--output target/userland` with a new directory to keep the disk and logs. Hosted mail and chat tests use local fixtures. They do not submit mail or post to live services.

The HTTPS test uses release binaries, OpenSSL and a temporary loopback TLS server. Two QEMU adapters have identical IPv4 addresses on separate networks. The default uses VirtIO-Net. Pass `--usb-net` to exercise two CDC-ECM adapters through `xhcid` and `netd`. The server waits for all 32 transfers and deliberately sends one wrong byte count in a later run to check failure handling.

The [Snout guest tests](docs/snout.md#test-native-matrix-video-and-voice) exercise media playback, device enrollment and foreground capture permissions. The optional [Element fixture](tools/element_call/README.md) runs a stock browser, Synapse and LiveKit on loopback with disposable accounts and synthetic media. The [implementation notes](docs/snout_matrix_plan.md) cover encrypted ringing, key rotation, resource use over repeated calls and the remaining hardware tests.

The [host TCP benchmark](docs/perf_parallel_scp.md#shared-nic-queues) runs eight uploads and eight downloads through the shared NIC ring used by Wi-Fi, USB and Realtek Ethernet. It checks every byte and reports elapsed time and peak queued frames.

### Verification Gates and Coding Standards

The [reliability review](docs/reliability_review.md) records filesystem interruption tests, bounded storage and network models, known limits and reproduction commands.

Enable the repository hooks once per clone with `python3 tools/gate.py --install-hooks`. The hooks run the commit and push gates automatically. To run either gate manually, use its corresponding command.

```sh
python3 tools/gate.py --mode commit
python3 tools/gate.py --mode push
```

The commit gate runs `tools/check_limits.py`, `cargo clippy -- -D warnings` across all seven target configurations (host crates and tests, x86_64 and aarch64 UEFI bootloaders, x86-64-v3 and ARMv8.4-A kernels, and x86-64-v3 and ARMv8.4-A userspace), host unit and fuzz suites, formal verification, the package extractor self-test, and manual page coverage checks.

The push gate adds dual-architecture QEMU verification and GDB/LLDB stub validation, with optional Linux KVM acceleration via `CORGOS_KVM_HOST`. It skips these live checks if either QEMU executable is missing from `PATH` or `CORGOS_SKIP_QEMU_GATE=1` is set.

The bounded protocol models in `formal/` check invariants and deadlocks. Progress checks verify that every reachable model state has a path to completion, even when unrelated work could continue indefinitely. This establishes possible progress within the model. Time bounds and starvation under arbitrary schedules remain outside the guarantee. Hosted tests also exercise the kernel's capability table, object lifetimes, and IPC directly.

The Matrix models check [playback ownership and expiry](formal/src/models/matrix_call.rs) and [camera and microphone consent](formal/src/models/matrix_capture.rs), including cancellation and revocation.

Replay the hosted IPC, TCP, DNS and storage fault tests with a fixed seed. They exercise delayed cancellation, dropped, reordered and duplicate packets, canceled DNS lookups, failed metadata reads, partial writes and failed flushes. The crash archive model checks rotation and retries after a lost reply. The terminal session model checks ownership, descriptor accounting, disconnects during handoff and recovery after temporary pipe exhaustion. The fork model follows one inherited descriptor through parent and child startup in either order, failed delivery and parent exit. It assumes that a surviving sender can deliver its bind, abort or exit request.

```sh
CORGOS_CHAOS_SEED=167 cargo test --locked --release --offline -p corgos_formal -p corgos_net -p corgos_fs chaos_
```

Project source and configuration files stay at or below 200,000 bytes and functions stay at or below 500 lines. Library crates enforce `#![forbid(unsafe_code)]` where possible, and `unsafe` items require a `// SAFETY:` comment or `# Safety` documentation. Runtime drivers use interrupts and notification capabilities via `SYS_EVENT_WAIT` to avoid busy-polling hardware.

### Bare-Metal Verification

On the [ThinkPad X1 Carbon Gen 6](docs/x1_carbon_gen6_bringup.md), keep Windows first and use F12 to boot from USB. The 8265 Wi-Fi driver is in development. Use an RTL8153 USB Ethernet adapter for SSH.

For Fedora installations, follow the [dual-boot update and recovery procedure](docs/bare_metal_update.md). Keep Linux as the default and use a one-shot boot into CorgOS. The [XPS 13 9370](docs/xps_9370_bringup.md) uses UEFI `BootNext`. The [GPD MicroPC](docs/gpd_micropc_bringup.md) uses a one-shot GRUB entry. Both use `watchdog_sec = 30`. A temporary `auto_reboot_sec` also bounds the test if the kernel keeps refreshing the watchdog but userspace stops responding.

As host root on an idle system with a writable test root, check that `/stress_io` is unused before running `stresstest`. The file I/O phase creates and removes files there. Compare the frame and DMA page counts and memory accounting deltas before and after the run.

```sh
dmesg
free -v
stresstest
perf stacks
free -v
iostat
```

Run the duplex HTTPS test as host root with a TLS 1.3 server reachable from each selected interface. Check the clock and use an IPv4 address covered by a trusted certificate. Local CA certificates go in `/etc/ssl/local-roots.pem`.

```sh
ip addr
stresstest --https8 https://192.0.2.10:8443 8192 --nic usb0 --nic wlan0
stresstest --https8 https://192.0.2.10:8443 8192 --nic all
stresstest --https8 https://192.0.2.10:8443 --nic usb0=32768 --nic wlan0=512
```

Each selected adapter starts eight downloads and eight uploads together. `--nic all` selects all active non-loopback IPv4 interfaces. The size is KiB per transfer, default 2048. For each index 0 through 7 the server must handle concurrent `GET /dl/INDEX?bytes=N` requests returning N bytes and `POST /ul/INDEX` requests accepting N bytes and replying `OK N`, both with HTTP status 200 and no redirects.

Set `--nic NAME=KiB` to override the transfer size for one adapter. For example, the last command gives each Ethernet worker 32 MiB and each Wi-Fi worker 512 KiB. Adjust the sizes until the two adapters finish at about the same time.

The test reports payload Mbps separately for each interface and direction from the common start until the last corresponding worker exits, including TLS setup. Each socket stays on the requested adapter. A failed transfer, a 180-second timeout, a changed adapter address or insufficient per-interface RX or TX byte counts fails the entire run.

For a profile under load, run `sudo perf stacks 5 --hz 199 --top 12` from a second console during a long transfer. The profile's busy percentage is the share of samples taken outside idle. Idle CPUs can sleep between interrupts. Use the `busy/span` values in the stress report to compare CPU time with elapsed time. These are differences between periodic per-CPU samples, so the sample windows can differ from the transfer times. `n/a` marks CPUs without two usable samples. Only CPUs counted in `delta_cpus` contribute to the reported counter changes.

To exercise SSH and the RAM filesystem together, run the [concurrent SCP test](docs/stress_scp.md) from another computer. It starts uploads and downloads together, checks every file byte for byte and removes the temporary files. Use three pairs per interface on a two-adapter host to leave four SSH sessions available.

### Debugging and Profiling

The kernel debugger is off by default. Set `wait_for_start = true` in the boot INI for a trusted serial UART or supported x86-64 USB xHCI Debug Capability (DbC) connection. This gives the attached debugger full kernel access. It cannot be enabled after boot.

Under QEMU, run `./run.py -a x86_64 --gdb-port 1234` and load the matching kernel ELF in GDB or LLDB. GDB applies the relocation from `qOffsets` on `target remote 127.0.0.1:1234`. In LLDB, use `gdb-remote 127.0.0.1:1234`, `command script import tools/lldb_corgos.py` and `corgos-relocate`. The separate `--qemu-gdb 1234` option starts QEMU's own debugger.

As host root, inspect hardware performance counters and sampled kernel and userspace stacks with `perf top` and `perf stacks` on any console, including secondary virtual consoles. Bring-up procedures and bare-metal measurements for target hardware are documented in [ThinkPad X1 Carbon Gen 6](docs/x1_carbon_gen6_bringup.md), [gpd_micropc_bringup.md](docs/gpd_micropc_bringup.md), [xps_9370_bringup.md](docs/xps_9370_bringup.md), [xps_8930_bringup.md](docs/xps_8930_bringup.md), and [perf_analysis.md](docs/perf_analysis.md).

The process server writes ELF64 core dumps as root with mode `0600` in `/var/cores` (`0700`). A dump is limited to 8 MiB, and the directory to 32 files and 64 MiB. Archive or remove old dumps to make room. Out-of-memory termination skips the dump.

The `CORGOS` note (`0x52564101`) records ten little-endian 64-bit words. They are the version, object (0 unknown, 1 program, 2 interpreter), original PC, relative virtual address (RVA), then the load bias, start and exclusive end for each object. Use the reported `rva` with the matching unstripped binary, for example `llvm-addr2line -fe target/x86_64-unknown-linux-none/release/sh 0x1234`. `NT_PRSTATUS` and `PT_LOAD` retain absolute addresses for debuggers. `perf stacks` uses relative program addresses when merging samples across launches.

## Technical Reference

### Kernel Architecture

Upgrade the UEFI loader and kernel together. The installer and loader share the kernel ELF64 validator. The loader chooses a fresh address for the position-independent kernel, checks the relative relocations and applies them before mapping the image. Code is read-only and executable. Constants and relocated read-only data are non-executable. Writable data is non-executable. The kernel verifies these permissions, the read-only, non-executable direct alias and the absence of an MMIO alias at startup. The debugger patches instructions through a temporary CPU-local mapping.

Page tables use recursive mapping. Debug page-table protection makes them read-only outside update scopes. Guard pages bracket kernel and user stacks. Hardware exceptions on x86-64 switch onto dedicated IST fault stacks. When a thread exits, the kernel holds its stack pages, slot and thread ID until all online CPUs have invalidated their cached translations.

Each CPU owns a run queue, physical page magazine, timer queue, and PMU sample ring. On bare-metal Intel processors supporting `MONITOR`/`MWAIT` and ARAT, the kernel selects an advertised idle hint up to C8 (`0x40`). It requests `EPP=0x90` and `IA32_ENERGY_PERF_BIAS=9` where supported. The idle perf timer runs at 1 Hz. Virtualized x86-64 CPUs use `sti; hlt`.

### Virtual Address Space Layout

The kernel, `init` and the process server share the userspace ELF64 loader. Each launch draws a fresh layout, including a hit in the executable cache. `fork` preserves the parent layout until `exec`. Native programs and interpreters require position-independent images. Inside a registered jail, a dynamically linked Linux `ET_EXEC` main program can load at its fixed addresses. Its interpreter and stack still use randomized locations. The loader applies native relative relocations before exposing RX code, read-only constants and relocated pointers, and RW non-executable data. Heap and stack pages are non-executable. Each build runs `tools/check_user_elf.py` to check the linked user programs against the segment permissions and relocation rules.

The loader draws separate samples from UEFI RNG or x86 RDRAND for kernel placement and the kernel ChaCha20 generator. Boot stops on missing entropy or repeated samples. QEMU supplies a VirtIO RNG device. The kernel clears its random seed from the boot information before publication. `SYS_RANDOM` also supplies `AT_RANDOM` and the Linux jail random devices.

Each boot chooses fresh random bases for the kernel image and six upper-half windows. There is no runtime switch to disable randomization. Each window has a separate 16 TiB band. The table gives the alignment of each randomized base and its reserved size. All processors share the image and mappings. Each processor has its own guarded state and interrupt stacks. Recursive page-table slots 508–510 stay fixed.

| Region | Start or alignment | End / Size | Purpose |
| :--- | :--- | :--- | :--- |
| User null guard | `0x0000_0000_0000_0000` | `64 KiB` | Unmapped null dereference trap |
| User heap | `1 GiB` | `32 GiB` limit | Allocator starts below 17 GiB |
| User mappings | `64 GiB` | `320 GiB` base limit | Shared memory, DMA and anonymous maps |
| User ELF image | `512 GiB` | `1 TiB` base limit | Randomized native, Linux or FreeBSD PIE |
| User interpreter | `1280 GiB` | `1792 GiB` base limit | Independently randomized Linux interpreter |
| Boot configuration | `2 TiB` | `2560 GiB` base limit | Randomized boot data |
| Initial RAM disk | `3 TiB` | `3584 GiB` base limit | Randomized initrd |
| Linux mappings | `4 TiB` | `12 TiB` base limit | Linux jail mmap base |
| User stack slots | `0x0000_7000_0000_0000` | `16 TiB` | Randomized 2 MiB stack with guard pages, 256 KiB in Linux jails limited to less than 4 MiB |
| Kernel HHDM | Random, 1 GiB aligned | 1 TiB | Direct physical map, up to 64 GiB of RAM |
| Kernel MMIO | Random, 1 GiB aligned | 1 TiB | Uncached device registers |
| Kernel per-CPU | Random, 2 MiB aligned | 1 TiB | Boot stack and independently placed CPU state |
| Kernel heap | Random, 2 MiB aligned | 1 TiB | Slabs up to 4 KiB. Larger allocations use the randomized direct map |
| Kernel stacks | Random, 2 MiB aligned | 1 TiB | 4,096 guarded 64 KiB slots drawn on allocation for thread, fault and AP stacks |
| Kernel FB WC | Random, 2 MiB aligned | 1 TiB | Write-combining framebuffer |
| Kernel image | Random, 2 MiB aligned | Up to 1 GiB | Kernel ELF in the last top-level page-table slot |

### Capability Model and System Calls

Per-address-space capability tables assign explicit rights to kernel resources (`READ`, `WRITE`, `EXEC`, `SEND`, `RECV`, `SIGNAL`, `WAIT`, `MAP`, `GRANT`, `DERIVE`, `REVOKE`, `CONTROL`). `SYS_CAP_DERIVE` can restrict the rights of a derived capability. `SYS_CAP_REVOKE` requires `REVOKE` and removes descendants only in the caller's capability table. Copies transferred to other address spaces remain valid.

Native syscall numbers are stable. The kernel assigns each address space a role before starting it. Only `init` can launch a daemon with a designated role. Native forks and Linux clones receive the ordinary client role. Linux syscall numbers go to the process server through the personality endpoint.

Clients use IPC, memory, thread and time services directly. `init` and the process server load programs, `netd` sets the clock, and only the assigned drivers can use device operations. Ordinary frame allocation returns a capability and hides the physical address from clients. Direct DMA allocation by a client requires the host diagnostic grant.

A native syscall outside the role's allowed set terminates the caller with `SIGSYS`, even for a root process. The fault record identifies the syscall and the instruction address. For ordinary processes, the process server tries to write a private ELF core dump within the storage limits. Supervised services report to `init`. Allowed calls still check object rights and can return ordinary errors for bad handles, arguments or permissions.

| Range | Syscalls | Function |
| :--- | :--- | :--- |
| `1..=5` | `IPC_CALL`, `SEND`, `RECV`, `REPLY_RECV`, `REPLY` | Synchronous endpoint IPC with capability transfer |
| `10..=13` | `NOTIFY_SIGNAL`, `WAIT`, `WAIT_TIMEOUT`, `EVENT_WAIT` | Asynchronous notifications and multiplexed waiting |
| `20..=24` | `CAP_CREATE`, `DERIVE`, `COPY`, `DELETE`, `REVOKE` | Capability lifecycle and delegation |
| `30..=38` | `VM_MAP`, `UNMAP`, `PROTECT`, `CLONE`, `DMA_ALLOC`, `FRAME_ALLOC`, `FRAME_PHYS`, `VM_READ`, `VM_WRITE` | Virtual memory, physical frames, and DMA allocation |
| `40..=49` | `THREAD_SPAWN`, `EXIT`, `YIELD`, `SLEEP_NS`, `SET_AFFINITY`, `SELF`, `SET_TLS`, `SET_REGS`, `FORK`, `PERSONALITY_BIND` | Thread scheduling, fork, and Linux personality traps |
| `50..=55` | `IRQ_BIND`, `IRQ_ACK`, `MMIO_MAP`, `IOPORT_IN`, `IOPORT_OUT`, `ASPACE_SET_TLS` | Userspace device interrupt and register access |
| `60..=65` | `PERF_READ`, `SYSINFO`, `CLOCK_NS`, `DEBUG_WRITE`, `SHUTDOWN`, `BOOT_INFO_MAP` | Hardware PMU counters, clocks, boot info, power control |
| `66..=79` | `CLOCK_REALTIME`, `CLOCK_SET`, `JAIL_CONFIG`, `ASPACE_SET_JAIL`, `PERF_PROFILE`, `ASPACE_KILL`, `CONSOLE_LOG`, `ASPACE_WATCH`, `CRASH_LOG`, `ASPACE_INSPECT`, `MEM_STATS`, `ACPI_TABLE`, `EFI_VAR`, `RANDOM` | Wall clock, jails, stack profiling, log ring, crash store, core inspection, memory accounting, ACPI tables, UEFI Runtime NVRAM and random bytes |

### Daemon Supervision and Driver Model

The root process `init` enumerates PCIe/ECAM bridges and ACPI tables, mints scoped MMIO, IO port, and MSI/MSI-X/IOAPIC IRQ capabilities for each discovered device, validates the daemon dependency DAG, and starts services strictly after their dependencies signal readiness.

Hardware services include `seriald` (VirtIO console, 16550A UART, PL011, or PS/2 keyboard), primary storage (`blkdevd` or `ahcid`), `xhcid` (USB 3.x host, hubs, HID, SCSI mass storage, CDC-ECM, Bluetooth HCI), `bluetoothd` (Low Energy central, detached at startup), `nvmed` (PCIe NVMe 1.4 with GPT partition bounds), `gfxd` (Intel Gen9 2D acceleration, HDMI/USB-C hotplug, Wayland-style compositor), `audiod` (Intel HDA), and network link drivers (`rtl8168d`, `iwlwifid`, `ath10kd`).

`init` selects a stable CPU for each driver and its interrupt route. It uses separate physical cores first, then SMT siblings, and shares CPUs when needed. With the documented XPS 9370 topology, NVMe, xHCI, Wi-Fi and audio use different cores. On the four-CPU GPD MicroPC, AHCI, xHCI, Wi-Fi and Ethernet get separate CPUs before audio shares one. Restarts reuse the assignment. Ordinary processes can still run on those CPUs.

`vfsd` serves disk filesystems, tmpfs, devfs, and procfs. `netd` provides smoltcp TCP/IP, DHCPv4, DNS, mDNS, SNTP, packet capture, and jail traffic filtering. The process server manages processes, pipes, PTYs, authentication, per-user limits, jail confinement, Linux syscall translation, and ELF core dumps.

Each daemon has a `Restart` or `PanicReboot` policy. Only the primary block service (`blkdevd` or `ahcid`) triggers a cascading restart of its dependents. Crash archival is best effort. The kernel can preserve a crash record in reserved RAM across a warm reset. The supervisor attempts to save reports to `/var/log/corgos-crash.log` and publish the latest report at `/proc/last_crash`. The crash log rotates at 256 KiB and keeps one previous generation in `/var/log/corgos-crash.log.1`. User process faults can produce ELF64 core files under `/var/cores/`, limited to 8 MiB per dump, 32 files and 64 MiB in total.

`/tmp` allows 1,024 entries and charges whole 16 KiB chunks against a 32 MiB data limit. Each address space can issue up to 256 debug writes or 32 KiB including timestamp overhead per second. The first write after suppression reports the dropped counts. Kernel panic output bypasses this limit.

Run `dmesg | grep previous` to see the preceding CorgOS reboot reason, uptime, CPU and memory usage, interrupts, block I/O and network totals. Orderly shutdown samples processes and memory before teardown, then network and storage counters just before the final sync. Device counters cover the current driver lifetime. The private 256-byte record in `/.corgos-boot` survives a boot into Linux. The disk summary is also available at `/proc/previous_boot`.

A running system periodically saves a smaller checkpoint without waking idle CPUs. After an unexpected reset, `last_sample_ms` gives the last observed uptime. A retained panic record can supply the actual crash time and kernel counters. If RAM is lost, the loader can recover a one-shot `CorgosLastBoot` UEFI variable written on a fatal event, a requested boot log, or a failed shutdown save. The loader checks its checksum and boot generation. Periodic samples never write NVRAM. An abrupt loss of power can leave only the checkpoint. Forced shutdown with `--no-sync` skips the final snapshot.

### Boot Configuration

The UEFI loader reads `EFI\CORGOS\corgos-boot-x86_64.ini` or `EFI\CORGOS\corgos-boot-aarch64.ini` (falling back to the ESP root) before mapping the upper-half kernel ELF64 binary. Without `root_part_guid`, the loader can pass an external `initrd.tar.gz` or `initrd.tar` to the kernel. The Live ISO uses this override to supply its RAM root. Release USB images and installed systems pin their root by GUID and use the kernel’s embedded `.initrd`. The kernel decompresses gzip archives and maps the initrd read-only into `/init`.

```ini
revision = "v0.3.0"
log_device = com1
log_level = info
wait_for_start = false
watchdog_sec = 30
panic_reboot = false
max_cpus = 8
max_mem_mib = 4096
```

The first framebuffer console keeps up to 8 KiB of complete public UEFI loader messages above the kernel banner. They scroll with the rest of the console. Root can read them at the start of `dmesg` while they remain in the log buffer, including the reason a Live USB fell back to slot A. The loader's `log_level` applies even with `log_device = null`. The serial console prints each loader message once.

By default the console shows the OS version and Git revision, system model when supplied by SMBIOS, CPU identity, processor count, memory and service startup progress. On x86 the CPU line includes the CPUID signature and the boot processor's microcode revision when available. ARM reports MIDR and the core revision.

After three seconds without startup progress, the supervisor names the services still starting and shows the age and activity of the latest sample from each assigned CPU. If `gfxd` or `audiod` is still probing hardware, startup can continue to a text login. Check `/proc/daemons` for deferred drivers. The supervisor connects them to `vfsd` and the process server when they signal readiness. Storage and console dependencies remain mandatory. If the console echoes input without a login prompt, check for a waiting service or a failure to start `/bin/sh`.

Leave `console_log` unset for this summary. Set `console_log = false` for a quiet kernel or `console_log = true` for full diagnostic output. Full output can include device serial numbers and continues after login. Use it on a trusted console. Root can read the full in-memory log with `dmesg` in all three modes.

Supported `log_device` targets include `com1`, `com2`, `fb`, and `dbc` (xHCI Debug Capability). For the ARMv8.4-A QEMU UART, use `log_device = "pl011@9000000"`. To stream logs over UDP, add a quoted IPv4 address and port such as `netconsole = "10.0.2.2:16666"`.

`watchdog_sec` requests a watchdog timeout in seconds. The loader sets a minimum of 15 seconds for the UEFI watchdog. Hardware watchdog support after boot requires x86-64 with ACPI WDAT or an unlocked Intel OC watchdog. CorgOS leaves the watchdog unconfigured by default. For unattended tests, `auto_reboot_sec` requests a timed reboot.

With `collect_boot_log = true`, the loader tries to set `BootNext` to the current UEFI boot entry. On the next invocation it clears the one-shot request and attempts to archive `EFI\CORGOS\boot.log` and, for a crash, `EFI\CORGOS\crash.log` on the ESP. This depends on firmware support, retained crash data, and a writable ESP.

### Virtual Filesystem Interfaces

`/proc` exposes runtime telemetry and configuration read-only to authorized callers: `/proc/perf` (per-CPU hardware PMU counters and busy/idle milliseconds), `/proc/profile` (sampled kernel and userspace stack traces), `/proc/stacks` (per-CPU snapshot), `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/time`, `/proc/mounts`, `/proc/blk`, `/proc/iostat`, `/proc/nvme` (SMART/Health), `/proc/usb`, `/proc/gfx` (display pipeline and hotplug state), `/proc/audio`, `/proc/uefi`, `/proc/acpi` (firmware table inventory), `/proc/efi` (UEFI Runtime NVRAM storage and variable inventory), `/proc/battery` (ACPI EC battery telemetry when present), and `/proc/dmesg` (mode `0400`, root only). `/dev` exposes `/dev/console`, `/dev/ttyS0`, `/dev/tty1` through `/dev/tty9`, `/dev/null`, `/dev/zero`, and discovered block devices (`/dev/vda`, `/dev/sda`, `/dev/nvme0n1`, `/dev/usb0` through `/dev/usb7`).

### Origin Notes

Early serial port, self-relocation, and page-table routines drew inspiration from [aarch64-lab](https://github.com/kromych/aarch64-lab) and ToyOS (my never released old OS project).

## License

CorgOS is released under the [MIT License](LICENSE). Live and installed systems carry a copy in `/usr/share/licenses/corgos/LICENSE`. Third-party libraries, data, media and firmware retain their own licenses. Network firmware is distributed under the [Intel](vendor/firmware/LICENCE.iwlwifi_firmware), [Qualcomm Atheros](vendor/firmware/LICENSE.QualcommAtheros_ath10k) and [Realtek](vendor/firmware/LICENSE.r8169) terms.
