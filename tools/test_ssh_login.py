#!/usr/bin/env python3
"""Verify SSH login history and PTYs in a disposable loopback guest using release artifacts."""

from __future__ import annotations

import argparse
import contextlib
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run  # noqa: E402


def guest_command(arch: str, accel: bool, work: Path, port: int, public_key: str,
                  *, test_ssh_media: bool = False) -> list[str]:
    cfg = run.ARCH_CONFIG[arch]
    esp, ovmf, disk = run.assemble_images(
        arch, True, False, output_dir=work, console_log=True, test_ssh_media=test_ssh_media,
        rc_cmd=f"echo '{public_key}' > /etc/ssh/authorized_keys",
    )
    acceleration = ["-accel", "hvf" if sys.platform == "darwin" else "kvm"] if accel else []
    semihosting = [] if accel and arch == "aarch64" else cfg["semihosting"]
    return [
        f"qemu-system-{arch}", "-nodefaults", "-machine", cfg["machine"], *acceleration,
        "-cpu", "host" if accel else cfg["cpu"], "-m", run.MEMORY, "-smp", "4", *semihosting,
        "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
        "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
        "-drive", f"format=raw,file=fat:rw:{esp}",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
        "-drive", f"id=disk0,file={disk},format=raw,if=none",
        "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on",
        "-netdev", f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device", "virtio-net-pci,netdev=net0,disable-legacy=on",
        "-device", "qemu-xhci", "-device", "virtio-rng-pci", "-nographic",
    ]


def console_host_key(proc: subprocess.Popen, work: Path) -> str:
    """Pin the guest's own public key over the trusted local console, before opening SSH."""
    pending = b""

    def expect(marker: bytes, timeout: int = 15) -> bytes:
        nonlocal pending
        deadline = time.monotonic() + timeout
        while marker not in pending:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"missing console marker {marker!r}: {pending[-300:]!r}")
            if select.select([proc.stdout], [], [], 0.2)[0]:
                pending = (pending + os.read(proc.stdout.fileno(), 8192))[-65536:]
        before, _, pending = pending.partition(marker)
        return before

    def send(line: bytes) -> None:
        proc.stdin.write(line + b"\n")
        proc.stdin.flush()

    expect(b"tty1 login: ", 120)
    # Only the freshly assembled guest sees this fixture's local console login.
    send(b"root")
    expect(b"Password: ")
    send(b"corgos")
    expect(b"corgos:/# ")
    # init launches the shell and sshd concurrently. Wait for key generation
    # and listen() to finish, even on slow emulated first boots.
    deadline = time.monotonic() + 15
    while True:
        uart = (work / "uart.log").read_bytes()
        if b"[sshd] CorgOS SSH-2 server listening on 0.0.0.0:22 " in uart:
            break
        if b"refusing to listen" in uart or proc.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("guest sshd did not start")
        time.sleep(0.1)
    send(b"cat /etc/ssh/ssh_host_ecdsa_key.pub")
    output = expect(b"corgos:/# ")
    key = re.search(rb"(?m)^(ecdsa-sha2-nistp256 [A-Za-z0-9+/=]+) root@corgos\r?$", output)
    if not key:
        raise RuntimeError(f"no guest host public key: {output[-300:]!r}")
    return key[1].decode("ascii")


def exercise(work: Path, port: int, identity: Path, host_key: str, *, test_ssh_media: bool = False) -> None:
    known = work / "known_hosts"
    known.write_text(f"[127.0.0.1]:{port} {host_key}\n", encoding="ascii")
    ssh = [
        "ssh", "-F", os.devnull, "-o", f"Port={port}", "-i", str(identity),
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "IdentityAgent=none",
        "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
        "-o", f"GlobalKnownHostsFile={os.devnull}", "-o", "UpdateHostKeys=no",
    ]
    shell = subprocess.run(
        [*ssh, "-tt", "root@127.0.0.1"], input=b"whoami\nexit\n",
        stdout=subprocess.PIPE, timeout=30, check=True,
    )
    if b"root" not in shell.stdout.splitlines():
        raise RuntimeError(f"unexpected PTY result: {shell.stdout[-300:]!r}")
    history = subprocess.check_output(
        [*ssh, "-T", "root@127.0.0.1", "id && dmesg --logins && dmesg --exec"],
        stdin=subprocess.DEVNULL, timeout=30,
    )
    # The method query and the accepted unsigned key offer do not add logins.
    records = re.findall(
        rb"(?m)^seq=(\d+) unix=\d+ result=success user=root source=ssh method=publickey peer=10\.0\.2\.2:(\d+)\r?$",
        history,
    )
    if (b"logins success=3 failure=0 " not in history or history.count(b"source=console") != 1
            or len(records) != 2 or records[0][0] == records[1][0]
            or any(not 0 < int(peer_port) <= 65535 for _, peer_port in records)):
        raise RuntimeError("unexpected SSH login records or totals")
    print("SSH PTY and exec logins passed, including peer address, method and counts")
    # whoami ran inside the interactive PTY. id ran in the SSH exec request.
    programs = re.findall(
        rb"(?m)^seq=\d+ unix=\d+ pid=\d+ ppid=\d+ uid=0 origin_uid=0 jail=0 path=/bin/(whoami|id)\r?$",
        history,
    )
    if programs != [b"whoami", b"id"] or b"uid=0(root)" not in history:
        raise RuntimeError("missing root executions from the PTY or remote command")
    if b"--logins" in history or b"--exec" in history or b"ecdsa-sha2-nistp256" in history:
        raise RuntimeError("arguments leaked into the private histories")
    print("SSH root executions and argument exclusion passed")
    plain = subprocess.check_output(
        [*ssh, "-T", "root@127.0.0.1", "dmesg | more"],
        stdin=subprocess.DEVNULL, timeout=30,
    )
    if b"CorgOS (" not in plain or b"--More--" in plain or b"\x1b[2J" in plain:
        raise RuntimeError(f"unexpected non-interactive pager output: {plain[:120]!r}")
    display = subprocess.check_output(
        [*ssh, "-T", "root@127.0.0.1", "desktop --smoke --frames 1 < /dev/console || display status"],
        stdin=subprocess.DEVNULL, timeout=30,
    )
    if b"requires the active local console" not in display or b"GPU: UEFI GOP" not in display:
        raise RuntimeError(f"unexpected remote display permissions: {display[-300:]!r}")
    print("SSH display status remained available without screen access, even with console stdin")
    policies = subprocess.check_output(
        [*ssh, "-T", "root@127.0.0.1", "sysctl -w hw.display.auto_switch=0 || echo denied"],
        stdin=subprocess.DEVNULL, timeout=30,
    )
    if b"permission denied" not in policies or b"denied" not in policies.splitlines():
        raise RuntimeError(f"unexpected remote display control: {policies[-300:]!r}")
    # Hardware automation uses SSH exec without a PTY. Opening the console
    # as stdin must not substitute for a login on standard images.
    for command, success, refusal in (
        ("volume < /dev/console", b"Audio: driver=", b"session not authorized"),
        ("sysctl -w hw.audio.volume=10", b"hw.audio.volume", b"permission denied"),
        ("btctl status", b"Detached", b"requires the active local console"),
        ("bark --play-sec 1", b"[bark] Done:", b"session not authorized"),
    ):
        output = subprocess.check_output(
            [*ssh, "-T", "root@127.0.0.1", command + " || echo media-denied"],
            stdin=subprocess.DEVNULL, timeout=30,
        )
        expected = success if test_ssh_media else refusal
        if expected not in output or (b"media-denied" in output) == test_ssh_media:
            raise RuntimeError(f"unexpected SSH exec access for {command}: {output[-240:]!r}")
    print("SSH exec media policy passed")
    raw = bytes(range(256)) * 37
    if subprocess.check_output([*ssh, "-T", "root@127.0.0.1", "less"], input=raw, timeout=30) != raw:
        raise RuntimeError("non-interactive pager changed input bytes")
    print("SSH without a PTY streamed the boot log and passed binary input unchanged")
    # Hold the local reader until both the SSH channel window and the
    # guest's stdout pipe can fill. A successful exit alone misses a short write.
    binary = next((work / "target").glob("rootfs-*/bin/corgit")).read_bytes()
    with subprocess.Popen(
        [*ssh, "-o", "RekeyLimit=256K", "-T", "root@127.0.0.1", "cat /bin/corgit /bin/corgit"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
    ) as sender:
        try:
            time.sleep(1)
            received, _ = sender.communicate(timeout=90)
        finally:
            if sender.poll() is None:
                sender.kill()
        if sender.returncode or received != binary * 2:
            raise RuntimeError(f"SSH cat returned {len(received)} of {2 * len(binary)} expected bytes")
    print("SSH cat preserved both binaries through rekeys and a stalled reader")
    # Exercise the actual CorgOS SCP process and SSH daemon in both directions.
    source, target = work / "source", work / "target-copy"
    source.write_bytes(os.urandom(1024 * 1024))
    remote = "root@127.0.0.1:/tmp/rekey.bin"
    scp = ["scp", "-q", "-O", "-o", "RekeyLimit=128K", *ssh[1:]]
    subprocess.run([*scp, source, remote], timeout=60, check=True)
    subprocess.run([*scp, remote, target], timeout=60, check=True)
    if source.read_bytes() != target.read_bytes():
        raise RuntimeError("SCP changed data during SSH rekey")
    print("SCP preserved a 1 MiB round trip with a 128 KiB OpenSSH rekey limit")
    # The SFTP subsystem shares channel setup, but its streams must stay binary.
    version = subprocess.check_output(
        [*ssh, "-T", "-s", "root@127.0.0.1", "sftp"],
        input=struct.pack(">IBI", 5, 1, 3), timeout=30,
    )
    if version != struct.pack(">IBI", 5, 2, 3):
        raise RuntimeError(f"unexpected SFTP version reply: {version[:80]!r}")
    print("SFTP returned a clean binary version reply")
    exercise_session(ssh, test_ssh_media=test_ssh_media)


@contextlib.contextmanager
def local_terminal():
    # OpenSSH gets the window size from its local stdin on SIGWINCH.
    master, slave = os.openpty()
    try:
        termios.tcsetwinsize(slave, (24, 80))
        yield master, slave
    finally:
        os.close(slave)
        os.close(master)


def exercise_session(ssh: list[str], *, test_ssh_media: bool = False) -> None:
    """Exercise terminal apps and piped pagers, then recover tmux after transport loss."""
    for resume in (False, True):
        with local_terminal() as (master, slave), subprocess.Popen(
            [*ssh, "-tt", "root@127.0.0.1"], stdin=slave, stdout=subprocess.PIPE,
        ) as client:
            assert client.stdout
            pending = bytearray()

            def receive(timeout: float) -> bool:
                if timeout <= 0 or not select.select([client.stdout], [], [], timeout)[0]:
                    return False
                chunk = os.read(client.stdout.fileno(), 4096)
                if not chunk:
                    raise RuntimeError(f"SSH EOF: {pending[-300:]!r}")
                pending.extend(chunk)
                if len(pending) > 256 * 1024:
                    raise RuntimeError(f"excessive PTY output: {pending[-300:]!r}")
                return True

            def expect(marker: bytes, timeout: float = 30) -> bytes:
                deadline = time.monotonic() + timeout
                while marker not in pending:
                    if not receive(deadline - time.monotonic()):
                        raise TimeoutError(f"waiting for {marker!r}: {pending[-300:]!r}")
                end = pending.index(marker) + len(marker)
                output = bytes(pending[:end])
                del pending[:end]
                return output

            def send(data: bytes) -> None:
                if os.write(master, data) != len(data):
                    raise RuntimeError("short write to local PTY")

            def resize(rows: int, cols: int) -> None:
                termios.tcsetwinsize(slave, (rows, cols))
                client.send_signal(signal.SIGWINCH)

            def idle_tail(command: bytes) -> bytes:
                # SSH can fragment a final row across packets. Drain through a
                # short gap, then watch for periodic redraws while paused.
                deadline = time.monotonic() + 3
                while receive(0.15):
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"{command!r} did not become idle")
                tail = bytes(pending)
                pending.clear()
                if receive(0.9):
                    raise RuntimeError(f"{command!r} redrew while idle: {pending[:80]!r}")
                return tail

            def check_redraw(command: bytes, title: bytes, fixed: bytes, footer: bytes,
                             actions: list[tuple[bytes, bytes]]) -> None:
                send(command + b"\n")
                expect(b"\x1b[?25l", timeout=15)
                first = expect(title, 5) + expect(footer, 5)
                if fixed not in first or b"\n" in first:
                    raise RuntimeError(f"{command!r} missing or scrolling first frame: {first[:120]!r}")
                updates = b""
                for key, marker in actions:
                    send(key)
                    updates += expect(marker, 5)
                updates += idle_tail(command)
                # A changed status may include the title again. The border or
                # playlist and the help row must never be part of a small edit.
                if (fixed in updates or footer in updates or b"\n" in updates
                        or re.search(rb"\x1b\[[0-9;]*[JST]", updates)
                        or not re.search(rb"\x1b\[\d+;\d+H", updates)):
                    raise RuntimeError(f"{command!r} bad incremental update ({len(updates)} B): {updates[:120]!r}")
                resize(26, 100)
                resized = expect(title, 5) + expect(footer, 5) + idle_tail(command)
                if fixed not in resized or resized.count(title) != 1 or b"\n" in resized:
                    raise RuntimeError(f"{command!r} bad resize repaint: {resized[:120]!r}")
                send(b"\x0c")  # Ctrl+L recovers a damaged display without a resize.
                refreshed = expect(title, 5) + expect(footer, 5)
                if fixed not in refreshed or b"\n" in refreshed:
                    raise RuntimeError(f"{command!r} failed to refresh on Ctrl+L")
                send(b"q")
                expect(b"\x1b[?25h", timeout=5)
                expect(b"corgos:/root# ", timeout=5)
                resize(24, 80)
                send(b"echo redraw-shell-ok\n")
                expect(b"\nredraw-shell-ok", timeout=5)
                expect(b"corgos:/root# ", timeout=5)
                print(f"SSH {command.split()[0].decode()} updated in place, resized and restored the shell")

            def check_media() -> None:
                def check(command: bytes, expected: bytes, *, denied: bool = False) -> None:
                    marker = b"media-refused" if denied else b"media-ok"
                    send(command + (b" || echo " if denied else b" && echo ") + marker + b"\n")
                    output = expect(b"corgos:/root# ", 15)
                    if expected not in output or b"\n" + marker not in output:
                        raise RuntimeError(f"unexpected SSH result for {command!r}: {output[-300:]!r}")
                    if b"\x1b[?25l" in output or b"\x1b[2J" in output:
                        raise RuntimeError(f"{command!r} unexpectedly entered a terminal UI")

                track = b"/usr/share/music/01_corgi_meadow.mp3"
                check(b"bark --list", track)
                check(b"howl --seconds 1 ssh.wav",
                      b"microphone access declined or unavailable on this console", denied=True)
                check(b"stat ssh.wav", b"err=-2", denied=True)
                # No radio in this VM. HID must fail the local seat check before
                # reaching the controller, including in an SSH media lab build.
                check(b"btctl input on 01:02:03:04:05:06 public",
                      b"input requires the active local console in the foreground", denied=True)
                if test_ssh_media:
                    check(b"volume", b"Audio: driver=")
                    check(b"btctl status", b"Detached")
                    check_redraw(b"bark " + track, b"BARK", b"Playlist:",
                                 b"[q] Quit", [(b"r", b"REPEAT"), (b" ", b"PAUSED")])
                    print("SSH lab media controls passed, microphone and HID input refused")
                else:
                    check(b"bark " + track, b"bark: audio unavailable or session not authorized", denied=True)
                    check(b"volume", b"volume: audio unavailable or session not authorized", denied=True)
                    check(b"btctl status", b"requires the active local console in the foreground", denied=True)
                    print("SSH listed music. Playback, volume, Bluetooth, microphone and HID input refused")

            def check_btop() -> None:
                send(b"btop --ascii -u 5000 --private --interface eth0\n")
                title = b"1 cpu [CorgOS"
                expect(title)
                expect(b"3 net [eth0 UP]")
                idle_tail(b"btop")
                send(b"h")
                help_update = expect(b"btop help", 5)
                if b"\x1b[2J" in help_update or b"\n" in help_update or title in help_update:
                    raise RuntimeError("btop repainted the whole screen on help")
                resize(8, 32)
                expect(b"Resize", 3)
                expect(b"40x12", 3)
                resize(24, 80)
                expect(title, 3)
                send(b"hq")
                expect(b"corgos:/root# ", 5)
                print("SSH btop updated in place and followed a small PTY before its next tick")

            def check_idle_disabled(prompt: bytes) -> None:
                for command in (b"screensaver -t", b"screensaver -t 5"):
                    send(command + b"\n")
                    output = expect(prompt, 5)
                    if b"screensaver: idle timeout is disabled" not in output:
                        raise RuntimeError(f"PTY enabled the console timer: {output[-300:]!r}")
                if pending or receive(1.5):
                    raise RuntimeError(f"unexpected idle PTY output: {pending[:120]!r}")

            def check_nested_shells() -> None:
                prompt = b"corgos:/root# "
                send(b"sysctl -w hw.console.screensaver_sec=1\n")
                expect(b"hw.console.screensaver_sec = 1", 5)
                expect(prompt, 5)
                check_idle_disabled(prompt)
                for command, child in ((b"sh", prompt), (b"su corgi", b"$ ")):
                    send(command + b"\n")
                    expect(child, 5)
                    check_idle_disabled(child)
                    send(b"exit\n")
                    expect(prompt, 5)
                send(b"sysctl -w hw.console.screensaver_sec=300\n")
                expect(b"hw.console.screensaver_sec = 300", 5)
                expect(prompt, 5)
                print("SSH login, nested sh and su stayed idle with a one-second console timer")

            def check_screensaver() -> None:
                resize(8, 32)
                send(b"screensaver --ascii --fps 5 --size 80x24\n")
                expect(b"\x1b[?25l")
                initial = expect(b"\x1b[0m", 5)
                frame = expect(b"\x1b[0m", 5)
                if b"\x1b[8;1H" not in initial or b"\x1b[2J" in frame or b"\n" in frame:
                    raise RuntimeError("screensaver missed the last row or cleared a running frame")
                for row, col in re.findall(rb"\x1b\[(\d+);(\d+)H", initial + frame):
                    if int(row) > 8 or int(col) > 32:
                        raise RuntimeError("screensaver drew outside the PTY")
                send(b"q")
                expect(b"corgos:/root# ", 5)
                resize(24, 80)
                print("SSH screensaver respected a small PTY and updated in place")

            def check_manual() -> None:
                send(b"man nano\n")
                expect(b"Manual page nano(1) lines 1-23/")
                expect(b"\x1b[0m")
                send(b"j")
                update = expect(b"lines 2-24/", 5) + expect(b"\x1b[0m")
                if b"\x1b[2J" in update or b"\n" in update:
                    raise RuntimeError("man cleared or scrolled on a line change")
                resize(16, 72)
                expect(b"lines 2-16/", 5)
                idle_tail(b"man")
                send(b"q")
                expect(b"corgos:/root# ", 5)
                resize(24, 80)
                print("SSH manual page updated in place, resized and returned to the shell")

            def check_pager(program: bytes, status: bytes, prompt: bytes) -> None:
                send(b"dmesg | " + program + b"\n")
                # Drain the first screen through the status line's ANSI reset,
                # even when SSH splits the frame across several reads.
                expect(status)
                expect(b"\x1b[0m")
                if program == b"less":
                    resize(16, 72)
                    expect(b"(stdin) lines 1-15/", timeout=5)
                    expect(b"\x1b[0m")
                if pending or receive(1.25):
                    raise RuntimeError(f"{program!r} redrew while idle: {pending[:80]!r}")
                send(b"j")
                update = expect(b"lines 2-16/" if program == b"less" else status, 5)
                if b"\x1b[2J" in update or b"\n" in update:
                    raise RuntimeError(f"{program!r} cleared or scrolled on a line change")
                send(b"q")  # No newline. The pager must read a single raw key.
                expect(prompt, timeout=5)
                send(b"echo pager-shell-ok\n")
                expect(b"\npager-shell-ok", timeout=5)
                expect(prompt, timeout=5)

            try:
                expect(b"# ")
                if not resume:
                    send(b"snout --list\n")
                    expect(b"snout: no USB video inputs reported")
                    expect(b"corgos:/root# ")
                    send(b"snout --capture remote.jpg || echo capture-refused\n")
                    expect(b"capture requires the active local console", timeout=5)
                    expect(b"\ncapture-refused", timeout=5)
                    expect(b"corgos:/root# ", timeout=5)
                    send(b"snout --preview || echo preview-refused\n")
                    denied = expect(b"capture requires the active local console", timeout=5)
                    assert b"\x1b[?25l" not in denied and b"\x1b[2J" not in denied
                    expect(b"\npreview-refused", timeout=5)
                    expect(b"corgos:/root# ", timeout=5)
                    for command in (b"--identity remote.key", b"--receive 4433 remote.key unused",
                                    b"--send 192.168.1.2:4433 remote.key unused",
                                    b"--answer 4433 remote.key unused",
                                    b"--call 192.168.1.2:4433 remote.key unused"):
                        send(b"snout " + command + b" || echo call-refused\n")
                        expect(b"calling requires the active local console", timeout=5)
                        expect(b"\ncall-refused", timeout=5)
                        expect(b"corgos:/root# ", timeout=5)
                    print("SSH listed the camera inventory but could not capture or preview")
                    check_nested_shells()
                    # A root PTY may run terminal apps, but cannot take over the display.
                    for program in (b"desktop", b"aynid", b"screenshot", b"display toggle"):
                        send(program + b" || echo gfx-refused\n")
                        expect(b"requires the active local console", timeout=5)
                        expect(b"\ngfx-refused", timeout=5)
                        expect(b"corgos:/root# ", timeout=5)
                    print("SSH graphics commands refused screen access and returned to the shell")
                    check_media()
                    check_redraw(b"tetris --seed 7", b"CorgOS Tetris", b"HOLD",
                                 b"Quit: Q", [(b"d", b"[]"), (b"p", b"PAUSED")])
                    # The large board spans several 4 KiB terminal writes.
                    check_redraw(b"minesweeper --hard --seed 7", b"CorgOS Minesweeper", b"+----------",
                                 b"Quit: Q", [(b"f", b"F")])
                    check_redraw(b"loderunner --level 1", b"CorgOS Lode Runner", b"+----------",
                                 b"Quit: Q", [(b"d", b"@>"), (b"p", b"PAUSED")])
                    check_btop()
                    check_screensaver()
                    check_manual()
                    check_pager(b"more", b"--More--", b"corgos:/root# ")
                    check_pager(b"less", b"(stdin) lines 1-", b"corgos:/root# ")
                    print("SSH more and less stayed idle, accepted q and restored the shell")
                    resize(24, 80)
                    send(b"tmux new -s travel\n")
                    expect(b"[travel:0 sh]")
                    expect(b"# ")
                    check_idle_disabled(b"corgos:/root# ")
                    send(b"less /usr/share/man/man1/nano.1\n")
                    expect(b"lines 1-23/", 5)
                    resize(16, 72)
                    expect(b"lines 1-15/", 5)
                    resize(24, 80)
                    expect(b"lines 1-23/", 5)
                    send(b"q")
                    expect(b"corgos:/root# ", 5)
                    print("SSH tmux propagated two window changes to a running pager")
                    send(b"cd /tmp\n")
                    expect(b"corgos:/tmp# ")
                    # Disconnect the client without sending Ctrl-B d or a shell exit.
                    client.terminate()
                    client.wait(timeout=5)
                else:
                    send(b"tmux attach -t travel\n")
                    expect(b"[travel:0 sh]")
                    expect(b"corgos:/tmp# ")
                    send(b"pwd\n")
                    expect(b"\n/tmp")
                    expect(b"corgos:/tmp# ")
                    send(b"desktop --smoke --frames 1\n")
                    expect(b"requires the active local console")
                    expect(b"corgos:/tmp# ")
                    check_pager(b"more", b"--More--", b"corgos:/tmp# ")
                    resize(50, 164)
                    send(b"\x02g")
                    expect(b"tmux  [travel:0]   active")
                    for index in range(1, 4):
                        send(b"\x02c")
                        expect(f"[travel:{index}]   active".encode())
                    send(b"\x020")
                    expect(b"[travel:0]   active")
                    send(b"\x02d")
                    expect(b"[detached from travel]")
                    expect(b"corgos:/root# ")
                    send(b"tmux attach -t travel\n")
                    expect(b"[travel:0]   active")
                    expect(b"[travel:3]")
                    resize(14, 60)
                    expect(b"[travel:0 sh]")
                    resize(24, 80)
                    expect(b"[travel:0]   active")
                    send(b"\x02g")
                    expect(b"[travel:0 sh]")
                    expect(b"corgos:/tmp# ")
                    print("SSH tmux grid retained four shells and focus through reattach and resize")
                    resize(56, 282)
                    send(b"\x02G")
                    expect(b"tmux  [travel:0]   active")
                    for index in (4, 5):
                        send(b"\x02c")
                        expect(f"[travel:{index}]   active".encode())
                    send(b"\x020")
                    expect(b"[travel:0]   active")
                    expect(b"[travel:5]")
                    send(b"\x02G")
                    expect(b"[travel:0 sh]")
                    expect(b"corgos:/tmp# ")
                    print("SSH tmux displayed all six windows in a three-column grid")
                    send(b"\x02d")
                    expect(b"[detached from travel]")
                    expect(b"# ")
                    send(b"tmux kill-session -t travel\n")
                    expect(b"# ")
                    send(b"tmux ls\n")
                    expect(b"no sessions")
                    send(b"exit\n")
                    if client.wait(timeout=10):
                        raise RuntimeError("reconnected shell failed")
            finally:
                if client.poll() is None:
                    client.kill()
    print("tmux survived a disconnected SSH client and restored the working directory")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--test-ssh-media", action="store_true", help=run.TEST_SSH_MEDIA_HELP)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="corgos-ssh-") as tmp:
        work = Path(tmp)
        identity = work / "client"
        subprocess.run([
            "ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-C", "test", "-f", str(identity),
        ], check=True)
        public_key = identity.with_suffix(".pub").read_text(encoding="ascii").strip()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        cmd = guest_command(args.arch, args.accel, work, port, public_key, test_ssh_media=args.test_ssh_media)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                host_key = console_host_key(proc, work)
                exercise(work, port, identity, host_key, test_ssh_media=args.test_ssh_media)
            except Exception:
                uart = work / "uart.log"
                if uart.exists():
                    sys.stderr.write(uart.read_bytes()[-1200:].decode(errors="replace"))
                raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()


if __name__ == "__main__":
    main()
