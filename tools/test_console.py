#!/usr/bin/env python3
"""Check console accounts, file permissions, CPU snapshots, editor and sudo in a disposable QEMU guest."""

import argparse
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def exercise(proc: subprocess.Popen, cpus: int, guest_arch: str) -> None:
    pending = b""

    def expect(pattern: bytes, limit: int = 20) -> bytes:
        nonlocal pending
        deadline = time.monotonic() + limit
        while True:
            match = re.search(pattern, pending)
            if match:
                result, pending = pending[:match.end()], pending[match.end():]
                return result
            if time.monotonic() >= deadline or proc.poll() is not None:
                raise RuntimeError(f"no {pattern!r}, console tail {pending[-260:]!r}")
            if select.select([proc.stdout], [], [], 0.2)[0]:
                pending = (pending + os.read(proc.stdout.fileno(), 16384))[-131072:]

    def send(data: bytes) -> None:
        proc.stdin.write(data)
        proc.stdin.flush()

    def login(name: bytes, password: bytes) -> None:
        send(name + b"\n")
        expect(b"Password: ")
        send(password + b"\n")

    root = rb"corgos:/# "
    user = rb"corgos:[^\r\n]*\$ "
    corgi = rb"corgos:/home/corgi\$ "

    def check_list(command: bytes, wanted: bytes, prompt: bytes = root) -> None:
        send(command + b"\n")
        lines = expect(prompt).splitlines()
        assert wanted in lines and b"WRONG" not in lines, lines[-8:]

    first = expect(b"login: ", 120)
    assert not re.search(root + b"|" + user, first), "interactive shell opened before authentication"
    banner = re.search(
        rb"CorgOS (\S+) on corgos v(\d+\.\d+\.\d+), git ([0-9a-f]{4,12}|dev)\r?\n tty1 login: ",
        first,
    )
    assert banner, first[-200:]
    arch, release, revision = banner.groups()
    assert arch.startswith(guest_arch.encode()), arch
    login_prompt = re.escape(banner.group())
    for name in (b"root", b"corgi"):
        login(name, b"invalid")
        assert b"invalid" not in expect(b"Login incorrect")
        expect(login_prompt)

    # Exercise the provisioned account before root changes any group memberships.
    login(b"corgi", b"")
    expect(corgi)
    disabled = b"screensaver: idle timeout is disabled"
    default = b"screensaver: idle timeout is 300s"
    check_list(b"screensaver -t", default, corgi)
    check_list(b"screensaver -t 1", b"screensaver: idle timeout is 5s", corgi)
    expect(rb"\x1b\[\?25l\x1b\[2J\x1b\[H")
    expect(rb"\x1b\[0m\x1b\[2J\x1b\[H")
    assert not pending and not select.select([proc.stdout], [], [], 1)[0], "saver still drawing"
    send(b"q")
    expect(corgi)
    check_list(b"screensaver off", b"screensaver: idle auto-start disabled", corgi)
    check_list(b"screensaver -t", disabled, corgi)
    check_list(b"screensaver -t default", default, corgi)
    check_list(b"sh -c 'screensaver -t'", default, corgi)
    check_list(b"sh -c 'screensaver -t' < /etc/passwd", disabled, corgi)
    print("Ordinary console idle timer launched, dismissed and restored the shell")
    identity = b"uid=1000(corgi) gid=1000(corgi)"
    check_list(b"id", identity, corgi)
    check_list(b"pwd", b"/home/corgi", corgi)
    # Git's well-known blob ID for the six bytes "hello\n". Exercise
    # exclusive publication, a stale lock and the ordinary user's home.
    blob = b"ce013625030ba8dba906f756967f9e9ca394464a"
    check_list(b"corgit init work", b"Initialized Git repository in work", corgi)
    check_list(b"echo hello > work/note; corgit -C work hash-object -w note", blob, corgi)
    check_list(b"corgit -C work cat-file -p " + blob, b"hello", corgi)
    check_list(b"echo busy > work/.git/refs/tags/review.lock; corgit -C work tag review " + blob +
               b" && echo WRONG || cat work/.git/refs/tags/review.lock", b"busy", corgi)
    check_list(b"rm work/.git/refs/tags/review.lock; corgit -C work tag review " + blob +
               b" && corgit -C work rev-parse review", blob, corgi)
    check_list(b"corgit -C work tag", b"review", corgi)
    print("Corgit loose Git object, tag and existing lock verified as corgi")
    send(b"stat /home/corgi\n")
    home = expect(corgi)
    assert re.search(rb"path=/home/corgi ino=\d+ mode=0o40700 uid=1000 gid=1000 ", home), home
    check_list(b"umask 077; echo LOCAL > note && cat note", b"LOCAL", corgi)
    send(b"stat note\n")
    note = expect(corgi)
    assert re.search(rb"path=note ino=\d+ mode=0o100600 uid=1000 gid=1000 ", note), note
    check_list(b"rm note && stat note", b"stat: cannot stat 'note' (err=-2)", corgi)
    send(b"fetch --plain\n")
    assert b"corgi@corgos" in expect(corgi)
    check_list(b"display status", b"display: operation not permitted (root required)", corgi)
    for path in (b"/etc/shadow", b"/etc/corgi-live", b"/proc/e2fsck", b"/proc/gfx"):
        send(b"cat " + path + b"\n")
        assert b"cat: cannot open '" + path + b"'" in expect(corgi).splitlines(), path
    for app in (b"acpi", b"dmesg", b"e2fsck", b"efivar", b"perf", b"screenshot", b"sshd", b"tcpdump"):
        check_list(app + b" --help", b"sh: " + app + b": operation not permitted (root required)", corgi)
    check_list(b"/bin/dmesg --logins > denied", b"sh: /bin/dmesg: operation not permitted (root required)", corgi)
    send(b"stat denied\n")
    assert b"size=0 " in expect(corgi)
    check_list(b"./denied", b"sh: ./denied: permission denied", corgi)
    check_list(b"rm denied && nosuchcommand", b"sh: nosuchcommand: command not found", corgi)
    check_list(b"dmesg --logins && echo WRONG || echo DENIED", b"DENIED", corgi)
    print("Restricted commands, denied execution, stderr redirection and missing command diagnostics passed")
    check_list(b"snout --list && echo WRONG", b"snout: USB camera inventory unavailable", corgi)
    check_list(b"snout --preview && echo WRONG", b"snout: camera not found", corgi)
    check_list(b"snout --camera 1:3 --preview board.png && echo WRONG", b"snout: camera not found", corgi)
    check_list(b"snout --capture photo.jpg", b"snout: camera not found", corgi)
    check_list(b"snout --capture board.png", b"snout: camera not found", corgi)
    check_list(b"snout --capture video.mp4", b"snout: choose .jpg for MJPEG or .png for YUY2", corgi)
    check_list(b"cat photo.jpg", b"cat: cannot open 'photo.jpg'", corgi)
    check_list(b"snout --camera 0:0 --capture photo.jpg",
               b"snout: expected a numeric BUS:SLOT from snout --list", corgi)
    check_list(b"echo original > photo.jpg && snout --capture photo.jpg",
               b"snout: output already exists, choose a new file", corgi)
    check_list(b"cat photo.jpg", b"original", corgi)
    check_list(b"snout --capture other.jpg < photo.jpg",
               b"snout: capture requires the active local console in the foreground", corgi)
    check_list(b"snout --preview < photo.jpg",
               b"snout: capture requires the active local console in the foreground", corgi)
    check_list(b"snout --preview photo.jpg",
               b"snout: output already exists, choose a new file", corgi)
    check_list(b"snout --receive 4433 snout.key unused < photo.jpg",
               b"snout: calling requires the active local console in the foreground", corgi)
    send(b"snout --identity snout.key\n")
    pin = re.search(rb"(?m)^([0-9a-f]{64})\r?$", expect(corgi))
    assert pin, "no public Snout fingerprint"
    check_list(b"snout --identity snout.key", pin[1], corgi)
    check_list(b"snout --receive 4433 snout.key " + pin[1],
               b"snout: supply the other device's fingerprint", corgi)
    for command in (b"--receive 4433", b"--call 192.168.1.2:4433", b"--answer 4433"):
        send(b"snout " + command + b" snout.key " + b"ab" * 32 + b"\n")
        consent = expect(rb"\[Y\] Confirm")
        assert (b"Share your camera" in consent) == (b"--receive" not in command)
        send(b"q")
        expect(b"snout: call ended")
        expect(corgi)
    check_list(b"snout --answer 4433 snout.key unused < photo.jpg",
               b"snout: calling requires the active local console in the foreground", corgi)
    check_list(b"rm snout.key && echo KEY_REMOVED", b"KEY_REMOVED", corgi)
    print("Snout missing camera, private identity, local consent and redirected input checks passed")
    send(b"sudo whoami\n")
    elevated = expect(corgi + rb"|Password: ")
    assert b"Password: " not in elevated and b"root" in elevated.splitlines(), elevated
    send(b"sudo e2fsck\n")
    report = expect(corgi)
    assert b"e2fsck startup status=clean errors=0 warnings=0 " in report, report
    assert re.search(rb"elapsed_ms=\d+ mode=read-only", report), report
    check_list(b"id", identity, corgi)
    check_list(b"cat /proc/stacks", b"cat: cannot open '/proc/stacks'", corgi)
    # Enter a disposable configuration in the editor, never as shell arguments.
    send(b"sudo nano /etc/wifi.conf\n")
    expect(rb"\^O Write Out")
    sample = b"ssid=Test network\npsk=editor-fixture\n"
    send(sample + b"\x13")
    expect(f"Wrote {len(sample)} bytes".encode())
    send(b"\x18")
    expect(corgi)
    send(b"sudo stat /etc/wifi.conf\n")
    st = expect(corgi)
    assert re.search(rb"path=/etc/wifi.conf ino=\d+ mode=0o100600 uid=0 gid=0 .*links=1\b", st), st
    check_list(b"cat /etc/wifi.conf", b"cat: cannot open '/etc/wifi.conf'", corgi)
    print("Private Wi-Fi configuration created with sudo nano")
    send(b"tmux\n")
    expect(rb"\[0:0 sh\]")
    expect(user)
    check_list(b"screensaver -t 5", disabled, user)
    check_list(b"id", identity, user)
    send(b"desktop --smoke --frames 1\n")
    assert b"requires the active local console" in expect(user)
    send(b"\x02d")
    expect(rb"\[detached from 0\]")
    expect(corgi)
    send(b"tmux ls\n")
    assert b"0: detached" in expect(corgi)
    send(b"tmux attach\n")
    expect(rb"\[0:0 sh\]")
    expect(re.escape(identity))
    send(b"\x02d")
    expect(rb"\[detached from 0\]")
    expect(corgi)
    send(b"tmux kill-session\n")
    expect(corgi)
    check_list(b"tmux ls", b"no sessions", corgi)
    print("Ordinary tmux launch, detach, reattach, display isolation and cleanup passed")
    send(b"exit\n")
    expect(login_prompt)
    print("Corgi login, private home and files, access restrictions and passwordless sudo passed")

    login(b"root", b"corgos")
    assert b"corgos\r\n" not in expect(root)
    check_list(b"screensaver -t", default)
    check_list(b"screensaver -t 60", b"screensaver: idle timeout is 60s")
    check_list(b"sysctl -w hw.console.screensaver_sec=20", b"hw.console.screensaver_sec = 20")
    check_list(b"screensaver -t", b"screensaver: idle timeout is 60s")
    check_list(b"screensaver -t 0", disabled)
    check_list(b"screensaver -t", disabled)
    check_list(b"screensaver -t default", b"screensaver: idle timeout is 20s")
    check_list(b"sysctl -w hw.console.screensaver_sec=0", b"hw.console.screensaver_sec = 0")
    check_list(b"screensaver -t", disabled)
    check_list(b"sysctl -w hw.console.screensaver_sec=300", b"hw.console.screensaver_sec = 300")
    check_list(b"screensaver -t", default)
    print("Root console idle settings respected local overrides and the system default")
    lock_prompt = rb"Console locked\. Login password: "
    retry = rb"Console locked\. Try again\. Login password: "
    check_list(b"sysctl hw.console.lock_sec", b"hw.console.lock_sec = 600")
    check_list(b"sysctl -w hw.console.lock_sec=5", b"hw.console.lock_sec = 5")
    # Keep a real foreground process alive. No control character may reach it.
    send(b"cat\n")
    expect(lock_prompt)
    for control in (b"\x03", b"\x1a", b"\x04"):
        send(control)
        assert not re.search(root, expect(lock_prompt))
    send(b"invalid\n")
    refused = expect(retry)
    assert b"invalid" not in refused and not re.search(root, refused)
    send(b"corgos\n")
    expect(rb"\x1b\[2J\x1b\[H")
    send(b"RESUMED\n")
    expect(rb"RESUMED\r?\nRESUMED\r?\n")
    send(b"\x03")
    expect(root)
    check_list(b"sysctl -w hw.console.lock_sec=600", b"hw.console.lock_sec = 600")
    print("Console locked during a foreground job and resumed it after password verification")
    send(b"cat /proc/stacks\n")
    snapshot = expect(root)
    target = rb"x-v[23]" if guest_arch == "x86_64" else rb"av84"
    assert re.search(rb"kernel_id=" + target + rb"-[0-9a-f]{40}\b", snapshot), snapshot[-350:]
    assert not re.search(rb"#[0-9]+ 0xffff[0-9a-f]{12}", snapshot), "absolute kernel frame"
    for cpu in range(cpus):
        assert f"cpu={cpu} ".encode() in snapshot, snapshot[-350:]
    # vfsd takes the calling CPU's snapshot while servicing this read.
    frame = re.search(rb"#00 0x[0-9a-f]{16} rva=0x[0-9a-f]+ vfsd![^\r\n]+\+0x[0-9a-f]+", snapshot)
    assert frame, snapshot[-1500:]
    print("Login and per-CPU snapshots passed", frame[0].decode())

    check_list(b"uname -v", revision)
    check_list(b"uname -r", release)
    check_list(b"uname -a", b" ".join([b"CorgOS corgos", release, revision, arch]))
    check_list(b"uname", b" ".join([b"CorgOS", release, revision, arch, f"({cpus} CPUs)".encode()]))
    send(b"dmesg\n")
    boot = expect(root)
    handoff = b"Jumping to upper-half microkernel"
    kernel = re.search(rb"CorgOS \([^)]+\) v" + re.escape(release) + b", git " + revision, boot)
    assert boot.count(handoff) == 1 and kernel, boot[:650]
    assert boot.index(b"Booting CorgOS/") < boot.index(handoff) < kernel.start()
    print("Console banner, uname, loader handoff and kernel build identity passed")
    send(b"dmesg | more\n")
    expect(b"--More--")
    send(b"q")
    expect(root)
    print("Piped pager accepted q on the console")
    check_list(b"false&&echo WRONG||echo OK", b"OK")
    check_list(b"true || echo WRONG && echo '&&' '||' '&'", b"&& || &")
    check_list(b"sh -c 'exit 7' && echo WRONG || echo EXIT", b"EXIT")
    check_list(b"true | false && echo WRONG || echo PIPE", b"PIPE")
    check_list(b"cd /no-such-dir && echo WRONG || echo CD", b"CD")
    check_list(b"sh -c 'echo WRONG; true &&' || echo SYNTAX", b"SYNTAX")
    check_list(b"echo 'false && echo WRONG' > /tmp/job.sh; sh /tmp/job.sh || echo SCRIPT", b"SCRIPT")
    check_list(b"echo READY > /tmp/ok & wait; cat /tmp/ok", b"READY")
    print("Shell conditionals, exit status, quoting and background jobs passed")
    send(b"nano /tmp/test.py\n")
    expect(rb"\^O Write Out")
    send(b"print(123)\x13")
    expect(b"Wrote 10 bytes")
    send(b"\x18")
    expect(root)
    send(b"cat /tmp/test.py\n")
    assert b"print(123)" in expect(root)
    print("Interactive editor save passed")
    send(b"useradd -p sample123 alice\n")
    created = re.search(rb"created user 'alice' \(uid=([1-9]\d*), gid=([1-9]\d*)\)", expect(root))
    assert created, "useradd did not report Alice's uid and gid"
    alice_uid, alice_gid = created.groups()
    assert b"1000" not in (alice_uid, alice_gid)
    # Keep a single sudo group. Alice must still authenticate for every command.
    groups = (
        b"root:x:0:root",
        b"nogroup:x:65534:",
        b"corgi:x:1000:corgi",
        b"sudo:x:27:corgi,alice",
        b"alice:x:" + alice_gid + b":alice",
    )
    for i, group in enumerate(groups):
        send(b"echo " + group + (b" > " if i == 0 else b" >> ") + b"/etc/group\n")
        expect(root)
    send(b"cat /etc/group\n")
    assert re.findall(rb"(?m)^sudo:[^\r\n]*", expect(root)) == [b"sudo:x:27:corgi,alice"]
    check_list(b"sysctl -w hw.console.lock_sec=7", b"hw.console.lock_sec = 7")
    send(b"exit\n")
    expect(login_prompt)
    login(b"alice", b"sample123")
    expect(user)
    check_list(b"screensaver -t 5", b"screensaver: idle timeout is 5s", user)
    expect(rb"\x1b\[\?25l\x1b\[2J\x1b\[H")
    expect(lock_prompt)
    send(b"corgos\n")  # A root password is not the original user's password.
    expect(retry)
    send(b"\x1b2sample123\n")
    restored = expect(user)
    assert b"tty2 login:" not in restored and b"sample123" not in restored and b"Console locked." not in restored
    # A fresh saver on the same terminal must wait for its own wake key.
    # A stale lock would exit immediately and leak q into the next command.
    send(b"screensaver --idle\n")
    expect(rb"\x1b\[\?25l\x1b\[2J\x1b\[H")
    send(b"q")
    expect(user)
    check_list(b"screensaver off", b"screensaver: idle auto-start disabled", user)
    send(b"su corgi -c whoami\n")
    expect(b"Password: ")
    send(b"\n")
    assert b"su: authentication failure for 'corgi'" in expect(user)
    send(b"desktop --smoke --frames 1 & wait %+\n")
    assert b"requires the active local console" in expect(user)
    send(b"sudo whoami\n")
    expect(b"Password: ")
    send(b"invalid\n")
    assert b"permission denied" in expect(user)
    send(b"sudo whoami\n")
    expect(b"Password: ")
    send(b"sample123\n")
    assert re.search(rb"\broot\r?\n", expect(user))
    send(b"whoami\n")
    assert re.search(rb"\balice\r?\n", expect(user))
    send(b"exit\n")
    expect(login_prompt)
    print("Logout, sudo rejection, command execution and uid restoration passed")
    login(b"root", b"corgos")
    expect(root)
    check_list(b"sysctl -w hw.console.lock_sec=600", b"hw.console.lock_sec = 600")
    send(b"su alice -c 'desktop --smoke --frames 1'\n")
    assert b"requires the active local console" in expect(root)
    send(b"dmesg --logins\n")
    log = expect(root)
    for result in (b"success", b"failure"):
        assert b"result=" + result + b" user=root source=console" in log
        assert b"result=" + result + b" user=corgi source=console" in log
        assert b"result=" + result + b" user=root source=sudo uid=" + alice_uid in log
    assert b"result=success user=root source=sudo uid=1000" in log
    assert b"result=failure user=corgi source=su uid=" + alice_uid in log
    assert b"result=success user=alice source=console" in log
    assert b"result=success user=alice source=unlock tty=1" in log
    assert b"result=failure user=alice source=unlock tty=1" in log
    assert b"result=success user=root source=unlock tty=1" in log
    assert b"result=failure user=root source=unlock tty=1" in log
    assert b"sample123" not in log and b"invalid" not in log
    print("Private login records and secret exclusion passed")
    send(b"dmesg --exec\n")
    executions = expect(root)
    # Only successful sudo commands run whoami as root, in login order.
    origins = re.findall(
        rb"(?m)^seq=\d+ unix=\d+ pid=\d+ ppid=\d+ uid=0 origin_uid=(\d+) jail=0 path=/bin/whoami\r?$",
        executions,
    )
    assert origins == [b"1000", alice_uid] and executions.count(b"path=/bin/whoami") == 2, origins
    assert re.search(rb"(?m) uid=0 origin_uid=0 jail=0 path=/bin/useradd\r?$", executions)
    assert all(arg not in executions for arg in (b"sample123", b"alice", b"--logins", b"editor-fixture"))
    print("Root execution history, sudo caller and argument exclusion passed")

    send(b"cal 2 2024\n")
    feb = expect(root)
    assert b"February 2024" in feb and b"29" in feb, feb
    send(b"tmux new -s demo\n")
    expect(rb"\[demo:0 sh\]")
    expect(root)
    send(b"desktop --smoke --frames 1\n")
    assert b"requires the active local console" in expect(root)
    send(b"echo WINDOW_ZERO\n")
    assert b"WINDOW_ZERO" in expect(root).splitlines()
    send(b"\x02c")
    expect(rb"\[demo:1 sh\]")
    expect(root)
    send(b"\x02p")
    expect(rb"\[demo:0 sh\]")
    expect(b"WINDOW_ZERO")
    send(b"\x02d")
    expect(rb"\[detached from demo\]")
    expect(root)
    send(b"tmux ls\n")
    assert b"demo: detached" in expect(root)
    send(b"su alice -c 'tmux ls'\n")
    listing = expect(root)
    assert b"no sessions" in listing and b"demo:" not in listing
    send(b"su alice -c 'tmux attach -t demo'\n")
    assert b"tmux: no such session" in expect(root)
    send(b"tmux attach -t demo\n")
    expect(rb"\[demo:0 sh\]")
    expect(b"WINDOW_ZERO")
    send(b"\x02d")
    expect(rb"\[detached from demo\]")
    expect(root)
    send(b"tmux kill-session -t demo\n")
    expect(root)
    send(b"tmux ls\n")
    assert b"no sessions" in expect(root)
    print("Calendar, terminal windows, detach, reattach, replay and cleanup passed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=["x86_64", "aarch64"], default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    # The login deadline measures the guest, even on a cold compiler cache.
    if not args.skip_build:
        subprocess.run(
            [sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
            cwd=ROOT, check=True,
        )
    disk = ROOT / "target" / f"console-{args.arch}.img"
    script = (
        "import run,sys; from pathlib import Path; "
        "sys.exit(run.run_qemu(sys.argv[1], sys.argv[2]=='1', True, True, None, "
        "rc_cmd='echo console-test', disk_img_override=Path(sys.argv[3]), smp=4))"
    )
    proc = subprocess.Popen(
        [sys.executable, "-Bu", "-c", script, args.arch, str(int(args.accel)), str(disk)],
        cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, start_new_session=True,
    )
    try:
        exercise(proc, 4, args.arch)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=10)


if __name__ == "__main__":
    main()
