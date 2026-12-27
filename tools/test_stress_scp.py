#!/usr/bin/env python3
"""Offline checks for stress_scp. No OpenSSH or network access is needed."""

import contextlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import stress_scp as scp


class Guest:
    """Two aliases sharing the same tmpfs and a barrier for every timed copy."""

    def __init__(self, failure):
        self.failure = failure
        self.files = {"/tmp/unrelated": b"keep"}
        self.dirs = set()
        self.cleaned = []
        self.barrier = threading.Barrier(8, timeout=3)
        self.readbacks = 0
        self.count = 0
        self.lock = threading.Lock()

    def shell(self, host, command):
        # Model only the exact commands this test authorizes on a guest.
        create = re.fullmatch(
            r"mkdir (/tmp/scp-[0-9a-f]{24}) && echo 1 > (\1/owner-[0-9a-f]{24}) && chmod 700 \1",
            command)
        if create:
            root, marker = create.groups()
            assert root not in self.dirs
            self.dirs.add(root)
            if self.failure == "collision" and host == "wifi":
                self.files[root + "/seed"] = b"keep existing"
                raise subprocess.CalledProcessError(1, "mkdir")
            self.files[marker] = b"1\n"
            if self.failure == "lost reply" and host == "wifi":
                raise subprocess.TimeoutExpired("ssh", 1)
            return
        guard, _, cmd = command.rpartition(" && rm -f ")
        if guard:
            assert guard.startswith("cat ")
            if guard[4:] not in self.files:
                raise subprocess.CalledProcessError(1, "cat")
        else:
            cmd = command.removeprefix("rm -f ")
        files, root = cmd.split(" && rm -df ")
        assert root in self.dirs
        self.cleaned.append(host)
        if self.failure == "cleanup" and host == "lan":
            raise subprocess.TimeoutExpired("ssh", 1)
        for name in files.split():
            assert re.fullmatch(re.escape(root) + r"/(seed|up[01]|owner-[0-9a-f]{24})", name)
            self.files.pop(name, None)
        assert not any(key.startswith(root + "/") for key in self.files)
        self.dirs.remove(root)

    def copy(self, source, destination):
        upload = isinstance(source, Path)
        remote, local = (destination, source) if upload else (source, destination)
        host, name = remote.split(":")
        assert name.rsplit("/", 1)[0] in self.dirs
        if upload and name.endswith("/seed"):
            self.files[name] = local.read_bytes()
            return
        if local.name.startswith("check"):
            with self.lock:
                assert self.count == 8
                self.readbacks += 1
        else:
            self.barrier.wait()
            with self.lock:
                self.count += 1
        if self.failure == "transfer" and host == "lan" and local.name == "up1":
            raise subprocess.TimeoutExpired("scp", 1)
        data = local.read_bytes() if upload else self.files[name]
        assert len(data) == {"lan": 3072, "wifi": 1024}[host]
        if self.failure == local.name:
            data = bytes([data[0] ^ 1]) + data[1:]  # same length, wrong content
        if upload:
            self.files[name] = data
        else:
            local.write_bytes(data)


class StressTest(unittest.TestCase):
    def setUp(self):
        self.base = ["--known-hosts", str(Path(__file__).resolve())]

    def simulate(self, failure=None):
        guest = Guest(failure)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(scp, "Client", return_value=guest), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = scp.main([*self.base, "--streams", "2", "lan=3", "wifi=1"])
        self.assertEqual(code, int(failure is not None), stderr.getvalue())
        self.assertEqual(guest.files["/tmp/unrelated"], b"keep")
        if failure not in ("collision", "cleanup"):
            self.assertEqual(guest.dirs, set())
            self.assertEqual(len(guest.files), 1)
        return guest, stdout.getvalue(), stderr.getvalue()

    def test_barrier_across_aliases_and_readback_outside_timer(self):
        guest, output, _ = self.simulate()
        self.assertEqual(guest.readbacks, 4)
        self.assertEqual(output.count("MiB/s"), 3)
        self.assertIn("All targets  0.016 MiB verified", output)

    def test_cleanup_after_interrupted_setup_transfer_and_bad_bytes(self):
        for failure in ("lost reply", "transfer", "up0", "down0"):
            with self.subTest(failure=failure):
                guest, output, errors = self.simulate(failure)
                self.assertEqual(guest.cleaned, ["lan", "wifi"])
                self.assertFalse(output)
                if failure in ("up0", "down0"):
                    self.assertIn("byte mismatch", errors)

    def test_no_cleanup_on_name_collision_and_continue_after_cleanup_failure(self):
        guest, _, err = self.simulate("collision")
        self.assertIn(b"keep existing", guest.files.values())
        self.assertIn("Cleanup unconfirmed for wifi", err)
        guest, _, err = self.simulate("cleanup")
        self.assertEqual(guest.cleaned, ["lan", "wifi"])
        self.assertIn("Cleanup unconfirmed for lan", err)

    def test_session_headroom_and_chunk_accounting_apply_across_aliases(self):
        scp.parse_args([*self.base, "lan=4096", "wifi=128"])
        scp.parse_args([*self.base, "--streams", "7", "lan=3056"])
        for args in (["--streams", "4", "lan=1", "wifi=1"], ["--streams", "0", "lan=1"],
                     ["lan=5120", "wifi=1024"], ["lan=4097", "wifi=2047"],
                     ["lan=0"], ["bad:host=1"], ["user@-opt=1"], ["a=1", "A=2"],
                     ["--timeout", "0", "lan=1"], ["a;echo=2"], ["--known-hosts", os.devnull, "a=1"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                scp.parse_args([*self.base, *args])

    def test_pinned_legacy_scp_and_noninteractive_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config"
            config.touch()
            args = scp.parse_args([*self.base, "-F", str(config), "lan=1"])
            for helper in ("", "/example/helper"):
                with patch.dict(os.environ, SSH_ASKPASS=helper):
                    client = scp.Client(args)
                with patch.object(client, "run") as run:
                    client.copy("file", "lan:/tmp/test")
                    client.shell("lan", "echo hello")
                self.assertEqual(run.call_args_list[0].args[:2], ("scp", "-O"))
                for call in run.call_args_list:
                    self.assertIn("StrictHostKeyChecking=yes", call.args)
                    self.assertIn(f'UserKnownHostsFile="{args.known_hosts}"', call.args)
                    self.assertIn("GlobalKnownHostsFile=" + os.devnull, call.args)
                    self.assertIn("ControlPath=none", call.args)
                    self.assertIn(str(config.resolve()), call.args)
                    self.assertIn("BatchMode=no" if helper else "BatchMode=yes", call.args)
                    self.assertNotIn(helper, call.args)
                if helper:
                    self.assertEqual(client.env["SSH_ASKPASS_REQUIRE"], "force")

    def test_stalled_local_subprocess_has_a_deadline(self):
        client = scp.Client(scp.parse_args([*self.base, "lan=1"]))
        client.timeout = 0.1
        with self.assertRaises(subprocess.TimeoutExpired):
            client.run(sys.executable, "-c", "import time; time.sleep(10)")


if __name__ == "__main__":
    unittest.main()
