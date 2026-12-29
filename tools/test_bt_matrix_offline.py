"""Check six-radio scheduling and cleanup without a radio or an SSH client."""
from contextlib import redirect_stdout
from io import StringIO
from threading import Lock
import unittest

from test_bluetooth_matrix import Matrix, OK_READ, RADIOS


class Lab(Matrix):
    def __init__(self, mismatch=False):
        super().__init__(["unused", "unused"])
        self.lock = Lock()
        self.state = dict.fromkeys(RADIOS, "Detached")
        self.bonds = set()
        self.peer = {}
        self.mismatch = mismatch
        self.approvals = []
        self.addresses = {r: f"C0:00:00:00:00:{i:02X}" for i, r in enumerate(RADIOS, 1)}

    def host(self, machine, command, timeout=9):
        if command == "uname -a":
            return "CorgOS corgos 0.3.0 test"
        if command == "btctl controllers":
            return "\n".join(
                f"ID {i} {vid} bus {bus} slot {i} port {port}"
                for i, (r, (vid, bus, port)) in enumerate(RADIOS.items(), 1)
                if r[0] == machine
            )
        if command.startswith("uptime"):
            return "wlan0\nObjects: conservation_delta=0 category_delta=0"
        parts = command.split()
        assert parts[:2] == ["btctl", "-a"]
        radio = machine + parts[2]
        with self.lock:
            return self.perform(radio, parts[3:])

    def perform(self, r, args):
        op = args[0]
        if op == "attach":
            self.state[r] = "Ready"
        elif op == "status":
            state = self.state[r]
            if state == "Detached":
                return state
            status = f"{state} local {self.addresses[r]} public"
            if state == "Connected":
                status += f"\n{self.addresses[self.peer[r]]} public ATT MTU 23"
                if r in self.bonds:
                    status += "\nSecurity Authenticated"
                else:
                    n = 2 if self.mismatch and r == "D1" else 1
                    status += f"\nCompare {n:06} on both devices"
            if r in self.bonds:
                status += f"\nVolatile bond {self.addresses[self.peer[r]]} public"
            return status
        elif op == "advertise":
            self.state[r] = "Advertising"
        elif op == "connect":
            b = next(k for k, v in self.addresses.items() if v == args[1])
            assert self.state[b] == "Advertising"
            self.peer[r], self.peer[b] = b, r
            self.state[r] = self.state[b] = "Connected"
        elif op == "confirm":
            self.approvals.append((r, self.peer[r]))
            assert args[1] == "000001"
            self.bonds.add(r)
        elif op == "read":
            assert r in self.bonds
            return "GATT request queued. Run btctl result to inspect the reply."
        elif op == "result":
            return OK_READ
        elif op in ("disconnect", "cancel"):
            self.state[r] = "Ready"
        elif op == "forget":
            assert self.state[r] == "Ready"
            self.bonds.remove(r)
        elif op == "detach":
            self.state[r] = "Detached"
        elif op == "stats":
            return "tx=10 rx=10"
        elif op == "encrypt":
            assert self.peer[r] in self.bonds and r in self.bonds
        else:
            assert op in ("reject", "pair")
        return "ok"


class Schedule(unittest.TestCase):
    def test_all_pairs_reconnect_and_release(self):
        lab = Lab()
        with redirect_stdout(StringIO()):
            self.assertTrue(lab.run(1))
        self.assertEqual(len(lab.passed), 15)
        self.assertEqual(set(lab.state.values()), {"Detached"})
        self.assertFalse(lab.bonds)

    def test_wrong_number_excludes_only_that_pair(self):
        lab = Lab(mismatch=True)
        with redirect_stdout(StringIO()):
            self.assertFalse(lab.run(1))
        self.assertEqual(len(lab.passed), 10)
        self.assertFalse(any("D1" in pair for pair in lab.approvals))
        self.assertFalse(lab.bonds)
        self.assertEqual(set(lab.state.values()), {"Detached"})


if __name__ == "__main__":
    unittest.main()
