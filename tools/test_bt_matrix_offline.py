"""Check six-radio scheduling and cleanup without a radio or an SSH client."""
from contextlib import redirect_stdout
from io import StringIO
from threading import Barrier, Lock
import unittest

from test_bluetooth_matrix import Matrix, OK_READ, RADIOS


class Lab(Matrix):
    def __init__(self, mismatch=False, machines="DX"):
        super().__init__(["unused" if m in machines else None for m in "DX"])
        self.lock = Lock()
        self.state = dict.fromkeys(RADIOS, "Detached")
        self.bonds = set()
        self.peer = {}
        self.mismatch = mismatch
        self.approvals = []
        self.types = {r: ("random" if r in ("D3", "X3") else "public") for r in RADIOS}
        self.local = {r: f"C0:00:00:00:00:{i:02X}" for i, r in enumerate(RADIOS, 1)}

    def host(self, machine, command, timeout=9):
        if command == "uname -a":
            return "CorgOS corgos 0.3.0 test"
        if command == "btctl controllers":
            return "\n".join(
                f"ID {i} {vid} bus {bus} slot {i} port {port}"
                for i, (r, (vid, bus, port)) in enumerate(RADIOS.items(), 1)
                if r[0] == machine
            )
        if command == "uptime; cat /proc/daemons":
            return "8 CPUs online, mem 10\n"+"".join(f"{s} ready 0 0\n" for s in ("bluetoothd","xhcid","posixd","netd"))
        if command.startswith("uptime"):
            return "wlan0\nObjects: conservation_delta=0 category_delta=0"
        parts = command.split()
        assert parts[:2] == ["btctl", "-a"]
        radio = machine + parts[2]
        with self.lock:
            return self.perform(radio, parts[3:])

    def perform(self, r, args):
        op = args[0]
        identity = f"{RADIOS[r][0]} ID {list(RADIOS).index(r)+1}"
        if op == "probe":
            self.state[r]="Detached\nfirmware standard HCI\nlast event Probe complete"
            return "Probing "+identity
        elif op == "initialize":
            assert self.state[r].endswith("Probe complete")
            self.state[r] = "Ready"
            return "Loading "+identity
        elif op == "status":
            state = self.state[r]
            if state.startswith("Detached"):
                return state
            status = f"{state} {identity} local {self.local[r]} {self.types[r]}"
            if state == "Connected":
                status += f"\n{self.local[self.peer[r]]} {self.types[self.peer[r]]} ATT MTU 23"
                if r in self.bonds:
                    status += "\nSecurity Authenticated"
                else:
                    n = 2 if self.mismatch and r == "D1" else 1
                    status += f"\nCompare {n:06} on both devices"
            if r in self.bonds:
                status += f"\nVolatile bond {self.local[self.peer[r]]} {self.types[self.peer[r]]}"
            return status
        elif op == "advertise":
            self.state[r] = "Advertising"
        elif op == "connect":
            b = next(k for k, v in self.local.items() if v == args[1])
            assert self.state[b] == "Advertising"
            assert args[2:] == [self.types[b]]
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
            return "tx=10 rx=10 errors=0 max_turn_ms=2 max_late_ms=1 max_ack_ms=1 awaiting_ack_ms=0"
        elif op == "encrypt":
            assert self.peer[r] in self.bonds and r in self.bonds
        else:
            assert op in ("reject", "pair")
        return "ok"


class Schedule(unittest.TestCase):
    def test_probe_never_programs_or_pairs(self):
        class ProbeOnly(Lab):
            def perform(self,r,args):
                assert args[0] in ("probe","status","stats")
                return super().perform(r,args)
        lab=ProbeOnly()
        with redirect_stdout(StringIO()):
            self.assertTrue(lab.run(1,probe_only=True))
        self.assertFalse(lab.claimed or lab.approvals)

    def test_isolate_one_laptop(self):
        for machine in "DX":
            lab=Lab(machines=machine)
            with redirect_stdout(StringIO()):
                self.assertTrue(lab.run(1))
            self.assertEqual(len(lab.passed),3)
            self.assertTrue(all(a[0]==b[0]==machine for a,b in lab.passed))
            self.assertEqual(set(lab.state.values()), {"Detached"})

    def test_all_pairs_reconnect_and_release(self):
        lab = Lab()
        with redirect_stdout(StringIO()):
            self.assertTrue(lab.run(1))
        self.assertEqual(len(lab.passed), 15)
        self.assertEqual(set(lab.state.values()), {"Detached"})
        self.assertFalse(lab.bonds)

    def test_same_address_and_type_is_ambiguous(self):
        lab = Lab()
        lab.local["D3"] = lab.local["X3"]
        with redirect_stdout(StringIO()), self.assertRaisesRegex(RuntimeError, "duplicate"):
            lab.run(1)
        self.assertFalse(lab.approvals)
        self.assertEqual(set(lab.state.values()), {"Detached"})

    def test_three_pairs_start_together_before_approval(self):
        class Overlap(Lab):
            entering = Barrier(3,timeout=3)
            def call(self, r, command, timeout=9):
                if command == "pair":
                    # Serial calls would time out at the first barrier.
                    self.entering.wait()
                return super().call(r,command,timeout)
        lab=Overlap()
        with redirect_stdout(StringIO()):
            self.assertTrue(lab.run(1))
        self.assertEqual(len(lab.approvals),30)

    def test_uncertain_probe_does_not_permit_initialization(self):
        class FailedProbe(Lab):
            def perform(self,r,args):
                if args[0]=="initialize":
                    assert r!="D2"
                reply=super().perform(r,args)
                if r=="D2" and args[0]=="status" and "Probe complete" in reply:
                    return reply+", USB release error -5"
                return reply
        lab=FailedProbe()
        with redirect_stdout(StringIO()):
            self.assertFalse(lab.run(1))
        self.assertEqual(len(lab.passed),10)
        self.assertNotIn("D2",lab.claimed)

    def test_lost_reply_leaves_an_unowned_slot_visible(self):
        class Lost(Lab):
            def perform(self,r,args):
                reply=super().perform(r,args)
                if r=="D3" and args[0]=="initialize":
                    return ""
                return reply
        lab=Lost()
        with redirect_stdout(StringIO()):
            self.assertFalse(lab.run(1))
        self.assertNotIn("D3",lab.claimed)
        self.assertEqual(lab.state["D3"],"Ready")
        self.assertIn(("D3","postflight"),lab.faults)

    def test_cleanup_stops_at_a_replaced_device(self):
        lab=Lab()
        lab.ids["D1"]="99"
        lab.state["D1"]="Ready"
        with redirect_stdout(StringIO()):
            self.assertFalse(lab.cleanup(["D1"],True,True))
        self.assertEqual(lab.state["D1"],"Ready")
        lab.workers.shutdown()

    def test_deadlines_do_not_hide_behind_successful_reads(self):
        class Late(Lab):
            def perform(self, r, args):
                reply=super().perform(r,args)
                if r=="X2" and args[0]=="stats":
                    return reply.replace("max_turn_ms=2","max_turn_ms=800")
                return reply
        lab=Late()
        with redirect_stdout(StringIO()):
            self.assertFalse(lab.run(1))
        self.assertEqual(len(lab.passed),15)
        self.assertEqual(lab.faults,[("X2","max_turn_ms")])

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
