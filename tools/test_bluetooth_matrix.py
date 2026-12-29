#!/usr/bin/env python3
"""Exercise all 15 pairings between two dedicated three-radio CorgOS machines.

With no arguments print the five rounds offline. For a hardware run supply
--hosts WRAPPER_A WRAPPER_B and --authorize-test-pairing. Each wrapper accepts
one command string and runs it as host root through an authenticated channel.
Use only on the isolated test laptops. The harness requires an idle daemon,
matches each controller by its live USB ID and port, and confirms only matching
numbers on two mutually verified endpoints. It never logs addresses or numbers.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse
import itertools
import re
import statistics
import subprocess
import time
from pathlib import Path

RADIOS = {
    "D1": ("0489:e0a2", "1", "7"),
    "D2": ("33fa:0010", "2", "1.1"),
    "D3": ("2357:0604", "2", "1.2"),
    "X1": ("8087:0a2b", "1", "7"),
    "X2": ("33fa:0010", "1", "1"),
    "X3": ("2357:0604", "1", "3.1"),
}
ADDRESS = r"([0-9A-F]{2}(?::[0-9A-F]{2}){5}) public"
OK_READ = "handle 3 43 6f 72 67 4f 53"


def rounds():
    wheel = list(RADIOS)
    result = []
    for _ in range(5):
        pairs = list(zip(wheel[:3], reversed(wheel[3:])))
        result.append(pairs)
        wheel = [wheel[0], wheel[-1]] + wheel[1:-1]
    actual = {frozenset(pair) for row in result for pair in row}
    if actual != set(map(frozenset, itertools.combinations(RADIOS, 2))):
        raise ValueError("incomplete schedule")
    return result


def field(pattern, line):
    match = re.search(pattern, line, re.M)
    return match[1] if match else None


class Matrix:
    def __init__(self, wrappers):
        self.wrappers = dict(zip("DX", wrappers, strict=True))
        self.addresses = {}
        self.claimed = set()
        self.faults = []
        self.workers = ThreadPoolExecutor(max_workers=len(RADIOS))
        self.passed = set()
        self.times = []
        self.started = time.monotonic()

    def log(self, *items):
        print(f"{time.monotonic()-self.started:.2f}s", *items, flush=True)

    def host(self, machine, command, timeout=9):
        start = time.monotonic()
        try:
            reply = subprocess.run(
                [self.wrappers[machine], command], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            delay=time.monotonic()-start
            self.times.append(delay)
            self.faults.append((machine,"RPC timeout"))
            self.log("STALL", machine, "host command timeout",round(delay,2),"s")
            return ""
        delay = time.monotonic()-start
        self.times.append(delay)
        if delay > 2 or reply.returncode:
            self.log("SLOW/ERROR", machine, round(delay, 2), "exit", reply.returncode)
        return reply.stdout.decode(errors="replace").replace("\r", "") if not reply.returncode else ""

    def call(self, radio, command, timeout=9):
        reply = self.host(radio[0], f"btctl -a {radio[1]} {command}",timeout).strip()
        if not reply or reply.startswith("btctl:"):
            self.log(radio, command.split()[0], "error", field(r"\((-?\d+)\)", reply))
            return ""
        return reply

    def sample(self):
        for machine in self.wrappers:
            lines = self.host(machine, "uptime; free -v; iostat; cat /proc/daemons; ip addr")
            self.log(machine, "Wi-Fi", "wlan0" in lines, "memory accounted",
                     "conservation_delta=0 category_delta=0" in lines)
            for line in lines.splitlines():
                if any(s in line for s in (" CPUs online, mem ", "avg-cpu:", "Objects:")) or re.match(
                    r"^(bluetoothd|xhcid|netd|posixd|ath10kd|iwld)\s", line
                ):
                    self.log(machine, line[:180])
        for radio in sorted(self.claimed):
            stats = self.call(radio, "stats")
            if re.fullmatch(r"(?:[a-z_]+=\d+ ?)+", stats):
                self.log(radio, stats)
            else:
                self.log(radio, "missing telemetry")

    def wait(self, radios, pred, phase, timeout=12):
        def poll(radio):
            until=time.monotonic()+timeout
            while (remaining:=until-time.monotonic())>.05:
                reply=self.call(radio,"status",min(remaining,9))
                if pred(reply):
                    return radio,reply
                if reply.startswith(("Detached","Releasing","Fault")):
                    self.log(radio,phase,"adapter lost")
                    break
                time.sleep(.12)
            self.faults.append((radio,phase))
            self.log("STALL/ERROR",radio,phase)
            return radio,None

        return {r:v for r,v in self.workers.map(poll,sorted(set(radios))) if v is not None}

    def discover(self):
        candidates = {}
        for machine in self.wrappers:
            version = self.host(machine, "uname -a")
            if not version.startswith("CorgOS corgos 0.3.0 "):
                raise RuntimeError(f"{machine} is not running the Bluetooth test image")
            rows = self.host(machine, "btctl controllers")
            for radio, (usb, bus, port) in RADIOS.items():
                if radio[0] != machine:
                    continue
                if self.call(radio, "status").splitlines()[:1] != ["Detached"]:
                    raise RuntimeError(f"{radio} requires an unused slot")
                ids = re.findall(
                    rf"^ID (\d+) {usb} bus {bus} slot \d+ port {re.escape(port)}(?:\s|$)", rows, re.M
                )
                if len(ids) == 1:
                    candidates[radio] = usb.replace(":", " ") + " " + ids[0]
                else:
                    self.log(radio, "missing or ambiguous", usb)
        for radio, device in candidates.items():
            # The daemon can complete an attach after the RPC times out.
            # These slots were all confirmed idle before the first mutation.
            self.claimed.add(radio)
            self.call(radio,"attach "+device)
        ready = self.wait(self.claimed, lambda s: s.startswith("Ready "), "initialization", 30)
        for radio, status in ready.items():
            local = field(" local "+ADDRESS, status)
            if local:
                self.addresses[radio] = local
        if len(set(self.addresses.values())) != len(self.addresses):
            raise RuntimeError("duplicate controller addresses")
        self.log("ready", sorted(self.addresses))

    def links(self, pairs, resume):
        ready = self.wait([r for p in pairs for r in p], lambda s:s.startswith("Ready "), "ready")
        started = [(a,b) for a,b in pairs if a in ready and b in ready and self.call(b,"advertise 30")]
        listening = self.wait([b for _,b in started],lambda s:s.startswith("Advertising "), "advertise")
        active = [(a,b) for a,b in started if b in listening and self.call(a,"connect "+self.addresses[b]+" public")]
        connected = self.wait([r for p in active for r in p],lambda s:s.startswith("Connected "), "connect")
        valid = []
        for a,b in active:
            if all(field("^"+ADDRESS+" ATT", connected.get(r,"")) == self.addresses[other]
                   for r,other in ((a,b),(b,a))):
                valid.append((a,b))
            else:
                self.log(a,b,"unexpected or missing peer")
        if resume:
            return [(a,b) for a,b in valid if self.call(a,"encrypt")]
        negotiating = [(a,b) for a,b in valid if self.call(b,"pair") and self.call(a,"pair")]
        prompts = self.wait([r for p in negotiating for r in p], lambda s:"\nCompare " in s, "compare")
        checked = []
        for a,b in negotiating:
            x,y = prompts.get(a,""), prompts.get(b,"")
            code = field(r"^Compare (\d{6}) ",x)
            if (code and code==field(r"^Compare (\d{6}) ",y)
                    and field("^"+ADDRESS+" ATT",x)==self.addresses[b]
                    and field("^"+ADDRESS+" ATT",y)==self.addresses[a]):
                if self.call(a,"confirm "+code) and self.call(b,"confirm "+code):
                    checked.append((a,b))
            else:
                self.log(a,b,"no matching comparison")
                self.call(a,"reject")
                self.call(b,"reject")
        return checked

    def read_pairs(self, pairs, count):
        trusted = self.wait([r for p in pairs for r in p],lambda s:"Security Authenticated" in s, "encryption")
        active = [(a,b) for a,b in pairs if a in trusted and b in trusted]
        for iteration in range(count):
            start = time.monotonic()
            def read(radio):
                if "GATT request queued" not in self.call(radio,"read 3"):
                    return None
                until=time.monotonic()+8
                while (remaining:=until-time.monotonic())>.05:
                    result=self.call(radio,"result",remaining)
                    if result==OK_READ:
                        return radio
                    if result!="pending":
                        break
                    time.sleep(.1)
                self.log("STALL/READ ERROR",radio)
                return None

            ok=set(self.workers.map(read,[r for pair in active for r in pair]))
            for pair in active:
                if not set(pair)<=ok:
                    self.log("STALL/READ ERROR",pair,iteration+1)
            active=[p for p in active if set(p)<=ok]
            self.log("bidirectional reads",iteration+1,len(active),"pairs",round(time.monotonic()-start,2),"s")
        return active

    def cleanup(self, radios, forget, release=False):
        def settle(radio):
            until=time.monotonic()+15
            while (remaining:=until-time.monotonic())>.1:
                status=self.call(radio,"status",min(remaining,5))
                if status.startswith("Detached"):
                    return True
                if status.startswith("Ready "):
                    if forget and "Volatile bond " in status:
                        self.call(radio,"forget")
                    elif release:
                        self.call(radio,"detach")
                    else:
                        return True
                elif status.startswith("Connected "):
                    self.call(radio,"disconnect")
                elif status.startswith(("Advertising ","Scanning ","Connecting ","Starting")):
                    self.call(radio,"cancel")
                time.sleep(.12)
            self.log("INCOMPLETE CLEANUP",radio)
            self.faults.append((radio,"cleanup"))
            return False

        return all(list(self.workers.map(settle,sorted(radios))))

    def run(self, reads):
        try:
            self.discover()
            self.sample()
            for index,row in enumerate(rounds(),1):
                self.log("round",index,row)
                pairs=[p for p in row if set(p)<=self.addresses.keys()]
                if not pairs:
                    continue
                linked=self.read_pairs(self.links(pairs,False),reads)
                self.cleanup(self.claimed,False)
                resumed=self.read_pairs(self.links(linked,True),1)
                self.passed.update(resumed)
                self.cleanup(self.claimed,True)
                self.sample()
        finally:
            self.cleanup(self.claimed,True,release=True)
            self.workers.shutdown()
            self.log("faults",self.faults)
            if self.times:
                self.log("RPC seconds incl transport, median and maximum",
                         round(statistics.median(self.times),3),round(max(self.times),3))
            for row in rounds():
                for pair in row:
                    self.log("PASS" if pair in self.passed else "INCOMPLETE",*pair)
        return len(self.passed)==15 and not self.faults


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts",nargs=2,type=Path)
    parser.add_argument("--reads",type=int,default=5)
    parser.add_argument("--authorize-test-pairing",action="store_true")
    args=parser.parse_args()
    if not args.hosts:
        for i,row in enumerate(rounds(),1):
            print(i,row)
        return
    if not args.authorize_test_pairing or not 1<=args.reads<=100:
        parser.error("hardware tests require explicit authorization and 1–100 reads")
    if not Matrix([p.resolve(strict=True) for p in args.hosts]).run(args.reads):
        raise SystemExit("incomplete pairing matrix")


if __name__ == "__main__":
    main()
