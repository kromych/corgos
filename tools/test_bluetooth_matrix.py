#!/usr/bin/env python3
"""Exercise all 15 pairings between two dedicated three-radio CorgOS machines.

With no arguments print the five rounds offline. For a hardware run supply
--hosts WRAPPER_A WRAPPER_B and --authorize-test-pairing. Each wrapper accepts
one command string and runs it as host root through an authenticated channel.
SSH wrappers require images built explicitly with --test-ssh-media.
Use only on the isolated test laptops. The harness requires an idle daemon,
matches each controller by its live USB ID and port, and confirms only matching
numbers on two mutually verified endpoints. It never logs addresses or numbers.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse
import itertools
import re
import statistics
import threading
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
ADDRESS = r"([0-9A-F]{2}(?::[0-9A-F]{2}){5} (?:public|random))"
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
        self.wrappers = {m: p for m,p in self.wrappers.items() if p is not None}
        self.expected = {r for r in RADIOS if r[0] in self.wrappers}
        if not self.expected:
            raise ValueError("no test hosts")
        self.stop = threading.Event()
        self.heartbeats = {}
        self.metrics = {}
        self.addresses = {}
        self.claimed = set()
        self.ids = {}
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
        except (OSError,subprocess.TimeoutExpired):
            delay=time.monotonic()-start
            self.times.append(delay)
            self.faults.append((machine,"RPC timeout"))
            self.log("STALL", machine, "host command failed or timed out",round(delay,2),"s")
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

    def heartbeat(self, machine):
        # A separate shell probes each laptop while all six radios are busy.
        # No btctl request here. Reading status would replace a paged snapshot.
        delays = []
        self.heartbeats[machine] = delays
        while not self.stop.is_set():
            start = time.monotonic()
            out = self.host(machine, "uptime; cat /proc/daemons", 5)
            elapsed = time.monotonic()-start
            delays.append(elapsed)
            if elapsed > 2 or " CPUs online, mem " not in out:
                self.log("STALL", machine, "independent heartbeat", round(elapsed, 3))
                self.faults.append((machine, "heartbeat"))
            for service in ("bluetoothd","xhcid","posixd","netd"):
                if not re.search(rf"^{service}\s+ready\s+0\s+0\s",out,re.M):
                    self.log(machine,service,"missing, restarted or down")
                    self.faults.append((machine,service))
            self.stop.wait(2)

    def monitor(self,machine):
        try:
            self.heartbeat(machine)
        except Exception as error:
            self.log(machine,"heartbeat interrupted",type(error).__name__)
            self.faults.append((machine,"heartbeat interrupted"))

    def sample(self):
        for machine in self.wrappers:
            lines = self.host(machine, "uptime; free -v; iostat; cat /proc/daemons; ip addr")
            balanced = "conservation_delta=0 category_delta=0" in lines
            self.log(machine, "Wi-Fi", "wlan0" in lines, "memory accounted",balanced)
            if not balanced:
                self.faults.append((machine,"memory accounting"))
            for line in lines.splitlines():
                if any(s in line for s in (" CPUs online, mem ", "avg-cpu:", "Objects:")) or re.match(
                    r"^(bluetoothd|xhcid|netd|posixd|ath10kd|iwlwifid)\s", line
                ):
                    self.log(machine, line[:180])
        for radio in sorted(self.claimed):
            stats = self.call(radio, "stats")
            if re.fullmatch(r"(?:[a-z_]+=\d+ ?)+", stats):
                self.log(radio, stats)
                metrics = {k:int(v) for k,v in re.findall(r"([a-z_]+)=(\d+)",stats)}
                self.metrics[radio] = metrics
                for key, limit in (("max_turn_ms",250), ("max_late_ms",250), ("max_ack_ms",1000),
                                   ("awaiting_ack_ms",1000), ("errors",0)):
                    if key not in metrics or metrics[key] > limit:
                        if (radio,key) not in self.faults:
                            self.log("STALL/ERROR",radio,key,metrics.get(key),"limit",limit)
                            self.faults.append((radio,key))
            else:
                self.log(radio, "missing telemetry")
                self.faults.append((radio,"missing telemetry"))

    def same_device(self, radio, status):
        first = status.partition("\n")[0]
        return (first.split()[1:2] == [RADIOS[radio][0]]
                and field(r" ID (\d+)(?: |$)",first) == self.ids[radio])

    @staticmethod
    def release_failed(status):
        return "USB release error" in status or "radio state unconfirmed" in status

    def wait(self, radios, pred, phase, timeout=12):
        def poll(radio):
            until=time.monotonic()+timeout
            while (remaining:=until-time.monotonic())>.25:
                reply=self.call(radio,"status",min(remaining,9))
                if self.release_failed(reply):
                    break
                if reply and not reply.startswith(("Detached","Releasing","Fault")) and not self.same_device(radio,reply):
                    self.log(radio,phase,"device identity changed")
                    break
                if pred(reply):
                    return radio,reply
                if reply.startswith(("Detached","Fault")) or (phase!="probe" and reply.startswith("Releasing")):
                    self.log(radio,phase,"adapter lost")
                    break
                time.sleep(.12)
            self.faults.append((radio,phase))
            self.log("STALL/ERROR",radio,phase)
            return radio,None

        return {r:v for r,v in self.workers.map(poll,sorted(set(radios))) if v is not None}

    @staticmethod
    def firmware(status):
        report = field(r"^firmware (.+)$",status)
        if not report or re.search(ADDRESS,report) or not report.isprintable():
            return "no report"
        return report

    def discover(self, probe_only=False):
        candidates = {}
        for machine in self.wrappers:
            version = self.host(machine, "uname -a")
            if not version.startswith("CorgOS corgos 0.3.0 "):
                raise RuntimeError(f"{machine} is not running the Bluetooth test image")
            rows = self.host(machine, "btctl controllers")
            for radio, (usb, bus, port) in RADIOS.items():
                if radio[0] != machine:
                    continue
                status=self.call(radio,"status")
                if self.release_failed(status) or status.splitlines()[:1] != ["Detached"]:
                    raise RuntimeError(f"{radio} requires an unused slot")
                ids = re.findall(
                    rf"^ID (\d+) {usb} bus {bus} slot \d+ port {re.escape(port)}(?:\s|$)", rows, re.M
                )
                if len(ids) == 1:
                    self.ids[radio] = ids[0]
                    candidates[radio] = usb.replace(":", " ") + " " + ids[0]
                else:
                    self.log(radio, "missing or ambiguous", usb)
        def open_radio(radio, op):
            return self.call(radio, op+" "+candidates[radio])

        # Pin the enumeration IDs from this initial inventory. Never select
        # replacement devices, even when they have identical USB descriptors.
        selected=sorted(candidates)
        accepted = {r for r,s in zip(selected,self.workers.map(lambda r:open_radio(r,"probe"),selected))
                    if s.startswith("Probing ") and self.same_device(r,s)}
        for radio in set(candidates)-accepted:
            self.faults.append((radio,"probe rejected"))
        def complete(s):
            return s.startswith("Detached") and s.splitlines()[-1:] == ["last event Probe complete"]

        probes = self.wait(accepted,complete,"probe",15)
        for r in sorted(candidates):
            detail = probes.get(r) or self.call(r,"status")
            self.log(r,"probe",self.firmware(detail))
        if probe_only:
            return set(probes)==self.expected
        # A lost or failed probe excludes that radio. Never initialize an
        # unknown firmware revision just to complete the pairing schedule.
        selected=sorted(probes)
        accepted = {r for r,s in zip(selected,self.workers.map(lambda r:open_radio(r,"initialize"),selected))
                    if s.startswith("Loading ") and self.same_device(r,s)}
        self.claimed.update(accepted)
        for radio in set(probes)-accepted:
            self.faults.append((radio,"initialize rejected"))
        ready = self.wait(accepted, lambda s: s.startswith("Ready "), "initialization", 100)
        for r in sorted(probes):
            detail = ready.get(r) or self.call(r,"status")
            self.log(r,"initialize",self.firmware(detail))
        for radio, status in ready.items():
            local = field(" local "+ADDRESS, status)
            if local:
                self.addresses[radio] = local
        if len(set(self.addresses.values())) != len(self.addresses):
            raise RuntimeError("duplicate controller addresses")
        self.log("ready", sorted(self.addresses))

    def together(self, pairs, action):
        """Give each link its own worker and release the group together."""
        if not pairs:
            return []
        barrier = threading.Barrier(len(pairs), timeout=5)

        def start(pair):
            barrier.wait()
            return bool(action(*pair))

        return [p for p,ok in zip(pairs,self.workers.map(start,pairs)) if ok]

    def links(self, pairs, resume):
        ready = self.wait([r for p in pairs for r in p], lambda s:s.startswith("Ready "), "ready")
        candidates = [p for p in pairs if set(p)<=ready.keys()]
        started = self.together(candidates,lambda a,b:self.call(b,"advertise 30"))
        listening = self.wait([b for _,b in started],lambda s:s.startswith("Advertising "), "advertise")
        active = self.together([p for p in started if p[1] in listening],
                               lambda a,b:self.call(a,"connect "+self.addresses[b]))
        connected = self.wait([r for p in active for r in p],lambda s:s.startswith("Connected "), "connect")
        valid = []
        for a,b in active:
            if all(field("^"+ADDRESS+" ATT", connected.get(r,"")) == self.addresses[other]
                   for r,other in ((a,b),(b,a))):
                valid.append((a,b))
            else:
                self.log(a,b,"unexpected or missing peer")
        if resume:
            return self.together(valid,lambda a,b:self.call(a,"encrypt"))
        accepting = self.together(valid,lambda a,b:self.call(b,"pair"))
        negotiating = self.together(accepting,lambda a,b:self.call(a,"pair"))
        prompts = self.wait([r for p in negotiating for r in p], lambda s:"\nCompare " in s, "compare")
        checked = {}
        for a,b in negotiating:
            x,y = prompts.get(a,""), prompts.get(b,"")
            code = field(r"^Compare (\d{6}) ",x)
            if (code and code==field(r"^Compare (\d{6}) ",y)
                    and field("^"+ADDRESS+" ATT",x)==self.addresses[b]
                    and field("^"+ADDRESS+" ATT",y)==self.addresses[a]):
                checked[a,b] = code
            else:
                self.log(a,b,"no matching comparison")
                self.call(a,"reject")
                self.call(b,"reject")
        self.log("simultaneous comparisons",len(checked),"of",len(pairs))
        return self.together(list(checked),lambda a,b:
                             self.call(a,"confirm "+checked[a,b]) and self.call(b,"confirm "+checked[a,b]))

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
                if self.release_failed(status):
                    break
                if status.startswith("Detached"):
                    return True
                if status and not status.startswith("Releasing") and not self.same_device(radio,status):
                    self.log(radio,"cleanup stopped because the device changed")
                    break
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

    def run(self, reads, probe_only=False):
        watchers = [threading.Thread(target=self.monitor,args=(m,)) for m in self.wrappers]
        for watcher in watchers:
            watcher.start()
        try:
            probes_ok=self.discover(probe_only)
            self.sample()
            for index,row in enumerate([] if probe_only else rounds(),1):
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
            self.stop.set()
            for watcher in watchers:
                watcher.join()
            for machine,delays in self.heartbeats.items():
                if delays:
                    self.log(machine,"independent heartbeat count, median and max seconds",len(delays),
                             round(statistics.median(delays),3),round(max(delays),3))
            self.cleanup(self.claimed,True,release=True)
            # Even a lost initialization reply can leave a slot in use.
            # Observe every slot, but never release an unverified lease.
            for radio in sorted(self.expected):
                status=self.call(radio,"status")
                if not status.startswith("Detached") or self.release_failed(status):
                    self.log("INCOMPLETE POSTFLIGHT",radio)
                    self.faults.append((radio,"postflight"))
            self.workers.shutdown()
            self.log("faults",self.faults)
            if self.times:
                self.log("RPC seconds incl transport, median and maximum",
                         round(statistics.median(self.times),3),round(max(self.times),3))
            for row in rounds():
                for pair in row:
                    if not probe_only and set(pair)<=self.expected:
                        self.log("PASS" if pair in self.passed else "INCOMPLETE",*pair)
        if probe_only:
            return probes_ok and not self.faults
        return len(self.passed)==len(self.expected)*(len(self.expected)-1)//2 and not self.faults


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    hosts=parser.add_mutually_exclusive_group()
    hosts.add_argument("--hosts",nargs=2,type=Path)
    hosts.add_argument("--dell-only",type=Path)
    hosts.add_argument("--x1-only",type=Path)
    parser.add_argument("--probe-only",action="store_true")
    parser.add_argument("--reads",type=int,default=5)
    parser.add_argument("--authorize-test-pairing",action="store_true")
    args=parser.parse_args()
    selected=args.hosts or [args.dell_only,args.x1_only]
    if not any(selected):
        for i,row in enumerate(rounds(),1):
            print(i,row)
        return
    if not (args.authorize_test_pairing or args.probe_only) or not 1<=args.reads<=100:
        parser.error("hardware tests require explicit authorization and 1–100 reads")
    if not Matrix([p.resolve(strict=True) if p else None for p in selected]).run(args.reads,args.probe_only):
        raise SystemExit("incomplete pairing matrix")


if __name__ == "__main__":
    main()
