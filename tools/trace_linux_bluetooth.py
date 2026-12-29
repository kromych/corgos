#!/usr/bin/env python3
"""Linux bring-up helper. Print driver timings or write a redacted H4 btsnoop stream.

See docs/bluetooth_linux.md. Run each mode separately, on a dedicated test radio.
No controller commands are issued. The two modes need different Linux facilities.
"""

import argparse
import ctypes
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path


def h4(op, data):
    """Build a metadata record from a Linux HCI monitor packet. Omit unlisted data."""
    if op == 2 and len(data) >= 3 and len(data) == 3 + data[2]:
        opcode = int.from_bytes(data[:2], "little")
        params = data[3:]
        safe = bytearray(len(params))
        # Only scan parameters and enables are address-free. Create Connection
        # includes an address, so retain only the scan timing and address types.
        if (opcode, len(params)) in {
            (0x200B, 7), (0x200C, 2), (0x2041, 8), (0x2041, 13), (0x2042, 6)
        }:
            safe[:] = params
        elif opcode == 0x200D and len(params) == 25:
            safe[:6] = params[:6]
            safe[12] = params[12]  # Own address type follows the peer address.
        elif opcode == 0x2043 and len(params) in (26, 42, 58):
            safe[:3] = params[:3]
            safe[9] = params[9]  # Initiating PHY mask.
            for start in range(10, len(params), 16):
                safe[start:start + 4] = params[start:start + 4]
        return 2, b"\x01" + data[:3] + safe

    if op == 3 and len(data) >= 2 and len(data) == 2 + data[1]:
        event, params = data[0], data[2:]
        safe = bytearray(len(params))
        if event == 0x0E and len(params) >= 4:  # Command Complete, success/failure only
            safe[:4] = params[:4]
        elif event == 0x0F and len(params) == 4:  # Command Status
            safe[:] = params
        elif event in (5, 8) and len(params) == 4:  # Disconnection / Encryption Change
            safe[0], safe[3] = params[0], params[3]
        elif event == 0x3E and params and (params[0], len(params)) in ((1, 19), (10, 31)):
            safe[:2], safe[4:6] = params[:2], params[4:6]  # subevent, status, role, type
        else:
            return None
        return 3, b"\x04" + data[:2] + safe

    if op in (4, 5) and 9 <= len(data) <= 73:
        handle, size, length, cid = struct.unpack_from("<HHHH", data)
        # Only complete, unfragmented SMP headers. Synthesize a zero handle.
        if (handle >> 12 in (0, 2) and size == len(data) - 4 and length == size - 4
                and cid == 6 and 1 <= data[8] <= 14):
            return op - 4, b"\x02\x00\x20" + data[2:9] + bytes(len(data) - 9)
    return None


def monitor(index, duration):
    out = sys.stdout.buffer
    if out.isatty():
        raise SystemExit("Redirect binary stdout to a new .btsnoop file.")
    with socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI) as channel:
        channel.bind((socket.HCI_DEV_NONE, socket.HCI_CHANNEL_MONITOR))
        channel.settimeout(0.25)
        out.write(b"btsnoop\0" + struct.pack(">II", 1, 1002))
        print("HCI ready", file=sys.stderr, flush=True)
        end = time.monotonic() + duration
        while time.monotonic() < end:
            try:
                raw = channel.recv(65536)
            except TimeoutError:
                continue
            if len(raw) < 6:
                continue
            op, device, size = struct.unpack_from("<HHH", raw)
            if index != device or size != len(raw) - 6:
                continue
            if op == 1:  # DEL_INDEX. A reappearing adapter can reuse the number.
                break
            record = h4(op, raw[6:])
            if record:
                direction, frame = record
                timestamp = time.time_ns() // 1000 + 0x00DCDDB30F2F8000
                out.write(struct.pack(">IIIIQ", len(frame), len(frame), direction, 0, timestamp))
                out.write(frame)


def offset(module, structure, member):
    """Read offsets for the running kernel instead of embedding offsets from a lab host."""
    dump = subprocess.check_output(
        ["bpftool", "btf", "dump", "file", "/sys/kernel/btf/" + module, "format", "raw"],
        text=True,
    )
    fields = dump.partition(f"STRUCT '{structure}' size=")[2].partition("\n[")[0]
    match = re.search(rf"'{member}' type_id=\d+ bits_offset=(\d+)", fields)
    if not match or int(match[1]) % 8:
        raise SystemExit(f"Missing byte-aligned BTF field {structure}.{member}")
    return int(match[1]) // 8


class Row(ctypes.Structure):
    _fields_ = [("ns", ctypes.c_uint64), ("probe", ctypes.c_uint32),
                ("value", ctypes.c_uint32)]


def driver(index, duration, device):
    from bcc import BPF

    dev_id = offset("bluetooth", "hci_dev", "id")
    usb_dev = offset("btusb", "btusb_data", "hdev")
    frame_len = offset("vmlinux", "sk_buff", "len")
    functions = [
        "btusb_recv_intr", "hci_recv_frame", "btusb_recv_bulk", "btusb_send_frame",
        "hci_cmd_sync_alloc", "hci_cmd_complete_evt", "hci_cmd_status_evt",
        "hci_le_adv_report_evt", "hci_le_ext_adv_report_evt", "hci_le_conn_complete_evt",
        "hci_le_enh_conn_complete_evt", "mgmt_user_confirm_request",
        "hci_encrypt_change_evt", "hci_disconn_complete_evt",
    ]
    available = Path("/sys/kernel/tracing/available_filter_functions")
    with available.open() as lines:
        names = {line.split()[0] for line in lines if line.strip()}
    if not set(functions[:2]) <= names:
        raise SystemExit("Both btusb_recv_intr and hci_recv_frame must be traceable.")
    active = [name for name in functions if name in names]
    source = """
    #include <uapi/linux/ptrace.h>
    struct row { u64 ns; u32 probe; u32 value; };
    BPF_PERF_OUTPUT(events);
    """
    for number, name in enumerate(active):
        # All selected functions take hdev first except btusb_recv_{intr,bulk}.
        pointer = ""
        value = ""
        if name in ("btusb_recv_intr", "btusb_recv_bulk"):
            pointer = f"""
            if (bpf_probe_read_kernel(&dev, sizeof(dev), dev + {usb_dev})) return 0;
            """
            value = "r.value = PT_REGS_PARM3(ctx);"
        elif name == "hci_recv_frame":
            value = f"""
            char *skb = (char *)PT_REGS_PARM2(ctx);
            if (bpf_probe_read_kernel(&r.value, sizeof(r.value), skb + {frame_len})) return 0;
            """
        elif name == "hci_cmd_sync_alloc":
            value = "r.value = (u16)PT_REGS_PARM2(ctx);"
        source += f"""
        int trace_{number}(struct pt_regs *ctx) {{
            char *dev = (char *)PT_REGS_PARM1(ctx);
            struct row r = {{}};
            u16 id;
            {pointer}
            if (!dev || bpf_probe_read_kernel(&id, sizeof(id), dev + {dev_id})
                || id != {index}) return 0;
            {value}
            r.ns = bpf_ktime_get_ns();
            r.probe = {number};
            events.perf_submit(ctx, &r, sizeof(r));
            return 0;
        }}
        """

    def emit(cpu, data, size):
        row = ctypes.cast(data, ctypes.POINTER(Row)).contents
        print(row.ns, index, active[row.probe], row.value)

    def lost(*counts):
        print("Lost samples", *counts, file=sys.stderr)

    bpf = BPF(text=source)
    try:
        for number, name in enumerate(active):
            bpf.attach_kprobe(event=name, fn_name=f"trace_{number}")
        bpf["events"].open_perf_buffer(emit, page_cnt=32, lost_cb=lost)
        print("Driver ready", *active, file=sys.stderr, flush=True)
        end = time.monotonic() + duration
        identity = device.stat().st_ino
        while time.monotonic() < end and device.exists() and device.stat().st_ino == identity:
            bpf.perf_buffer_poll(timeout=200)
    finally:
        bpf.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["driver", "hci"])
    parser.add_argument("index", type=int, help="Linux Bluetooth index, e.g. 1 for hci1")
    parser.add_argument("--seconds", type=int, default=45)
    args = parser.parse_args()
    path = Path(f"/sys/class/bluetooth/hci{args.index}")
    if not path.is_dir() or not 1 <= args.seconds <= 300:
        parser.error("Select an attached controller and a duration of 1–300 seconds.")
    if args.mode == "driver":
        driver(args.index, args.seconds, path)
    else:
        monitor(args.index, args.seconds)
