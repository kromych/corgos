"""Offline tests for the Linux Bluetooth metadata exporter. No radio or BCC required."""

import struct
import unittest

from trace_linux_bluetooth import h4


def command(opcode, body):
    return struct.pack("<HB", opcode, len(body)) + body


class RedactionTests(unittest.TestCase):
    def test_address_keys_and_user_data(self):
        for opcode, size in [(0x2005, 6), (0x2019, 28), (0x201A, 18), (0x2037, 24)]:
            data = command(opcode, bytes([0xAB]) * size)
            self.assertEqual(h4(2, data), (2, b"\x01" + data[:3] + bytes(size)))
        # The event identifies the command, but its return payload is private.
        event = bytes.fromhex("0e 0a 01 09 10 00") + bytes([0xBC]) * 6
        self.assertEqual(h4(3, event), (3, b"\x04" + event[:6] + bytes(6)))

    def test_scan_and_connect(self):
        for opcode, body in [(0x200B, "01 60 00 30 00 00 00"),
                             (0x2041, "00 01 05 00 60 00 30 00 00 20 01 90 00")]:
            frame = command(opcode, bytes.fromhex(body))
            self.assertEqual(h4(2, frame), (2, b"\x01" + frame))
        for opcode, prefix, suffix in [(0x200D, 6, 13), (0x2043, 3, 17)]:
            data = command(opcode, bytes(prefix) + b"SECRET" + bytes(suffix))
            self.assertNotIn(b"SECRET", h4(2, data)[1])
        event = bytes.fromhex("3e 1f 0a 00 15 00 01 00") + bytes([0xAB]) * 25
        self.assertEqual(h4(3, event)[1], bytes.fromhex("04 3e 1f 0a 00 00 00 01 00") + bytes(25))

    def test_connection_address_types_and_per_phy_timing(self):
        params = bytes.fromhex("60 00 30 00 00 01") + b"SECRET" + b"\x01" + bytes(12)
        legacy = h4(2, command(0x200D, params))[1][4:]
        self.assertEqual(legacy, params[:6] + bytes(6) + b"\x01" + bytes(12))
        prefix = bytes.fromhex("00 01 01")
        for count, mask in [(1, 1), (2, 5), (3, 7)]:
            timing = [bytes([i, 0, i, 0]) for i in range(1, count + 1)]
            params = prefix + b"SECRET" + bytes([mask])
            params += b"".join(t + b"Z" * 12 for t in timing)
            safe = h4(2, command(0x2043, params))[1][4:]
            self.assertEqual(safe[:10], prefix + bytes(6) + bytes([mask]))
            self.assertEqual(safe[10:], b"".join(t + bytes(12) for t in timing))

    def test_encryption_and_disconnect(self):
        for raw in ("08 04 00 42 00 01", "05 04 00 42 00 08", "05 04 00 42 00 3d"):
            event = bytes.fromhex(raw)
            self.assertEqual(h4(3, event), (3, b"\x04" + event[:3] + bytes(2) + event[-1:]))

    def test_smp_headers_only(self):
        for opcode in range(1, 15):
            raw = struct.pack("<HHHHB", 0x203A, 21, 17, 6, opcode) + bytes([0xC1]) * 16
            for direction in (4, 5):
                self.assertEqual(h4(direction, raw),
                                 (direction - 4, b"\x02\x00\x20" + raw[2:9] + bytes(16)))
            for invalid in (raw[:-1], raw[:1] + b"\x10" + raw[2:], raw[:6] + b"\x04" + raw[7:]):
                self.assertIsNone(h4(4, invalid))

    def test_omit_advertisements_controls_and_short_records(self):
        self.assertIsNone(h4(3, bytes.fromhex("3e 04 02 01 00 00")))
        self.assertIsNone(h4(3, bytes.fromhex("3e 04 0d 01 00 00")))
        for kind in (0, 1, 2, 3, 4, 5, 12, 13, 14, 15, 16, 17):
            for data in (b"", b"\x01", b"\xff\xff", b"\xff\xff\xff"):
                self.assertIsNone(h4(kind, data))


if __name__ == "__main__":
    unittest.main()
