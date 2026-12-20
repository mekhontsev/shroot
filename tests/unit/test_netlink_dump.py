"""Receipt parsing for the stock Python netlink integration probes."""
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from netlink_dump import dump_records


class NetlinkDumpTest(unittest.TestCase):
    @staticmethod
    def message(kind, body, *, flags=2, port=9, seq=42, length=None):
        data = struct.pack('=IHHII', len(body) + 16 if length is None else length, kind, flags, seq, port) + body
        return data + bytes(-len(data) % 4)

    def decode(self, *packets):
        return list(dump_records(iter(packets).__next__, 42, 16, 16, 9))

    def test_complete_dump_over_multiple_datagrams(self):
        first, second = bytes(17), bytes(21)
        a, b = self.message(16, first), self.message(16, second)
        done = self.message(3, bytes(4))
        for packets in ((a, b, done), (a + b + done,), (a, b + done)):
            with self.subTest(packets=packets):
                self.assertEqual(self.decode(*packets), [first, second])
        self.assertEqual(self.decode(done), [])

    def test_invalid_or_incomplete_dump_is_not_success(self):
        done = self.message(3, bytes(4))
        record = self.message(16, bytes(16))
        for invalid in (b'', done[:8], self.message(3, b''), done[:-1], self.message(3, struct.pack('=i', -5)),
                        self.message(3, bytes(4), flags=0x12), self.message(16, bytes(16), flags=0x12),
                        self.message(16, bytes(16), flags=0), self.message(16, bytes(16), seq=43),
                        self.message(3, bytes(4), port=10), self.message(16, bytes(15)),
                        self.message(24, bytes(16)), self.message(16, bytes(17))[:-1],
                        self.message(16, bytes(16), length=9999), done + record):
            with self.subTest(invalid=invalid), self.assertRaises((AssertionError, struct.error)):
                self.decode(invalid, done)
