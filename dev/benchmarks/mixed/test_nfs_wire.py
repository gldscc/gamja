import struct
import unittest
from unittest.mock import patch

import nfs_wire


def record(xid, kind, size):
    return (struct.pack("!III", 0x8000_0000 | size, xid, kind) + bytes(20)).hex()


class ReplyCompletionTest(unittest.TestCase):
    def test_uses_tcp_lengths_to_find_the_last_reply_byte(self):
        # The capture kept a prefix of the first segment and no payload
        # from the remaining segments. The final segment arrived out of order.
        rows = [
            f"1\t0\t1000\t1\t32\t{record(17, 0, 28)}\n",
            f"2\t0\t12049\t1\t64\t{record(17, 1, 100)}\n",
            "3\t0\t12049\t97\t8\t\n",
            "4\t0\t12049\t65\t32\t\n",
        ]
        with (
            patch.object(nfs_wire, "call", return_value=("READ", ("READ", b"file", 65536, 65536), {})),
            patch.object(nfs_wire, "reply", return_value=0),
        ):
            result = nfs_wire.summarize(rows, 0, 5_000_000_000)
        [event] = result["attempts"]
        self.assertEqual(event["wall_ns"], 2_000_000_000)
        self.assertEqual(event["call_complete_ns"], 1_000_000_000)
        self.assertEqual(event["reply_complete_ns"], 4_000_000_000)
        self.assertEqual(event["offset"], 65536)

    def test_tracks_call_and_reply_sequence_spaces_independently(self):
        rows = [
            f"1\t0\t1000\t1\t64\t{record(17, 0, 100)}\n",
            "2\t0\t1000\t97\t8\t\n",
            "3\t0\t1000\t65\t32\t\n",
            f"4\t0\t12049\t1\t32\t{record(17, 1, 28)}\n",
        ]
        with (
            patch.object(nfs_wire, "call", return_value=("WRITE", None, {})),
            patch.object(nfs_wire, "reply", return_value=0),
        ):
            [event] = nfs_wire.summarize(rows, 0, 5_000_000_000)["attempts"]
        self.assertEqual(event["call_ns"], 1_000_000_000)
        self.assertEqual(event["call_complete_ns"], 3_000_000_000)
        self.assertEqual(event["reply_complete_ns"], 4_000_000_000)


if __name__ == "__main__":
    unittest.main()
