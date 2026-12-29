# SPDX-License-Identifier: GPL-2.0-only
"""Which commands get past the lists of keymaster.py and goodix.py"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gf5288d"))
import goodix  # noqa: E402
import keymaster  # noqa: E402


def passes(check, req):
    try:
        check(req)
        return True
    except PermissionError:
        return False


def km(*words, more=0):
    return passes(keymaster.check, struct.pack("<%dI" % len(words), *words) + bytes(more))


commands = [*range(0x3000), *range(0x10000, 0x10010)]
assert [c for c in commands if km(c)] == [0x200]
assert [c for c in commands if km(c, 70000, more=60)] == [0x1001, 0x1002]
assert not any(km(c, u, more=60) for c in (0x1001, 0x1002, 0x1003, 0x1004) for u in range(200001) if u != 70000)
assert [t for t in range(1000) if km(0x205, t)] == [2]
sensor = {(op, c) for op in range(5) for c in range(3000)
          if passes(goodix.check, struct.pack("<IIQIII", 0, op, 0, c, 0, 0).ljust(64, b"\0"))}
assert sensor == {(2, 109)} | {(1, c) for c in (1000, 1001, 1005, 1006, 1007, 1008, 1009, 1010, 1012, 1013, 1014, 1015,
                                               1016, 1087)}, sensor
print("ok   only the commands of the lists")
