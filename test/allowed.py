# SPDX-License-Identifier: GPL-2.0-only
"""Which commands get past the lists of keymaster.py and goodix.py"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gf5288d"))
import goodix  # noqa: E402
import keyhold  # noqa: E402
import keymaster  # noqa: E402


def passes(check, req):
    try:
        check(req)
        return True
    except PermissionError:
        return False


def km(*words, more=0):
    return passes(keymaster.check, struct.pack("<%dI" % len(words), *words) + bytes(more))


def built(function, *args, change=None):
    req = bytearray(function(*args))
    if change is not None:
        req[change] ^= 1
    return passes(keymaster.check, bytes(req))


commands = [*range(0x3000), *range(0x10000, 0x10010)]
assert [c for c in commands if km(c)] == [0x200]
assert not any(km(c, u, more=more) for c in commands for u in (0, 70000, 21475) for more in (0, 24, 60, 200)
               if (c, more) != (0x1003, 0))
assert [t for t in range(1000) if km(0x205, t)] == [2]
assert km(*struct.unpack("<9I", keymaster.CONFIGURE)) and not km(0x116) and not km(0x116, 12, 1, 0x300002C1, 0, 0)

# Gatekeeper: only our numbers
ours = [*range(21475, 100000)]
password, handle, token, blob, key = b"p" * 9, b"h" * 58, b"t" * 69, b"b" * 427, b"k" * 32
assert [u for u in range(200001) if built(keymaster._enroll, u, password)] == ours
assert [u for u in range(200001) if built(keymaster._verify, u, 1, handle, password)] == ours
assert [u for u in range(200001) if built(keymaster._delete, u)] == [u for u in ours if u != 70000]

# Keys: as the service makes the requests, and with no bit of the header or the parameters different
assert built(keymaster._import, 1, 5, key) and built(keymaster._import, 2, 5, key)
assert not any(built(keymaster._import, *a) for a in ((0, 5, key), (3, 5, key), (1, 0, key), (1, 5, key + b"k")))
secure_user_id = range(112, 120)
assert not any(built(keymaster._import, 1, 5, key, change=i) for i in range(132) if i not in secure_user_id)
assert built(keymaster._begin, blob, b"n" * 12) and not built(keymaster._begin, blob, b"n" * 13)
assert not any(built(keymaster._begin, blob, b"n" * 12, change=i) for i in (*range(24), *range(451, 500)))
assert built(keymaster._finish, 5, token, b"c" * 48)
assert not any(built(keymaster._finish, 5, token, b"c" * 48, change=i) for i in (*range(4), *range(12, 48)))
assert built(keymaster._abort, 5) and built(keymaster._upgrade, blob)

# every user of keyhold that has a number has it for itself
users = [0x5FFFFFFF, *range(0x60000000, 0x60000000 + 100000), *range(0x68000000 - 100, 0x68000000 + 100),
         *range(0x6FFFFFF0, 0x70000010), 0, 1000, 70000, 0xFFFFFFFF]
numbers = [n for n in map(keyhold.number_of, users) if n is not None]
assert len(numbers) == len(set(numbers)) == 1 + 8 + 4 * 19627 and set(numbers) <= set(ours) - {70000, keymaster.GK_PROBE}
assert keyhold.number_of(0x60000000 + 4 * 1000) == 21492 + 4000
assert [keyhold.number_of(0x6FFFFFF8 + i) for i in range(4)] == list(range(21488, 21492))

sensor = {(op, c) for op in range(5) for c in range(3000)
          if passes(goodix.check, struct.pack("<IIQIII", 0, op, 0, c, 0, 0).ljust(64, b"\0"))}
assert sensor == {(2, 109)} | {(1, c) for c in (1000, 1001, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014,
                                               1015, 1016, 1087)}, sensor
print("ok   only the commands of the lists")
