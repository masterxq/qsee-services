# SPDX-License-Identifier: GPL-2.0-only
"""The sockets for keyhold. usage: backend.py EMPTY_DIRECTORY"""
import json
import os
import pickle
import select
import socket
import struct
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from harness import RPMB, WORK, Client, Service, boot, check, done, enroll, set_boot, start
import keymaster64

FINGER, GATEKEEPER, KEYMASTER = (WORK + "/" + name + ".sock" for name in ("finger", "gatekeeper", "keymaster"))
USER = 0x60000000 + 4 * 1000
PIN, WRONG = b"1234", b"9999"
CONTENT = b"0123456789abcdef0123456789abcdef"


class Binary(Client):
    def call(self, data):
        """-> code and data, or None if the service hung up"""
        self.s.send(data)
        answer = self.s.recv(8192)
        return (struct.unpack_from("<i", answer)[0], answer[4:]) if answer else None


def gk(cmd, user, password=b"", handle=b"", challenge=0):
    c = Binary(path=GATEKEEPER)
    answer = c.call(struct.pack("<2IQ2I", cmd, user, challenge, len(password), len(handle)) + password + handle)
    c.s.close()
    return answer


def user_of(handle):
    return struct.unpack_from("<Q", handle, 1)[0]


def import_key(c, user, auth=1):
    key, nonce = os.urandom(32), os.urandom(12)
    code, blob = c.call(struct.pack("<2IQ", 2, auth, user) + key)
    return code, blob, nonce, AESGCM(key).encrypt(nonce, CONTENT, None)


def begin(c, blob, nonce):
    code, data = c.call(struct.pack("<I", 4) + nonce + blob)
    return code, struct.unpack("<Q", data)[0] if data else None


def finish(c, operation, token, box):
    return c.call(struct.pack("<IQ", 5, operation) + token + box)


def abort(c, operation):
    return c.call(struct.pack("<IQ", 6, operation))[0]


def table():
    with open(WORK + "/rpmb.table", "rb") as f:
        return pickle.load(f)


def finger(message):
    return Client(message, FINGER)


def ready(client, seconds):
    return bool(select.select([client.s], [], [], seconds)[0])


rpmb = start()
# somebody else is in the table already
records = [dict(keymaster64.EMPTY) for _ in range(184)]
records[0].update(uid=0, sid=5, mac=b"Android")
records[1].update(uid=100000, sid=6, mac=b"Android")
with open(WORK + "/rpmb.table", "wb") as f:
    pickle.dump(records, f)
s = Service()

print("Gatekeeper")
check(oct(os.stat(GATEKEEPER).st_mode & 0o777) == "0o600", "only root may connect")
check(rpmb.times == 0, "no writes to RPMB at the start")
code, handle = gk(1, USER, PIN)
check(code == 0 and len(handle) == 58 and rpmb.closed(), "enroll", code)
check(sum(r["sid"] != 0 for r in table()) == 3, "nothing else is left in the table")
code, token = gk(2, USER, PIN, handle, 77)
check(code == 0 and len(token) == 69 and struct.unpack_from("<2Q", token, 1) == (77, user_of(handle)), "verify", code)
codes = set()
other = gk(1, USER + 1, PIN)[1]
for n in range(12):
    codes.add(gk(2, USER + 1, b"wrong%d" % n, other)[0])
    if n % 4 == 3:
        gk(2, USER + 1, PIN, other)
check(codes == {-1}, "a wrong password is always -1", codes)
got = [gk(2, USER, WRONG, handle)[0] for _ in range(5)]
check(got == [-1] * 4 + [30000], "the fifth one has to wait", got)
code = gk(2, USER, PIN, handle)[0]
check(29000 < code <= 30000, "the right one has to wait too", code)
check(gk(2, USER + 1, PIN, other)[0] == 0, "but not other users")
s.stop()
s = Service()
check(29000 < gk(2, USER, PIN, handle)[0] <= 30000, "also after a restart of the service")
set_boot(speed=100)     # 300 ms instead of 30 s
time.sleep(0.4)
check(gk(2, USER, PIN, handle)[0] == 0, "after the wait it works")
[gk(2, USER, WRONG, handle) for _ in range(5)]
left = []
until = time.monotonic() + 2
while time.monotonic() < until:
    left.append(gk(2, USER, PIN, handle)[0])
    if left[-1] <= 0:
        break
check(left[-1] == 0 and min(left[:-1], default=0) < 255, "the last milliseconds are no wrong password", left[-3:])
set_boot()
code, new = gk(1, USER, b"5678")
check(code == 0 and user_of(new) != user_of(handle), "a new enrollment has a new secure user id")
check(gk(2, USER, PIN, handle)[0] == -1 and gk(2, USER, b"5678", new)[0] == 0, "and ends the old handle")
check(gk(3, USER)[0] == 0 and gk(2, USER, b"5678", new)[0] == -1, "delete")
check(gk(3, USER)[0] == 0 and gk(3, USER + 1)[0] == 0, "delete, also if there is nobody")
check([r for r in table() if r["sid"]] == records[:2], "only the records of others are left")
check(gk(1, 0x5FFFFFFF, PIN)[0] == 0 and gk(3, 0x5FFFFFFF)[0] == 0, "the number keyhold tries Gatekeeper with")
before = json.loads(s.do("sent", "SENT")[5:])
for user in (0, 1000, 70000, 100000, 0x5FFFFFFE, 0x60000000 + 4 * 19627, 0x60000000 + 4 * 65534, 0x68000008, 0xFFFFFFFF):
    check(gk(1, user, PIN) == gk(2, user, PIN, new) == gk(3, user) == (-3, b""), "no number for user 0x%x" % user)
check(json.loads(s.do("sent", "SENT")[5:]) == before, "none of them reached the application")
check(gk(4, USER, PIN) is None and Binary(path=GATEKEEPER).call(b"x" * 23) is None, "nonsense ends the connection")
c = Binary(path=GATEKEEPER)
check(c.call(struct.pack("<2IQ2I", 1, USER, 0, 5, 0) + PIN) is None, "a wrong size ends the connection")
check(gk(1, USER)[0] == -3 and gk(2, USER, PIN, b"short")[0] == -3, "an empty password, a damaged handle")
s.do("fail 0x1001 -49")
check(gk(1, USER, PIN) == (-3, b""), "an enrollment that fails is a fault")
s.do("fail 0x1002 -1000")
check(gk(2, USER, PIN, new) == (-3, b""), "an application that gave up is a fault")
os.rename(RPMB, RPMB + "-")
check(gk(1, USER, PIN) == (-3, b""), "no enrollment without the supplicant")
os.rename(RPMB + "-", RPMB)

print("Keymaster")
handle = gk(1, USER, PIN)[1]
writes = rpmb.times
c = Binary(path=KEYMASTER)
check(c.call(struct.pack("<I", 1)) == (0, b""), "hardware")
code, blob, nonce, box = import_key(c, user_of(handle))
check(code == 0 and len(blob) == 427 and CONTENT not in blob, "import", code)
code, number = begin(c, blob, nonce)
token = gk(2, USER, PIN, handle, number)[1]
check(finish(c, number, token, box) == (0, CONTENT), "finish with a token of the PIN")
check(finish(c, number, token, box)[0] == -28, "finish only once")
code, number = begin(c, blob, nonce)
check(finish(c, number, token, box)[0] == -26, "the token of another operation")
check(abort(c, number) == -28, "finish ends an operation that failed too")
code, number = begin(c, blob, nonce)
check(finish(c, number, gk(2, USER + 1, PIN, gk(1, USER + 1, PIN)[1], number)[1], box)[0] == -26, "the token of another user")
code, number = begin(c, blob, nonce)
bad_box = box[:-1] + bytes([box[-1] ^ 1])
check(finish(c, number, gk(2, USER, PIN, handle, number)[1], bad_box)[0] == -30, "a damaged ciphertext")
check(begin(c, blob[:-1] + b"x", nonce)[0] == -33 and begin(c, b"x", nonce)[0] == -33, "a damaged key")
for wrong in (b"", blob[:-1], blob + b"x", bytes(427), bytes(1024), bytes(1025), bytes(4300)):
    code = c.call(struct.pack("<I", 3) + wrong)[0], begin(c, wrong, nonce)[0]
    check(code == (-33, -33), "a key of %d bytes that is none" % len(wrong), code)
code, number = begin(c, blob, nonce)
check(code == 0 and abort(c, number) == 0, "the connection goes on after them", code)
key2 = import_key(c, user_of(handle), 2)
code, number = begin(c, *key2[1:3])
check(finish(c, number, gk(2, USER, PIN, handle, number)[1], key2[3])[0] == -26, "a key for the finger refuses the PIN")
code, number = begin(c, blob, nonce)
d = Binary(path=KEYMASTER)
check(abort(d, number) == -28 and finish(d, number, token, box)[0] == -28, "operations belong to their connection")
check(abort(c, number) == 0, "abort")
numbers = [begin(d, blob, nonce)[0] for _ in range(15)]
check(numbers == [0] * 14 + [-31], "too many operations", numbers)
check(begin(c, blob, nonce)[0] == -31, "of all connections")
d.s.close()
time.sleep(0.1)
code, number = begin(c, blob, nonce)
check(code == 0 and abort(c, number) == 0, "a client that leaves ends its operations")
set_boot(zero=True)
code, number = begin(c, blob, nonce)
with open(WORK + "/ram", "rb") as f:
    check(code == 0 and number and list(pickle.load(f)["operations"]) == [number], "operation 0 is never given out", number)
check(finish(c, number, gk(2, USER, PIN, handle, number)[1], box) == (0, CONTENT), "the one in its place works")
set_boot()
large = Binary(path=KEYMASTER)
key = os.urandom(32)
blob3 = large.call(struct.pack("<2IQ", 2, 1, user_of(handle)) + key)[1]
code, number = begin(large, blob3, nonce)
text = os.urandom(4096)
check(finish(large, number, gk(2, USER, PIN, handle, number)[1], AESGCM(key).encrypt(nonce, text, None)) == (0, text), "4096 bytes")
check(large.call(struct.pack("<2IQ", 2, 3, 1) + key)[0] == 1 and large.call(struct.pack("<2IQ", 2, 1, 0) + key)[0] == 1,
      "no keys that need no token")
for packet in (b"xx", struct.pack("<I", 7), struct.pack("<I", 2) + bytes(43), struct.pack("<IQ", 5, 1) + bytes(5000)):
    check(Binary(path=KEYMASTER).call(packet) is None, "nonsense ends the connection")
with open(WORK + "/ram", "rb") as f:
    check(not pickle.load(f)["operations"], "none left open")
number = begin(c, blob, nonce)[1]
s.stop()
with open(WORK + "/ram", "rb") as f:
    check(not pickle.load(f)["operations"], "the end of the service ends them all")

print("another boot")
boot(version=(110000, 202612))
s = Service()
c = Binary(path=KEYMASTER)
check(c.call(struct.pack("<I", 1)) == (1, b"") and begin(c, blob, nonce)[0] == 1, "another version in the boot image: no keys")
check(gk(2, USER, PIN, handle)[0] == 0, "but the PIN works, also after a boot")
s.stop()
boot(old_keys=True)
s = Service()
c = Binary(path=KEYMASTER)
code, old, nonce2, box2 = import_key(c, user_of(handle))
check(begin(c, old, nonce2)[0] == -62, "a key of an older version")
code, upgraded = c.call(struct.pack("<I", 3) + old)
code, number = begin(c, upgraded, nonce2)
check(finish(c, number, gk(2, USER, PIN, handle, number)[1], box2) == (0, CONTENT), "works after the upgrade")
code, number = begin(c, blob, nonce)
check(finish(c, number, gk(2, USER, PIN, handle, number)[1], box) == (0, CONTENT), "keys outlive the boot")
s.stop()

print("without RPMB")
boot(rpmb=False)
before = table()
s = Service()
check(gk(1, USER, PIN) == (-3, b"") and gk(2, USER, PIN, handle) == (-3, b"") and gk(3, USER) == (-3, b""),
      "Gatekeeper is never told to work")
set_boot(rpmb=True)
check(gk(1, USER, PIN) == (-3, b""), "nor when RPMB comes back")
s.stop()
s = Service()
check(gk(1, USER, PIN) == (-3, b"") and enroll(s, 0)[-1] == "ERR gatekeeper", "nor after a restart of the service")
check(table() == before, "nothing was written")
check(Binary(path=KEYMASTER).call(struct.pack("<I", 1))[0] == 0, "keys do not need it")
s.stop()
boot()
s = Service()
check(gk(2, USER, PIN, handle)[0] == 0, "it works again after a boot")
flagged = handle[:9] + b"\1" + handle[10:]
check(gk(2, USER, PIN, flagged) == (-1, b""), "a handle made without RPMB is refused")

print("finger")
c = Client(path=FINGER)
c.s.send(b"STATE")
check(c.get() == "OK 0", "STATE without a finger")
fid = enroll(s)[-1].split()[-1]
c.s.send(b"STATE")
state = c.get().split()
check(state[0] == "OK" and int(state[1]) > 0 and state[2:] == [fid], "STATE", state)
check(finger("AUTH 0").get() == finger("AUTH x").get() == finger("AUTH %d" % (1 << 64)).get() == "END proto", "a bad challenge")
check(finger("HELLO").get() == "ERR proto", "nonsense is refused")
k = Binary(path=KEYMASTER)
code, blob, nonce, box = import_key(k, int(state[1]), 2)
code, number = begin(k, blob, nonce)
a = finger("AUTH %d" % number)
time.sleep(0.1)
s.do("touch other")
check([a.get(), a.get()] == ["TOUCH", "NOMATCH"], "AUTH, another finger")
s.do("touch err1011")
check(a.get() == "TOUCH" and not ready(a, 0.2), "AUTH, a bad image")
for touch in ("mistake", "err1052"):
    s.do("touch " + touch)
check(not ready(a, 0.2), "AUTH, a touch by mistake and a new base image are not reported")
s.do("touch match4242")
check([a.get(), a.get()] == ["TOUCH", "NOMATCH"], "AUTH, a finger nobody enrolled")
s.do("hold other")
check([a.get(), a.get()] == ["TOUCH", "NOMATCH"] and not ready(a, 2), "AUTH, a finger that stays")
s.do("up")
s.do("touch stale" + fid)
check([a.get(), a.get()] == ["TOUCH", "NOMATCH"], "AUTH, the token of another request")
c.s.send(b"STATE")
check(c.get().split() == state, "STATE during AUTH")
check(finger("AUTH 5").get() == "END busy", "one at a time")
s.do("touch match" + fid)
got = [a.get(), a.get()]
check(got[0] == "TOUCH" and got[1].startswith("MATCH ") and len(got[1]) == 6 + 138, "AUTH, the finger", got)
token = bytes.fromhex(got[1][6:])
check(finish(k, number, token, box) == (0, CONTENT), "the token opens the key")
code, number = begin(k, blob, nonce)
check(finish(k, number, token, box)[0] == -26, "but only once")

a = finger("AUTH %d" % (1 << 63))
time.sleep(0.1)
lock = Client("IDENTIFY")
time.sleep(0.2)
s.do("touch match" + fid)
check(lock.last() == ["OK " + fid] and not ready(a, 0.1), "the lock screen goes first")
s.do("touch match" + fid)
check([a.get(), a.get()[:6]] == ["TOUCH", "MATCH "], "AUTH goes on after it")
a = finger("AUTH 9")
time.sleep(0.1)
lock = Client("IDENTIFY")
begun = time.monotonic()
check(a.get() == "END busy" and 1.5 < time.monotonic() - begun < 3, "AUTH ends if that takes too long")
a = finger("AUTH 9")
check(not ready(a, 0.3), "AUTH waits for the sensor")
lock.s.send(b"CANCEL")
check(lock.last() == ["ERR canceled"], "the end of the lock screen")
time.sleep(0.1)
s.do("touch match" + fid)
check([a.get(), a.get()[:6]] == ["TOUCH", "MATCH "], "and gets it")
a = finger("AUTH 9")
time.sleep(0.1)
lock = Client("IDENTIFY")
time.sleep(0.1)
s.do("hold match" + fid)
check(lock.last() == ["OK " + fid] and not ready(a, 0.3), "the finger of the lock screen stays and does not count for AUTH")
s.do("up")
s.do("touch match" + fid)
check([a.get(), a.get()[:6]] == ["TOUCH", "MATCH "], "but the next touch does")
a = finger("AUTH 9")
time.sleep(0.1)
check(Client("LIST").get() == "OK " + fid and not ready(a, 0.1), "LIST during AUTH")
a.s.close()
time.sleep(0.2)
sent = json.loads(s.do("sent", "SENT")[5:])
check([x for x in sent if x[0] == "gfp5288"][-1] == ["gfp5288", 1009], "a client that leaves ends the detection")

c.s.send(b"STATE")
state = c.get().split()
second = enroll(s)[-1].split()[-1]
c.s.send(b"STATE")
new = c.get().split()
check(new[1] != state[1] and set(new[2:]) == {fid, second}, "another finger, another authenticator id")
code, number = begin(k, blob, nonce)
a = finger("AUTH %d" % number)
time.sleep(0.1)
s.do("touch match" + fid)
a.get()
check(finish(k, number, bytes.fromhex(a.get()[6:]), box)[0] == -26, "which ends the keys of before")
Client("DELETE " + second).get()
c.s.send(b"STATE")
check(c.get().split() == ["OK", new[1], fid], "DELETE")

print("the sensor fails")
a = finger("AUTH 9")
time.sleep(0.1)
s.do("fail 1000! 1049")
s.do("fail 1016 1049")
s.do("touch other")
check(a.get() == "END hw", "AUTH")
c.s.send(b"STATE")
check(c.get() == "ERR unavailable" and finger("AUTH 9").get() == "END hw", "no sensor")
check([Client(x).get() for x in ("HELLO", "LIST", "IDENTIFY")] == ["OK 1 16", "ERR unavailable", "ERR hw"], "for libfprint too")
check(gk(2, USER, PIN, handle)[0] == 0 and begin(k, blob, nonce)[0] == 0, "PIN and keys work")
s.do("clear")
time.sleep(2.3)
c.s.send(b"STATE")
check(c.get().split() == ["OK", new[1], fid], "it is started again")
s.stop()
done()
