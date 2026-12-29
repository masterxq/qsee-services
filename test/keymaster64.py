# SPDX-License-Identifier: GPL-2.0-only
"""keymaster64 as far as the service uses it, at the level of its messages: Gatekeeper with its table in RPMB, and keys
that decrypt with a token of it or of the fingerprint application. Its memory is a file, as it outlives the service: a
boot is the end of that file. Data: DIRECTORY/rpmb.table, /ram, /boot.json."""
import hashlib
import hmac
import json
import os
import pickle
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SLOTS, SECTOR = 184, 8
DEVICE_KEY = b"never leaves the device"
EMPTY = {"uid": 0, "sid": 0, "count": 0, "last": 0, "mac": b""}


class Error(Exception):
    pass


def mac(key, *data):
    return hmac.new(key, b"".join(data), hashlib.sha256).digest()


def uptime():
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * 1000)


def pause(count):
    """ms to wait after so many failures"""
    if count == 0:
        return 0
    if count <= 10:
        return 30000 if count % 5 == 0 else 0
    return 30000 if count < 30 else 30000 << min((count - 30) // 10, 10)


class Keymaster64:
    def __init__(self, directory):
        self.path = lambda name: os.path.join(directory, name)
        self.writes = 0

    # memory and storage

    def boot(self):
        """What the phone booted with: rpmb, and version and patch level of the boot image"""
        try:
            with open(self.path("boot.json"), encoding="ascii") as f:
                return json.load(f)
        except FileNotFoundError:
            return {"rpmb": True, "os": [0, 200000], "speed": 1}

    def load(self):
        try:
            with open(self.path("ram"), "rb") as f:
                return pickle.load(f)
        except FileNotFoundError:
            return {"alive": True, "major": 0, "rpmb": None, "table": None, "configured": False, "operations": {},
                    "token_key": os.urandom(32)}

    def stored(self):
        try:
            with open(self.path("rpmb.table"), "rb") as f:
                return pickle.load(f)
        except FileNotFoundError:
            return [dict(EMPTY) for _ in range(SLOTS)]

    def table(self):
        ram = self.ram
        if ram["table"] is None:
            ram["table"] = self.stored() if ram["rpmb"] else [dict(EMPTY) for _ in range(SLOTS)]
            if ram["rpmb"]:
                self.write_allowed()
                for record in ram["table"]:
                    record["last"] = 0
        return ram["table"]

    def write_allowed(self):
        if not os.path.exists(self.path("writable")):
            self.ram["table"] = None
            raise Error(-1)
        self.writes += 1

    def sync(self, slot):
        if not self.ram["rpmb"]:
            return
        self.write_allowed()
        stored, first = self.stored(), slot // SECTOR * SECTOR
        stored[first:first + SECTOR] = self.table()[first:first + SECTOR]
        with open(self.path("rpmb.table"), "wb") as f:
            pickle.dump(stored, f)

    def record(self, uid):
        table = self.table()
        for wanted in (lambda r: r["sid"] and r["uid"] == uid, lambda r: not r["sid"]):
            for slot, record in enumerate(table):
                if wanted(record):
                    return slot, record
        raise Error(-30)

    # commands

    def command(self, req):
        self.ram = ram = self.load()
        self.req = req
        cmd = struct.unpack_from("<I", req)[0]
        handler, configure, rpmb = {
            0x200: (self.version, 0, 1), 0x207: (self.set_version, 0, 1), 0x205: (self.token_key, 0, 0),
            0x116: (self.configure, 0, 0), 0x1001: (self.enroll, 0, 1), 0x1002: (self.verify, 0, 1),
            0x1003: (self.delete, 0, 1), 0x10B: (self.import_key, 1, 0), 0x10F: (self.begin, 1, 0),
            0x112: (self.finish, 1, 0), 0x113: (self.abort, 1, 0), 0x114: (self.upgrade, 1, 0)}[cmd]
        try:
            if not ram["alive"]:
                raise Error(-1000)
            if configure and ram["major"] > 1 and not ram["configured"]:
                raise Error(-64)
            if rpmb and not ram["rpmb"]:
                ram["rpmb"] = bool(self.boot()["rpmb"])         # tried again while it fails
            rsp = handler()
        except Error as e:
            rsp = struct.pack("<iII", e.args[0], 0, 0)
        with open(self.path("ram"), "wb") as f:
            pickle.dump(ram, f)
        return rsp

    def data(self, off, size, least=0):
        assert least <= off and off + size <= len(self.req), "data outside of the request"
        return self.req[off:off + size]

    def version(self):
        return struct.pack("<iII", 0, 3, 0)

    def set_version(self):
        self.ram["major"] = self.ram["major"] or struct.unpack_from("<I", self.req, 4)[0]
        return struct.pack("<iII", 0, 0, 0)

    def token_key(self):
        return struct.pack("<iII", 0, 12, 100) + self.ram["token_key"].ljust(100, b"K")

    def configure(self):
        _, off, count = struct.unpack("<3I", self.req[:12])
        seen = set()
        for i in range(count):
            tag, value, _ = struct.unpack("<3I", self.data(off + 12 * i, 12, 12))
            if tag not in (0x300002C1, 0x300002C2):
                raise Error(-40)
            if self.boot()["os"][tag - 0x300002C1] != value:
                self.ram["configured"] = False
                raise Error(-38)
            seen.add(tag)
        if len(seen) != 2:
            self.ram["alive"] = False
            raise Error(-38)
        self.ram["configured"] = True
        return struct.pack("<iII", 0, 0, 0)

    # Gatekeeper

    def enroll(self):
        _, uid, _, _, _, _, off, size = struct.unpack("<8I", self.req[:32])
        password = self.data(off, size, 32)
        slot, record = self.record(uid)
        head = struct.pack("<BQQ", 2, int.from_bytes(os.urandom(8), "little") | 1, 0 if self.ram["rpmb"] else 1) + \
            os.urandom(8)
        signature = mac(DEVICE_KEY, head, password)
        record.update(uid=uid, sid=struct.unpack_from("<Q", head, 1)[0], count=0, last=0, mac=signature)
        self.sync(slot)
        return struct.pack("<iII", 0, 12, 58) + head + signature + b"\1"

    def verify(self):
        _, uid, challenge, handle_off, handle_size, off, size = struct.unpack("<2IQ4I", self.req[:32])
        handle, password = self.data(handle_off, handle_size, 32), self.data(off, size, 32)
        if len(handle) != 58:
            raise Error(-30)
        assert uid < 200000
        slot, record = self.record(uid)
        if not record["sid"]:
            if not handle[9] & 1:
                raise Error(-30)
            record.update(uid=uid, sid=struct.unpack_from("<Q", handle, 1)[0], count=0, last=0, mac=handle[25:57])
        now, speed = uptime(), self.boot().get("speed", 1)
        wait = pause(record["count"]) // speed
        if wait and 0 < record["last"] <= now < record["last"] + wait:
            self.sync(slot)
            raise Error(record["last"] + wait - now)
        record["last"] = now
        record["count"] += 1
        self.sync(slot)
        wait = pause(record["count"]) // speed
        mine = mac(DEVICE_KEY, handle[:25], password)
        for there in (handle[25:57], record["mac"]):
            if mine != there:
                raise Error(wait or next(a - b for a, b in zip(mine, there) if a != b))
        record.update(count=0, last=0)
        self.sync(slot)
        token = struct.pack("<BQQQ", 0, challenge, struct.unpack_from("<Q", handle, 1)[0], 0) + \
            struct.pack(">IQ", 1, now)
        return struct.pack("<iII", 0, 12, 69) + token + mac(self.ram["token_key"], token)

    def delete(self):
        uid = struct.unpack("<2I", self.req)[1]
        for slot, record in enumerate(self.table()):
            if record["sid"] and record["uid"] == uid:
                record.update(EMPTY)
                self.sync(slot)
                return struct.pack("<iII", 0, 0, 0)
        raise Error(-1)

    # keys

    def params(self, off, count, least):
        assert not off % 4 and off >= least
        found = {}
        end = 12 * count                    # places count from the first parameter
        for i in range(count):
            tag, low, high = struct.unpack("<3I", self.data(off + 12 * i, 12))
            assert tag not in found
            kind = tag >> 28
            if kind == 9:
                assert low >= end
                found[tag] = self.data(off + low, high)
                end = low + high
            else:
                found[tag] = low | high << 32
        return found, off + end

    def seal(self, content):
        blob = pickle.dumps(content)
        blob = struct.pack("<I", len(blob)) + blob
        blob = blob.ljust(395, b"\0")
        return blob + mac(DEVICE_KEY, blob)

    def unseal(self, blob):
        if len(blob) != 427 or mac(DEVICE_KEY, blob[:-32]) != blob[-32:]:
            raise Error(-33)
        return pickle.loads(blob[4:4 + struct.unpack_from("<I", blob)[0]])

    def import_key(self):
        _, kind, params_off, count, off, size = struct.unpack("<6I", self.req[:24])
        params, end = self.params(params_off, count, 24)
        key = self.data(off, size, end)
        assert kind == 3
        # exactly what the service promises about its keys
        user, auth = params.pop(0xA00001F6), params.pop(0x100001F8)
        assert user and auth in (1, 2)
        assert params == {0x10000002: 32, 0x30000003: 256, 0x20000001: 1, 0x20000004: 32, 0x20000006: 1, 0x70000007: 1,
                          0x30000008: 128} and len(key) == 32
        os_values = self.boot()["os"]
        if self.boot().get("old_keys"):
            os_values = [os_values[0], os_values[1] - 1]
        blob = self.seal({"key": key, "user": user, "auth": auth, "os": os_values})
        return struct.pack("<iIII", 0, 32 + len(blob), 32, len(blob)).ljust(32, b"\0") + blob

    def begin(self):
        _, purpose, off, size, params_off, count = struct.unpack("<6I", self.req[:24])
        key = self.unseal(self.data(off, size, 24))
        if key["os"] != self.boot()["os"]:
            raise Error(-62)
        params, _ = self.params(params_off, count, off + size)
        nonce = params.pop(0x900003E9)
        assert purpose == 1 and params == {0x20000004: 32, 0x20000006: 1, 0x300003EB: 128}
        if len(nonce) != 12:
            raise Error(-52)
        if len(self.ram["operations"]) >= 16:
            raise Error(-31)
        number = 0 if self.boot().get("zero") and 0 not in self.ram["operations"] else int.from_bytes(os.urandom(8), "little")
        self.ram["operations"][number] = (key, nonce)
        return struct.pack("<iIQI", 0, 40, number, 32).ljust(40, b"\0")

    def finish(self):
        _, number, params_off, count, off, size, sig_off, sig_size = struct.unpack("<IQ6I", self.req[:36])
        operation = self.ram["operations"].pop(number, None)
        if not operation:
            raise Error(-28)
        key, nonce = operation
        params, end = self.params(params_off, count, 36)
        token = params.pop(0x900003EA)
        assert not params and not sig_off and not sig_size and len(token) == 69
        challenge, user, authenticator = struct.unpack_from("<3Q", token, 1)
        if mac(self.ram["token_key"], token[:37]) != token[37:] or challenge != number or \
                key["user"] not in (user, authenticator) or not struct.unpack_from(">I", token, 25)[0] & key["auth"]:
            raise Error(-26)
        try:
            plain = AESGCM(key["key"]).decrypt(nonce, self.data(off, size, end), None)
        except InvalidTag:
            raise Error(-30) from None
        return struct.pack("<iIII", 0, 16 + len(plain), 16, len(plain)) + plain

    def abort(self):
        if not self.ram["operations"].pop(struct.unpack("<IQ", self.req)[1], None):
            raise Error(-28)
        return struct.pack("<iII", 0, 0, 0)

    def upgrade(self):
        _, off, size, _, count = struct.unpack("<5I", self.req[:20])
        key = self.unseal(self.data(off, size, 20))
        if key["os"] > self.boot()["os"]:
            raise Error(-38)
        assert not count
        key["os"] = self.boot()["os"]
        blob = self.seal(key)
        return struct.pack("<iIII", 0, 16 + len(blob), 16, len(blob)) + blob
