# SPDX-License-Identifier: GPL-2.0-only
"""keymaster64: the key shared with the fingerprint application, Gatekeeper,
and keys that decrypt only with an auth token.

Gatekeeper turns a password into an auth token. The fingerprint application
wants one before it enrolls: its password is a random one of this service,
kept in its state directory, and who may enroll is decided by fprintd. Other
passwords come from keyhold.py.

Derived from fpctld/fpctl.py, https://github.com/magdesign/GF5288
"""
import os
import secrets
import struct
import sys

from tee import App

GET_VERSION = struct.pack("<I", 0x200)
SET_VERSION = struct.pack("<6I", 0x207, 4, 5, 4, 5, 0)
GET_AUTH_TOKEN_KEY = struct.pack("<2I", 0x205, 2)       # for the fingerprint application
GK_ENROLL = 0x1001                                      # writes RPMB
GK_VERIFY = 0x1002                                      # writes RPMB
GK_DELETE = 0x1003                                      # writes RPMB
KM_IMPORT = 0x10B
KM_BEGIN = 0x10F
KM_FINISH = 0x112
KM_ABORT = 0x113
KM_UPGRADE = 0x114

# The keys are bound to version and patch level of the system. These have to be
# the ones in the header of the boot image, where our images have 0. Both have
# to be there: without one of them the application refuses every command until
# the next boot.
OS_VERSION, OS_PATCH_LEVEL = 0, 200000
CONFIGURE = struct.pack("<9I", 0x116, 12, 2, 0x300002C1, OS_VERSION, 0, 0x300002C2, OS_PATCH_LEVEL, 0)

# Android uses 0.. and 100000.. as Gatekeeper user numbers. Numbers from 200000
# up mean something else to the application.
GK_USER = 70000
GK_FIRST, GK_LAST = 21475, 99999        # for passwords from outside
GK_PROBE = 21476                        # of these, see _prove_rpmb()

HANDLE_SIZE = 58
TOKEN_SIZE = 69
SECRET_SIZE = 32
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16

ANSWER_SIZE = 0x400
AES, GCM, NO_PADDING, DECRYPT, RAW = 32, 32, 1, 1, 3


class KeymasterError(Exception):
    def __init__(self, text, status=None):
        super().__init__(text)
        self.status = status


def made_without_rpmb(handle):
    """The application marks such a handle. It accepts it after a reboot too,
    but has forgotten the failed attempts then."""
    return bool(handle[9] & 1)


def _enroll(user, password):
    return struct.pack("<8I", GK_ENROLL, user, 0, 0, 0, 0, 32, len(password)) + password


def _verify(user, challenge, handle, password):
    return struct.pack("<2IQ4I", GK_VERIFY, user, challenge, 32, HANDLE_SIZE, 32 + HANDLE_SIZE,
                       len(password)) + handle + password


def _delete(user):
    return struct.pack("<2I", GK_DELETE, user)


# Parameters are 12 bytes: tag, then a number, or place and size of data behind the list, counted from the first parameter

def _import(auth_type, secure_user_id, key):
    params = struct.pack(
        "<3I3I3I3I3I3I3I" "IQ" "3I",
        0x10000002, AES, 0,
        0x30000003, KEY_SIZE * 8, 0,
        0x20000001, DECRYPT, 0,
        0x20000004, GCM, 0,
        0x20000006, NO_PADDING, 0,
        0x70000007, 1, 0,                       # the caller has the nonce
        0x30000008, TAG_SIZE * 8, 0,
        0xA00001F6, secure_user_id,             # and no time limit: a token for every operation
        0x100001F8, auth_type, 0)
    return struct.pack("<6I", KM_IMPORT, RAW, 24, len(params) // 12, 24 + len(params), len(key)) + params + key


def _begin(blob, nonce):
    padded = blob.ljust((len(blob) + 3) & ~3, b"\0")
    params = 24 + len(padded)
    return struct.pack("<6I", KM_BEGIN, DECRYPT, 24, len(blob), params, 4) + padded + struct.pack(
        "<12I",
        0x20000004, GCM, 0,
        0x20000006, NO_PADDING, 0,
        0x900003E9, 48, len(nonce),
        0x300003EB, TAG_SIZE * 8, 0) + nonce


def _finish(operation, token, data):
    return struct.pack("<IQ6I", KM_FINISH, operation, 36, 1, 48 + len(token), len(data), 0, 0) + struct.pack(
        "<3I", 0x900003EA, 12, len(token)) + token + data


def _abort(operation):
    return struct.pack("<IQ", KM_ABORT, operation)


def _upgrade(blob):
    return struct.pack("<5I", KM_UPGRADE, 20, len(blob), 0, 0) + blob


def _parse(req):
    """What the request asks for, to be built again from it"""
    word = struct.unpack_from("<%dI" % (len(req) // 4), req)
    cmd = word[0]
    if cmd == GK_ENROLL:
        return _enroll, (word[1], req[32:])
    if cmd == GK_VERIFY:
        return _verify, (word[1], struct.unpack_from("<Q", req, 8)[0], req[32:32 + HANDLE_SIZE], req[32 + HANDLE_SIZE:])
    if cmd == GK_DELETE:
        return _delete, (word[1],)
    if cmd == KM_IMPORT:
        return _import, (word[31], struct.unpack_from("<Q", req, 112)[0], req[-KEY_SIZE:])
    if cmd == KM_BEGIN:
        return _begin, (req[24:24 + word[3]], req[-NONCE_SIZE:])
    if cmd == KM_FINISH:
        return _finish, (struct.unpack_from("<Q", req, 4)[0], req[48:48 + TOKEN_SIZE], req[48 + TOKEN_SIZE:])
    if cmd == KM_ABORT:
        return _abort, struct.unpack_from("<Q", req, 4)
    if cmd == KM_UPGRADE:
        return _upgrade, (req[20:],)
    raise ValueError


def check(req):
    """Other commands of the application set the boot state, provision keys, blow
    a fuse or delete passwords of Android. Nothing else than what this module
    makes may get there, and no password of anybody else."""
    if req in (GET_VERSION, SET_VERSION, GET_AUTH_TOKEN_KEY, CONFIGURE):
        return
    try:
        build, args = _parse(req)
        allowed = build(*args) == req
    except (ValueError, IndexError, struct.error):
        allowed = False
    if allowed and build in (_enroll, _verify):
        allowed = args[0] == GK_USER or GK_FIRST <= args[0] <= GK_LAST
    elif allowed and build is _delete:
        allowed = args[0] != GK_USER and GK_FIRST <= args[0] <= GK_LAST
    elif allowed and build is _import:
        allowed = args[0] in (1, 2) and args[1] != 0
    if not allowed:
        raise PermissionError("keymaster command not allowed")


def boot_id():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
        return f.read()


class Keymaster:
    def __init__(self, tee, state_dir, rpmb):
        self.credential = os.path.join(state_dir, "gatekeeper")
        self.doubt = os.path.join(state_dir, "gatekeeper.boot")
        self.rpmb = rpmb
        self.app = App(tee, "keymaster64", check, 0x4000)
        self.proven = False
        self.keys = False       # keys can be used

    def setup(self):
        # The first command can fail without RPMB, see _command(). The key
        # below does not need it.
        for req in (GET_VERSION, SET_VERSION):
            self.app.send(req, 64)
        try:
            self._command("CONFIGURE", CONFIGURE)
            self.keys = True
        except KeymasterError as e:
            why = ""
            if e.status == -38:
                why = ", the boot image has another version or patch level than %d and %d" % (OS_VERSION, OS_PATCH_LEVEL)
            print("no keys: %s%s" % (e, why), file=sys.stderr, flush=True)

    def _command(self, name, req, size=ANSWER_SIZE):
        rsp = self.app.send(req, size)
        status = struct.unpack_from("<i", rsp)[0]
        if status:
            raise KeymasterError("%s: status %d%s" % (
                name, status, " (is RPMB enabled in the supplicant?)" if status in (-1000, -10001) else ""), status)
        return rsp

    def _data(self, name, req, size=ANSWER_SIZE, at=4):
        """-> what place and size at @at of the answer point to"""
        rsp = self._command(name, req, size)
        off, length = struct.unpack_from("<2I", rsp, at)
        if off + length > len(rsp):
            raise KeymasterError("%s: invalid answer" % name)
        return rsp[off:off + length]

    def auth_token_key(self):
        """The whole answer, encrypted for the fingerprint application."""
        return self._command("GET_AUTH_TOKEN_KEY", GET_AUTH_TOKEN_KEY)

    # Gatekeeper

    def _prove_rpmb(self):
        """Without RPMB, Gatekeeper works from memory and says nothing: the
        failed attempts would not survive a reboot. Worse, it would start with
        an empty table, and if RPMB came back, the next write would replace
        records of Android by it. So the first command after a boot enrolls a
        number of our own, whose handle tells, and if it was without RPMB or
        nobody knows, there is no other until the next boot."""
        if self.proven:
            return
        boot = boot_id()
        try:
            with open(self.doubt, encoding="ascii") as f:
                if f.read() == boot:
                    raise KeymasterError("Gatekeeper is not used until the next boot, as it had no RPMB")
        except FileNotFoundError:
            pass
        with open(self.doubt, "w", encoding="ascii") as f:
            f.write(boot)
        try:
            handle = self._enroll(GK_PROBE, secrets.token_bytes(SECRET_SIZE))
        except KeymasterError as e:
            if e.status is not None:            # nothing was enrolled, it may be tried again
                os.unlink(self.doubt)
            raise
        if made_without_rpmb(handle):
            raise KeymasterError("Gatekeeper has no RPMB")
        os.unlink(self.doubt)
        self.proven = True
        self._command("GK_DELETE", _delete(GK_PROBE))

    def _enroll(self, user, password):
        handle = self._data("GK_ENROLL", _enroll(user, password))
        if len(handle) != HANDLE_SIZE:
            raise KeymasterError("GK_ENROLL: invalid handle")
        return handle

    def enroll(self, user, password):
        """-> handle. Ends the one this user had before."""
        with self.rpmb:
            self._prove_rpmb()
            handle = self._enroll(user, password)
        if made_without_rpmb(handle):
            raise KeymasterError("GK_ENROLL: without RPMB")
        return handle

    def verify(self, user, challenge, handle, password):
        """-> auth token"""
        with self.rpmb:
            self._prove_rpmb()
            token = self._data("GK_VERIFY", _verify(user, challenge, handle, password))[:TOKEN_SIZE]
        if len(token) != TOKEN_SIZE or struct.unpack_from("<Q", token, 1)[0] != challenge:
            raise KeymasterError("GK_VERIFY: invalid token")
        return token

    def delete(self, user):
        with self.rpmb:
            self._prove_rpmb()
            try:
                self._command("GK_DELETE", _delete(user))
            except KeymasterError as e:
                if e.status != -1:
                    raise
                # Nobody of this number, or not written. To know, there has to
                # be one to delete.
                self._enroll(user, secrets.token_bytes(SECRET_SIZE))
                self._command("GK_DELETE", _delete(user))

    def _create_credential(self):
        secret = secrets.token_hex(SECRET_SIZE // 2).encode()
        handle = self.enroll(GK_USER, secret)
        tmp = self.credential + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secret + handle)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.credential)

    def _read_credential(self):
        with open(self.credential, "rb") as f:
            data = f.read()
        if len(data) != SECRET_SIZE + HANDLE_SIZE:
            raise KeymasterError("%s is damaged" % self.credential)
        return data[:SECRET_SIZE], data[SECRET_SIZE:]

    def auth_token(self, challenge):
        # Only a missing file is a first use, or one that never was in RPMB.
        # Anything else is not repaired by itself: a new registration replaces
        # the one in RPMB.
        if not os.path.exists(self.credential) or made_without_rpmb(self._read_credential()[1]):
            self._create_credential()
        secret, handle = self._read_credential()
        return self.verify(GK_USER, challenge, handle, secret)

    # Keys. None of this writes RPMB.

    def import_key(self, auth_type, secure_user_id, key):
        """-> key blob, for AES-256-GCM. The key only decrypts, and only with a
        token of this kind and user for the operation."""
        return self._data("import", _import(auth_type, secure_user_id, key), 0x1000, 8)

    def upgrade_key(self, blob):
        return self._data("upgrade", _upgrade(blob), 0x1000, 8)

    def begin(self, blob, nonce):
        """-> number of the operation, the challenge for the token"""
        return struct.unpack_from("<Q", self._command("begin", _begin(blob, nonce)), 8)[0]

    def finish(self, operation, token, data):
        """The data ends with the tag. This ends the operation, whatever comes of it."""
        return self._data("finish", _finish(operation, token, data), 64 + len(data), 8)

    def abort(self, operation):
        self._command("abort", _abort(operation))
