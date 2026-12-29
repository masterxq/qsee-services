# SPDX-License-Identifier: GPL-2.0-only
"""The part of keymaster64 that enrolling a finger needs: the key shared with
the fingerprint application, and Gatekeeper.

Gatekeeper turns a password into the auth token that the fingerprint
application wants before it enrolls. The password is a random one of this
service, kept in its state directory. Who may enroll is decided by fprintd.

Derived from fpctld/fpctl.py, https://github.com/magdesign/GF5288
"""
import os
import secrets
import struct

from tee import App

GET_VERSION = struct.pack("<I", 0x200)
SET_VERSION = struct.pack("<6I", 0x207, 4, 5, 4, 5, 0)
GET_AUTH_TOKEN_KEY = struct.pack("<2I", 0x205, 2)       # for the fingerprint application
GK_ENROLL = 0x1001                                      # writes RPMB
GK_VERIFY = 0x1002                                      # writes RPMB

# Android uses 0.. and 100000.. as Gatekeeper user numbers. The application maps
# numbers from 200000 up to others, but only when verifying.
GK_USER = 70000

HANDLE_SIZE = 58
TOKEN_SIZE = 69
SECRET_SIZE = 32


class KeymasterError(Exception):
    pass


def check(req):
    """Other commands of the application set the boot state, provision keys, blow
    a fuse or delete passwords of Android. Nothing else than this may get there."""
    if req in (GET_VERSION, SET_VERSION, GET_AUTH_TOKEN_KEY):
        return
    if len(req) > 32 and struct.unpack_from("<2I", req) in ((GK_ENROLL, GK_USER),
                                                            (GK_VERIFY, GK_USER)):
        return
    raise PermissionError("keymaster command not allowed")


class Keymaster:
    def __init__(self, tee, state_dir):
        self.credential = os.path.join(state_dir, "gatekeeper")
        self.app = App(tee, "keymaster64", check)

    def setup(self):
        # The first command can fail without RPMB, see _command(). The key
        # below does not need it.
        for req in (GET_VERSION, SET_VERSION):
            self.app.send(req, 64)

    def _command(self, name, req):
        rsp = self.app.send(req, 0x400)
        status, off, size = struct.unpack_from("<iII", rsp)
        if status:
            raise KeymasterError("%s: status %d%s" % (
                name, status, " (is RPMB enabled in the supplicant?)" if status < 0 else ""))
        if off + size > len(rsp):
            raise KeymasterError("%s: invalid answer" % name)
        return rsp, rsp[off:off + size]

    def auth_token_key(self):
        """The whole answer, encrypted for the fingerprint application."""
        return self._command("GET_AUTH_TOKEN_KEY", GET_AUTH_TOKEN_KEY)[0]

    def _create_credential(self):
        secret = secrets.token_hex(SECRET_SIZE // 2).encode()
        handle = self._command("GK_ENROLL", struct.pack(
            "<8I", GK_ENROLL, GK_USER, 0, 0, 0, 0, 32, len(secret)) + secret)[1]
        if len(handle) != HANDLE_SIZE:
            raise KeymasterError("GK_ENROLL: invalid handle")
        tmp = self.credential + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secret + handle)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.credential)

    def auth_token(self, challenge):
        # Only a missing file is a first use. Anything else is not repaired by
        # itself: a new registration replaces the one in RPMB.
        if not os.path.exists(self.credential):
            self._create_credential()
        with open(self.credential, "rb") as f:
            data = f.read()
        if len(data) != SECRET_SIZE + HANDLE_SIZE:
            raise KeymasterError("%s is damaged" % self.credential)
        secret, handle = data[:SECRET_SIZE], data[SECRET_SIZE:]
        token = self._command("GK_VERIFY", struct.pack(
            "<2IQ4I", GK_VERIFY, GK_USER, challenge, 32, HANDLE_SIZE,
            32 + HANDLE_SIZE, len(secret)) + handle + secret)[1][:TOKEN_SIZE]
        if len(token) != TOKEN_SIZE or struct.unpack_from("<Q", token, 1)[0] != challenge:
            raise KeymasterError("GK_VERIFY: invalid token")
        return token
