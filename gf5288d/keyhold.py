# SPDX-License-Identifier: GPL-2.0-only
"""Gatekeeper and Keymaster for the backend "android-tee" of keyhold,
https://github.com/masterxq/keyhold (docs/android-tee.md)

One request and one answer per SOCK_SEQPACKET packet, little endian. An answer
starts with a code (4 bytes, signed), data only follows code 0. A packet of the
wrong size ends the connection.

Gatekeeper: command (4), user (4), challenge (8), size of the password (4) and
of the handle (4), password, handle

  1 enroll   -> handle (58)
  2 verify   -> auth token (69)
  3 delete   ->

  Codes: 0, milliseconds to wait, -1 refused, -3 a fault

Keymaster: command (4), then

  1 hardware
  2 import   kind of the token (4), secure user id (8), key (32) -> key blob
  3 upgrade  key blob -> key blob
  4 begin    nonce (12), key blob -> operation (8), not 0
  5 finish   operation (8), auth token (69), ciphertext and tag -> plain text
  6 abort    operation (8)

  Codes: 0, those of Keymaster (negative), 1 no answer. A key blob of a wrong
  size or content is -33; only other malformed packets end the connection.

An operation belongs to its connection and ends with it.
"""
import struct
import sys
import time

import keymaster
from keymaster import GK_FIRST, GK_LAST, GK_USER, KeymasterError
from tee import TeeError

MAX_REQUEST = 4400
MAX_PASSWORD = 512
MAX_BLOB = 1024
MAX_DATA = 4096 + keymaster.TAG_SIZE
MAX_OPERATIONS = 14     # the application has 16 for everybody

REFUSED, FAULT = -1, -3
NO_ANSWER = 1
INVALID_OPERATION, TOO_MANY_OPERATIONS, INVALID_KEY_BLOB = -28, -31, -33

FAILURES = (KeymasterError, TeeError, OSError, ValueError, struct.error)

CHECK_USER = 0x5FFFFFFF         # keyhold tries Gatekeeper with it
FIRST_USER = 0x60000000         # 4 for each account
TEST_USERS = 0x68000000         # two accounts of its test suite
TEST_FIRST = GK_FIRST + 5
TRIAL_USERS = 0x6FFFFFF8        # one account keyhold tries everything with before it is set up
TRIAL_FIRST = TEST_FIRST + 8
ACCOUNTS_FIRST = TRIAL_FIRST + 4


def log(text):
    print(text, file=sys.stderr, flush=True)


def number_of(user):
    """The number for the application, always the same and only for this user,
    or None: they are few, and two users must never share one."""
    if user == CHECK_USER:
        return GK_FIRST
    if TEST_USERS <= user < TEST_USERS + 8:
        return TEST_FIRST + user - TEST_USERS
    if TRIAL_USERS <= user < TRIAL_USERS + 4:
        return TRIAL_FIRST + user - TRIAL_USERS
    if user < FIRST_USER:
        return None
    number = ACCOUNTS_FIRST + user - FIRST_USER
    if number >= GK_USER:       # taken by the service itself
        number += 4
    return number if number <= GK_LAST else None


class Gatekeeper:
    max_request = MAX_REQUEST
    waits = {}                  # number -> end of a known wait, for all connections

    def __init__(self, km):
        self.km = km

    def answer(self, data):
        """-> the packet to send, None to hang up"""
        if len(data) < 24:
            return None
        cmd, user, challenge, password_size, handle_size = struct.unpack_from("<2IQ2I", data)
        if len(data) != 24 + password_size + handle_size or cmd not in (1, 2, 3):
            return None
        password, handle = data[24:24 + password_size], data[24 + password_size:]
        code, result = FAULT, b""
        number = number_of(user)
        if number is None:
            log("Gatekeeper: no number for user 0x%x" % user)
        elif cmd != 3 and not 0 < password_size <= MAX_PASSWORD:
            pass
        else:
            try:
                if cmd == 1:
                    result = self.km.enroll(number, password)
                    code = 0
                    self.waits.pop(number, None)
                elif cmd == 2:
                    code, result = self.verify(number, challenge, handle, password)
                else:
                    self.km.delete(number)
                    code = 0
                    self.waits.pop(number, None)
            except FAILURES as e:
                log("Gatekeeper: %s" % e)
        return struct.pack("<i", code) + result

    def verify(self, number, challenge, handle, password):
        if len(handle) != keymaster.HANDLE_SIZE:
            return FAULT, b""
        if keymaster.made_without_rpmb(handle):
            return REFUSED, b""
        try:
            token = self.km.verify(number, challenge, handle, password)
        except KeymasterError as e:
            if e.status is None:
                raise
            return self.refusal(number, e.status), b""
        self.waits.pop(number, None)
        return 0, token

    def refusal(self, number, status):
        """For a wrong password the application answers the difference of two
        bytes, -255 to 255, and for one that came too early the milliseconds
        that are left. These are that few only at the end of a wait that has
        been told before."""
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        if status > 255:
            self.waits[number] = now + status / 1000
            return status
        if status > 0 and now < self.waits.get(number, 0):
            return status
        if status >= -255:
            return REFUSED      # also errors, keyhold finds out by its own tries
        log("Gatekeeper: status %d" % status)
        return FAULT

    def close(self):
        pass


class Keymaster:
    max_request = MAX_REQUEST
    operations = set()          # of all connections

    def __init__(self, km):
        self.km = km
        self.own = set()

    def answer(self, data):
        """-> the packet to send, None to hang up"""
        size = len(data) - 4
        if size < 0:
            return None
        cmd, data = struct.unpack_from("<I", data)[0], data[4:]
        handler, least, most = {
            1: (self.hardware, 0, 0),
            2: (self.import_key, 44, 44),
            3: (self.upgrade, 0, MAX_REQUEST),
            4: (self.begin, 12, MAX_REQUEST),
            5: (self.finish, 77 + keymaster.TAG_SIZE, 77 + MAX_DATA),
            6: (self.abort, 8, 8),
        }.get(cmd, (None, 0, 0))
        if not handler or not least <= size <= most:
            return None
        code, result = NO_ANSWER, b""
        if self.km.keys:
            try:
                code, result = 0, handler(data) or b""
            except KeymasterError as e:
                log("Keymaster: %s" % e)
                if e.status is not None:
                    code = e.status if e.status < 0 else NO_ANSWER
            except FAILURES as e:
                log("Keymaster: %s" % e)
        return struct.pack("<i", code) + result

    def hardware(self, _):
        return b""              # keys that can be used are in the secure world

    def import_key(self, data):
        auth_type, user = struct.unpack_from("<IQ", data)
        if auth_type not in (1, 2) or not user:
            raise ValueError("a key without a user")
        return self.km.import_key(auth_type, user, data[12:])

    @staticmethod
    def _blob(blob):
        """A key of a wrong size is a lost one, which the client has to hear."""
        if not 0 < len(blob) <= MAX_BLOB:
            raise KeymasterError("key blob of %d bytes" % len(blob), INVALID_KEY_BLOB)
        return blob

    def upgrade(self, data):
        return self.km.upgrade_key(self._blob(data))

    def begin(self, data):
        blob = self._blob(data[12:])
        if len(self.operations) >= MAX_OPERATIONS:
            raise KeymasterError("too many operations", TOO_MANY_OPERATIONS)
        operation = self.km.begin(blob, data[:12])
        if not operation:       # means none to the client; held meanwhile, so that it cannot come again
            try:
                operation = self.km.begin(blob, data[:12])
            finally:
                self.km.abort(0)
        self.own.add(operation)
        self.operations.add(operation)
        return struct.pack("<Q", operation)

    def _take(self, data):
        operation = struct.unpack_from("<Q", data)[0]
        if operation not in self.own:
            raise KeymasterError("operation of nobody here", INVALID_OPERATION)
        self.own.discard(operation)
        self.operations.discard(operation)
        return operation

    def finish(self, data):
        return self.km.finish(self._take(data), data[8:77], data[77:])

    def abort(self, data):
        self.km.abort(self._take(data))

    def close(self):
        for operation in self.own:
            self.operations.discard(operation)
            try:
                self.km.abort(operation)
            except FAILURES as e:
                log("Keymaster: %s" % e)
        self.own.clear()
