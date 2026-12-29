# SPDX-License-Identifier: GPL-2.0-only
"""Goodix GF5288 of the OnePlus 6, behind the trusted application gfp5288.

The application drives the sensor, matches and keeps the templates (through the
supplicant). Every buffer starts with a header of 0x60 bytes, the payload
follows. After each interrupt the host calls CMD_IRQ, which tells what happened.

  goodix.py reset     enable the sensor and pulse its reset line, which has to
                      happen before the application is loaded

Derived from fpctld/goodix.py, https://github.com/magdesign/GF5288
"""
import collections
import os
import struct
import sys
import time

if __name__ == "__main__":      # python3 -I leaves out the directory of the script
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gpioline
from tee import App

COMPATIBLE = b"oneplus,enchilada"
GPIO_CHIP = "3400000.pinctrl"
GPIO_RESET, GPIO_ENABLE, GPIO_IRQ = 35, 80, 121

OP_USER, OP_KEY = 1, 2

CMD_SET_KEY = 109
CMD_DETECT = 1000
CMD_INIT = 1001
CMD_INIT_FINISHED = 1005
CMD_PRE_ENROLL = 1006
CMD_ENROLL = 1007
CMD_POST_ENROLL = 1008
CMD_CANCEL = 1009
CMD_AUTHENTICATE = 1010
CMD_SAVE = 1012                 # writes a template
CMD_REMOVE = 1013               # deletes a template
CMD_SET_GROUP = 1014            # may write calibration data
CMD_ENUMERATE = 1015
CMD_IRQ = 1016
CMD_AUTHENTICATE_FINISH = 1087  # may update the template

ALLOWED = {(OP_KEY, CMD_SET_KEY)} | {(OP_USER, cmd) for cmd in (
    CMD_DETECT, CMD_INIT, CMD_INIT_FINISHED, CMD_PRE_ENROLL, CMD_ENROLL, CMD_POST_ENROLL,
    CMD_CANCEL, CMD_AUTHENTICATE, CMD_SAVE, CMD_REMOVE, CMD_SET_GROUP, CMD_ENUMERATE,
    CMD_IRQ, CMD_AUTHENTICATE_FINISH)}

IRQ_FINGER_DOWN, IRQ_FINGER_UP, IRQ_IMAGE = 1 << 1, 1 << 2, 1 << 7
IRQ_RESET_FAILED = 1 << 18 | 1 << 30 | 1 << 31

ERR_NOT_MATCH = 1006
ERR_DUPLICATE_FINGER = 1013
ERR_TA_DEAD = 1049
ERR_FINGER_NOT_EXIST = 1047
ERR_INVALID_PRESS = 1052
ERR_NOT_LIVE = 1054
ERR_INVALID_BASE = 1058
ERR_MATCH_RETRY = 1064
NO_MATCH = (ERR_NOT_MATCH, ERR_NOT_LIVE, ERR_MATCH_RETRY)
# The image without a finger, which all others are compared with, was outdated.
# The application has taken a new one, this says nothing about the touch.
NEW_BASE = (ERR_INVALID_PRESS, ERR_INVALID_BASE)

# Errors of an image that say something about the touch, with the code of
# "ACQ" (partial, insufficient, dirty, too slow, too fast)
QUALITY = {1011: 1, 1012: 3, 1045: 2, 1052: 2, 1058: 2, 1065: 2, 1094: 5, 1096: 3}

SLOTS = 10                      # enumerate tells no more fingers
IRQ_SIZE = 0x45188

Event = collections.namedtuple("Event", "err irq op gid fid left token mistake")


class GoodixError(Exception):
    def __init__(self, cmd, err):
        super().__init__("fingerprint command %d: error %d" % (cmd, err))
        self.err = err


def check(req):
    if len(req) != 64 or struct.unpack_from("<4xI8xI", req) not in ALLOWED:
        raise PermissionError("fingerprint command not allowed")


def power_reset():
    chip = gpioline.find_chip(GPIO_CHIP)
    gpioline.Line(chip, GPIO_ENABLE, "fp-enable", gpioline.FLAG_OUTPUT, 1).close()
    time.sleep(0.02)
    reset = gpioline.Line(chip, GPIO_RESET, "fp-reset", gpioline.FLAG_OUTPUT, 1)
    reset.set(0)
    time.sleep(0.003)
    reset.set(1)
    time.sleep(0.02)
    reset.close()


class Goodix:
    def __init__(self, tee, group, path):
        self.group = group
        self.path = path
        self.counter = 0
        self.app = App(tee, "gfp5288", check)
        self.shm = tee.shm((IRQ_SIZE + 0xFFF) & ~0xFFF)
        self.irq = gpioline.Line(gpioline.find_chip(GPIO_CHIP), GPIO_IRQ, "fp-irq",
                                 gpioline.FLAG_INPUT | gpioline.FLAG_EDGE_RISING)

    def _call(self, cmd, size, op=OP_USER):
        self.counter += 1
        now = time.localtime()
        ms = ((now.tm_hour * 60 + now.tm_min) * 60 + now.tm_sec) * 1000
        rsp = self.app.send(struct.pack("<IIQIII", self.counter & 0xFFFFFFFF, op, ms, cmd, 0,
                                        size).ljust(64, b"\0"), 64, self.shm, 20)
        err, status = struct.unpack_from("<Ii", rsp)
        # The application asks for a reset in the header, which is a key in OP_KEY.
        if op == OP_USER and self.shm.read(0, 1) != b"\0":
            power_reset()
        return ERR_TA_DEAD if status else err

    def _cmd(self, cmd, size, payload=b"", ignore=()):
        self.shm.zero()
        self.shm.write(0x60, payload)
        err = self._call(cmd, size)
        if err and err not in ignore:
            raise GoodixError(cmd, err)
        return self.shm.read(0x60, size - 0x60)

    def start(self, key):
        """@key: answer of keymaster to GET_AUTH_TOKEN_KEY"""
        power_reset()
        self._cmd(CMD_DETECT, 0x158)
        self.shm.zero()
        self.shm.write(0, key[:256])
        err = self._call(CMD_SET_KEY, 256, OP_KEY)
        self.shm.zero()
        if err:
            raise GoodixError(CMD_SET_KEY, err)
        self._cmd(CMD_INIT, 0xA8)
        self._cmd(CMD_INIT_FINISHED, 0x64)
        self._cmd(CMD_SET_GROUP, 0x164, struct.pack("<I", self.group) + self.path + b"/\0")

    def fingers(self):
        data = self._cmd(CMD_ENUMERATE, 0xB4)
        groups, fingers = struct.unpack_from("<10I", data, 4), struct.unpack_from("<10I", data, 0x2C)
        return [f for g, f in zip(groups, fingers) if f and g == self.group]

    def event(self):
        """Handle an interrupt"""
        def frame():
            return struct.unpack("<I", self.shm.read(0x4517C, 4))[0]

        self.shm.zero()
        # The application fills the rest of the auth token on a match.
        self.shm.write(0x44F45, struct.pack(">I", 2))
        self.shm.write(0x44F74, struct.pack("<I", 0x200))
        self.shm.write(0x4517C, struct.pack("<I", 1))
        for attempt in range(8):
            err = self._call(CMD_IRQ, IRQ_SIZE)
            irq, op = struct.unpack("<II", self.shm.read(0x60, 8))
            if err == ERR_MATCH_RETRY and irq & IRQ_IMAGE:
                self.shm.write(0x4517C, struct.pack("<I", 2))
            elif attempt or not irq & IRQ_FINGER_DOWN or frame() != 2:
                break
            # else: with the finger down it wants to be called again at once
            # with the same buffer, and takes the image then.
        if irq & IRQ_RESET_FAILED:
            power_reset()
        gid, fid, left = struct.unpack("<IIH", self.shm.read(0x44EC8, 10))
        # Set with ERR_NOT_MATCH if the image was too small or poor to judge.
        mistake = self.shm.read(0x6D, 1) != b"\0"
        return Event(err, irq, op, gid, fid, left, self.shm.read(0x44F2C, 69), mistake)

    def pre_enroll(self):
        """-> challenge for the auth token"""
        return struct.unpack_from("<Q", self._cmd(CMD_PRE_ENROLL, 0x68))[0]

    def enroll(self, token):
        self._cmd(CMD_ENROLL, 0xB0, struct.pack("<I5x", self.group) + token)

    def save(self, fid):
        self._cmd(CMD_SAVE, 0x6C, struct.pack("<II", self.group, fid))

    def post_enroll(self):
        self._cmd(CMD_POST_ENROLL, 0x60)

    def authenticate(self, number):
        self._cmd(CMD_AUTHENTICATE, 0x78, struct.pack("<I4xQI", self.group, number, 0xFFFFFFFF))

    def authenticate_finish(self, event):
        self._cmd(CMD_AUTHENTICATE_FINISH, 0x78,
                  struct.pack("<4xIIII", event.op, event.irq, event.gid, event.fid))

    def cancel(self):
        self._cmd(CMD_CANCEL, 0x64)

    def remove(self, fid):
        self._cmd(CMD_REMOVE, 0xBC, struct.pack("<II", self.group, fid),
                  ignore=(ERR_FINGER_NOT_EXIST,))


if __name__ == "__main__":
    if sys.argv[1:] != ["reset"]:
        sys.exit(__doc__)
    with open("/proc/device-tree/compatible", "rb") as f:
        if COMPATIBLE not in f.read().split(b"\0"):
            sys.exit("not a OnePlus 6")
    power_reset()
