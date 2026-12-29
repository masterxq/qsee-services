# SPDX-License-Identifier: GPL-2.0-only
"""Single lines of a GPIO character device (uAPI v2).

Derived from fpctld/gpioline.py, https://github.com/magdesign/GF5288
"""
import ctypes
import fcntl
import os
import select
import struct

FLAG_INPUT = 1 << 2
FLAG_OUTPUT = 1 << 3
FLAG_EDGE_RISING = 1 << 4

_REQUEST_SIZE = 592
_EVENT_SIZE = 48


def _ioc(direction, nr, size):
    return (direction << 30) | (size << 16) | (0xB4 << 8) | nr


_CHIP_INFO = _ioc(2, 0x01, 68)
_GET_LINE = _ioc(3, 0x07, _REQUEST_SIZE)
_SET_VALUES = _ioc(3, 0x0F, 16)


def find_chip(label):
    for name in sorted(os.listdir("/dev")):
        if not name.startswith("gpiochip"):
            continue
        fd = os.open("/dev/" + name, os.O_RDONLY | os.O_CLOEXEC)
        try:
            info = bytearray(68)
            fcntl.ioctl(fd, _CHIP_INFO, (ctypes.c_char * 68).from_buffer(info))
        finally:
            os.close(fd)
        if info[32:64].split(b"\0")[0].decode() == label:
            return "/dev/" + name
    raise OSError("GPIO chip %s not found" % label)


class Line:
    def __init__(self, chip, offset, consumer, flags, value=None):
        req = bytearray(_REQUEST_SIZE)
        struct.pack_into("<I", req, 0, offset)
        struct.pack_into("31s", req, 256, consumer.encode())
        struct.pack_into("<Q", req, 288, flags)
        if value is not None:
            # one attribute: output values, for the first line
            struct.pack_into("<I", req, 296, 1)
            struct.pack_into("<IIQQ", req, 320, 2, 0, int(value), 1)
        struct.pack_into("<II", req, 560, 1, 16)
        fd = os.open(chip, os.O_RDONLY | os.O_CLOEXEC)
        try:
            fcntl.ioctl(fd, _GET_LINE, (ctypes.c_char * _REQUEST_SIZE).from_buffer(req))
        finally:
            os.close(fd)
        self.fd = struct.unpack_from("<i", req, 588)[0]

    def fileno(self):
        return self.fd

    def set(self, value):
        data = bytearray(struct.pack("<QQ", int(value), 1))
        fcntl.ioctl(self.fd, _SET_VALUES, (ctypes.c_char * 16).from_buffer(data))

    def drain(self):
        """Read the pending edges -> whether there were any"""
        found = False
        while select.select([self.fd], [], [], 0)[0]:
            os.read(self.fd, _EVENT_SIZE * 16)
            found = True
        return found

    def close(self):
        os.close(self.fd)
