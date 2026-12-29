# SPDX-License-Identifier: GPL-2.0-only
"""Client for applications of the Qualcomm secure world, over the TEE device
of the kernel driver "qseecom" (Documentation/tee/qseecom.rst).

Derived from fpctld/tee.py, https://github.com/magdesign/GF5288
"""
import ctypes
import fcntl
import mmap
import os
import struct

IMPL_ID_QSEECOM = 5

ATTR_VALUE_INPUT = 1
ATTR_MEMREF_INPUT = 5
ATTR_MEMREF_OUTPUT = 6
ATTR_MEMREF_INOUT = 7


def _ioc(direction, nr, size):
    return (direction << 30) | (size << 16) | (0xA4 << 8) | nr


_VERSION = _ioc(2, 0, 12)
_SHM_ALLOC = _ioc(3, 1, 16)
_OPEN_SESSION = _ioc(2, 2, 16)
_INVOKE = _ioc(2, 3, 16)
_CLOSE_SESSION = _ioc(2, 5, 4)


class TeeError(Exception):
    pass


class Shm:
    """Memory shared with the kernel driver."""

    def __init__(self, fd, size):
        data = bytearray(struct.pack("<QIi", size, 0, 0))
        mem = fcntl.ioctl(fd, _SHM_ALLOC, (ctypes.c_char * len(data)).from_buffer(data))
        try:
            self.size, _, self.id = struct.unpack("<QIi", data)
            self.map = mmap.mmap(mem, self.size, mmap.MAP_SHARED,
                                 mmap.PROT_READ | mmap.PROT_WRITE)
        finally:
            os.close(mem)

    def write(self, off, data):
        self.map[off:off + len(data)] = data

    def read(self, off, size):
        return self.map[off:off + size]

    def zero(self):
        self.map[:] = bytes(self.size)

    def close(self):
        self.zero()
        self.map.close()


class Tee:
    def __init__(self, directory="/dev"):
        for name in sorted(os.listdir(directory)):
            if not (name.startswith("tee") and name[3:].isdigit()):
                continue
            fd = os.open(os.path.join(directory, name), os.O_RDWR | os.O_CLOEXEC)
            version = bytearray(12)
            fcntl.ioctl(fd, _VERSION, (ctypes.c_char * 12).from_buffer(version))
            if struct.unpack_from("<I", version)[0] == IMPL_ID_QSEECOM:
                self.fd = fd
                return
            os.close(fd)
        raise TeeError("no QSEECOM TEE device")

    def shm(self, size):
        return Shm(self.fd, size)

    def _call(self, request, arg, params):
        data = bytearray(arg + b"".join(struct.pack("<QQQQ", *p) for p in params))
        buf = (ctypes.c_char * len(data)).from_buffer(data)
        desc = bytearray(struct.pack("<QQ", ctypes.addressof(buf), len(data)))
        fcntl.ioctl(self.fd, request, (ctypes.c_char * 16).from_buffer(desc))
        return bytes(data)

    def open_session(self, name):
        shm = self.shm(4096)
        try:
            name = name.encode() + b"\0"
            shm.write(0, name)
            res = self._call(_OPEN_SESSION, bytes(32) + struct.pack("<6I", 0, 0, 0, 0, 0, 1),
                             [(ATTR_MEMREF_INPUT, 0, len(name), shm.id)])
        finally:
            shm.close()
        session, ret = struct.unpack_from("<II", res, 40)
        if ret:
            raise TeeError("open_session: 0x%x" % ret)
        return session

    def close_session(self, session):
        fcntl.ioctl(self.fd, _CLOSE_SESSION,
                    (ctypes.c_char * 4).from_buffer(bytearray(struct.pack("<I", session))))

    def invoke(self, session, params):
        res = self._call(_INVOKE, struct.pack("<6I", 0, session, 0, 0, 0, len(params)), params)
        ret = struct.unpack_from("<I", res, 12)[0]
        if ret:
            raise TeeError("invoke: 0x%x" % ret)


class App:
    """A session. Requests pass @check first, which raises for any the
    service has no business to send."""

    def __init__(self, tee, name, check, size=0x1000):
        self.tee = tee
        self.check = check
        self.session = tee.open_session(name)
        self.io = tee.shm(size)

    def send(self, req, rsp_len, payload=None, patch_off=0):
        """The physical address of the Shm @payload is put into the request."""
        self.check(req)
        rsp_off = (len(req) + 63) & ~63
        if rsp_off + rsp_len > self.io.size:
            raise ValueError("request too long")
        params = [(ATTR_MEMREF_INPUT, 0, len(req), self.io.id),
                  (ATTR_MEMREF_OUTPUT, rsp_off, rsp_len, self.io.id)]
        if payload:
            params += [(ATTR_VALUE_INPUT, patch_off, 4, 0),
                       (ATTR_MEMREF_INOUT, 0, payload.size, payload.id)]
        self.io.write(0, req)
        try:
            self.tee.invoke(self.session, params)
            return self.io.read(rsp_off, rsp_len)
        finally:
            self.io.zero()
