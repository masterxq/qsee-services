#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""gf5288d: fingerprint sensor of the OnePlus 6 for libfprint

Serves the libfprint driver "lisbonfpc" on a socket, with one ASCII message per
SOCK_SEQPACKET packet:

  HELLO        -> OK 1 <enroll stages>
  ENROLL       -> STAGE <remaining> | ACQ <code> ... then OK <id> | ERR <reason>
  IDENTIFY     -> ACQ <code> ... then OK <id>, 0 for no match | ERR <reason>
  LIST         -> OK [<id> ...] | ERR unavailable
  DELETE <id>  -> OK | ERR <reason>, 0 for all
  CANCEL       -> no answer, but the running operation ends with ERR canceled

There is one operation at a time, others get ERR busy. The answer that ends an
operation is sent when the application has ended it as well.

usage: gf5288d.py SOCKET STATE_DIRECTORY [RPMB_SOCKET]

RPMB_SOCKET is the one of qseecom-supplicant that allows writes to RPMB. It is
connected during ENROLL only, the one operation that needs them.

Derived from fpctld, https://github.com/magdesign/GF5288
"""
import errno
import os
import selectors
import signal
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import goodix  # noqa: E402
from goodix import Goodix, GoodixError  # noqa: E402
from keymaster import Keymaster, KeymasterError  # noqa: E402
from tee import Tee, TeeError  # noqa: E402

GROUP = 0
GROUP_PATH = b"/data/gf"        # below the root of the supplicant
STAGES = 16                     # images the application asks for
ENROLL_IMAGES = 60              # give up after that many, good and bad
ENROLL_TIMEOUT = 60             # s without an image
LIFT_TIMEOUT = 1.5              # s to wait for the finger to leave

FAILURES = (GoodixError, TeeError, OSError, ValueError)


def log(text):
    print(text, file=sys.stderr, flush=True)


class Record:
    """IDs of the enrolled fingers. The application is the one that knows them,
    but it cannot tell an empty store from one that it failed to read, and
    fprintd deletes its prints if the device has lost them."""

    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, "fingers")

    def read(self):
        try:
            with open(self.path, encoding="ascii") as f:
                text = f.read()
        except FileNotFoundError:
            return set()
        if not text.endswith("\n"):
            raise ValueError("%s is damaged" % self.path)
        return {int(word) for word in text.split()}

    def write(self, fingers):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="ascii") as f:
            f.write(" ".join(str(fid) for fid in sorted(fingers)) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


class RpmbAccess:
    """The supplicant allows writes to RPMB while this is open."""

    def __init__(self, path):
        self.path = path
        self.sock = None

    def open(self):
        if not self.path:
            return
        self.close()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            sock.settimeout(2)
            sock.connect(self.path)
            if sock.recv(16) != b"OK":
                raise OSError(errno.ECONNREFUSED, "no access to RPMB")
        except OSError:
            sock.close()
            raise
        self.sock = sock

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None


class Operation:
    """A running ENROLL or IDENTIFY"""

    def __init__(self, dev, client):
        self.dev = dev
        self.gf = dev.gf
        self.client = client
        self.deadline = None    # for timeout()

    def start(self):
        raise NotImplementedError

    def image(self, event):
        raise NotImplementedError

    def event(self, event):
        if event.irq & goodix.IRQ_IMAGE:
            self.image(event)

    def timeout(self):
        raise NotImplementedError

    def end(self):
        """End it in the application, whatever its state is."""
        self.gf.cancel()

    def finish(self, answer):
        self.dev.finish(self, answer)

    def cancel(self):
        self.finish("ERR canceled")

    @staticmethod
    def quality(err):
        """Code of a bad image, raises if the error has another cause"""
        if err not in goodix.QUALITY:
            raise GoodixError(goodix.CMD_IRQ, err)
        return goodix.QUALITY[err]


class Identify(Operation):
    def start(self):
        self.result = None      # to report when the finger has left
        self.number = int.from_bytes(os.urandom(8), "little") | 1
        self.gf.authenticate(self.number)

    def _no_match(self):
        """One touch is one attempt."""
        self.result = "OK 0"
        self.deadline = time.monotonic() + LIFT_TIMEOUT

    def event(self, event):
        if not self.result:
            super().event(event)
        elif event.irq & goodix.IRQ_FINGER_UP:
            self.timeout()

    def timeout(self):
        self.finish(self.result)

    def cancel(self):
        self.finish(self.result or "ERR canceled")

    def image(self, event):
        if event.err:
            log("no match: error %d%s" % (event.err, ", touched by mistake" if event.mistake else ""))
        # After an image without a result the application stays armed and takes
        # the next one when the finger has left and come back.
        if event.err in goodix.NEW_BASE or event.err == goodix.ERR_NOT_MATCH and event.mistake:
            return
        if event.err in goodix.NO_MATCH:
            self._no_match()
        elif event.err:
            self.client.send("ACQ %d" % self.quality(event.err))
        else:
            genuine = self._genuine(event)
            self.dev.matched(event)
            if genuine:
                self.finish("OK %d" % event.fid)
            else:
                self._no_match()

    def _genuine(self, event):
        """The application puts the number of the request into the token."""
        token = event.token
        why = None
        if event.op not in (1, 2, 3):
            why = "operation %d" % event.op
        elif not event.fid or event.gid != GROUP:
            why = "no finger"
        elif event.fid not in self.dev.record.read():
            why = "unknown finger"
        elif struct.unpack_from("<Q", token, 1)[0] != self.number:
            why = "token of another request"
        elif struct.unpack_from(">I", token, 25)[0] != 2 or not any(token[37:69]):
            why = "no token"
        if why:
            log("match refused: %s" % why)
        return not why


class Enroll(Operation):
    def start(self):
        self.images = 0
        self.left = None
        if len(self.gf.fingers()) >= goodix.SLOTS:
            self.finish("ERR nospace")
            return
        self.dev.rpmb.open()
        try:
            token = self.dev.keymaster.auth_token(self.gf.pre_enroll())
        except KeymasterError as e:
            log("no authorization to enroll: %s" % e)
            self.finish("ERR gatekeeper")
            return
        self.gf.enroll(token)
        self._wait()

    def _wait(self):
        self.deadline = time.monotonic() + ENROLL_TIMEOUT

    def timeout(self):
        self.finish("ERR timeout")

    def end(self):
        # post_enroll() invalidates the challenge and has to be tried as well
        try:
            self.gf.cancel()
        finally:
            try:
                self.gf.post_enroll()
            finally:
                self.dev.rpmb.close()

    def image(self, event):
        self.images += 1
        if event.err == goodix.ERR_DUPLICATE_FINGER:
            self.finish("ERR duplicate")
            return
        if event.err or event.op or not event.fid:
            code = self.quality(event.err) if event.err else 2
            # The same number again tells the driver that the image did not count.
            self.client.send("ACQ %d" % code if self.left is None else "STAGE %d" % self.left)
        elif event.left:
            self.left = event.left
            self.client.send("STAGE %d" % self.left)
        else:
            self._save(event.fid)
            return
        if self.images >= ENROLL_IMAGES:
            self.finish("ERR incomplete")
        else:
            self._wait()

    def _save(self, fid):
        self.gf.save(fid)
        try:
            self.dev.record.write(self.dev.record.read() | {fid})
        except (OSError, ValueError) as e:
            log("finger not recorded: %s" % e)
            self.gf.remove(fid)
            self.finish("ERR storage")
            return
        self.finish("OK %d" % fid)
        if not self.client.connected:
            # Nobody knows of this finger.
            self.dev.delete({fid})


class Device:
    def __init__(self, state_dir, rpmb_socket=None):
        tee = Tee()
        self.rpmb = RpmbAccess(rpmb_socket)
        self.record = Record(state_dir)
        self.keymaster = Keymaster(tee, state_dir)
        self.keymaster.setup()
        self.gf = Goodix(tee, GROUP, GROUP_PATH)
        self.op = None
        self.restart()

    def restart(self):
        self.gf.start(self.keymaster.auth_token_key())

    def matched(self, event):
        """The application waits for this after every match, wanted or not."""
        try:
            self.gf.authenticate_finish(event)
        except GoodixError as e:
            if e.err == goodix.ERR_TA_DEAD:
                raise
            log("template not updated: %s" % e)

    def interrupt(self):
        event = self.gf.event()
        if event.err == goodix.ERR_TA_DEAD:
            raise GoodixError(goodix.CMD_IRQ, event.err)
        if self.op:
            self.op.event(event)
        elif event.irq & goodix.IRQ_IMAGE and not event.err and event.fid and event.op in (1, 2, 3):
            # canceled in the meantime
            self.matched(event)

    def idle(self):
        """Without an operation the application needs its interrupts as well: it
        learns from a match and ends the operation when the finger leaves, and
        until then it puts off a new one."""
        try:
            self.interrupt()
        except FAILURES as e:
            log("interrupt failed: %s" % e)
            self.restart()

    def begin(self, cls, client):
        self.op = cls(self, client)
        self.guard(self.op.start)

    def guard(self, function, *args):
        """Call a function of the operation, end it if the sensor fails."""
        op = self.op
        try:
            function(*args)
        except FAILURES as e:
            log("operation failed: %s" % e)
            # The application is in an unknown state. If it cannot be started
            # again this ends the service.
            self.op = None
            try:
                op.end()
            except FAILURES:
                pass
            self.restart()
            op.client.send("ERR hw")

    def finish(self, op, answer):
        try:
            op.end()
        except GoodixError as e:
            # Seen or not, an operation that has ended by itself may refuse this.
            if e.err == goodix.ERR_TA_DEAD:
                raise
            log("while ending the operation: %s" % e)
        self.op = None
        op.client.send(answer)

    def fingers(self):
        fingers = set(self.gf.fingers())
        if not self.record.read() <= fingers:
            raise ValueError("the application does not find all enrolled fingers")
        return fingers

    def delete(self, fingers):
        for fid in fingers:
            self.gf.remove(fid)
            self.record.write(self.record.read() - {fid})


class Client:
    def __init__(self, sock):
        self.sock = sock
        self.connected = True

    def fileno(self):
        return self.sock.fileno()

    def send(self, message):
        try:
            self.sock.send(message.encode(), socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except OSError:
            self.connected = False


class Server:
    def __init__(self, path, dev):
        self.dev = dev
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK)
        old = os.umask(0o177)
        self.sock.bind(path)
        os.umask(old)
        self.sock.listen(8)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.sock, selectors.EVENT_READ)
        self.selector.register(dev.gf.irq, selectors.EVENT_READ)

    def run(self):
        while True:
            op = self.dev.op
            timeout = None
            if op and op.deadline:
                timeout = max(0, op.deadline - time.monotonic())
            self.dev.gf.lines.wakeup(isinstance(op, Identify))
            ready = [key.fileobj for key, _ in self.selector.select(timeout)]
            # Clients first: a cancellation counts more than the next image.
            for obj in ready:
                if obj is self.sock:
                    self.accept()
                elif isinstance(obj, Client):
                    self.receive(obj)
            if self.dev.gf.irq in ready and self.dev.gf.irq.drain():
                if self.dev.op:
                    self.dev.guard(self.dev.interrupt)
                else:
                    self.dev.idle()
            op = self.dev.op
            if op and op.deadline and time.monotonic() >= op.deadline:
                self.dev.guard(op.timeout)

    def accept(self):
        try:
            sock, _ = self.sock.accept()
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.ECONNABORTED):
                raise
            return
        self.selector.register(Client(sock), selectors.EVENT_READ)

    def receive(self, client):
        try:
            data = client.sock.recv(128, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if data:
            self.request(client, data.decode("ascii", "replace").split())
            return
        client.connected = False
        self.selector.unregister(client)
        op = self.dev.op
        if op and op.client is client:
            self.dev.guard(op.cancel)
        client.sock.close()

    def request(self, client, words):
        dev = self.dev
        if words == ["HELLO"]:
            client.send("OK 1 %d" % STAGES)
        elif words == ["CANCEL"]:
            if dev.op and dev.op.client is client:
                dev.guard(dev.op.cancel)
        elif dev.op:
            client.send("ERR busy")
        elif words == ["ENROLL"]:
            dev.begin(Enroll, client)
        elif words == ["IDENTIFY"]:
            dev.begin(Identify, client)
        elif words == ["LIST"]:
            try:
                fingers = dev.fingers()
            except FAILURES as e:
                log("no list of the fingers: %s" % e)
                client.send("ERR unavailable")
            else:
                client.send(" ".join(["OK"] + [str(fid) for fid in sorted(fingers)]))
        elif len(words) == 2 and words[0] == "DELETE" and words[1].isdecimal() and \
                int(words[1]) < 1 << 32:
            fid = int(words[1])
            try:
                dev.delete({fid} if fid else set(dev.gf.fingers()) | dev.record.read())
            except FAILURES as e:
                log("finger not deleted: %s" % e)
                client.send("ERR hw")
            else:
                client.send("OK")
        else:
            client.send("ERR proto")


def notify_ready():
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect("\0" + path[1:] if path[0] == "@" else path)
            sock.send(b"READY=1")


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    dev = Device(*sys.argv[2:])
    server = Server(sys.argv[1], dev)
    log("ready")
    notify_ready()
    try:
        server.run()
    finally:
        if dev.op:
            dev.op.end()


if __name__ == "__main__":
    main()
