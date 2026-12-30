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

usage: gf5288d.py SOCKET STATE_DIRECTORY [RPMB_SOCKET [DIRECTORY]]

RPMB_SOCKET is the one of qseecom-supplicant that allows writes to RPMB. It is
connected during ENROLL and commands of Gatekeeper only, which need them.

DIRECTORY gets the sockets gatekeeper.sock, keymaster.sock (see keyhold.py) and
finger.sock for the backend "android-tee" of keyhold. The last one has:

  STATE             -> OK <authenticator id> [<id> ...] | ERR unavailable
  AUTH <challenge>  -> TOUCH | NOMATCH ... then MATCH <auth token, hex> | END <reason>

STATE is answered from memory. AUTH ends with its connection. The other socket
goes first: its requests interrupt AUTH, which continues if the sensor is free
within GUEST_WAIT seconds and ends with END busy otherwise.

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
import keyhold  # noqa: E402
from goodix import Goodix, GoodixError  # noqa: E402
from keymaster import Keymaster, KeymasterError  # noqa: E402
from tee import Tee, TeeError  # noqa: E402

GROUP = 0
GROUP_PATH = b"/data/gf"        # below the root of the supplicant
STAGES = 16                     # images the application asks for
ENROLL_IMAGES = 60              # give up after that many, good and bad
ENROLL_TIMEOUT = 60             # s without an image
LIFT_TIMEOUT = 1.5              # s to wait for the finger to leave
RETRY = 5, 300                  # s until a sensor that failed is started again, at first and at most
GUEST_WAIT = 2                  # s that AUTH waits for the sensor
MAX_CLIENTS = 32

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
    """The supplicant allows writes to RPMB while this is open. It takes one
    connection at a time, so whoever needs it shares this one."""

    def __init__(self, path):
        self.path = path
        self.sock = None
        self.users = 0

    def __enter__(self):
        self.open()

    def __exit__(self, *_):
        self.close()

    def open(self):
        if self.path and not self.users:
            self._connect()
        self.users += 1

    def close(self):
        self.users -= 1
        if not self.users and self.sock:
            self.sock.close()
            self.sock = None

    def _connect(self):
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


class Operation:
    """A running ENROLL, IDENTIFY or AUTH"""

    FAILED = "ERR hw"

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
    def __init__(self, dev, client):
        super().__init__(dev, client)
        self.number = int.from_bytes(os.urandom(8), "little") | 1

    def start(self):
        self.result = None      # to report when the finger has left
        self.deadline = None
        self.gf.authenticate(self.number)

    def _no_match(self):
        """One touch is one attempt."""
        self.result = "OK 0"
        self.deadline = time.monotonic() + LIFT_TIMEOUT

    def _bad_image(self, code):
        self.client.send("ACQ %d" % code)

    def _match(self, event):
        self.finish("OK %d" % event.fid)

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
            self._bad_image(self.quality(event.err))
        else:
            genuine = self._genuine(event)
            self.dev.matched(event)
            if genuine:
                self._match(event)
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


class Authorize(Identify):
    """AUTH: any enrolled finger, for the challenge of the client. It can be
    interrupted and started again."""

    FAILED = "END hw"

    def __init__(self, dev, client, challenge):
        super().__init__(dev, client)
        self.number = challenge
        self.until = None       # waits for the sensor

    def wait(self):
        self.until = time.monotonic() + GUEST_WAIT

    def _no_match(self):
        self.client.send("TOUCH")
        self.client.send("NOMATCH")
        super()._no_match()

    def _bad_image(self, code):
        self.client.send("TOUCH")

    def _match(self, event):
        self.client.send("TOUCH")
        self.finish("MATCH " + event.token.hex())

    def timeout(self):
        """The finger has left, wait for the next one."""
        self.end()
        self.start()

    def cancel(self):
        self.finish("END canceled")

    def _genuine(self, event):
        if not super()._genuine(event):
            return False
        if struct.unpack_from("<Q", event.token, 17)[0] == self.dev.authenticator:
            return True
        log("match refused: token of another authenticator id")
        return False


class Enroll(Operation):
    def start(self):
        self.images = 0
        self.left = None
        self.writes = False     # to RPMB, until the end
        if len(self.gf.fingers()) >= goodix.SLOTS:
            self.finish("ERR nospace")
            return
        self.dev.rpmb.open()
        self.writes = True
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
                if self.writes:
                    self.writes = False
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
        self.keymaster = Keymaster(tee, state_dir, self.rpmb)
        self.keymaster.setup()
        self.gf = Goodix(tee, GROUP, GROUP_PATH)
        self.op = None
        self.guest = None       # AUTH, running or waiting
        self.pause = RETRY[0]
        self.restart()

    def restart(self):
        """Without the sensor the rest goes on: the PIN depends on it."""
        self.authenticator, self.state = 0, "ERR unavailable"
        self.retry = None       # time of the next try while the sensor is not there
        try:
            self.gf.start(self.keymaster.auth_token_key())
        except (*FAILURES, KeymasterError) as e:
            log("no sensor: %s" % e)
            self.retry = time.monotonic() + self.pause
            self.pause = min(2 * self.pause, RETRY[1])
        else:
            self.pause = RETRY[0]
            self.look()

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

    def look(self):
        """Remember what STATE tells."""
        self.authenticator, self.state = 0, "ERR unavailable"
        try:
            fingers = sorted(self.fingers())
            if fingers:
                self.authenticator = self.gf.authenticator_id()
        except FAILURES as e:
            log("no state of the fingers: %s" % e)
        else:
            self.state = " ".join(str(x) for x in ("OK", self.authenticator, *fingers))

    def begin(self, op):
        self.op = op
        self.guard(op.start)

    # AUTH

    def authorize(self, client, challenge):
        if self.guest or self.retry:
            client.send("END busy" if self.guest else "END hw")
            return
        self.guest = Authorize(self, client, challenge)
        self.guest.wait()

    def interrupt_guest(self):
        """For the other socket"""
        if self.op and self.op is self.guest:
            self.guard(self._pause)

    def _pause(self):
        self.op.end()
        self.op = None
        self.guest.wait()

    def serve_guest(self):
        """Give it the sensor if that is free, or tell that it was not."""
        guest = self.guest
        if not guest or self.op is guest:
            return
        if self.retry:
            self.guest = None
            guest.client.send("END hw")
        elif not self.op:
            guest.until = None
            self.begin(guest)
        elif time.monotonic() >= guest.until:
            self.guest = None
            guest.client.send("END busy")

    def leave(self, client):
        """The client is gone."""
        if self.op and self.op.client is client:
            self.guard(self.op.cancel)
        elif self.guest and self.guest.client is client:
            self.guest = None

    def guard(self, function, *args):
        """Call a function of the operation, end it if the sensor fails."""
        op = self.op
        try:
            function(*args)
        except FAILURES as e:
            log("operation failed: %s" % e)
            # The application is in an unknown state.
            self._forget(op)
            try:
                op.end()
            except FAILURES:
                pass
            self.restart()
            op.client.send(op.FAILED)

    def _forget(self, op):
        self.op = None
        if self.guest is op:
            self.guest = None

    def finish(self, op, answer):
        try:
            op.end()
        except GoodixError as e:
            # Seen or not, an operation that has ended by itself may refuse this.
            if e.err == goodix.ERR_TA_DEAD:
                raise
            log("while ending the operation: %s" % e)
        self._forget(op)
        if isinstance(op, Enroll):
            self.look()
        op.client.send(answer)

    def fingers(self):
        fingers = set(self.gf.fingers())
        if not self.record.read() <= fingers:
            raise ValueError("the application does not find all enrolled fingers")
        return fingers

    def delete(self, fingers):
        try:
            for fid in fingers:
                self.gf.remove(fid)
                self.record.write(self.record.read() - {fid})
        finally:
            self.look()


class Client:
    MAX_REQUEST = 128

    def __init__(self, sock, dev):
        self.sock = sock
        self.dev = dev
        self.connected = True

    def fileno(self):
        return self.sock.fileno()

    def send(self, message):
        try:
            self.sock.send(message.encode() if isinstance(message, str) else message,
                           socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except OSError:
            self.connected = False

    def receive(self):
        """-> False when the client is gone, or is to go"""
        try:
            data = self.sock.recv(self.MAX_REQUEST + 1, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return True
        except OSError:
            return False
        return bool(data) and self.request(data) is not False

    def request(self, data):
        raise NotImplementedError

    def close(self):
        self.connected = False
        self.dev.leave(self)
        self.sock.close()


class SensorClient(Client):
    """libfprint"""

    def request(self, data):
        dev = self.dev
        words = data.decode("ascii", "replace").split()
        if words not in (["HELLO"], ["CANCEL"]):
            dev.interrupt_guest()
        if words == ["HELLO"]:
            self.send("OK 1 %d" % STAGES)
        elif words == ["CANCEL"]:
            if dev.op and dev.op.client is self:
                dev.guard(dev.op.cancel)
        elif dev.op:
            self.send("ERR busy")
        elif dev.retry and words:
            self.send("ERR unavailable" if words == ["LIST"] else "ERR hw")
        elif words == ["ENROLL"]:
            dev.begin(Enroll(dev, self))
        elif words == ["IDENTIFY"]:
            dev.begin(Identify(dev, self))
        elif words == ["LIST"]:
            try:
                fingers = dev.fingers()
            except FAILURES as e:
                log("no list of the fingers: %s" % e)
                self.send("ERR unavailable")
            else:
                self.send(" ".join(["OK"] + [str(fid) for fid in sorted(fingers)]))
        elif len(words) == 2 and words[0] == "DELETE" and words[1].isdecimal() and \
                int(words[1]) < 1 << 32:
            fid = int(words[1])
            try:
                dev.delete({fid} if fid else set(dev.gf.fingers()) | dev.record.read())
            except FAILURES as e:
                log("finger not deleted: %s" % e)
                self.send("ERR hw")
            else:
                self.send("OK")
        else:
            self.send("ERR proto")


class FingerClient(Client):
    """keyhold, the sensor"""

    def request(self, data):
        words = data.decode("ascii", "replace").split()
        if words == ["STATE"]:
            self.send(self.dev.state)
        elif len(words) == 2 and words[0] == "AUTH":
            if words[1].isdecimal() and 0 < int(words[1]) < 1 << 64:
                self.dev.authorize(self, int(words[1]))
            else:
                self.send("END proto")
        else:
            self.send("ERR proto")


class KeyholdClient(Client):
    """keyhold, the rest"""

    MAX_REQUEST = keyhold.MAX_REQUEST
    PROTOCOL = None

    def __init__(self, sock, dev):
        super().__init__(sock, dev)
        self.protocol = self.PROTOCOL(dev.keymaster)

    def request(self, data):
        answer = self.protocol.answer(data)
        if answer is None:
            return False
        self.send(answer)
        return True

    def close(self):
        super().close()
        self.protocol.close()


class GatekeeperClient(KeyholdClient):
    PROTOCOL = keyhold.Gatekeeper


class KeymasterClient(KeyholdClient):
    PROTOCOL = keyhold.Keymaster


class Listener:
    def __init__(self, path, client):
        self.client = client
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK)
        old = os.umask(0o177)
        self.sock.bind(path)
        os.umask(old)
        self.sock.listen(8)

    def fileno(self):
        return self.sock.fileno()


class Server:
    def __init__(self, dev, path, directory=None):
        self.dev = dev
        self.clients = set()
        self.selector = selectors.DefaultSelector()
        self.selector.register(dev.gf.irq, selectors.EVENT_READ)
        self.listen(path, SensorClient)
        if directory:
            self.listen(os.path.join(directory, "finger.sock"), FingerClient)
            self.listen(os.path.join(directory, "gatekeeper.sock"), GatekeeperClient)
            self.listen(os.path.join(directory, "keymaster.sock"), KeymasterClient)

    def listen(self, path, client):
        self.selector.register(Listener(path, client), selectors.EVENT_READ)

    def timeout(self):
        op, guest = self.dev.op, self.dev.guest
        ends = [t for t in (self.dev.retry, op and op.deadline, guest and guest.until) if t]
        return max(0, min(ends) - time.monotonic()) if ends else None

    def run(self):
        dev = self.dev
        while True:
            # Also without a request: the lock screen answers a touch with the reason why a finger does not unlock.
            dev.gf.lines.wakeup(not dev.retry)
            ready = [key.fileobj for key, _ in self.selector.select(self.timeout())]
            # Clients first: a cancellation counts more than the next image.
            for obj in ready:
                if isinstance(obj, Listener):
                    self.accept(obj)
                elif isinstance(obj, Client) and not obj.receive():
                    self.clients.discard(obj)
                    self.selector.unregister(obj)
                    obj.close()
            if dev.gf.irq in ready and dev.gf.irq.drain():
                if dev.op:
                    dev.guard(dev.interrupt)
                elif not dev.retry:
                    dev.idle()
            op = dev.op
            if op and op.deadline and time.monotonic() >= op.deadline:
                dev.guard(op.timeout)
            if dev.retry and time.monotonic() >= dev.retry:
                dev.restart()
            dev.serve_guest()

    def accept(self, listener):
        try:
            sock, _ = listener.sock.accept()
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.ECONNABORTED):
                raise
            return
        if len(self.clients) >= MAX_CLIENTS:
            sock.close()
            return
        client = listener.client(sock, self.dev)
        self.clients.add(client)
        self.selector.register(client, selectors.EVENT_READ)

    def close(self):
        """Nothing is to stay open in the applications."""
        for client in self.clients:
            try:
                client.close()
            except FAILURES as e:
                log("while closing: %s" % e)


def notify_ready():
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect("\0" + path[1:] if path[0] == "@" else path)
            sock.send(b"READY=1")


def main():
    if not 3 <= len(sys.argv) <= 5:
        sys.exit(__doc__)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    dev = Device(*sys.argv[2:4])
    server = Server(dev, sys.argv[1], *sys.argv[4:])
    log("ready")
    notify_ready()
    try:
        server.run()
    finally:
        server.close()


if __name__ == "__main__":
    main()
