# SPDX-License-Identifier: GPL-2.0-only
"""gf5288d with simulated applications, for the tests: argv[1] is an empty directory"""
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time

WORK = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
SOCK, STATE, RPMB, STORE = (os.path.join(WORK, n) for n in ("socket", "state", "rpmb", "store.json"))
bad = 0


def check(ok, text, got=""):
    global bad
    bad += not ok
    print("%s %s%s" % ("ok  " if ok else "BAD ", text, "" if ok else ": %r" % (got,)), flush=True)


class Rpmb:
    """The supplicant's end: counts how often and whether writes are allowed."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        if os.path.exists(RPMB):
            os.unlink(RPMB)
        self.sock.bind(RPMB)
        self.sock.listen(4)
        self.open = False
        self.times = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            conn, _ = self.sock.accept()
            self.open = True
            open(WORK + "/writable", "w").close()
            self.times += 1
            conn.send(b"OK")
            while conn.recv(16):
                pass
            os.unlink(WORK + "/writable")
            self.open = False
            conn.close()

    def closed(self):
        for _ in range(100):
            if not self.open:
                return True
            time.sleep(0.02)
        return False


def boot(rpmb=True, version=(0, 200000), **more):
    """The memory of the secure world is new."""
    for name in ("ram", "boot_id"):
        if os.path.exists(os.path.join(WORK, name)):
            os.unlink(os.path.join(WORK, name))
    with open(WORK + "/boot_id", "w", encoding="ascii") as f:
        f.write(os.urandom(8).hex())
    set_boot(rpmb, version, **more)


def set_boot(rpmb=True, version=(0, 200000), **more):
    with open(WORK + "/boot.json", "w", encoding="ascii") as f:
        json.dump({"rpmb": rpmb, "os": version, **more}, f)


def start():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(STATE)
    boot()
    return Rpmb()


def done():
    print("%d bad" % bad)
    sys.exit(bool(bad))


class Service:
    def __init__(self, **env):
        self.p = subprocess.Popen([sys.executable, "-B", HERE + "/simulated.py", SOCK, STATE, RPMB, WORK, STORE], text=True,
                                  bufsize=1, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  env={**os.environ, **env})
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()
        self.wait("ready")

    def read(self):
        for line in self.p.stdout:
            self.lines.put(line.rstrip())
        self.lines.put(None)

    def wait(self, prefix):
        seen = []
        while True:
            line = self.lines.get(timeout=10)
            if line is None:
                raise RuntimeError("service ended: %s" % seen)
            seen.append(line)
            if line.startswith(prefix):
                return line

    def do(self, line, answer="DONE"):
        self.p.stdin.write(line + "\n")
        return self.wait(answer)

    def stop(self):
        self.p.terminate()
        return self.p.wait(10)


class Client:
    def __init__(self, first=None, path=SOCK):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.settimeout(8)
        self.s.connect(path)
        if first:
            self.s.send(first.encode())

    def get(self):
        try:
            return self.s.recv(256).decode()
        except socket.timeout:
            return "nothing"

    def last(self):
        """-> the answers up to the final one"""
        got = [self.get()]
        while got[-1].startswith(("STAGE", "ACQ")):
            got.append(self.get())
        return got


def ask(message):
    return Client(message).get()


def enroll(service, touches=16):
    c = Client("ENROLL")
    time.sleep(0.2)
    for _ in range(touches):
        service.do("touch good")
    return c.last()
