# SPDX-License-Identifier: GPL-2.0-only
"""gf5288d over its socket, with simulated applications. usage: daemon.py EMPTY_DIRECTORY"""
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
            self.times += 1
            conn.send(b"OK")
            while conn.recv(16):
                pass
            self.open = False
            conn.close()

    def closed(self):
        for _ in range(100):
            if not self.open:
                return True
            time.sleep(0.02)
        return False


class Service:
    def __init__(self, **env):
        self.p = subprocess.Popen([sys.executable, "-B", HERE + "/simulated.py", SOCK, STATE, RPMB, STORE], text=True,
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
    def __init__(self, first=None):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.settimeout(8)
        self.s.connect(SOCK)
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


shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(STATE)
rpmb = Rpmb()
s = Service()

check(ask("HELLO") == "OK 1 16", "HELLO")
check(ask("LIST") == "OK", "LIST, no finger")
check(ask("DELETE x") == "ERR proto", "nonsense is refused")
check(rpmb.times == 0, "no writes to RPMB at the start", rpmb.times)

c = Client("ENROLL")
time.sleep(0.2)
check(rpmb.open, "writes to RPMB are allowed while enrolling")
check(ask("IDENTIFY") == "ERR busy", "one operation at a time")
for _ in range(16):
    s.do("touch good")
got = c.last()
finger = got[-1].split()[-1]
check(got[:-1] == ["STAGE %d" % n for n in range(15, 0, -1)] and got[-1].startswith("OK "), "ENROLL", got)
check(rpmb.closed(), "no more writes to RPMB after it")
check(ask("LIST") == "OK " + finger, "LIST, one finger")

c = Client("IDENTIFY")
time.sleep(0.1)
s.do("touch match" + finger)
check(c.last() == ["OK " + finger], "IDENTIFY, the finger")
c = Client("IDENTIFY")
time.sleep(0.1)
s.do("touch other")
check(c.last() == ["OK 0"], "IDENTIFY, another finger")
c = Client("IDENTIFY")
time.sleep(0.1)
s.do("touch err1011")
first = c.get()
s.do("touch match" + finger)
check([first] + c.last() == ["ACQ 1", "OK " + finger], "IDENTIFY, a bad image first", first)
time.sleep(0.2)
studies = int(s.do("studies", "STUDIES").split()[1])
check(studies == 2, "the template learns from a match when the finger leaves", studies)
c = Client("IDENTIFY")
time.sleep(0.1)
s.do("hold match" + finger)
check(c.last() == ["OK " + finger], "IDENTIFY, the finger stays")
c = Client("IDENTIFY")
time.sleep(0.1)
s.do("up")
s.do("touch match" + finger)
check(c.last() == ["OK " + finger], "the next request waits until it has left")
armed = s.do("sent", "SENT").count("1010]")
c = Client("IDENTIFY")
time.sleep(0.1)
for touch in ("mistake", "err1052", "err1012", "match" + finger):
    s.do("touch " + touch)
    time.sleep(0.1)
check(c.last() == ["ACQ 3", "OK " + finger], "a touch by mistake and a new base image are not reported")
check(s.do("sent", "SENT").count("1010]") == armed + 1, "armed once for all of them")
c = Client("IDENTIFY")
time.sleep(0.1)
s.do("touch match4242")
check(c.last() == ["OK 0"], "a finger nobody enrolled is refused")
c = Client("IDENTIFY")
time.sleep(0.1)
s.do("touch stale" + finger)
got = c.last()
check(got == ["OK 0"], "a token for another request is refused", got)
s.do("touch match" + finger)
time.sleep(0.2)
check(ask("LIST") == "OK " + finger, "a touch without a request changes nothing")
c = Client("IDENTIFY")
time.sleep(0.1)
c.s.send(b"CANCEL")
check(c.last() == ["ERR canceled"], "CANCEL")
check(rpmb.times == 1, "none of this writes to RPMB", rpmb.times)

c = Client("ENROLL")
time.sleep(0.2)
c.s.close()
check(rpmb.closed(), "a client that leaves ends the enrollment and the writes")
c = Client("ENROLL")
time.sleep(0.2)
s.do("touch err1013")
check(c.last() == ["ERR duplicate"], "the same finger again")

check(s.stop() == 0, "SIGTERM")
s = Service()
check(ask("LIST") == "OK " + finger, "the finger is there after a restart")
check(s.do("gk", "GK") == "GK 0", "the password of the service is used again")
s.do("fail 0x1002 -1")
check(ask("ENROLL") == "ERR gatekeeper" and rpmb.closed(), "no enrollment without Gatekeeper")
os.unlink(RPMB)
check(ask("ENROLL") == "ERR hw" and ask("LIST") == "OK " + finger, "no enrollment without the supplicant, the rest works")
s.do("store")
check(ask("LIST") == "ERR unavailable", "fingers the application lost are not reported as deleted")
s.do("store " + finger)
check(ask("DELETE " + finger) == "OK" and ask("LIST") == "OK", "DELETE")
sent = json.loads(s.do("sent", "SENT")[5:])
check(["gfp5288", 1013] in sent, "the application deleted it")
s.stop()
print("%d bad" % bad)
sys.exit(bool(bad))
