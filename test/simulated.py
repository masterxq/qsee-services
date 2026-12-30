# SPDX-License-Identifier: GPL-2.0-only
"""gf5288d with simulated applications (keymaster64, gfp5288), at the level of their messages. Touches and faults are
told line by line on stdin. usage: simulated.py SOCKET STATE RPMB_SOCKET STORE"""
import json, os, struct, sys, threading, time
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gf5288d")]
import gpioline, goodix, keymaster, sensorlines, tee

STORE = sys.argv.pop()
SENT = []               # all commands (application, command)
FAIL = {}               # command -> error, once; "x!" for good
STATE = {"gk": 0}
PIPE = os.pipe()
QUEUE = []              # events of the sensor that wait

def say(*a): print(*a, flush=True)
def load(): return json.load(open(STORE)) if os.path.exists(STORE) else []
def store(x): json.dump(x, open(STORE, "w"))
def fail(cmd):
    if cmd in FAIL: return FAIL.pop(cmd)
    return FAIL.get("%s!" % cmd, 0)

class Shm:
    n = 0
    def __init__(self, size): Shm.n += 1; self.id = Shm.n; self.size = size; self.b = bytearray(size); SHMS[self.id] = self
    def write(self, o, d): self.b[o:o+len(d)] = d; assert len(self.b) == self.size
    def read(self, o, n): return bytes(self.b[o:o+n])
    def zero(self): self.b[:] = bytes(self.size)
    def close(self): del SHMS[self.id]
SHMS = {}

class Tee:
    def __init__(self): self.names = {}
    def shm(self, size): return Shm(size)
    def open_session(self, name): self.names[len(self.names) + 1] = name; return len(self.names)
    def invoke(self, s, p):
        req = SHMS[p[0][3]].read(p[0][1], p[0][2]); out = SHMS[p[1][3]]
        extra = SHMS[p[3][3]] if len(p) > 2 else None
        rsp = (km if self.names[s] == "keymaster64" else gf)(req, extra)
        assert len(rsp) <= p[1][2]; out.write(p[1][1], rsp)

def km(req, _):
    cmd = struct.unpack_from("<I", req)[0]; SENT.append(("keymaster64", cmd)); e = fail(cmd)
    if e: return struct.pack("<iII", e, 0, 0)
    if cmd == 0x205: return struct.pack("<iII", 0, 12, 100) + b"K" * 100
    if cmd == 0x1001: STATE["gk"] += 1; STATE["pin"] = req[32:]; return struct.pack("<iII", 0, 12, 58) + b"H" * 58
    if cmd == 0x1002:
        ch = struct.unpack_from("<Q", req, 8)[0]; assert req[32:90] == b"H" * 58
        return struct.pack("<iII", 0, 12, 69) + struct.pack("<BQ", 0, ch) + bytes(60)
    return struct.pack("<iII", 0, 0, 0)

# lock: finger down, commands take effect after it has left (next); wait: 1087 is missing after a match
S = {"op": 0, "left": 0, "ch": 0, "num": 0, "fid": 0, "down": False, "lock": False, "next": 0, "wait": False, "study": False, "studies": 0}
def gf(req, b):
    op, cmd = struct.unpack_from("<4xI8xI", req); SENT.append(("gfp5288", cmd)); e = fail(cmd)
    ans = lambda err=0, st=0: struct.pack("<Ii", err, st)
    if e == "status": return ans(0, -1)
    if e: return ans(e)
    P = lambda f, o=0: struct.unpack_from(f, b.b, 0x60 + o)
    if cmd == 1000: QUEUE.clear(); S.update(down=False, op=0, lock=False, wait=False, study=False)      # resets the sensor
    elif cmd == 1006: S["ch"] = int.from_bytes(os.urandom(8), "little"); b.write(0x60, struct.pack("<Q", S["ch"]))
    elif cmd == 1007:
        assert struct.unpack_from("<Q", b.b, 0x69 + 1)[0] == S["ch"]; S.update(op=1, left=STATE.get("stages", 16), fid=int.from_bytes(os.urandom(4), "little") | 1)
    elif cmd == 1008: S["ch"] = 0
    elif cmd == 1009: S["next" if S["lock"] else "op"] = 0; time.sleep(STATE.get("slow", 0)); say("cancelled")
    elif cmd == 1010:
        k = "next" if S["lock"] else "op"; assert not S[k], "authenticate during an operation"; S[k] = 2; S["num"] = P("<Q", 8)[0]
    elif cmd == 1087: assert S["wait"]; S.update(wait=False, study=True, next=0)
    elif cmd == 1012: store(load() + [P("<II")[1]])
    elif cmd == 1013:
        f = P("<II")[1]
        if f not in load(): return ans(1047)
        store([x for x in load() if x != f])
    elif cmd == 1015:
        t = load()[:10]; b.write(0x8c, struct.pack("<%dI" % len(t), *t))
    elif cmd == 1016:
        e = irq(b)
        if QUEUE and not S["down"]: os.write(PIPE[1], b"x")     # the sensor goes on
        return ans(e)
    elif cmd == 109: assert op == 2 and b.read(12, 100) == b"K" * 100
    return ans()

def irq(b):
    frame = struct.unpack("<I", b.read(0x4517C, 4))[0]
    ev = QUEUE[0] if QUEUE else "none"
    if S["wait"]: b.write(0x60, struct.pack("<II", 0, 0)); return 0      # not armed again
    if ev == "up":
        QUEUE.pop(0); b.write(0x60, struct.pack("<II", 4, S["op"])); S["studies"] += S["study"]; S["study"] = False
        if S["lock"]: S.update(lock=False, op=S["next"])
        return 0
    if ev == "none": b.write(0x60, struct.pack("<II", 0, 0)); return 0
    if frame == 1 and not S["down"]:            # first call: finger down, wants a second one
        S["down"] = True
        if not S["lock"]: S.update(lock=True, next=S["op"])
        b.write(0x60, struct.pack("<II", 2, 0)); b.write(0x4517C, struct.pack("<I", 2)); return 0
    assert frame == 2; S["down"] = False; QUEUE.pop(0)
    b.write(0x60, struct.pack("<II", 1 << 7, 0))
    if ev == "mistake": b.write(0x6D, b"\1"); return 1006
    if ev.startswith("err"): return int(ev[3:])
    if S["op"] == 1:
        S["left"] -= 1; b.write(0x44EC8, struct.pack("<IIH", 0, S["fid"], S["left"])); return 0
    if S["op"] == 2:
        fid = int(ev[5:]) if ev.startswith(("match", "stale")) else 0
        if not fid: return 1006
        S["wait"] = True; num = S["num"] ^ ev.startswith("stale")
        b.write(0x64, struct.pack("<I", 2)); b.write(0x44EC8, struct.pack("<IIH", 0, fid, 0))
        b.write(0x44F2C, struct.pack("<BQ", 0, num) + bytes(16) + struct.pack(">I", 2) + bytes(8) + b"M" * 32); return 0
    return 0

class Line:
    def __init__(self, *a): self.irq = a[1] == sensorlines.GPIO_IRQ
    def fileno(self): return PIPE[0]
    def set(self, v): pass
    def drain(self):
        import select; n = False
        while select.select([PIPE[0]], [], [], 0)[0]: os.read(PIPE[0], 64); n = True
        return n
    def close(self): pass

def control():
    for line in sys.stdin:
        w = line.split()
        if w[0] == "touch":
            QUEUE.append(w[1]); os.write(PIPE[1], b"x")
            time.sleep(0.03); QUEUE.append("up"); os.write(PIPE[1], b"x")
        elif w[0] == "hold": QUEUE.append(w[1]); os.write(PIPE[1], b"x")
        elif w[0] == "up": QUEUE.append("up"); os.write(PIPE[1], b"x")
        elif w[0] == "fail": k = w[1] if w[1].endswith("!") else int(w[1], 0); FAIL[k] = w[2] if w[2] == "status" else int(w[2])
        elif w[0] == "clear": FAIL.clear()
        elif w[0] == "set": STATE[w[1]] = float(w[2]) if "." in w[2] else int(w[2])
        elif w[0] == "store": store([int(x) for x in w[1:]])
        elif w[0] == "sent": say("SENT", json.dumps(SENT)); continue
        elif w[0] == "studies": say("STUDIES", S["studies"], int(S["lock"])); continue
        elif w[0] == "gk": say("GK", STATE["gk"]); continue
        say("DONE", line.strip())
    os._exit(0)

for m in (tee, keymaster, goodix): m.Tee = Tee
gpioline.Line = Line; gpioline.find_chip = lambda label: "sim"; sensorlines.DRIVER = sensorlines.NODE = "/nowhere"
import gf5288d
gf5288d.Tee = Tee
gf5288d.ENROLL_TIMEOUT = float(os.environ.get("ENROLL_TIMEOUT", gf5288d.ENROLL_TIMEOUT))
threading.Thread(target=control, daemon=True).start()
gf5288d.main()
