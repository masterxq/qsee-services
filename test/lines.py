# SPDX-License-Identifier: GPL-2.0-only
"""sensorlines with a folder in place of the driver's files: argv[1] is an empty directory"""
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../gf5288d")
import sensorlines  # noqa: E402

os.makedirs(sys.argv[1])
work = sys.argv[1] + "/device"
sensorlines.DRIVER, sensorlines.NODE = work + "/interrupts", work


def content(name):
    with open(os.path.join(work, name), encoding="ascii") as f:
        return f.read()


sensorlines.gpioline.find_chip = lambda label: "chip"
assert isinstance(sensorlines.find(), sensorlines.GpioLines), "no such device: the GPIO lines"

os.mkdir(work)
threading.Timer(0.5, lambda: open(work + "/interrupts", "w", encoding="ascii").close()).start()
begin = time.monotonic()
lines = sensorlines.find()
assert isinstance(lines, sensorlines.DriverLines) and time.monotonic() - begin > 0.4, "waits for the driver"

lines.reset()
assert content("reset") == "1"
lines.wakeup(True)
assert content("wakeup_enable") == "1"
os.unlink(work + "/wakeup_enable")
lines.wakeup(True)
assert not os.path.exists(work + "/wakeup_enable"), "written only when it changes"
lines.wakeup(False)
assert content("wakeup_enable") == "0"
print("ok   lines of the sensor")
