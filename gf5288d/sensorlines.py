# SPDX-License-Identifier: GPL-2.0-only
"""Supply, reset and interrupt of the sensor: from the driver oneplus-fingerprint of the kernel, or, on a kernel without
it, from the GPIO character device. Only with the driver a touch wakes the phone."""
import glob
import os
import select
import time

import gpioline

DRIVER = "/sys/bus/platform/drivers/oneplus-fingerprint/*/interrupts"
NODE = "/proc/device-tree/fingerprint-sensor"
DRIVER_WAIT = 10                # seconds from the start of the module to its files

GPIO_CHIP = "3400000.pinctrl"
GPIO_RESET, GPIO_ENABLE, GPIO_IRQ = 35, 80, 121


class Interrupts:
    """The file "interrupts" of the driver as something select() can wait for: a file in sysfs is always readable and
    tells a change by POLLPRI."""

    def __init__(self, path):
        self.file = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        self.epoll = select.epoll()
        self.epoll.register(self.file, select.EPOLLPRI)
        self.count = self.read()

    def read(self):
        # reading also ends the POLLPRI of the interrupts up to now
        return os.pread(self.file, 32, 0)

    def fileno(self):
        return self.epoll.fileno()

    def drain(self):
        """-> whether there were any since the last call"""
        before, self.count = self.count, self.read()
        return self.count != before


class DriverLines:
    def __init__(self, directory):
        self.directory = directory
        self.wake = None

    def _write(self, name, value):
        with open(os.path.join(self.directory, name), "w", encoding="ascii") as f:
            f.write(value)

    def reset(self):
        self._write("reset", "1")

    def interrupts(self):
        return Interrupts(os.path.join(self.directory, "interrupts"))

    def wakeup(self, enable):
        """Whether an interrupt wakes the phone"""
        if enable != self.wake:
            self._write("wakeup_enable", str(int(enable)))
            self.wake = enable


class GpioLines:
    def __init__(self):
        self.chip = gpioline.find_chip(GPIO_CHIP)

    def reset(self):
        gpioline.Line(self.chip, GPIO_ENABLE, "fp-enable", gpioline.FLAG_OUTPUT, 1).close()
        time.sleep(0.02)
        reset = gpioline.Line(self.chip, GPIO_RESET, "fp-reset", gpioline.FLAG_OUTPUT, 1)
        reset.set(0)
        time.sleep(0.003)
        reset.set(1)
        time.sleep(0.02)
        reset.close()

    def interrupts(self):
        return gpioline.Line(self.chip, GPIO_IRQ, "fp-irq", gpioline.FLAG_INPUT | gpioline.FLAG_EDGE_RISING)

    def wakeup(self, enable):
        pass


def find():
    # A device tree with the sensor has the driver as well. Taking the lines before it would keep it out.
    end = time.monotonic() + (DRIVER_WAIT if os.path.exists(NODE) else 0)
    while True:
        found = glob.glob(DRIVER)
        if found:
            return DriverLines(os.path.dirname(found[0]))
        if time.monotonic() >= end:
            return GpioLines()
        time.sleep(0.1)
