# qsee-services

Services for the Qualcomm secure world (QSEE) of phones running mainline Linux, without parts of Android. The first device
is the OnePlus 6, the first application its Goodix GF5288 fingerprint sensor.

| Part | What it does |
|---|---|
| `qseecom-supplicant` | serves the callbacks of the applications in the secure world: files, replay protected storage (RPMB), time; keeps the fingerprint application loaded |
| `gf5288d` | drives the fingerprint sensor through its application, for the driver `lisbonfpc` of libfprint in [pocket-debs](https://github.com/masterxq/pocket-debs) |
| `fetch-firmware` | copies the applications from the modem partition of the phone, which is only read |

    fprintd - libfprint (lisbonfpc) - /run/gf5288d/socket - gf5288d - /dev/tee* ----- kernel - secure world
                                                       qseecom-supplicant - /dev/teepriv* -'

The kernel needs the driver `CONFIG_TEE_QSEECOM` ([masterxq/linux](https://github.com/masterxq/linux)). A udev rule starts the
services when its device appears. With `CONFIG_ONEPLUS_FINGERPRINT` a touch also wakes the phone from sleep.

## What stays on the phone

Images and templates of fingers never leave the secure world; what it stores in files is sealed. The files are below
`/var/lib/qseecom-supplicant`, the calibration of the sensor too. The persist partition of Android is not used.

**RPMB** is shared with Android and its changes are permanent. The secure world lets a finger be enrolled only with a token of
its Gatekeeper, so the first enrollment adds one password of the service itself there, under a user number Android does not
use. Later enrollments use it again. The supplicant refuses writes at any other time, and always the command that sets the
key of the storage. The commands the services may send to the secure world are lists in `keymaster.py` and `goodix.py`.

## Building

    test/run.sh               tests against simulated applications and a simulated storage device
    debian/build.sh           the Debian package, in a container

GPL-2.0-only. Derived from [magdesign/GF5288](https://github.com/magdesign/GF5288), whose supplicant is by
[Henry Hiles](https://git.federated.nexus/Henry-Hiles/qseecom-supplicant), with parts of
[wrobelda/goodix-fp-spi-linux](https://github.com/wrobelda/goodix-fp-spi-linux) by Dawid Wróbel. The applications of the
secure world are proprietary and not included.
