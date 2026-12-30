# qsee-services

Services for the Qualcomm secure world (QSEE) of phones running mainline Linux, without parts of Android. The first device
is the OnePlus 6, the first application its Goodix GF5288 fingerprint sensor.

| Part | What it does |
|---|---|
| `qseecom-supplicant` | serves the callbacks of the applications in the secure world: files, replay protected storage (RPMB), time; keeps the fingerprint application loaded |
| `gf5288d` | drives the fingerprint sensor through its application, for the driver `lisbonfpc` of libfprint in [pocket-debs](https://github.com/masterxq/pocket-debs) |
| `gf5288d`, sockets for keyhold | Gatekeeper, keys and the finger sensor for the backend `android-tee` of [keyhold](https://github.com/masterxq/keyhold): PIN and keys in the secure world |
| `fetch-firmware` | copies the applications from the modem partition of the phone, which is only read |

    fprintd - libfprint (lisbonfpc) - /run/gf5288d/socket -------- gf5288d - /dev/tee* ----- kernel - secure world
    keyhold - /run/gf5288d/{gatekeeper,keymaster,finger}.sock ---'     qseecom-supplicant - /dev/teepriv* -'

The kernel needs the driver `CONFIG_TEE_QSEECOM` ([masterxq/linux](https://github.com/masterxq/linux)). A udev rule starts the
services when its device appears. With `CONFIG_ONEPLUS_FINGERPRINT` a touch also wakes the phone from sleep, whether or
not a finger is asked for: the lock screen watches `interrupts` of the driver and says why a finger does not unlock.

## What stays on the phone

Images and templates of fingers never leave the secure world; what it stores in files is sealed. The files are below
`/var/lib/qseecom-supplicant`, the calibration of the sensor too. The persist partition of Android is not used.

**RPMB** is shared with Android and its changes are permanent. The secure world lets a finger be enrolled only with a token of
its Gatekeeper, so the first enrollment adds one password of the service itself there, under a user number Android does not
use. Later enrollments use it again. The supplicant refuses writes at any other time but commands to Gatekeeper, and always
the command that sets the key of the storage. The commands the services may send to the secure world are lists in
`keymaster.py` and `goodix.py`.

## PIN and keys

The messages are described at the top of `keyhold.py` and `gf5288d.py`.

- **Gatekeeper** keeps one record for each enrollment in RPMB, in a table of 184 that it shares with Android. The numbers of
  keyhold are mapped to 21475 to 99999, always the same way; there is room for the user IDs up to 19625, others are refused. A
  factory reset of Android may delete the records of all.
- **Without RPMB** Gatekeeper would work from memory, with a count of wrong passwords that a reboot resets, and could damage
  the table later. The service finds that out before the first command after a boot, with a number of its own, and uses
  Gatekeeper no more until the next boot then.
- **Keys** are AES-256-GCM keys that only decrypt, each time with a new token of the PIN or a finger. They are bound to the phone
  and to its boot loader being unlocked, and to the version and patch level in the header of the boot image: these have to stay 0,
  as `mkbootimg` leaves them. Nothing of the keys is stored in the secure world.
- **The sensor** goes to the lock screen first. If it fails, PIN and keys work without it.

## Building

    test/run.sh               tests against simulated applications and a simulated storage device
    debian/build.sh           the Debian package, in a container

GPL-2.0-only. Derived from [magdesign/GF5288](https://github.com/magdesign/GF5288), whose supplicant is by
[Henry Hiles](https://git.federated.nexus/Henry-Hiles/qseecom-supplicant), with parts of
[wrobelda/goodix-fp-spi-linux](https://github.com/wrobelda/goodix-fp-spi-linux) by Dawid Wróbel. The applications of the
secure world are proprietary and not included.
