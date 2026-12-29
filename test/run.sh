#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests without a phone: simulated applications and a simulated storage device
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PYTHONDONTWRITEBYTECODE=1
sh -n ../src/fetch-firmware
${CC:-cc} -O1 -g -fsanitize=address,undefined -Wno-deprecated-declarations -o "$work/rpmb" rpmb.c -lpthread
"$work/rpmb"
python3 allowed.py
python3 lines.py "$work/lines"
python3 daemon.py "$work/daemon"
python3 backend.py "$work/backend"
