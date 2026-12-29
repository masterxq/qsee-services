#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# debian/build.sh [OUT]: build the Debian packages of the committed HEAD in a
# throwaway debian:forky container for this machine's architecture, into OUT
# (default ../qsee-services-deb). The arm64 package comes from GitHub Actions, which
# runs this on an arm64 machine; ARCH=arm64 on another machine emulates arm64
# with qemu-user. Uncommitted changes are not part of the build.
#
# The version is <project version>+git<commit date UTC, YYYYMMDD.HHMMSS>
# .g<commit>, so every later commit builds a higher version.
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH=${ARCH:-$(case $(uname -m) in aarch64) echo arm64 ;; x86_64) echo amd64 ;; *) uname -m ;; esac)}
SUITE=${SUITE:-forky}
OUT=$(mkdir -p "${1:-../qsee-services-deb}" && cd "${1:-../qsee-services-deb}" && pwd)
fail() { echo "build.sh: $*" >&2; exit 1; }

[ -z "$(git status --porcelain --untracked-files=no)" ] \
	|| echo "build.sh: uncommitted changes are left out, building HEAD" >&2
up=$(cat VERSION)
[ -n "$up" ] || fail "no version in VERSION"
stamp=$(TZ=UTC git log -1 --date=format-local:%Y%m%d.%H%M%S --format=%cd HEAD)
rev=$(git rev-parse --short=7 HEAD)
V=$up+git$stamp.g$rev
echo "qsee-services $V for $ARCH"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
S=$W/qsee-services-$V
mkdir -p "$S"
git archive HEAD | tar -x -C "$S"

# This build's changelog entry, dated by the commit
branch=$(git rev-parse --abbrev-ref HEAD)
{
	printf 'qsee-services (%s) %s; urgency=medium\n\n' "$V" "$SUITE"
	printf '  * Build of %s at %s.\n\n' "$branch" "$(git rev-parse HEAD)"
	printf ' -- %s  %s\n\n' "$(sed -n 's/^Maintainer: //p' debian/control)" "$(git log -1 --format=%cD HEAD)"
	cat debian/changelog
} > "$S/debian/changelog"

docker run --rm --platform "linux/$ARCH" -e V="$V" -e HUID="$(id -u)" -e HGID="$(id -g)" \
	-v "$W:/b" -v "$OUT:/out" "debian:$SUITE" sh -c '
set -eu
trap "chown -R \$HUID:\$HGID /out /b" EXIT
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
apt-get update -qq > /tmp/apt.log 2>&1 || { tail -20 /tmp/apt.log; exit 1; }
apt-get install -y -qq --no-install-recommends build-essential dpkg-dev fakeroot ca-certificates xz-utils >> /tmp/apt.log 2>&1 \
	|| { tail -20 /tmp/apt.log; exit 1; }
cd /b/qsee-services-$V
apt-get build-dep -y --arch-only --no-install-recommends ./ >> /tmp/apt.log 2>&1 || { tail -40 /tmp/apt.log; exit 1; }
export DEB_BUILD_OPTIONS="noautodbgsym parallel=$(nproc)"
dpkg-buildpackage --build=source,any -us -uc > /b/build.log 2>&1 || { cp /b/build.log /out/failed_build.log; tail -80 /b/build.log; exit 1; }
cd /b
cp ./*_$V*.deb qsee-services_$V.dsc qsee-services_$V.tar.* qsee-services_$V*.buildinfo /out/
cp build.log /out/qsee-services_${V}_build.log'

cd "$OUT"
deb=qsee-services_${V}_$ARCH.deb
[ -f "$deb" ] || fail "no $deb"
dpkg-deb -c "$deb" > "$W/contents"
for file in libexec/qsee-services/qseecom-supplicant libexec/qsee-services/fetch-firmware lib/gf5288d/gf5288d.py \
		lib/systemd/system/gf5288d.service lib/udev/rules.d/60-gf5288d.rules; do
	grep -q "/usr/$file\$" "$W/contents" || fail "$deb: no $file"
done
# the applications of the secure world are proprietary
if grep -qE '\.(mdt|b[0-9][0-9])$' "$W/contents"; then fail "$deb: contains firmware"; fi
sha256sum -- *_"$V"* > SHA256SUMS."$V"
cp SHA256SUMS."$V" SHA256SUMS
echo "version=$V" > VERSION
cat SHA256SUMS
