#!/bin/sh
# SPDX-License-Identifier: CC0-1.0
#
# Builds the server for a Linux machine and packs what installing it needs: OUT.tar.gz holds one
# folder, kinfold-server, with kinfold, kinfold-web, the files of deploy/ that go on the machine,
# and the license. The programs are static, so they run on any distribution. check.sh installs from
# this package, and the Server build workflow puts it in a draft release.
#
# usage: deploy/package.sh OUT.tar.gz [ARCH]    (ARCH: amd64, the default, or arm64)
set -eu
out=$(realpath "$1")
arch=${2:-amd64}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/kinfold-server/deploy"
cd "$here/.."
for program in kinfold kinfold-web; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$work/kinfold-server/$program" "./cmd/$program"
done
cp "$here"/*.service "$here/kinfold-backup.cron" "$here/Caddyfile" "$here/nginx.conf" "$work/kinfold-server/deploy/"
cp "$here/../../LICENSES/AGPL-3.0-or-later.txt" "$work/kinfold-server/LICENSE.txt"
tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX -czf "$out" kinfold-server
