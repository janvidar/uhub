#!/usr/bin/env bash
#
# Run an unpacked binary package on its own platform: start the hub with the
# configuration it ships, and check the TLS it offers.
#
#   Usage: scripts/smoke-binary-dist.sh <package directory>
#
# RUN is put before each command, e.g. RUN=wine for a Windows package on Linux.

set -euo pipefail

die() { printf 'smoke-binary-dist: error: %s\n' "$*" >&2; exit 1; }

cd "${1:?usage: $0 <package directory>}"
RUN=${RUN:-}
EXE=
[ -f bin/uhub.exe ] && EXE=.exe

$RUN "./bin/uhub$EXE" -V
# Exercises SQLite and the CRT startup path, not merely that a file exists.
$RUN "./bin/uhub-passwd$EXE" etc/users.db create
$RUN "./bin/uhub-passwd$EXE" etc/users.db add tester secret admin
# The seeder needs an account on a hub, so only its start-up is checked here.
$RUN "./bin/uhub-seeder$EXE" -V
$RUN "./bin/uhub-seeder$EXE" -C -c etc/uhub-seeder.conf

$RUN "./bin/uhub$EXE" -c etc/uhub.conf >smoke.log 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 30); do
	grep -q 'Connect address' smoke.log && break
	kill -0 $pid 2>/dev/null || break
	sleep 1
done
cat smoke.log
kill -0 $pid 2>/dev/null || die "the hub did not stay up"
grep -q 'Enabling TLS (OpenSSL 3\.5\.' smoke.log || die "the hub is not using OpenSSL 3.5"

# A handshake, where the runner's own openssl knows the post-quantum hybrid.
if openssl list -tls-groups 2>/dev/null | grep -q X25519MLKEM768; then
	openssl s_client -connect 127.0.0.1:1511 </dev/null >smoke-tls.log 2>&1 || true
	grep -q 'X25519MLKEM768' smoke-tls.log || { cat smoke-tls.log; die "no post-quantum key exchange"; }
	echo "negotiated X25519MLKEM768"
else
	echo "skipped the handshake: this openssl has no X25519MLKEM768"
fi
