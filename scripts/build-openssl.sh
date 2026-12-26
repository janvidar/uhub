#!/usr/bin/env bash
#
# Cross-compile the static OpenSSL that the binary packages link.
#
# The LibreSSL that "zig build" bundles has no post-quantum key exchange or
# signatures, so the packages use OpenSSL 3.5 (LTS) instead. This drives
# OpenSSL's own build system with "zig cc" as the compiler, so any host with
# zig, perl and make can build every platform.
#
#   Usage: scripts/build-openssl.sh <platform> <prefix>
#   Platforms: as in scripts/make-binary-dist.sh
#   Output: <prefix>/{include,lib/libssl.a,lib/libcrypto.a,LICENSE.txt}
#
# Then: zig build -Dtarget=<target> -Dopenssl-dir=<prefix>

set -euo pipefail

# Change the two together; the checksum is the .sha256 file of the release.
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

die()  { printf 'build-openssl: error: %s\n' "$*" >&2; exit 1; }
note() { printf 'build-openssl: %s\n' "$*" >&2; }

if [ "${1:-}" = "--version" ]; then
	echo "$OPENSSL_VERSION"
	exit 0
fi

PLATFORM=${1:-} PREFIX=${2:-}
[ -n "$PLATFORM" ] && [ -n "$PREFIX" ] || die "usage: $0 <platform> <prefix>"

# The zig targets must match those in make-binary-dist.sh. SSLDIR is where the
# library looks for the system's trusted certificates and its openssl.cnf. On
# Windows it must be a directory only an administrator can write to.
SSLDIR=/etc/ssl
EXTRA_CFLAGS=
case "$PLATFORM" in
	linux-x86_64)   ZIG_TARGET=x86_64-linux-gnu.2.28  OSSL_TARGET=linux-x86_64 ;;
	linux-aarch64)  ZIG_TARGET=aarch64-linux-gnu.2.28 OSSL_TARGET=linux-aarch64 ;;
	macos-x86_64)   ZIG_TARGET=x86_64-macos           OSSL_TARGET=darwin64-x86_64-cc ;;
	macos-aarch64)  ZIG_TARGET=aarch64-macos          OSSL_TARGET=darwin64-arm64-cc ;;
	windows-x86_64)
		ZIG_TARGET=x86_64-windows-gnu OSSL_TARGET=mingw64
		SSLDIR="C:/Program Files/Common Files/SSL"
		# For this target zig cc (0.17.0) exits 1, printing nothing, when a
		# file compiles with a warning.
		EXTRA_CFLAGS=-w
		;;
	*) die "unknown platform: $PLATFORM" ;;
esac

for tool in zig perl make curl tar; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool not found in PATH"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tarball="openssl-$OPENSSL_VERSION.tar.gz"
note "fetching $tarball"
curl -fsSL -o "$work/$tarball" \
	"https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/$tarball"
if command -v sha256sum >/dev/null 2>&1; then
	sum=$(sha256sum "$work/$tarball")
else
	sum=$(shasum -a 256 "$work/$tarball")
fi
[ "${sum%% *}" = "$OPENSSL_SHA256" ] || die "$tarball: checksum mismatch"
tar xzf "$work/$tarball" -C "$work"

# Wrappers, because OpenSSL wants each tool to be a single word. They are found
# through PATH: the compiler's name is compiled in, and must not contain the
# temporary directory.
mkdir "$work/tools"
printf '#!/bin/sh\nexec zig cc -target %s %s "$@"\n' "$ZIG_TARGET" "$EXTRA_CFLAGS" >"$work/tools/uhub-cc"
printf '#!/bin/sh\nexec zig ar "$@"\n'     >"$work/tools/uhub-ar"
printf '#!/bin/sh\nexec zig ranlib "$@"\n' >"$work/tools/uhub-ranlib"
chmod +x "$work"/tools/*
export PATH="$work/tools:$PATH"

# The compiled-in build date; the commit's, so a rebuild gives the same bytes.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD 2>/dev/null || echo 0)
fi
export SOURCE_DATE_EPOCH

# Nothing here is loaded at run time: no shared libraries, provider modules or
# engines. -fPIC since the archives are linked into the plugins too.
cd "$work/openssl-$OPENSSL_VERSION"
log="$work/log"
note "building OpenSSL $OPENSSL_VERSION for $PLATFORM ($ZIG_TARGET)"
if ! {
	CC=uhub-cc AR=uhub-ar RANLIB=uhub-ranlib RC=true ./Configure "$OSSL_TARGET" \
		no-shared no-module no-dso no-engine no-legacy no-tests no-apps no-docs \
		--prefix=/usr/local --libdir=lib --openssldir="$SSLDIR" -fPIC &&
	make -j"${JOBS:-$(getconf _NPROCESSORS_ONLN)}" build_libs &&
	make install_dev DESTDIR="$work/out"
} >"$log" 2>&1; then
	tail -n 40 "$log" >&2
	die "the OpenSSL build failed"
fi

mkdir -p "$PREFIX"
rm -rf "$PREFIX/include" "$PREFIX/lib"
cp -R "$work/out/usr/local/include" "$work/out/usr/local/lib" "$PREFIX/"
# Last, so its presence marks a complete prefix.
cp LICENSE.txt "$PREFIX/LICENSE.txt"
note "installed in $PREFIX"
