#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The x86_64 macOS wheels PyPI does not publish at the locked versions
# (ROADMAP 28.35): bcrypt and cryptography for the agent and the server,
# argon2-cffi-bindings and cbor2 for the server.  Built on an arm64 Mac for
# x86_64 the way the Pro+ engines are (ARCHFLAGS="-arch x86_64"), with
# CARGO_BUILD_TARGET and _PYTHON_HOST_PLATFORM set as cibuildwheel sets them
# for this cross build, and cryptography linked to a static OpenSSL as its
# own release wheels are.  Then every wheel is installed into the pinned x86_64
# Python under Rosetta and smoke-tested (smoke.py).
#
#   build.sh OUT LOCK...
#
#   OUT   receives the wheels, macos-x86_64-wheels.json (which locked source
#         archive each wheel was built from, with both its digests, and the
#         toolchain) and a .sha256 / .sha512 beside every file
#   LOCK  requirements-lock.txt (and requirements-lock-pip.txt)
#
# What is built is what has no wheel for macOS x86_64 at the locked version
# (scripts/airgap_wheels.py missing), from the locked source archive (pip
# --require-hashes, then both digests checked), with the build tools of
# requirements-lock-build.txt (--build-constraint).  The Python is the one the
# .pkg installs (the product's install-python-macos.sh: version and SHA-256),
# OpenSSL the one installer/bsd-python/pins names, Rust and rustup from
# installer/macos-wheels/pins.  Downloads and builds are cached in
# $MACOS_WHEELS_CACHE (default ~/.cache/sysmanage-macos-wheels), never in /tmp.
# Used by .github/workflows/macos-x86_64-wheels.yml; same file in sysmanage and
# sysmanage-agent.
set -eu

die() {
	echo "build.sh: $*" >&2
	exit 1
}

[ "$#" -ge 2 ] || die "usage: $0 OUT LOCK..."
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || die "run this on an arm64 Mac"
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=/dev/null
. "$ROOT/installer/bsd-python/pins"
# shellcheck source=/dev/null
. "$ROOT/installer/bsd-python/digests.sh"
# shellcheck source=/dev/null
. "$HERE/pins"
OUT=$1
shift
CACHE=${MACOS_WHEELS_CACHE:-$HOME/.cache/sysmanage-macos-wheels}
DT=$MACOS_WHEELS_DEPLOYMENT_TARGET
mkdir -p "$CACHE" "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d "$CACHE/work.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# The product's pinned Python helper: its version, tag and SHA-256s.
HELPER=$ROOT/installer/macos-python/install-python-macos.sh
[ -f "$HELPER" ] || HELPER=$ROOT/installer/python/install-python-macos.sh
HELPER_TAG=$(sed -n 's/^PBS_TAG="\([0-9]*\)".*/\1/p' "$HELPER")
HELPER_PYTHON=$(sed -n 's/^PBS_PYTHON="\([0-9.]*\)".*/\1/p' "$HELPER")
[ -n "$HELPER_TAG" ] && [ -n "$HELPER_PYTHON" ] || die "no PBS_TAG / PBS_PYTHON in $HELPER"

# fetch URL FILE SHA256 [SHA512]: FILE in the cache, matching its digest(s).
fetch() {
	_f=$CACHE/$2
	if [ -n "${4:-}" ]; then
		digests_match "$_f" "$3" "$4" && return 0
	elif [ -f "$_f" ] && [ "$(digest_of sha256 "$_f")" = "$3" ]; then
		return 0
	fi
	curl --proto "=https" --tlsv1.2 -fsSL --retry 3 -o "$_f.part" "$1"
	if [ -n "${4:-}" ]; then
		digests_verify "$2" "$_f.part" "$3" "$4" || die "$2 is not the pinned file"
	else
		[ "$(digest_of sha256 "$_f.part")" = "$3" ] || die "$2: SHA-256 is not the pinned one"
	fi
	mv "$_f.part" "$_f"
}

# python_for TRIPLE: the pinned Python for TRIPLE, unpacked in the cache.
python_for() {
	_sum=$(grep -A1 "TRIPLE=\"$1\"" "$HELPER" | sed -n 's/.*SHA256="\([0-9a-f]\{64\}\)".*/\1/p')
	_archive="cpython-$HELPER_PYTHON+$HELPER_TAG-$1-install_only_stripped.tar.gz"
	_dir=$CACHE/python-$HELPER_PYTHON-$HELPER_TAG-$1
	if [ ! -x "$_dir/python/bin/python3" ]; then
		fetch "https://github.com/astral-sh/python-build-standalone/releases/download/$HELPER_TAG/$_archive" \
			"$_archive" "$_sum"
		rm -rf "$_dir" && mkdir -p "$_dir"
		tar -xzf "$CACHE/$_archive" -C "$_dir"
	fi
	echo "$_dir/python/bin/python3"
}

# Rust: rustup by version and both digests, the pinned toolchain with the
# x86_64 standard library, all under the cache (nothing in ~/.cargo).
rust() {
	export CARGO_HOME="$CACHE/cargo" RUSTUP_HOME="$CACHE/rustup"
	if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
		fetch "$RUSTUP_URL" "rustup-init-$RUSTUP_VERSION" "$RUSTUP_SHA256" "$RUSTUP_SHA512"
		chmod +x "$CACHE/rustup-init-$RUSTUP_VERSION"
		"$CACHE/rustup-init-$RUSTUP_VERSION" -y --profile minimal \
			--default-toolchain none --no-modify-path >&2
	fi
	"$CARGO_HOME/bin/rustup" toolchain install "$MACOS_RUST_TOOLCHAIN" \
		--profile minimal --target x86_64-apple-darwin >&2
	export RUSTUP_TOOLCHAIN="$MACOS_RUST_TOOLCHAIN" PATH="$CARGO_HOME/bin:$PATH"
}

# OpenSSL for x86_64, static (no-shared), as cryptography's macOS release
# wheels link it: nothing for the wheel to find on the target.  The paths
# OpenSSL compiles in (its configuration file, engines, modules) are under
# /var/empty, which only root can write: a build-host path such as
# /Users/runner/... could be created by any user of the target Mac and would
# then feed the library a configuration.  Installed with DESTDIR.
OPENSSL_PREFIX=/var/empty/sysmanage-openssl
OPENSSL_OPTIONS="no-shared no-module no-engine no-comp no-apps no-docs no-tests"
openssl_x86_64() {
	# A cached build is reused only for the same version, target and options.
	STAGE=$CACHE/openssl-$OPENSSL_VERSION-x86_64-$DT-$(echo "$OPENSSL_PREFIX $OPENSSL_OPTIONS" | cksum | cut -d' ' -f1)
	SSL=$STAGE$OPENSSL_PREFIX
	[ -f "$STAGE/.built" ] && return 0
	fetch "$OPENSSL_URL" "openssl-$OPENSSL_VERSION.tar.gz" "$OPENSSL_SHA256" "$OPENSSL_SHA512"
	rm -rf "$STAGE" "$WORK/openssl-$OPENSSL_VERSION"
	tar -xzf "$CACHE/openssl-$OPENSSL_VERSION.tar.gz" -C "$WORK"
	(
		cd "$WORK/openssl-$OPENSSL_VERSION"
		# shellcheck disable=SC2086  # OPENSSL_OPTIONS is several options
		MACOSX_DEPLOYMENT_TARGET=$DT ./Configure darwin64-x86_64-cc $OPENSSL_OPTIONS \
			"-mmacosx-version-min=$DT" --prefix="$OPENSSL_PREFIX" \
			--openssldir=/var/empty --libdir=lib >&2
		make -j "$(sysctl -n hw.ncpu)" >&2
		make install_sw DESTDIR="$STAGE" >&2
	)
	lipo -archs "$SSL/lib/libcrypto.a" | grep -qx x86_64 || die "OpenSSL is not x86_64"
	touch "$STAGE/.built"
}

# check_wheel FILE: an x86_64-only wheel; cryptography with no OpenSSL
# library to load.
check_wheel() {
	rm -rf "$WORK/unzip" && mkdir "$WORK/unzip"
	(cd "$WORK/unzip" && unzip -q "$1")
	find "$WORK/unzip" -name '*.so' | while read -r so; do
		[ "$(lipo -archs "$so")" = x86_64 ] || die "$(basename "$1"): $so is $(lipo -archs "$so")"
		if otool -L "$so" | grep -E 'lib(ssl|crypto)[.0-9]*dylib'; then
			die "$(basename "$1"): $so links a shared OpenSSL"
		fi
	done
}

ARM_PY=$(python_for aarch64-apple-darwin)
X86_PY=$(python_for x86_64-apple-darwin)
"$ARM_PY" -m venv "$WORK/venv"
PY=$WORK/venv/bin/python
"$PY" -m pip install --quiet --disable-pip-version-check --require-hashes \
	-r "$ROOT/requirements-lock-pip.txt"

"$PY" -I "$ROOT/scripts/airgap_wheels.py" missing "$@" "$WORK/missing.txt" \
	--target macos-x86_64 --python "$HELPER_PYTHON" --keep "$WORK/have"
NAMES=$(sed -n 's/^\([A-Za-z0-9._-]*\)==.*/\1/p' "$WORK/missing.txt" | paste -sd, -)
# What these wheels are built from (reuse.py key): recorded, so a later
# release with the same key reuses them without a Mac.
KEY=$("$PY" -I "$HERE/reuse.py" key "$ROOT" "$WORK/missing.txt")
rm -f "$OUT"/*.whl "$OUT"/*.sha256 "$OUT"/*.sha512
if [ -z "$NAMES" ]; then
	echo "build.sh: every locked project has an x86_64 macOS wheel; nothing to build"
	"$PY" -I "$HERE/record.py" "$OUT" "$WORK/none" "$HELPER_PYTHON" "$OPENSSL_VERSION" \
		"$MACOS_RUST_TOOLCHAIN" "$DT" "$KEY"
	exit 0
fi
echo "build.sh: building $NAMES for macOS x86_64 (CPython $HELPER_PYTHON)"
rust
openssl_x86_64

# The locked source archives, each held to both digests.
BUILD_LOCK=$ROOT/requirements-lock-build.txt
"$PY" -m pip download --quiet --disable-pip-version-check --no-deps \
	--require-hashes --no-binary "$NAMES" --build-constraint "$BUILD_LOCK" \
	-d "$WORK/sdist" -r "$WORK/missing.txt"
"$PY" -I "$ROOT/scripts/requirements_lock.py" verify "$WORK/sdist" "$@"

# The cross build.  CFLAGS=-g0: no debug info in the extensions.
env ARCHFLAGS="-arch x86_64" _PYTHON_HOST_PLATFORM="macosx-$DT-x86_64" \
	MACOSX_DEPLOYMENT_TARGET="$DT" CARGO_BUILD_TARGET=x86_64-apple-darwin \
	CMAKE_OSX_ARCHITECTURES=x86_64 OPENSSL_DIR="$SSL" OPENSSL_STATIC=1 \
	CFLAGS=-g0 \
	"$PY" -m pip wheel --disable-pip-version-check --no-cache-dir --no-deps --require-hashes \
	--no-binary "$NAMES" --build-constraint "$BUILD_LOCK" \
	--find-links "$WORK/sdist" -w "$WORK/built" -r "$WORK/missing.txt"
for whl in "$WORK"/built/*.whl; do
	check_wheel "$whl"
done

# Installed into the pinned x86_64 Python under Rosetta, with the published
# wheels of their dependencies, and exercised.
if [ "${MACOS_WHEELS_NO_SMOKE:-0}" != 1 ]; then
	arch -x86_64 /usr/bin/true 2>/dev/null || die "Rosetta is not installed: softwareupdate --install-rosetta"
	arch -x86_64 "$X86_PY" -m venv "$WORK/smoke"
	set -- "$WORK"/built/*.whl
	for dep in cffi pycparser; do
		for whl in "$WORK"/have/"$dep"-*.whl; do
			[ -f "$whl" ] && set -- "$@" "$whl"
		done
	done
	arch -x86_64 "$WORK/smoke/bin/python" -m pip install --quiet \
		--disable-pip-version-check --no-index --no-deps "$@"
	arch -x86_64 "$WORK/smoke/bin/python" -I "$HERE/smoke.py" "$OPENSSL_VERSION"
fi

cp "$WORK"/built/*.whl "$OUT"/
"$PY" -I "$HERE/record.py" "$OUT" "$WORK/sdist" "$HELPER_PYTHON" "$OPENSSL_VERSION" \
	"$MACOS_RUST_TOOLCHAIN" "$DT" "$KEY"
ls -l "$OUT"
