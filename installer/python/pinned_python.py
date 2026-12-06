#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which Python the agent package runs on, and the pinned one it can bring.

Post-quantum key exchange (ROADMAP 28.18): the agent's connection to the
server uses the TLS library its Python was built with, and only OpenSSL 3.5
or later (or LibreSSL 4.3 or later) can negotiate X25519MLKEM768.  So a
package uses the operating system's own Python where that Python is new
enough AND links such a library, and bundles a pinned python-build-standalone
build (with OpenSSL 3.5) everywhere else.  The decision is made at build time
by asking the build environment's own Python -- no hand-kept list of OS
releases -- so as old releases leave support, fewer packages bundle.

    pinned_python.py decide [--python /usr/bin/python3]
        prints "system" or "bundle" (and why, on stderr)
    pinned_python.py fetch --dest DIR [--triple T] [--from DIR]
        unpacks the pinned build into DIR/python, verified by sha256; with
        --from, the archive comes from that directory (a source package that
        carries it: Launchpad and OBS build with no network), else from the
        python-build-standalone release.
    pinned_python.py version
        prints the pinned Python's minor version (the wheels' ABI)
    pinned_python.py archive [--triple T]
        prints the archive file name
    pinned_python.py download --dest DIR [--triple T]
        puts the verified archive in DIR (vendoring it into a source package)

Standard library only: it runs on every build host before anything else.
"""

import argparse
import hashlib
import os
import platform
import re
import shutil

# Runs a named interpreter with fixed code, never a shell.
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import urllib.request

# One pin for every platform (macOS's install-python-macos.sh holds the same
# tag and version; a test keeps them together).
PBS_TAG = "20261110"
PBS_PYTHON = "3.12.16"
PBS_URL = (
    "https://github.com/astral-sh/python-build-standalone/releases/download/" + PBS_TAG
)
# From SHA256SUMS of release PBS_TAG.  Every build carries OpenSSL 3.5.
SHA256 = {
    "x86_64-unknown-linux-gnu": "6a9e62dad033790aef722dbd370e0ce76ce17b73627ba3ae679f537049350b39",
    "aarch64-unknown-linux-gnu": "b6a41defec4975d94b4ff1950236e7383e5c02ba40ea48c9ec33c66087a35aab",
    "ppc64le-unknown-linux-gnu": "51cd1c86949dfeb5e8afc6019e6049779ec5b63f6706619f79bc46c179c6454d",
    "s390x-unknown-linux-gnu": "7fa92933a7fc0a4db002188010eadffec9fe60fb337bb1dfe4b65a7d93ee1661",
    "riscv64-unknown-linux-gnu": "bda9b504221e23b7670a20bcacfa989273cfdc20dfda7d9e4d441c44fd83fd6f",
    "aarch64-apple-darwin": "2f11b8aa3726bdbd87dd9eb76568412faddf4f47e26913fa45d6a2e424972acd",
    "x86_64-apple-darwin": "b78a4c479f1964ec484880bee567568266f68da102269fb93a05fe8716b45f91",
    "x86_64-pc-windows-msvc": "355ee61b8207b91574491b1c6dc9b0ebb4408fc56bfafe498f3ef439314b52dc",
    "aarch64-pc-windows-msvc": "c1b334c7b1db8f962b37a333d8362cab0ba7ebda1a7cce917fae56a1e0c8cbe7",
}
MIN_PYTHON = (3, 10)

_MACHINES = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Linux", "amd64"): "x86_64-unknown-linux-gnu",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("Linux", "arm64"): "aarch64-unknown-linux-gnu",
    ("Linux", "ppc64le"): "ppc64le-unknown-linux-gnu",
    ("Linux", "ppc64el"): "ppc64le-unknown-linux-gnu",
    ("Linux", "s390x"): "s390x-unknown-linux-gnu",
    ("Linux", "riscv64"): "riscv64-unknown-linux-gnu",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Windows", "amd64"): "x86_64-pc-windows-msvc",
    ("Windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("Windows", "arm64"): "aarch64-pc-windows-msvc",
}

_LIBRARY = re.compile(r"^(OpenSSL|LibreSSL) (\d+)\.(\d+)")


def library_capable(version_text: str) -> bool:
    """OpenSSL 3.5+ or LibreSSL 4.3+ (``ssl.OPENSSL_VERSION``)."""
    found = _LIBRARY.match(version_text.strip())
    if not found:
        return False
    name, major, minor = found.group(1), int(found.group(2)), int(found.group(3))
    floor = (3, 5) if name == "OpenSSL" else (4, 3)
    return (major, minor) >= floor


def probe(python: str):
    """``(version tuple, ssl.OPENSSL_VERSION)`` of an interpreter, or None."""
    code = "import ssl,sys;print(sys.version_info[0],sys.version_info[1]);print(ssl.OPENSSL_VERSION)"
    try:
        done = subprocess.run(  # nosec B603
            [python, "-I", "-c", code],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = done.stdout.splitlines()
    if done.returncode != 0 or len(lines) < 2:
        return None
    major, minor = (int(part) for part in lines[0].split())
    return (major, minor), lines[1]


def decide(python: str):
    """``("system" | "bundle", reason)`` for this build environment."""
    found = probe(python)
    if found is None:
        return "bundle", f"{python} is not a working Python with ssl"
    version, library = found
    if version < MIN_PYTHON:
        return (
            "bundle",
            f"{python} is Python {version[0]}.{version[1]}, older than 3.10",
        )
    if not library_capable(library):
        return "bundle", (
            f"{python} links {library}: no post-quantum key exchange "
            "(needs OpenSSL 3.5+ or LibreSSL 4.3+)"
        )
    return "system", f"{python} is Python {version[0]}.{version[1]} with {library}"


def host_triple(system=None, machine=None):
    """The pinned build's name for this machine, or None (none is built)."""
    key = (system or platform.system(), (machine or platform.machine()).lower())
    return _MACHINES.get(key)


def archive_name(triple: str) -> str:
    return f"cpython-{PBS_PYTHON}+{PBS_TAG}-{triple}-install_only_stripped.tar.gz"


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_members(archive: tarfile.TarFile, dest: str):
    """Refuse anything that would land outside ``dest``."""
    root = os.path.realpath(dest)
    for member in archive.getmembers():
        target = os.path.realpath(os.path.join(dest, member.name))
        if target != root and not target.startswith(root + os.sep):
            raise ValueError(f"unsafe path in the archive: {member.name}")
        if member.islnk() or member.issym():
            link = os.path.realpath(
                os.path.join(os.path.dirname(target), member.linkname)
            )
            if not link.startswith(root + os.sep):
                raise ValueError(f"unsafe link in the archive: {member.name}")
        yield member


def _verified_archive(triple: str, work: str, source_dir=None) -> str:
    """The pinned archive for ``triple`` in ``work``, its sha256 checked."""
    expected = SHA256.get(triple)
    if not expected:
        raise ValueError(f"no pinned Python is built for {triple}")
    name = archive_name(triple)
    archive = os.path.join(work, name)
    if source_dir:
        shutil.copyfile(os.path.join(source_dir, name), archive)
    else:
        url = f"{PBS_URL}/{name}"  # a fixed https URL
        response = urllib.request.urlopen(url, timeout=120)  # nosec B310
        with response, open(archive, "wb") as handle:
            shutil.copyfileobj(response, handle)
    actual = _sha256(archive)
    if actual != expected:
        raise ValueError(f"{name} has sha256 {actual}, expected {expected}")
    return archive


def download(dest: str, triple: str) -> str:
    """Put the verified archive in ``dest`` (a source package's vendor/python)."""
    os.makedirs(dest, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        archive = _verified_archive(triple, work)
        target = os.path.join(dest, os.path.basename(archive))
        shutil.move(archive, target)
    return target


def fetch(dest: str, triple: str, source_dir=None) -> str:
    """Unpack the pinned build into ``dest/python``; returns its python3."""
    with tempfile.TemporaryDirectory() as work:
        archive = _verified_archive(triple, work, source_dir)
        os.makedirs(dest, exist_ok=True)
        unpacked = os.path.join(work, "unpacked")
        os.makedirs(unpacked)
        with tarfile.open(archive, "r:gz") as tar:
            members = _safe_members(tar, unpacked)  # every path checked
            # Every member is checked above; "tar" keeps the build's own
            # permissions (and quiets the RuntimeWarning of Pythons that
            # changed the default filter, as Red Hat's did).
            extra = {"filter": "tar"} if hasattr(tarfile, "tar_filter") else {}
            tar.extractall(unpacked, members=members, **extra)  # nosec B202
        target = os.path.join(dest, "python")
        if os.path.exists(target):
            shutil.rmtree(target)
        shutil.move(os.path.join(unpacked, "python"), target)
    with open(
        os.path.join(target, ".sysmanage-agent-python"), "w", encoding="utf-8"
    ) as stamp:
        stamp.write(os.path.basename(archive) + "\n")
    return interpreter(target, triple)


def interpreter(root: str, triple: str) -> str:
    """The unpacked build's interpreter: Windows builds keep it at the top."""
    if "windows" in triple:
        return os.path.join(root, "python.exe")
    return os.path.join(root, "bin", "python3")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    decide_cmd = sub.add_parser("decide")
    decide_cmd.add_argument("--python", default="python3")
    fetch_cmd = sub.add_parser("fetch")
    fetch_cmd.add_argument("--dest", required=True)
    fetch_cmd.add_argument("--triple")
    fetch_cmd.add_argument("--from", dest="source_dir")
    sub.add_parser("version")
    archive_cmd = sub.add_parser("archive")
    archive_cmd.add_argument("--triple")
    download_cmd = sub.add_parser("download")
    download_cmd.add_argument("--dest", required=True)
    download_cmd.add_argument("--triple")
    args = parser.parse_args(argv)

    if args.command == "decide":
        choice, reason = decide(args.python)
        print(choice)
        print(f"pinned_python: {choice}: {reason}", file=sys.stderr)
        return 0
    if args.command == "version":
        print(PBS_PYTHON.rsplit(".", 1)[0])  # the wheels' ABI, e.g. 3.12
        return 0
    triple = args.triple or host_triple()
    if not triple:
        print(
            f"pinned_python: no pinned Python for {platform.system()} {platform.machine()}",
            file=sys.stderr,
        )
        return 1
    if args.command == "archive":
        print(archive_name(triple))
        return 0
    try:
        if args.command == "download":
            print(download(args.dest, triple))
        else:
            print(fetch(args.dest, triple, args.source_dir))
    except (OSError, ValueError) as error:
        print(f"pinned_python: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
