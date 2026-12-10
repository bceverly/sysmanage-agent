#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Does a BSD release need the package's own Python?  Prints system or bundle.

ROADMAP 28.18: the BSD packages carry a private Python (build-runtime.sh)
only where the release's own cannot negotiate post-quantum key exchange --
the same question the .deb, RPM and Alpine builds ask (the agent's
installer/python/pinned_python.py decide).  The release job runs this in a
VM of each release, so no list of releases is kept by hand: as old releases
leave support, fewer packages bundle.  FreeBSD 14 and NetBSD 10 link
OpenSSL 3.0 (bundle); FreeBSD 15's base OpenSSL is 3.5 (system).

Usage: decide.py [--python python3.12] [--min 3.11]
"""

import argparse
import re
import subprocess  # nosec B404  # probes a local interpreter, fixed args
import sys

LIBRARY = re.compile(r"^(OpenSSL|LibreSSL) (\d+)\.(\d+)")
PROBE = (
    "import ssl,sys;print(sys.version_info[0],sys.version_info[1]);"
    "print(ssl.OPENSSL_VERSION)"
)


def library_capable(version_text: str) -> bool:
    """OpenSSL 3.5+ or LibreSSL 4.3+ (``ssl.OPENSSL_VERSION``)."""
    found = LIBRARY.match(version_text.strip())
    if not found:
        return False
    name, major, minor = found.group(1), int(found.group(2)), int(found.group(3))
    floor = (3, 5) if name == "OpenSSL" else (4, 3)
    return (major, minor) >= floor


def probe(python: str):
    """``((major, minor), ssl.OPENSSL_VERSION)`` of an interpreter, or None."""
    try:
        done = subprocess.run(  # nosec B603
            [python, "-I", "-c", PROBE],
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


def decide(python: str, minimum=(3, 11), found=None):
    """``("system" | "bundle", reason)``."""
    found = found if found is not None else probe(python)
    if found is None:
        return "bundle", f"{python} is not a working Python with ssl"
    version, library = found
    if version < minimum:
        return "bundle", (
            f"{python} is Python {version[0]}.{version[1]}, older than "
            f"{minimum[0]}.{minimum[1]}"
        )
    if not library_capable(library):
        return "bundle", (
            f"{python} links {library}: no post-quantum key exchange "
            "(needs OpenSSL 3.5+ or LibreSSL 4.3+)"
        )
    return "system", f"{python} is Python {version[0]}.{version[1]} with {library}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--python", default="python3.12")
    parser.add_argument("--min", default="3.11", help="oldest usable Python")
    args = parser.parse_args(argv)
    minimum = tuple(int(part) for part in args.min.split("."))
    choice, reason = decide(args.python, minimum)
    print(choice)
    print(f"decide: {choice}: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
