#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Both digests of every Python package installer/cross installs.

Same file in sysmanage and sysmanage-agent.

tools.txt, build-backends.txt and cross-backends.txt pin every file twice:
the SHA-256 PyPI publishes for it, then our own SHA-512 of the same bytes
(decided 2026-12-15), each sha256 line followed by its file's sha512 line.
pip's --require-hashes accepts a file when ANY one listed hash matches, so
it cannot hold a file to both: wheels.sh has pip DOWNLOAD the files, this
script checks every one against both of its entry's digests, and only then
does pip install them, offline, from that directory.

  pip_digests.py check REQUIREMENTS DIR   every file in DIR, against both
  pip_digests.py lint REQUIREMENTS...     the files' format only

Standard library only: it runs under the build machine's python3.
"""

import hashlib
import re
import sys
from pathlib import Path

_ENTRY = re.compile(r"^([A-Za-z0-9_.-]+)==(\S+) \\\Z")
_HASH = re.compile(r"^\s+--hash=(sha256|sha512):([0-9a-f]+)( \\)?\Z")
LENGTH = {"sha256": 64, "sha512": 128}


class FormatError(ValueError):
    """A requirements file this checker cannot vouch for."""


def normalize(name: str) -> str:
    """A project name as pip compares it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _hash_lines(lines, start, label):
    """(sha256, sha512) pairs from ``lines[start:]``; the index after them."""
    pairs, pending, index = [], None, start
    while index < len(lines):
        found = _HASH.match(lines[index])
        if not found:
            break
        algorithm, digest, more = found.groups()
        if len(digest) != LENGTH[algorithm]:
            raise FormatError(f"{label}: a {algorithm} digest of {len(digest)} digits")
        if (algorithm == "sha256") == (pending is not None):
            raise FormatError(f"{label}: each sha256 line needs its sha512 line next")
        if algorithm == "sha256":
            pending = digest
        else:
            pairs.append((pending, digest))
            pending = None
        index += 1
        if not more:
            break
    if pending is not None or not pairs:
        raise FormatError(f"{label}: needs sha256 and sha512 lines, in pairs")
    return pairs, index


def parse(text: str) -> dict:
    """{normalized name: (version, [(sha256, sha512), ...])}."""
    lines, entries, index = text.splitlines(), {}, 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line.strip() or line.startswith("#"):
            continue
        found = _ENTRY.match(line)
        if not found:
            raise FormatError(f"cannot read: {line}")
        name, version = found.groups()
        pairs, index = _hash_lines(lines, index, f"{name}=={version}")
        if normalize(name) in entries:
            raise FormatError(f"{name} is listed twice")
        entries[normalize(name)] = (version, pairs)
    if not entries:
        raise FormatError("no requirements")
    return entries


def project_of(filename: str):
    """(normalized name, version) of a wheel or sdist file name."""
    if filename.endswith(".whl"):
        name, version = filename.split("-")[:2]
    else:
        stem = re.sub(r"\.(tar\.gz|zip|tar\.bz2)$", "", filename)
        name, _, version = stem.rpartition("-")
    return normalize(name), version


def check(entries: dict, directory: Path) -> list:
    """Every problem with the files in ``directory`` (empty when none);
    prints each file's result."""
    problems, files = [], sorted(p for p in directory.iterdir() if p.is_file())
    if not files:
        problems.append(f"{directory} holds no downloaded file")
    for path in files:
        problems.extend(_check_file(entries, path))
    return problems


def _check_file(entries: dict, path: Path) -> list:
    """The problems with one downloaded file; prints its result."""
    name, version = project_of(path.name)
    pinned = entries.get(name)
    if not pinned or pinned[0] != version:
        return [f"{path.name}: not pinned ({name} {version})"]
    problems = []
    data = path.read_bytes()
    got = (hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest())
    sha256_ok = any(got[0] == pair[0] for pair in pinned[1])
    sha512_ok = any(got[1] == pair[1] for pair in pinned[1])
    for label, good in (("SHA-256", sha256_ok), ("SHA-512", sha512_ok)):
        result = "OK" if good else "MISMATCH"
        print(f"{path.name}: {label} {result}", file=sys.stderr)
        if not good:
            problems.append(f"{path.name}: {label} is not the pinned one")
    if sha256_ok and sha512_ok and got not in pinned[1]:
        problems.append(f"{path.name}: its digests are pinned for two files")
    return problems


def main(argv=None) -> int:
    """Command line: check REQUIREMENTS DIR | lint REQUIREMENTS..."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args[:1] == ["check"] and len(args) == 3:
            entries = parse(Path(args[1]).read_text(encoding="utf-8"))
            problems = check(entries, Path(args[2]))
        elif args[:1] == ["lint"] and len(args) > 1:
            problems = []
            for name in args[1:]:
                parse(Path(name).read_text(encoding="utf-8"))
        else:
            print(__doc__.strip().split("\n\n")[3], file=sys.stderr)
            return 2
    except (FormatError, OSError) as error:
        problems = [str(error)]
    for problem in problems:
        print(f"pip_digests.py: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
