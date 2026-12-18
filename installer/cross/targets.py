#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The one reader of installer/cross/targets (the cross-build target table).

Same file in sysmanage and sysmanage-agent.

  targets.py shell NAME ARCH   sh assignments for one leg (lib.sh evals them)
  targets.py list              "NAME ARCH CHOICE", one leg per line
  targets.py check             validate the table; non-zero exit on a problem

Standard library only: it runs under the build machine's python3 before any
other Python exists.
"""

import re
import shlex
import sys
from pathlib import Path
from typing import NamedTuple

TABLE = Path(__file__).resolve().with_name("targets")

TARGET_FIELDS = (
    "name",
    "arch",
    "os",
    "release",
    "triple",
    "rust_target",
    "rust_std",
    "openssl",
    "baseline",
    "choice",
)
SYSTEMS = ("freebsd", "netbsd")
CHOICES = ("system", "bundle")
RUST_STD = ("prebuilt", "build-std")
# A set's two digests, in this order (installer/bsd-python/digests.sh checks
# a download against both).
DIGESTS = (
    re.compile(r"^sha256:[0-9a-f]{64}\Z"),
    re.compile(r"^sha512:[0-9a-f]{128}\Z"),
)
# The flag each processor's baseline must hold (see the table's header: the
# SIGILL that clang 21's RVA23 default caused on FreeBSD 14.5 riscv64).
REQUIRED_BASELINE = {
    "riscv64": "-march=rv64gc",
    "aarch64": "-march=armv8-a",
    "powerpc64le": "-mcpu=power8",
}
# The sets each system's sysroot is unpacked from (by file name, any
# compression): FreeBSD's base.txz holds headers and libraries alike; NetBSD
# keeps headers, start files and linker names in comp.
REQUIRED_SETS = {"freebsd": ("base",), "netbsd": ("base", "comp")}


class Target(NamedTuple):
    """One "target" line of the table."""

    name: str
    arch: str
    os: str
    release: str
    triple: str
    rust_target: str
    rust_std: str
    openssl: str
    baseline: str
    choice: str


class Table(NamedTuple):
    """The parsed table: targets and their sysroot archives, by (name, arch)."""

    targets: dict
    sets: dict


class TableError(ValueError):
    """A line the table cannot hold."""


def parse(text: str) -> Table:
    """Parse the table text; raises TableError on a malformed line."""
    targets, sets = {}, {}
    for number, raw in enumerate(text.splitlines(), 1):
        words = raw.split("#", 1)[0].split()
        if not words:
            continue
        kind, fields = words[0], words[1:]
        if kind == "target" and len(fields) == len(TARGET_FIELDS):
            target = Target(*fields)
            key = (target.name, target.arch)
            if key in targets:
                raise TableError(f"line {number}: {key[0]} {key[1]} twice")
            targets[key] = target
        elif kind == "set" and len(fields) == 5:
            sets.setdefault((fields[0], fields[1]), []).append(tuple(fields[2:]))
        elif kind == "set":
            raise TableError(
                f"line {number}: a set needs a URL, a sha256: and a sha512: digest"
            )
        else:
            raise TableError(f"line {number}: cannot read: {raw.strip()}")
    return Table(targets, sets)


def load(path: Path = TABLE) -> Table:
    """Parse the table file."""
    return parse(path.read_text(encoding="utf-8"))


def _set_name(url: str) -> str:
    """base.tar.xz -> base."""
    return url.rsplit("/", 1)[-1].split(".", 1)[0]


def target_problems(target: Target) -> list:
    """What is wrong with one target line (empty when nothing)."""
    label = f"{target.name} {target.arch}"
    found = []
    major = target.release.split(".", 1)[0]
    if target.os not in SYSTEMS:
        found.append(f"{label}: unknown OS {target.os}")
    if target.name != f"{target.os}{major}":
        found.append(f"{label}: name is not {target.os}{major}")
    if target.triple != f"{target.arch}-unknown-{target.os}{target.release}":
        found.append(f"{label}: triple {target.triple} does not match")
    if target.rust_std not in RUST_STD:
        found.append(f"{label}: RUST_STD is {target.rust_std}")
    if target.os not in target.rust_target:
        found.append(f"{label}: Rust target {target.rust_target} is not {target.os}")
    if not target.openssl.startswith("BSD-"):
        found.append(f"{label}: OpenSSL target {target.openssl}")
    if target.choice not in CHOICES:
        found.append(f"{label}: CHOICE is {target.choice}")
    required = REQUIRED_BASELINE.get(target.arch)
    if required is None or required not in target.baseline.split(","):
        found.append(f"{label}: baseline {target.baseline} lacks {required}")
    return found


def set_problems(target: Target, archives: list) -> list:
    """What is wrong with a target's sysroot archives."""
    label = f"{target.name} {target.arch}"
    found = []
    for url, *digests in archives:
        if not url.startswith("https://"):
            found.append(f"{label}: {url} is not https")
        for pattern, digest in zip(DIGESTS, digests):
            if not pattern.match(digest):
                found.append(f"{label}: {url}: digest {digest}")
        if target.release not in url:
            found.append(f"{label}: {url} is not release {target.release}")
    have = sorted(_set_name(archive[0]) for archive in archives)
    want = sorted(REQUIRED_SETS.get(target.os, ()))
    if have != want:
        found.append(f"{label}: sets {have}, needs {want}")
    return found


def problems(table: Table) -> list:
    """Every problem in the table (empty when it is sound)."""
    found = []
    for key, target in sorted(table.targets.items()):
        found += target_problems(target)
        found += set_problems(target, table.sets.get(key, []))
    for key in sorted(set(table.sets) - set(table.targets)):
        found.append(f"{key[0]} {key[1]}: sets for no target")
    return found


def shell(table: Table, name: str, arch: str) -> str:
    """sh assignments for one leg; raises KeyError for an unknown leg and
    TableError for an unsound one (a build never runs on a bad pin)."""
    target = table.targets[(name, arch)]
    unsound = target_problems(target) + set_problems(
        target, table.sets.get((name, arch), [])
    )
    if unsound:
        raise TableError("; ".join(unsound))
    values = {
        "CROSS_NAME": target.name,
        "CROSS_ARCH": target.arch,
        "CROSS_OS": target.os,
        "CROSS_RELEASE": target.release,
        "TRIPLE": target.triple,
        "RUST_TARGET": target.rust_target,
        "RUST_STD": target.rust_std,
        "OPENSSL_TARGET": target.openssl,
        "BASELINE_CFLAGS": target.baseline.replace(",", " "),
        "CHOICE": target.choice,
        # URL SHA256 SHA512 triples, the digests as bare hex.
        "CROSS_SETS": " ".join(
            f"{url} {sha256.split(':', 1)[1]} {sha512.split(':', 1)[1]}"
            for url, sha256, sha512 in table.sets.get((name, arch), [])
        ),
    }
    return "".join(f"{key}={shlex.quote(value)}\n" for key, value in values.items())


def main(argv=None) -> int:
    """Command line: shell NAME ARCH | list | check."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        table = load()
    except TableError as error:
        print(f"targets.py: {TABLE}: {error}", file=sys.stderr)
        return 1
    if args[:1] == ["check"] and len(args) == 1:
        return _cmd_check(table)
    if args[:1] == ["list"] and len(args) == 1:
        return _cmd_list(table)
    if args[:1] == ["shell"] and len(args) == 3:
        return _cmd_shell(table, args[1], args[2])
    print(__doc__.strip().split("\n\n")[2], file=sys.stderr)
    return 2


def _cmd_check(table) -> int:
    """``check``: print every problem with the table."""
    found = problems(table)
    for problem in found:
        print(f"targets.py: {problem}", file=sys.stderr)
    return 1 if found else 0


def _cmd_list(table) -> int:
    """``list``: one line per leg."""
    for target in table.targets.values():
        print(target.name, target.arch, target.choice)
    return 0


def _cmd_shell(table, name: str, arch: str) -> int:
    """``shell NAME ARCH``: the leg's shell assignments."""
    try:
        sys.stdout.write(shell(table, name, arch))
    except TableError as error:
        print(f"targets.py: {error}", file=sys.stderr)
        return 1
    except KeyError:
        legs = ", ".join(f"{n} {a}" for n, a in table.targets)
        print(
            f"targets.py: no leg {name} {arch} (have: {legs})",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
