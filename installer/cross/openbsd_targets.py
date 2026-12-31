#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The one reader of installer/cross/openbsd-targets (the OpenBSD legs).

Same file in sysmanage and sysmanage-agent.

  openbsd_targets.py shell NAME MACHINE  sh assignments for one leg
                                          (openbsd.sh evals them)
  openbsd_targets.py toolchain NAME     sh assignments for one release's
                                          compiler (openbsd-llvm.sh)
  openbsd_targets.py list                "NAME MACHINE", one leg per line
  openbsd_targets.py check               validate the table; non-zero exit
                                          on a problem

Standard library only, and run with the build machine's python3.  The
digest forms are targets.py's (the FreeBSD and NetBSD table's reader).
"""

import re
import shlex
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
# pylint: disable=wrong-import-position
from targets import DIGESTS  # noqa: E402

TABLE = Path(__file__).resolve().with_name("openbsd-targets")
MIRROR = "https://cdn.openbsd.org/pub/OpenBSD/"
# MACHINE -> (MACHINE_ARCH, the @arch the ports framework writes, the flags
# its baseline must hold).
MACHINES = {
    "arm64": (
        "aarch64",
        "aarch64,arm64",
        ("-march=armv8-a", "-mbranch-protection=standard"),
    ),
    "riscv64": ("riscv64", "riscv64", ("-march=rv64gc", "-mabi=lp64d")),
}
LEG_FIELDS = (
    "name",
    "machine",
    "release",
    "triple",
    "pkgarch",
    "plistversion",
    "baseline",
)
# Packages every leg must pin (by name, without the version).
REQUIRED_PACKAGES = ("python", "postgresql-client")
# Upstream's release of the LLVM version in OpenBSD's tree (cmake/ and
# third-party/ only; see the table).
LLVM_RELEASE = re.compile(
    r"^https://github\.com/llvm/llvm-project/releases/download/"
    r"llvmorg-(?P<v>\d+\.\d+\.\d+)/llvm-project-(?P=v)\.src\.tar\.xz\Z"
)


class Leg(NamedTuple):
    """One "leg" line of the table."""

    name: str
    machine: str
    release: str
    triple: str
    pkgarch: str
    plistversion: str
    baseline: str


class Table(NamedTuple):
    """The legs and, by (name, machine), their sets and packages; by name,
    the sources of the release's compiler."""

    legs: dict
    sets: dict
    packages: dict
    sources: dict


class TableError(ValueError):
    """A line the table cannot hold."""


def _add_leg(table: Table, number: int, fields: list) -> None:
    leg = Leg(*fields)
    key = (leg.name, leg.machine)
    if key in table.legs:
        raise TableError(f"line {number}: {key[0]} {key[1]} twice")
    table.legs[key] = leg


def _add_line(table: Table, number: int, kind: str, fields: list) -> bool:
    """File one table line; False when it is not a line the table holds."""
    if kind == "leg" and len(fields) == len(LEG_FIELDS):
        _add_leg(table, number, fields)
    elif kind in ("set", "package") and len(fields) == 5:
        into = table.sets if kind == "set" else table.packages
        into.setdefault((fields[0], fields[1]), []).append(tuple(fields[2:]))
    elif kind == "source" and len(fields) == 4:
        table.sources.setdefault(fields[0], []).append(tuple(fields[1:]))
    else:
        return False
    return True


def parse(text: str) -> Table:
    """Parse the table text; raises TableError on a malformed line."""
    table = Table({}, {}, {}, {})
    for number, raw in enumerate(text.splitlines(), 1):
        words = raw.split("#", 1)[0].split()
        if words and not _add_line(table, number, words[0], words[1:]):
            raise TableError(f"line {number}: cannot read: {raw.strip()}")
    return table


def load(path: Path = TABLE) -> Table:
    """Parse the table file."""
    return parse(path.read_text(encoding="utf-8"))


def package_stem(url: str) -> str:
    """.../python-3.14.7p0.tgz -> python; postgresql-client-18.6 -> its stem."""
    name = url.rsplit("/", 1)[-1].removesuffix(".tgz")
    parts = name.split("-")
    while parts and not parts[-1][:1].isalpha():
        parts.pop()
    return "-".join(parts)


def leg_problems(leg: Leg) -> list:
    """What is wrong with one leg line (empty when nothing)."""
    label = f"{leg.name} {leg.machine}"
    found = []
    nodot = leg.release.replace(".", "")
    if leg.machine not in MACHINES:
        return [f"{label}: unknown processor {leg.machine}"]
    machine_arch, pkgarch, required = MACHINES[leg.machine]
    if leg.name != f"openbsd{nodot}":
        found.append(f"{label}: name is not openbsd{nodot}")
    if leg.triple != f"{machine_arch}-unknown-openbsd{leg.release}":
        found.append(f"{label}: triple {leg.triple} does not match")
    if leg.pkgarch != pkgarch:
        found.append(
            f"{label}: @arch {leg.pkgarch}, the ports framework writes {pkgarch}"
        )
    if not leg.plistversion.isdigit():
        found.append(f"{label}: @version {leg.plistversion} is not a number")
    for flag in required:
        if flag not in leg.baseline.split(","):
            found.append(f"{label}: baseline {leg.baseline} lacks {flag}")
    return found


def _download_problems(label: str, archives: list, prefix: str) -> list:
    found = []
    for url, *digests in archives:
        if not url.startswith(prefix):
            found.append(f"{label}: {url} is not under {prefix}")
        for pattern, digest in zip(DIGESTS, digests):
            if not pattern.match(digest):
                found.append(f"{label}: {url}: digest {digest}")
    return found


def download_problems(leg: Leg, sets: list, packages: list) -> list:
    """What is wrong with a leg's sets and packages."""
    label = f"{leg.name} {leg.machine}"
    if leg.machine not in MACHINES:
        return []
    nodot = leg.release.replace(".", "")
    machine_arch = MACHINES[leg.machine][0]
    found = _download_problems(label, sets, f"{MIRROR}{leg.release}/{leg.machine}/")
    found += _download_problems(
        label, packages, f"{MIRROR}{leg.release}/packages/{machine_arch}/"
    )
    have = sorted(url.rsplit("/", 1)[-1] for url, _, _ in sets)
    want = sorted(f"{name}{nodot}.tgz" for name in ("base", "comp"))
    if have != want:
        found.append(f"{label}: sets {have}, needs {want}")
    stems = sorted(package_stem(url) for url, _, _ in packages)
    if stems != sorted(REQUIRED_PACKAGES):
        found.append(f"{label}: packages {stems}, needs {sorted(REQUIRED_PACKAGES)}")
    return found


def llvm_version(sources: list) -> str:
    """The LLVM version of a release's sources ("" when none names it)."""
    for url, _, _ in sources:
        match = LLVM_RELEASE.match(url)
        if match:
            return match.group("v")
    return ""


def source_problems(name: str, release: str, sources: list) -> list:
    """What is wrong with a release's compiler sources."""
    found = _download_problems(name, sources, "https://")
    tree = f"{MIRROR}{release}/src.tar.gz"
    urls = sorted(url for url, _, _ in sources)
    if len(urls) != 2 or tree not in urls or not llvm_version(sources):
        found.append(
            f"{name}: sources {urls}, needs {tree} and upstream's"
            " llvm-project-V.src.tar.xz release"
        )
    return found


def _releases(table: Table) -> dict:
    """NAME -> RELEASE of every leg."""
    return {leg.name: leg.release for leg in table.legs.values()}


def problems(table: Table) -> list:
    """Every problem in the table (empty when it is sound)."""
    found = []
    releases = _releases(table)
    for name, release in sorted(releases.items()):
        found += source_problems(name, release, table.sources.get(name, []))
    for name in sorted(set(table.sources) - set(releases)):
        found.append(f"{name}: sources for no leg")
    for key, leg in sorted(table.legs.items()):
        found += leg_problems(leg)
        found += download_problems(
            leg, table.sets.get(key, []), table.packages.get(key, [])
        )
    for key in sorted((set(table.sets) | set(table.packages)) - set(table.legs)):
        found.append(f"{key[0]} {key[1]}: downloads for no leg")
    return found


def _triples(archives: list) -> str:
    """URL SHA256 SHA512 triples, the digests as bare hex."""
    return " ".join(
        f"{url} {sha256.split(':', 1)[1]} {sha512.split(':', 1)[1]}"
        for url, sha256, sha512 in archives
    )


def shell(table: Table, name: str, machine: str) -> str:
    """sh assignments for one leg; KeyError for an unknown leg, TableError
    for an unsound one (a build never runs on a bad pin)."""
    leg = table.legs[(name, machine)]
    sets = table.sets.get((name, machine), [])
    packages = table.packages.get((name, machine), [])
    sources = table.sources.get(name, [])
    unsound = leg_problems(leg) + download_problems(leg, sets, packages)
    unsound += source_problems(name, leg.release, sources)
    if unsound:
        raise TableError("; ".join(unsound))
    values = {
        "OBSD_NAME": leg.name,
        "OBSD_MACHINE": leg.machine,
        "OBSD_RELEASE": leg.release,
        "TRIPLE": leg.triple,
        # isa-gate.sh's name for the processor: clang's (aarch64, riscv64).
        "CROSS_ARCH": MACHINES[leg.machine][0],
        "OBSD_PKGARCH": leg.pkgarch,
        "OBSD_PLIST_VERSION": leg.plistversion,
        "BASELINE_CFLAGS": leg.baseline.replace(",", " "),
        "OBSD_SETS": _triples(sets),
        "OBSD_PACKAGES": _triples(packages),
        "OBSD_LLVM_VERSION": llvm_version(sources),
    }
    return _assignments(values)


def _assignments(values: dict) -> str:
    return "".join(f"{key}={shlex.quote(value)}\n" for key, value in values.items())


def toolchain(table: Table, name: str) -> str:
    """sh assignments for one release's compiler; KeyError for an unknown
    release, TableError for unsound sources."""
    release = _releases(table)[name]
    sources = table.sources.get(name, [])
    unsound = source_problems(name, release, sources)
    if unsound:
        raise TableError("; ".join(unsound))
    return _assignments(
        {
            "OBSD_NAME": name,
            "OBSD_RELEASE": release,
            "OBSD_LLVM_VERSION": llvm_version(sources),
            "OBSD_LLVM_SOURCES": _triples(sorted(sources)),
        }
    )


def _print(table: Table, make, *names: str) -> int:
    """Print make(table, *names); returns the status."""
    try:
        sys.stdout.write(make(table, *names))
    except TableError as error:
        print(f"openbsd_targets.py: {error}", file=sys.stderr)
        return 1
    except KeyError:
        legs = ", ".join(f"{n} {m}" for n, m in table.legs)
        print(
            f"openbsd_targets.py: no leg {' '.join(names)} (have: {legs})",
            file=sys.stderr,
        )
        return 2
    return 0


def main(argv=None) -> int:
    """Command line: shell NAME MACHINE | toolchain NAME | list | check."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        table = load()
    except TableError as error:
        print(f"openbsd_targets.py: {TABLE}: {error}", file=sys.stderr)
        return 1
    if args == ["check"]:
        found = problems(table)
        for problem in found:
            print(f"openbsd_targets.py: {problem}", file=sys.stderr)
        return 1 if found else 0
    if args == ["list"]:
        for leg in table.legs.values():
            print(leg.name, leg.machine)
        return 0
    if args[:1] == ["shell"] and len(args) == 3:
        return _print(table, shell, args[1], args[2])
    if args[:1] == ["toolchain"] and len(args) == 2:
        return _print(table, toolchain, args[1])
    print(__doc__.strip().split("\n\n")[2], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
