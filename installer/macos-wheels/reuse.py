#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Reuse the previous release's Intel macOS wheels when nothing they are
built from has changed, so no Mac runner is needed (2026-12-29).

    reuse.py python ROOT
        the CPython version the wheels are built for (the product's pinned
        macOS Python helper's PBS_PYTHON), for airgap_wheels.py missing
    reuse.py key ROOT MISSING
        the inputs key: SHA-256 over MISSING (airgap_wheels.py missing's
        marker-free lock of what has no x86_64 macOS wheel: the locked
        source archives build.sh builds, by version and both digests), the
        build files (build.sh, record.py, smoke.py, pins, the hash-pinned pip
        and build-backend locks) and the toolchain pins (the pinned Python's
        tag, version and macOS digests; OpenSSL's version, URL and digests).
        build.sh records it in macos-x86_64-wheels.json ("inputs_key").
    reuse.py check DIR KEY OUT LOCK... --missing MISSING --sums FILE...
        DIR holds a previous release's macos-x86_64-wheels.json, its wheels
        and the .sha256 / .sha512 beside each.  They are reused (copied to
        OUT with the record, exit 0) only when KEY is this checkout's key
        for MISSING and the record's, every file matches both published
        digests, the release's signed SHA-512 list (--sums, its ML-DSA-87
        signature checked first by the caller with
        scripts/release-pq-sign.sh verify --require) names each with the
        same SHA-512, the record's projects are exactly MISSING's, and
        scripts/airgap_wheels.py selfbuilt (the air-gap media build's own
        check) accepts every wheel.  Exit 1, with the reason, otherwise: the
        Mac builds them.

The key leaves out what cannot change the wheels (the rest of the lock, the
BSD pins other than OpenSSL), so an ordinary release reuses them.  Same file
in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

RECORD = "macos-x86_64-wheels.json"
TARGET = "macos-x86_64"
BUILD_FILES = (
    "installer/macos-wheels/build.sh",
    "installer/macos-wheels/pins",
    "installer/macos-wheels/record.py",
    "installer/macos-wheels/smoke.py",
    "requirements-lock-pip.txt",
    "requirements-lock-build.txt",
)
HELPERS = (
    "installer/macos-python/install-python-macos.sh",  # sysmanage-agent
    "installer/python/install-python-macos.sh",  # sysmanage
)
OPENSSL_PINS = ("OPENSSL_VERSION", "OPENSSL_URL", "OPENSSL_SHA256", "OPENSSL_SHA512")
TRIPLES = ("aarch64-apple-darwin", "x86_64-apple-darwin")


def helper(root: Path) -> Path:
    """The product's pinned macOS Python helper (as build.sh picks it)."""
    for rel in HELPERS:
        if (root / rel).is_file():
            return root / rel
    raise SystemExit(f"reuse.py: no {' or '.join(HELPERS)} under {root}")


def _assignment(text: str, name: str) -> str:
    match = re.search(rf'^\s*{name}="?([^"\s]*)"?\s*(?:#.*)?$', text, re.M)
    if not match:
        raise SystemExit(f"reuse.py: no {name}= found")
    return match.group(1)


def python_version(root: Path) -> str:
    return _assignment(helper(root).read_text(encoding="utf-8"), "PBS_PYTHON")


def toolchain_pins(root: Path) -> list:
    """("NAME", value) of every toolchain pin the wheels depend on."""
    text = helper(root).read_text(encoding="utf-8")
    pins = [(name, _assignment(text, name)) for name in ("PBS_TAG", "PBS_PYTHON")]
    lines = text.splitlines()
    for triple in TRIPLES:
        # build.sh's python_for: the SHA256= on the line after TRIPLE=.
        after = [
            lines[i + 1]
            for i, line in enumerate(lines[:-1])
            if f'TRIPLE="{triple}"' in line
        ]
        digest = re.findall(r'SHA256="([0-9a-f]{64})"', "\n".join(after))
        if not digest:
            raise SystemExit(f"reuse.py: no SHA256 for {triple} in {helper(root)}")
        pins.append((f"PYTHON_SHA256_{triple}", digest[0]))
    bsd = (root / "installer/bsd-python/pins").read_text(encoding="utf-8")
    pins += [(name, _assignment(bsd, name)) for name in OPENSSL_PINS]
    return pins


def inputs_text(root: Path, missing: Path) -> str:
    """What the key is the SHA-256 of (also printed, to show what changed)."""
    out = ["schema 1", f"target {TARGET}", "missing:"]
    out.append(missing.read_text(encoding="utf-8").strip())
    for rel in BUILD_FILES:
        data = (root / rel).read_bytes()
        out.append(f"file {rel} {hashlib.sha256(data).hexdigest()}")
    out += [f"pin {name}={value}" for name, value in toolchain_pins(root)]
    return "\n".join(out) + "\n"


def inputs_key(root: Path, missing: Path) -> str:
    return hashlib.sha256(inputs_text(root, missing).encode("utf-8")).hexdigest()


def _airgap_wheels(root: Path):
    """scripts/airgap_wheels.py of the checkout at ``root``."""
    sys.path.insert(0, str(root / "scripts"))
    import airgap_wheels  # pylint: disable=import-outside-toplevel

    return airgap_wheels


def read_sums(paths: list) -> dict:
    """{file name: SHA-512} of the release's SHA-512 lists."""
    sums = {}
    for path in paths:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{128}", parts[0]):
                sums[parts[1].lstrip("*")] = parts[0]
    return sums


def _published(directory: Path, name: str, algorithm: str) -> str:
    side = directory / f"{name}.{algorithm}"
    words = side.read_text(encoding="utf-8").split() if side.is_file() else []
    return words[0].lower() if words else ""


def digest_problems(directory: Path, names: list, sums: dict) -> list:
    """Problems with each file of ``names`` against its two published
    digests and the release's signed SHA-512 list."""
    problems = []
    for name in names:
        path = directory / name
        if not name or not path.is_file():
            problems.append(f"{name or 'a record entry'}: not in the previous release")
            continue
        data = path.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        sha512 = hashlib.sha512(data).hexdigest()
        if sums.get(name) != sha512:
            problems.append(f"{name}: not in the release's signed SHA-512 list")
        for algorithm, digest in (("sha256", sha256), ("sha512", sha512)):
            if _published(directory, name, algorithm) != digest:
                problems.append(
                    f"{name}: its {algorithm.upper()} is not the published one"
                )
    return problems


def projects_of_missing(path: Path) -> list:
    """ "name==version" of every entry of airgap_wheels.py missing's output."""
    text = path.read_text(encoding="utf-8")
    return sorted(
        f"{name}=={version}"
        for name, version in re.findall(r"^([A-Za-z0-9._-]+)==([^\s\\]+)", text, re.M)
    )


def _record_projects(record: dict) -> list:
    return sorted(
        f"{item.get('project')}=={item.get('version')}"
        for item in record.get("wheels", [])
    )


def check(root: Path, source: Path, want: dict, out: Path) -> list:
    """Problems with reusing ``source`` (empty: reusable, copied to ``out``).

    ``want``: {"key": the inputs key, "projects": the "name==version" without
    a wheel now, "locks": the lock files, "sums": read_sums()}."""
    problems = digest_problems(source, [RECORD], want["sums"])
    if problems:
        return problems
    record = json.loads((source / RECORD).read_text(encoding="utf-8"))
    if record.get("inputs_key") != want["key"]:
        return [
            "the previous wheels were built from other inputs"
            f" (record {record.get('inputs_key') or 'without a key'}, now {want['key']})"
        ]
    wheels = [item.get("file", "") for item in record.get("wheels", [])]
    problems = digest_problems(source, wheels, want["sums"])
    if problems:
        return problems
    if _record_projects(record) != sorted(want["projects"]):
        return ["the previous record's projects are not the ones without a wheel now"]
    aw = _airgap_wheels(root)
    entries = aw.rl.merged(
        [aw.rl.parse(Path(lock).read_text(encoding="utf-8")) for lock in want["locks"]]
    )
    with tempfile.TemporaryDirectory() as work:
        dest = Path(work)
        if want["projects"]:
            (dest / "MISSING.txt").write_text(
                "\n".join(want["projects"]) + "\n", encoding="utf-8"
            )
        # The air-gap media build's own check of each wheel.
        _lines, problems = aw.selfbuilt(
            entries, dest, source, TARGET, python_version(root)
        )
        if problems:
            return problems
        if (dest / "MISSING.txt").exists():
            left = (dest / "MISSING.txt").read_text(encoding="utf-8").split()
            return [f"the previous release has no usable wheel for {', '.join(left)}"]
    out.mkdir(parents=True, exist_ok=True)
    for name in [*wheels, RECORD]:
        shutil.copyfile(source / name, out / name)
    return []


def run_check(args) -> list:
    """check, with the projects and the key from this checkout's --missing."""
    if inputs_key(args.root, args.missing) != args.key:
        return ["KEY is not the inputs key of this checkout and --missing"]
    want = {
        "key": args.key,
        "projects": projects_of_missing(args.missing),
        "locks": args.lock,
        "sums": read_sums(args.sums),
    }
    return check(args.root, args.dir, want, args.out)


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    py = sub.add_parser("python")
    py.add_argument("root", type=Path)
    key = sub.add_parser("key")
    key.add_argument("root", type=Path)
    key.add_argument("missing", type=Path)
    key.add_argument("--show", action="store_true", help="print what is hashed too")
    chk = sub.add_parser("check")
    chk.add_argument("dir", type=Path)
    chk.add_argument("key")
    chk.add_argument("out", type=Path)
    chk.add_argument("lock", type=Path, nargs="+")
    chk.add_argument("--missing", type=Path, required=True)
    chk.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    chk.add_argument("--sums", type=Path, action="append", required=True)
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse(argv)
    if args.cmd == "python":
        print(python_version(args.root))
        return 0
    if args.cmd == "key":
        if args.show:
            print(inputs_text(args.root, args.missing), file=sys.stderr, end="")
        print(inputs_key(args.root, args.missing))
        return 0
    problems = run_check(args)
    for problem in problems:
        print(f"Not reused: {problem}")
    if not problems:
        print(
            f"Reused the previous release's Intel macOS wheels (inputs key {args.key})."
        )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
