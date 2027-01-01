#!/usr/bin/env python3
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The record of the wheels installer/macos-wheels/build.sh built (ROADMAP 28.35).

    record.py OUT SDISTS PYTHON OPENSSL RUST DEPLOYMENT_TARGET [INPUTS_KEY]

OUT/macos-x86_64-wheels.json names, for every wheel in OUT, the locked source
archive in SDISTS it was built from, with both digests of each, and the
toolchain, and the inputs key (reuse.py key: what the wheels are built
from; a later release with the same key reuses them without a Mac); then
every file in OUT gets a .sha256 and a .sha512 beside it (GNU format, as
scripts/release-checksums.sh writes them).  The air-gap media
build (scripts/airgap_wheels.py selfbuilt) holds the wheels to all of it.
Same file in sysmanage and sysmanage-agent.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

RECORD = "macos-x86_64-wheels.json"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def project_of(filename: str):
    """(normalized name, version) of a wheel or source archive."""
    if filename.endswith(".whl"):
        name, version = filename.split("-")[:2]
    else:
        stem = re.sub(r"\.(tar\.gz|zip|tar\.bz2)\Z", "", filename)
        name, _, version = stem.rpartition("-")
    return _norm(name), version


def digests(path: Path) -> tuple:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def record(out: Path, sdists: Path, toolchain: dict, inputs_key: str = "") -> dict:
    """The record of the wheels in ``out``; a wheel with no source fails."""
    sources = {}
    if sdists.is_dir():
        sources = {project_of(p.name): p for p in sdists.iterdir() if p.is_file()}
    wheels = []
    for wheel in sorted(out.glob("*.whl")):
        key = project_of(wheel.name)
        if key not in sources:
            raise SystemExit(f"record.py: no source archive for {wheel.name}")
        sha256, sha512 = digests(wheel)
        src256, src512 = digests(sources[key])
        wheels.append(
            {
                "file": wheel.name,
                "project": key[0],
                "version": key[1],
                "sha256": sha256,
                "sha512": sha512,
                "sdist": sources[key].name,
                "sdist_sha256": src256,
                "sdist_sha512": src512,
            }
        )
    made = {
        "schema": 1,
        "target": "macos-x86_64",
        "built_by": "SysManage (installer/macos-wheels/build.sh)",
        "toolchain": toolchain,
        "wheels": wheels,
    }
    if inputs_key:
        made["inputs_key"] = inputs_key
    return made


def write_sidecars(out: Path) -> None:
    for path in sorted(out.iterdir()):
        if not path.is_file() or path.suffix in (".sha256", ".sha512"):
            continue
        for algorithm, digest in zip(("sha256", "sha512"), digests(path)):
            Path(f"{path}.{algorithm}").write_text(
                f"{digest}  {path.name}\n", encoding="utf-8"
            )


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) not in (6, 7):
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    out, sdists = Path(args[0]), Path(args[1])
    toolchain = dict(
        zip(("python", "openssl", "rust", "macos_deployment_target"), args[2:6])
    )
    key = args[6] if len(args) == 7 else ""
    text = json.dumps(record(out, sdists, toolchain, key), indent=2) + "\n"
    (out / RECORD).write_text(text, encoding="utf-8")
    write_sidecars(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
