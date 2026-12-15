#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Compare a pip resolution report with the distributions in a tree.

Used by installer/cross/parity.sh: what `pip install -r requirements` would
install on the target now (pip's --report JSON, plus pip itself, which a
native build gets from --with-ensurepip=install) against the *.dist-info
directories in the cross-built site-packages.  Exits 1 when a distribution
is missing; extra ones and other versions are reported only.

Usage: parity.py REPORT.json SITE_PACKAGES ENSUREPIP_BUNDLED_DIR

Same file in sysmanage and sysmanage-agent.
"""

import json
import re
import sys
from pathlib import Path


def normalize(name: str) -> str:
    """A distribution name as pip compares them (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def wanted(report: dict, pip_version: str) -> dict:
    """{name: version} the report would install, plus pip."""
    found = {
        normalize(item["metadata"]["name"]): item["metadata"]["version"]
        for item in report.get("install", [])
    }
    found["pip"] = pip_version
    return found


def installed(site_packages: Path) -> dict:
    """{name: version} of the *.dist-info directories in site-packages."""
    found = {}
    for directory in site_packages.glob("*.dist-info"):
        name, version = directory.name[: -len(".dist-info")].rsplit("-", 1)
        found[normalize(name)] = version
    return found


def compare(want: dict, have: dict) -> tuple:
    """(missing, extra, other_version) name lists, sorted."""
    missing = sorted(set(want) - set(have))
    extra = sorted(set(have) - set(want))
    other = sorted(name for name in set(want) & set(have) if want[name] != have[name])
    return missing, extra, other


def main(argv=None) -> int:
    """Print the comparison; 1 when a distribution is missing."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print(__doc__.split("\n\n", maxsplit=3)[2], file=sys.stderr)
        return 2
    report = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    pip_wheel = next(Path(args[2]).glob("pip-*.whl")).name
    want = wanted(report, pip_wheel.split("-")[1])
    have = installed(Path(args[1]))
    missing, extra, other = compare(want, have)
    print(f"  expected {len(want)}, in the tree {len(have)}")
    for name in missing:
        print(f"  MISSING {name} {want[name]}")
    for name in extra:
        print(f"  EXTRA   {name} {have[name]}")
    for name in other:
        print(f"  VERSION {name}: tree {have[name]}, resolves now to {want[name]}")
    if not (missing or extra or other):
        print("  the same names and versions")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
