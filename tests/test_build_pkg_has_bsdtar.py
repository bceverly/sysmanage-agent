# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Every workflow job that runs installer/cross/build-pkg.sh installs bsdtar.

build-pkg.sh packs FreeBSD's pkg(8) with bsdtar (libarchive-tools on Ubuntu);
the sysmanage job built pkg for riscv64 and powerpc64le, then failed at the
last step with "bsdtar: not found" (2026-12-23).
"""

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def _jobs():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, job in (data.get("jobs") or {}).items():
            runs = "\n".join(
                str(step.get("run", "")) for step in job.get("steps") or []
            )
            yield f"{path.name}:{name}", runs


def test_every_build_pkg_job_installs_bsdtar():
    missing = [
        where for where, runs in _jobs()
        if "installer/cross/build-pkg.sh" in runs and "libarchive-tools" not in runs
    ]  # fmt: skip
    assert not missing, (
        "These jobs run installer/cross/build-pkg.sh but never install bsdtar.  Add "
        "libarchive-tools to the job's apt package list: " + ", ".join(missing)
    )
