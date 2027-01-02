# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""riscv64 is back on the PPAs (2027-01-02; off from 2026-12-23, when
Launchpad's riscv64 queue outlasted the time between releases).  Launchpad
builders have no network, so the upload must carry the riscv64 wheels and,
where the package bundles it, the riscv64 pinned Python, or the riscv64
builds fail (3.16.1.78: no aiohttp on resolute, no Python archive on jammy).
riscv64 hosts can still use the cross-built .deb from repo.sysmanage.org."""

from pathlib import Path

import yaml

WORKFLOW = (
    Path(__file__).resolve().parent.parent
    / ".github"
    / "workflows"
    / "build-and-release.yml"
)


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _launchpad_runs():
    return "\n".join(s.get("run", "") for s in _jobs()["deploy-launchpad"]["steps"])


def test_the_launchpad_upload_keeps_riscv64_wheels():
    runs = _launchpad_runs()
    assert '*riscv64*.whl" -delete' not in runs
    assert "for arch in riscv64 ppc64le s390x; do" in runs


def test_the_launchpad_upload_bundles_the_riscv64_python():
    assert "riscv64-unknown-linux-gnu" in _launchpad_runs()


def test_the_repository_still_gets_a_riscv64_deb():
    legs = _jobs()["build-ubuntu-cross"]["strategy"]["matrix"]["include"]
    assert {"arch": "riscv64", "wheelarch": "riscv64"} in legs
