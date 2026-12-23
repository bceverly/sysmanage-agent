# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The PPA no longer builds riscv64 (2026-12-23): Launchpad's riscv64 queue
outlasted the time between releases, so every riscv64 build was skipped as
superseded and the PPA stayed on 3.15.  The source upload therefore carries
neither riscv64 wheels nor the riscv64 pinned Python; riscv64 hosts install
the emulated .deb from repo.sysmanage.org (build-ubuntu-emulated)."""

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


def test_the_launchpad_upload_drops_riscv64_wheels():
    runs = _launchpad_runs()
    assert 'find vendor -name "*riscv64*.whl" -delete' in runs
    assert "for arch in ppc64le s390x; do" in runs


def test_the_launchpad_upload_bundles_no_riscv64_python():
    assert "riscv64-unknown-linux-gnu" not in _launchpad_runs()


def test_the_repository_still_gets_a_riscv64_deb():
    legs = _jobs()["build-ubuntu-emulated"]["strategy"]["matrix"]["include"]
    assert {"arch": "riscv64", "wheelarch": "riscv64"} in legs
