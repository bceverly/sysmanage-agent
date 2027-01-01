# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's riscv64, ppc64le and s390x builds are cross-compiled, never
built under emulation (ROADMAP 28.37).

riscv64-wheels.yml built every wheel set in a QEMU container of its release;
it now builds them with installer/cross/linux-wheels.sh (crossenv over the
target's own Python, clang against a sysroot of the release's own packages,
Rust with the target's standard library), and QEMU only imports the finished
wheels.  The Alpine packages and the .deb of those processors are packed in
a native container and only installed and imported under QEMU.  These tests keep it
that way: nothing dropped, no build step emulated, everything smoke tested.
"""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
CROSS = ROOT / "installer" / "cross"
SMOKE = "sh installer/cross/smoke-wheels.sh"


def _load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


@pytest.fixture(name="wheels", scope="module")
def fixture_wheels():
    return _load("riscv64-wheels.yml")


@pytest.fixture(name="release", scope="module")
def fixture_release():
    return _load("build-and-release.yml")


def _runs(job):
    return [str(step.get("run", "")) for step in job["steps"]]


def test_no_wheel_set_is_dropped(wheels):
    matrix = wheels["jobs"]["wheels"]["strategy"]["matrix"]
    assert matrix["release"] == ["resolute", "noble", "jammy"]
    assert matrix["arch"] == ["riscv64", "ppc64le", "s390x"]


def test_only_the_wheel_smoke_test_runs_under_emulation(wheels):
    job = wheels["jobs"]["wheels"]
    emulated = [run for run in _runs(job) if "--platform" in run]
    assert len(emulated) == 1 and SMOKE in emulated[0]
    builds = [run for run in _runs(job) if "linux-wheels.sh gnu" in run]
    assert len(builds) == 1 and "--platform" not in builds[0]
    assert job["timeout-minutes"] <= 90


def test_the_wheels_keep_the_prebuilt_store_contract(wheels):
    uses = [str(step.get("uses", "")) for step in wheels["jobs"]["wheels"]["steps"]]
    assert "./.github/actions/prebuilt-fetch" in uses
    assert "./.github/actions/prebuilt-pack" in uses
    assert wheels["env"]["PREBUILT_LOCK"] == "prebuilt/foreign-wheels.lock"
    assert "installer/cross/linux-wheels.sh" in wheels["env"]["PREBUILT_INPUTS"]
    assert wheels["jobs"]["store"]["needs"] == ["wheels"]


def test_the_python_is_the_packages_own(wheels):
    runs = "\n".join(_runs(wheels["jobs"]["wheels"]))
    assert "pinned_python.py decide --python /usr/bin/python3" in runs
    assert "pinned_python.py download" in runs


def test_the_shared_cross_scripts_are_here():
    for name in ("linux-wheels.sh", "linux-sysroot.sh", "smoke-wheels.sh"):
        assert (CROSS / name).is_file(), name
    text = (CROSS / "linux-wheels.sh").read_text(encoding="utf-8")
    assert "--no-binary lxml,xmlsec" in text


def test_no_alpine_leg_is_dropped_or_emulated(release):
    assert "build-alpine-emulated" not in release["jobs"]
    job = release["jobs"]["build-alpine-cross"]
    matrix = job["strategy"]["matrix"]
    assert matrix["alpine-version"] == ["3.22", "3.23", "3.24", "3.25"]
    assert matrix["arch"] == ["ppc64le", "s390x", "riscv64"]
    for leg in matrix["include"]:
        assert leg["platform"] == "" and leg["cross"] == leg["arch"]
    native = release["jobs"]["build-alpine"]["strategy"]["matrix"]["include"]
    assert all(leg["cross"] == "" for leg in native)
    late = [
        j
        for j in release["jobs"].values()
        if "build-alpine-cross" in (j.get("needs") or [])
    ]
    assert late


def test_the_alpine_package_is_packed_natively_and_smoke_tested(release):
    steps = release["jobs"]["build-alpine-cross"]["steps"]
    pack = [s for s in steps if s.get("name") == "Build package in Alpine container"]
    assert 'CARCH="$CROSS_ARCH" CHOST="$CROSS_ARCH" abuild -d' in pack[0]["run"]
    assert "--platform" not in pack[0]["run"].replace("${PLATFORM:+--platform", "")
    smoke = [s for s in steps if s.get("if") == "matrix.cross != ''"]
    assert len(smoke) == 1 and '--platform "linux/$CROSS_ARCH"' in smoke[0]["run"]
    assert "import main" in smoke[0]["run"]


def test_no_deb_leg_is_dropped_or_emulated(release):
    jobs = release["jobs"]
    assert "build-ubuntu-emulated" not in jobs
    job = jobs["build-ubuntu-cross"]
    assert "emulated" not in job["name"] and "cross-built" in job["name"]
    assert job["continue-on-error"] is True
    legs = {
        leg["arch"]: leg["wheelarch"] for leg in job["strategy"]["matrix"]["include"]
    }
    assert legs == {"ppc64el": "ppc64le", "s390x": "s390x", "riscv64": "riscv64"}
    late = [j for j in jobs.values() if "build-ubuntu-cross" in (j.get("needs") or [])]
    assert late


def test_the_deb_is_packed_natively_and_smoke_tested(release):
    runs = _runs(release["jobs"]["build-ubuntu-cross"])
    builds = [run for run in runs if "dpkg-buildpackage" in run]
    assert len(builds) == 1
    assert '-a"$ARCH"' in builds[0] and "--platform" not in builds[0]
    assert "binfmt" not in builds[0].lower() and "BINFMT_IMAGE" not in builds[0]
    emulated = [run for run in runs if "--platform" in run]
    assert len(emulated) == 1 and "BINFMT_IMAGE" in emulated[0]
    assert "import main" in emulated[0] and "smoke-wheels.sh --site" in emulated[0]
    # The emulator is registered only after the package exists.
    assert runs.index(builds[0]) < runs.index(emulated[0])


def test_debian_rules_has_a_cross_branch():
    rules = (ROOT / "installer" / "ubuntu" / "debian" / "rules").read_text(
        encoding="utf-8"
    )
    assert "include /usr/share/dpkg/architecture.mk" in rules
    assert "_PYTHON_HOST_PLATFORM=linux-" in rules
    assert (
        "--triple $(PBS_HOST_TRIPLE)" in rules
        and "--triple $(PBS_BUILD_TRIPLE)" in rules
    )
