# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""`make installer-deb` / `make installer-rpm` build what the release builds.

Both had drifted from debian/rules and the EL spec: they staged no
installer/python (pinned_python.py, venv-python.sh) and no vendor/ wheels, so
a local package either failed or installed from the network.  The release
workflow and the Makefile now share scripts/vendor-wheels.sh,
scripts/stage-deb-source.sh and scripts/stage-rpm-source.sh; these tests hold
both to them and run the staging scripts to check every file the spec and
debian/rules name is carried.
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ".github/workflows/build-and-release.yml"


def _read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def _target(name):
    makefile = _read("Makefile")
    start = makefile.index(f"\n{name}:\n")
    end = re.search(r"\n[A-Za-z0-9_.-]+:", makefile[start + len(name) + 3 :])
    return makefile[start : start + len(name) + 3 + end.start()]


def test_the_local_deb_stages_as_the_release_does():
    deb = _target("installer-deb")
    assert 'sh scripts/vendor-wheels.sh deb "$$BUILD_TEMP/vendor"' in deb
    assert 'sh scripts/stage-deb-source.sh "$$VERSION" "$$BUILD_DIR"' in deb
    assert "$(MAKE) --no-print-directory sbom" in deb
    assert "SYSMANAGE_AGENT_PYTHON=install dpkg-buildpackage -us -uc -b" in deb
    # The released changelog carries no Debian revision.
    assert "$$VERSION-1" not in deb
    workflow = _read(WORKFLOW)
    assert 'sh scripts/vendor-wheels.sh deb vendor "$WHEELARCH"' in workflow
    assert 'sh scripts/stage-deb-source.sh "$VERSION"' in workflow


def test_the_local_rpm_stages_as_the_release_does():
    rpm = _target("installer-rpm")
    assert 'sh scripts/vendor-wheels.sh rpm "$$BUILD_TEMP/vendor"' in rpm
    assert 'sh scripts/stage-rpm-source.sh "$$VERSION" "$$BUILD_TEMP"' in rpm
    assert "SYSMANAGE_AGENT_PYTHON=bundle rpmbuild" in rpm
    assert '9) set -- --define "el9 1" ;;' in rpm
    # The release's check for macros the builder left unexpanded.
    assert "unexpanded macros in its scriptlets" in rpm
    workflow = _read(WORKFLOW)
    assert 'sh scripts/vendor-wheels.sh rpm "$RUNNER_TEMP/vendor"' in workflow
    assert 'sh scripts/stage-rpm-source.sh "$VERSION" ~/rpmbuild' in workflow


def test_local_builds_can_skip_signing():
    for name in ("installer-deb", "installer-rpm"):
        body = _target(name)
        assert 'if [ -n "$$SKIP_SIGN" ]; then' in body, name


def test_the_deb_wheels_cover_every_python_the_postinst_meets():
    script = _read("scripts/vendor-wheels.sh")
    assert 'deb) PYTHONS="3.12 3.13 3.14" ;;' in script
    assert "installer/python/pinned_python.py version" in script
    assert "requirements_lock.py verify" in script


def _referenced(text):
    return set(
        re.findall(
            r"\b(?:installer|scripts)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", text
        )
    )


_TOOLS = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("rsync") or not shutil.which("sh"),
    reason="needs sh and rsync",
)


@_TOOLS
def test_the_rpm_source_carries_what_the_spec_names(tmp_path):
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "placeholder.whl").write_text("x")
    top = tmp_path / "rpmbuild"
    subprocess.run(
        ["sh", "scripts/stage-rpm-source.sh", "9.9.9", str(top), str(vendor)],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    with tarfile.open(top / "SOURCES" / "sysmanage-agent-9.9.9.tar.gz") as tar:
        names = {name.split("/", 1)[1] for name in tar.getnames() if "/" in name}
    spec_text = _read("installer/centos/sysmanage-agent.spec")
    # installer/ only: the spec's comments name the scripts that stage it.
    needed = {path for path in _referenced(spec_text) if path.startswith("installer/")}
    missing = sorted(path for path in needed if path not in names)
    assert missing == []
    for name in ("requirements-lock.txt", "requirements-lock-pip.txt", "main.py"):
        assert name in names
    with tarfile.open(top / "SOURCES" / "sysmanage-agent-vendor-9.9.9.tar.gz") as tar:
        assert "vendor/placeholder.whl" in tar.getnames()
    spec = (top / "SPECS" / "sysmanage-agent.spec").read_text(encoding="utf-8")
    assert re.search(r"^Version:\s+9\.9\.9$", spec, re.M)


@_TOOLS
@pytest.mark.skipif(not (ROOT / "sbom").is_dir(), reason="needs `make sbom` first")
def test_the_deb_source_carries_what_debian_rules_names(tmp_path):
    vendor = tmp_path / "wheels"
    vendor.mkdir()
    (vendor / "placeholder.whl").write_text("x")
    dest = tmp_path / "sysmanage-agent-9.9.9"
    subprocess.run(
        ["sh", "scripts/stage-deb-source.sh", "9.9.9", str(dest)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        env={**os.environ, "VENDOR": str(vendor)},
    )
    rules = _read("installer/ubuntu/debian/rules")
    missing = sorted(p for p in _referenced(rules) if not (dest / p).exists())
    assert missing == []
    assert (dest / "vendor" / "placeholder.whl").is_file()
    assert (tmp_path / "sysmanage-agent_9.9.9.orig.tar.gz").is_file()


def test_the_local_rpm_builds_the_v4_package_format_as_the_release_does():
    # rpm 6 builds v6 by default; the release and `make installer-rpm` both
    # ask for v4, which EL and SUSE's rpm 4 install (decided 2026-12-23).
    rpm = _target("installer-rpm")
    assert 'rpmbuild --define "_topdir $$BUILD_TEMP" --define "_rpmformat 4"' in rpm
    assert '--define "_rpmformat 4"' in _target("installer-rpm-suse")
