# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every pip install in the Linux installers is hash-pinned (ROADMAP 28.28).

OpenSSF Scorecard (Pinned-Dependencies) flags any ``pip install`` without
--require-hashes.  The .deb for riscv64, ppc64el and s390x carries wheels CI
built for those processors, which no published digest names: debian/rules
derives requirements-lock-vendor.txt from the lock (requirements_lock.py
local-lock, which refuses a wheel not at its locked version) and installs
from it, and the wheel build itself works from the lock.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

INSTALLERS = [
    "installer/common/ensure-venv.sh",
    "installer/ubuntu/debian/rules",
    "installer/centos/sysmanage-agent.spec",
    "installer/opensuse/sysmanage-agent.spec",
    ".github/workflows/riscv64-wheels.yml",
]

# Every pip that installs, downloads or builds wheels, in these too
# (2026-12-22: Alpine's pinned-Python bundle, the OpenBSD dev-venv helper).
ALL_PIP = [
    "installer/alpine/APKBUILD",
    "scripts/link-openbsd-package.sh",
    "installer/ubuntu-snap/snapcraft.yaml",
    "installer/ubuntu-snap-strict/snapcraft.yaml",
    # The release's and `make installer-deb/rpm`'s vendored wheels.
    "scripts/vendor-wheels.sh",
]

_PIP_INSTALL = re.compile(r"\bpip3?\s+install\b")
_PIP_ANY = re.compile(r"\bpip3?\s+(install|download|wheel)\b")
# A dry run that only writes pip's report installs nothing (the OpenBSD
# helpers ask it which installed packages pip would replace).
_RESOLVE_ONLY = re.compile(r"\bpip install\b.*--dry-run\b.*--report\b")
_MESSAGE = re.compile(r"^(echo|printf|Write-(Log|Host|Stage))\b")


def _commands(text):
    """Command lines with backslash continuations joined, comments and
    messages dropped."""
    joined = re.sub(r"\\\n\s*", " ", text)
    for line in joined.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and not _MESSAGE.match(stripped):
            yield stripped


def _read(name):
    return (ROOT / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", INSTALLERS)
def test_every_pip_install_requires_hashes(name):
    unpinned = [
        line
        for line in _commands(_read(name))
        if _PIP_INSTALL.search(line) and "--require-hashes" not in line
    ]
    assert not unpinned, f"{name}: pip install without --require-hashes: {unpinned}"


@pytest.mark.parametrize("name", ALL_PIP)
def test_every_pip_install_download_and_wheel_requires_hashes(name):
    unpinned = [
        line
        for line in _commands(_read(name))
        if _PIP_ANY.search(line)
        and "--require-hashes" not in line
        and not _RESOLVE_ONLY.search(line)
    ]
    assert unpinned == [], f"{name}: pip without --require-hashes: {unpinned}"


def _section(text, start, end):
    """``text`` from the line holding ``start`` to the next ``end``."""
    head = text.index(start)
    return text[head : text.index(end, head + len(start))]


def test_the_macos_pkg_postinstall_is_hash_pinned():
    """The postinstall the Makefile writes (installer-pkg), and what it ships."""
    makefile = _read("Makefile")
    body = _section(makefile, 'echo "Creating postinstall script..."', '"$$SCRIPTS_DIR')
    # One printf argument per line: the script's own lines, unjoined.
    lines = [
        line.strip()
        for line in body.splitlines()
        if _PIP_ANY.search(line) and not line.strip().startswith("'#")
    ]
    assert len(lines) == 3, lines
    assert all("--require-hashes" in line for line in lines), lines
    assert "requirements_lock.py verify" in body
    assert "requirements-prod.txt" not in body
    assert (
        'cp requirements-lock.txt requirements-lock-pip.txt "$$BUILD_DIR/"' in makefile
    )
    # airgap_wheels.py rides along: the postinstall extends the lock with the
    # media's self-built Intel wheels (tests/test_macos_wheels.py).
    assert (
        'cp scripts/requirements_lock.py scripts/airgap_wheels.py "$$BUILD_DIR/scripts/"'
        in makefile
    )


def test_the_windows_install_has_no_unpinned_fallback():
    install = _read("installer/windows/install.ps1")
    # Downloaded hash-pinned, held to both digests, installed from there
    # (tests/test_windows_sha512_verify.py).
    assert (
        '@("-m", "pip", "download", "--require-hashes", "-d", $PinnedDir, "-r", $LockFile'
        in install
    )
    assert "requirements-prod.txt" not in install


def test_the_s390x_test_tools_are_hash_pinned():
    workflow = _read(".github/workflows/build-and-release.yml")
    job = _section(workflow, "Run the byte-order tests on s390x", "- name: Report")
    pips = [line for line in _commands(job) if _PIP_ANY.search(line)]
    assert len(pips) == 3, pips
    assert all("--require-hashes" in line for line in pips), pips
    assert "verify /tmp/test-tools requirements-lock-s390x-tests.txt" in job
    lock = _read("requirements-lock-s390x-tests.txt")
    assert "\n# derive: --require 'pytest>=9.2.0'" in lock


@pytest.mark.parametrize("name", INSTALLERS + ALL_PIP)
def test_no_installer_installs_the_floor_list(name):
    for line in _commands(_read(name)):
        if _PIP_INSTALL.search(line) or " pip wheel " in f" {line} ":
            assert "requirements-prod.txt" not in line, f"{name}: {line}"


def test_the_deb_derives_its_lock_from_the_vendored_wheels():
    rules = _read("installer/ubuntu/debian/rules")
    assert (
        "scripts/requirements_lock.py local-lock vendor"
        " $(APP)/requirements-lock-vendor.txt" in rules
    )
    assert "requirements-lock.txt --unlocked pip" in rules
    assert "--require-hashes -r $(APP)/requirements-lock-vendor.txt" in rules
    # Every staged deb source carries the script and the locks.
    stage = _read("scripts/stage-deb-source.sh")
    assert "cp scripts/requirements_lock.py" in stage
    assert "cp requirements-lock.txt requirements-lock-pip.txt" in stage


def test_the_rpm_sources_carry_the_locks():
    workflow = _read(".github/workflows/build-and-release.yml")
    # SUSE stages in the workflow; EL in scripts/stage-rpm-source.sh, which
    # the workflow and `make installer-rpm` share.
    assert (
        workflow.count('cp requirements-lock.txt requirements-lock-pip.txt "$TAR_DIR/"')
        == 1
    )
    assert 'cp requirements-lock.txt requirements-lock-pip.txt "$TAR_DIR/"' in _read(
        "scripts/stage-rpm-source.sh"
    )
    assert (
        workflow.count(
            'cp "$WORKSPACE"/requirements-lock.txt "$WORKSPACE"/requirements-lock-pip.txt'
        )
        == 2
    )
    for spec in (
        "installer/centos/sysmanage-agent.spec",
        "installer/opensuse/sysmanage-agent.spec",
    ):
        assert (
            "install -m 644 requirements-lock.txt requirements-lock-pip.txt"
            in _read(spec)
        )


def test_the_wheel_build_works_from_the_lock():
    workflow = _read(".github/workflows/riscv64-wheels.yml")
    assert "--require-hashes -r requirements-lock.txt" in workflow
    assert "requirements_lock.py local-lock" in workflow
    assert "hashFiles('requirements-lock.txt'" in workflow


def test_the_snaps_install_the_verified_lock_offline():
    for name in (
        "installer/ubuntu-snap/snapcraft.yaml",
        "installer/ubuntu-snap-strict/snapcraft.yaml",
    ):
        pips = [line for line in _commands(_read(name)) if _PIP_ANY.search(line)]
        assert len(pips) == 2, (name, pips)
        assert "--no-index --find-links $PINNED" in pips[1], name
        assert "requirements_lock.py verify $PINNED" in _read(name), name
    # The strict snap builds from a tarball: it must carry the lock and script.
    carried = "requirements-lock.txt scripts/requirements_lock.py"
    assert carried in _read(".github/workflows/build-and-release.yml")
    assert carried in _read("Makefile")


# --- 2026-12-22: Flatpak, Makefile vendor targets, build tools ---


def _makefile_pip_downloads():
    return [
        command.strip()
        for line in _commands(_read("Makefile"))
        for command in line.split(";")
        if re.search(r"\bpip3 download\b", command)
    ]


def test_the_flatpak_installs_the_lock_held_to_both_digests():
    """`make flatpak` downloaded the unpinned requirements.txt minus a grep
    of dev tools, unchecked; it now does what the release's build-flatpak job
    does: the lock, --require-hashes, then both digests."""
    makefile = _read("Makefile")
    assert (
        "cp requirements-lock.txt installer/flatpak/requirements-runtime.txt"
        in makefile
    )
    assert 'grep -v "^semgrep' not in makefile
    assert (
        "requirements_lock.py verify installer/flatpak/pypi-dependencies"
        " requirements-lock.txt" in makefile
    )
    manifest = _read("installer/flatpak/org.sysmanage.Agent.yaml")
    assert "pip3 install --require-hashes --no-build-isolation" in manifest
    workflow = _read(".github/workflows/build-and-release.yml")
    assert (
        "pip3 download --require-hashes -r requirements-lock.txt"
        " -d installer/flatpak/pypi-dependencies" in workflow
    )


def test_the_makefile_vendor_downloads_are_hash_pinned():
    lines = _makefile_pip_downloads()
    assert lines
    assert [line for line in lines if "--require-hashes" not in line] == []
    makefile = _read("Makefile")
    # The Python 3.9 passes fetched async-timeout and tomli by range, unpinned.
    assert "async-timeout" not in makefile
    assert "--python-version 3.9" not in makefile
    assert makefile.count('requirements_lock.py" verify /tmp/vendor') == 2
    assert "requirements_lock.py verify vendor requirements-lock.txt" in makefile


def test_the_build_tools_lock_is_the_servers():
    """requirements-lock-build.txt (the build tools of riscv64-wheels.yml's
    cross builds) is sysmanage's file, synced by its
    scripts/sync_cross_tooling.py."""
    text = _read("requirements-lock-build.txt")
    assert "\n# derive: " in text and "--standalone" in text
    server = ROOT.parent / "sysmanage" / "requirements-lock-build.txt"
    if server.exists():
        assert server.read_text(encoding="utf-8") == text
    # installer/cross/linux-wheels.sh installs exactly those (no build
    # isolation, which would fetch them for the target processor).
    cross = _read("installer/cross/linux-wheels.sh")
    assert '--require-hashes -r "$REPO/requirements-lock-build.txt"' in cross
    assert "--no-build-isolation" in cross


def test_a_release_never_publishes_an_unsigned_flatpak_summary():
    workflow = _read(".github/workflows/build-and-release.yml")
    start = workflow.index('elif [ "${APT_SIGN_REQUIRED:-0}" = "1" ]; then')
    branch = workflow[start : workflow.index("else", start)]
    assert "FP_FAILED=1" in branch


def test_ci_and_tool_venvs_take_pip_from_its_hashed_pin():
    """``pip install --upgrade pip`` fetched whatever pip PyPI served
    (ROADMAP 28.28, 2026-12-26): every CI job and tool venv installs pip
    from requirements-lock-pip.txt with --require-hashes.  The latest-deps
    canary takes the newest of everything on purpose."""
    unpinned = re.compile(r"install(?: --quiet)? (?:--upgrade|-U) pip\b")
    paths = [ROOT / "Makefile"] + sorted((ROOT / ".github/workflows").glob("*.yml"))
    found = [
        f"{path.relative_to(ROOT)}:{number}"
        for path in paths
        if path.name != "latest-deps-canary.yml"
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if unpinned.search(line)
    ]
    assert not found, found
