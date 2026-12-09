# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Alpine package: what it runs on and what it needs (ROADMAP 28.18)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APKBUILD = (ROOT / "installer/alpine/APKBUILD").read_text(encoding="utf-8")
INITD = (ROOT / "installer/alpine/sysmanage-agent.initd").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/build-and-release.yml").read_text(
    encoding="utf-8"
)

# PyPI name -> Alpine package, where they differ.
ALPINE_NAME = {"pyyaml": "py3-yaml"}


def _requirements():
    names = []
    for line in (
        (ROOT / "requirements-prod.txt").read_text(encoding="utf-8").splitlines()
    ):
        line = line.split("#", 1)[0].strip()
        if line:
            names.append(re.split(r"[<>=!~ \[;]", line, maxsplit=1)[0].lower())
    return names


def _system_depends():
    block = APKBUILD.split('arch="noarch"', 1)[1].split("fi\n", 1)[0]
    found = re.search(r'depends="(.*?)"', block, re.S)
    return set(found.group(1).split())


def test_the_system_python_package_depends_on_every_module_the_agent_imports():
    depends = _system_depends()
    missing = [
        name for name in _requirements()
        if ALPINE_NAME.get(name, "py3-" + name) not in depends
    ]  # fmt: skip
    assert not missing, f"APKBUILD depends lacks {missing}"


def test_the_bundled_package_carries_its_own_python_and_needs_only_libc():
    bundle = APKBUILD.split('if [ "$_agent_python" = bundle ]; then', 1)[1]
    bundle = bundle.split("else", 1)[0]
    assert 'arch="x86_64 aarch64"' in bundle
    assert 'depends="musl"' in bundle
    assert "!tracedeps" in bundle and "!strip" in bundle
    assert '--triple "$CARCH-unknown-linux-musl"' in APKBUILD
    assert "-r requirements-prod.txt" in APKBUILD
    assert "/usr/libexec/sysmanage-agent/python/bin/python3" in INITD


def test_every_build_decides_and_every_processor_has_its_own_file():
    for script in (WORKFLOW, (ROOT / "installer/alpine/docker-build.sh").read_text()):
        assert "pinned_python.py decide --python /usr/bin/python3" in script
        assert "s/^_agent_python=.*/_agent_python=$AGENT_PYTHON/" in script
    assert "runner: ubuntu-24.04-arm" in WORKFLOW
    assert 'suffix: "-aarch64"' in WORKFLOW
    assert "alpine${ALPINE_NODOT}${SUFFIX}.apk" in WORKFLOW
