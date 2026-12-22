# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Alpine package: what it runs on and what it needs (ROADMAP 28.18)."""

import importlib.util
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
    """The runtime requirements, as scripts/update-requirements-prod.py
    derives them.  requirements-prod.txt itself is generated and not in the
    repository, so a fresh checkout (CI) does not have it."""
    spec = importlib.util.spec_from_file_location(
        "update_requirements_prod", ROOT / "scripts/update-requirements-prod.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    production, _dev = module.parse_requirements(ROOT / "requirements.txt")
    names = []
    for line in production:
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
    assert "-r requirements-lock.txt" in APKBUILD
    assert "/usr/libexec/sysmanage-agent/python/bin/python3" in INITD


def test_every_build_decides_and_every_processor_has_its_own_file():
    for script in (WORKFLOW, (ROOT / "installer/alpine/docker-build.sh").read_text()):
        assert "pinned_python.py decide --python /usr/bin/python3" in script
        assert "s/^_agent_python=.*/_agent_python=$AGENT_PYTHON/" in script
    assert "runner: ubuntu-24.04-arm" in WORKFLOW
    assert 'suffix: "-aarch64"' in WORKFLOW
    assert "alpine${ALPINE_NODOT}${SUFFIX}.apk" in WORKFLOW


def test_the_bundle_installs_the_lock_hash_pinned():
    """ROADMAP 28.28: the pinned-Python bundle installs exactly the lock's
    wheels, held to both digests, offline (the tag tarball carries the lock
    and scripts/requirements_lock.py; requirements-prod.txt is not needed)."""
    bundle = APKBUILD.split("_bundle() {", 1)[1].split("\n}", 1)[0]
    assert "requirements-prod.txt" not in bundle
    download = bundle.index("pip download")
    verify = bundle.index(
        'requirements_lock.py verify "$srcdir"/pinned requirements-lock.txt'
    )
    install = bundle.index("pip install")
    assert download < verify < install
    assert '--require-hashes --no-index \\\n\t\t--find-links "$srcdir"/pinned' in bundle
    local = (ROOT / "installer/alpine/docker-build.sh").read_text(encoding="utf-8")
    assert "cp /workspace/requirements-lock.txt" in local
    assert "cp /workspace/scripts/requirements_lock.py" in local


def test_builds_that_pack_requirements_prod_generate_it_first():
    """requirements-prod.txt is generated and gitignored: a fresh checkout, and
    the tag tarball abuild downloads, do not have it.  Windows CI, 2026-12-09."""
    snap = WORKFLOW.split("name: Create source tarball for snap", 1)[1]
    snap = snap.split("- name:", 1)[0]
    assert snap.index("update-requirements-prod.py") < snap.index("tar czf")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    for target in ("installer-alpine:", "snap-strict:"):
        body = makefile.split("\n" + target, 1)[1].split("\n\n", 1)[0]
        assert "update-requirements-prod.py" in body, target
