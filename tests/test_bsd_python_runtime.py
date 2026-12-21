# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The BSD private Python's recipe (installer/bsd-python, ROADMAP 28.18).

The same file in sysmanage-agent and sysmanage, as is the recipe.  The
recipe itself runs only in a BSD VM (CI's bsd-runtime job, or a lab VM);
these tests hold the choices each lab finding forced, so none slides back.
"""

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / "installer" / "bsd-python"


def _pins() -> dict:
    text = (RECIPE / "pins").read_text(encoding="utf-8")
    return dict(re.findall(r'^([A-Z0-9_]+)="?([^"\n]*)"?$', text, re.M))


def test_every_source_is_pinned_by_version_url_and_sha256():
    pins = _pins()
    for name in ("PY", "OPENSSL", "SQLITE", "LIBFFI"):
        version, url, digest = (
            pins[f"{name}_{k}"] for k in ("VERSION", "URL", "SHA256")
        )
        assert url.startswith("https://") and version in url, name
        assert re.fullmatch(r"[0-9a-f]{64}", digest), name
    assert pins["OPENSSL_VERSION"].startswith("3.5.")
    assert pins["PY_VERSION"].startswith("3.12.")
    # The refresh workflow accepts a new OpenSSL only signed by these.
    signers = pins["OPENSSL_SIGNERS"].split()
    assert signers and all(re.fullmatch(r"[0-9A-F]{40}", s) for s in signers)


def test_the_recipe_keeps_what_the_labs_found():
    script = (RECIPE / "build-runtime.sh").read_text(encoding="utf-8")
    for needle, why in (
        (
            'digests_verify "$1" "$file" "$3" "$4"',
            "a download with a wrong SHA-256 or SHA-512 is refused",
        ),
        ("no-shared no-module", "the legacy provider is built in (no warning)"),
        ("LIBSQLITE3_LIBS=", "_sqlite3 links the static SQLite's own deps"),
        ("--without-readline", "no libreadline from the build machine"),
        ('! -name "python3.12"', "bin/ holds the interpreter alone (no symlinks)"),
        ("-m venv", "a venv can be made (ensurepip kept)"),
        ("RUNTIME_LIBS", "libraries outside the base system only when named"),
        ("SYSMANAGE-OS-PACKAGES", "the runtime names the OS packages it links"),
        ("RUNTIME_SKIP", "a requirement can be left out (the server's SAML)"),
        ("GRPC_PYTHON_BUILD_SYSTEM_OPENSSL=1", "grpcio on our OpenSSL, not BoringSSL"),
        ("GRPC_PYTHON_BUILD_SYSTEM_CARES=1", "grpcio on NetBSD: pkgsrc c-ares"),
        ("-std=c++17", "grpcio on NetBSD's GCC 10 (C++14 by default)"),
        ("-Wl,-R/usr/pkg/lib", "NetBSD extensions find pkgsrc's libraries"),
        ("pkg install -y cmake", "no single-threaded CMake build from PyPI"),
        ("pkgin -y install cmake", "no single-threaded CMake build from PyPI"),
        ('startswith("OpenSSL 3.5.")', "ssl and cryptography both on OpenSSL 3.5"),
        ("X25519MLKEM768", "a real post-quantum handshake"),
    ):
        assert needle in script, why
    assert '"$LIB/ensurepip"' not in script, "the agent's venvs need ensurepip"


SIBLINGS = [ROOT.parent / name for name in ("sysmanage", "sysmanage-agent")]


@pytest.mark.parametrize(
    "relative",
    [
        "installer/bsd-python/build-runtime.sh",
        "installer/bsd-python/decide.py",
        "installer/bsd-python/pins",
        "tests/test_bsd_python_runtime.py",
    ],
)
def test_both_repositories_carry_the_same_copy(relative):
    copies = [p / relative for p in SIBLINGS if (p / relative).is_file()]
    if len(copies) < 2:
        pytest.skip("the other repository is not checked out beside this one")
    assert copies[0].read_text() == copies[1].read_text()


def _cpa_steps():
    """Every step that runs inside a cross-platform-actions VM, as text."""
    steps = []
    for workflow in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        for step in re.split(r"\n      - ", text):
            if re.search(r"^        shell: cpa\.sh", step, re.M):
                steps.append((workflow.name, step))
    return steps


def test_vm_steps_do_not_rely_on_env():
    """cpa.sh does not pass a step's env: into the VM: on v3.16.0.0 PREFIX and
    VERSION arrived empty, so CPython was configured with prefix "" and
    sysmanage-nginx was packaged as sysmanage-nginx-.pkg.  Values go through a
    workspace file (cpa-env.sh) instead."""
    for name, step in _cpa_steps():
        assert not re.search(r"^        env:", step, re.M), (name, step[:60])


def test_the_recipe_refuses_an_empty_prefix():
    recipe = (RECIPE / "build-runtime.sh").read_text(encoding="utf-8")
    assert "PREFIX must be an absolute path" in recipe


def _decide_module():
    spec = importlib.util.spec_from_file_location("decide", RECIPE / "decide.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "found,minimum,choice",
    [
        # FreeBSD 15: base OpenSSL 3.5 -> the release's own Python.
        (((3, 12), "OpenSSL 3.5.4 30 Sep 2025"), (3, 10), "system"),
        # FreeBSD 14 / NetBSD 10: OpenSSL 3.0 -> ours.
        (((3, 12), "OpenSSL 3.0.20 4 Nov 2025"), (3, 10), "bundle"),
        (((3, 13), "LibreSSL 4.3.0"), (3, 10), "system"),
        (((3, 13), "LibreSSL 4.2.1"), (3, 10), "bundle"),
        # The server's floor is 3.11.
        (((3, 10), "OpenSSL 3.5.4 30 Sep 2025"), (3, 11), "bundle"),
        (((3, 12), "something else"), (3, 10), "bundle"),
    ],
)
def test_decide_bundles_only_where_the_release_cannot(found, minimum, choice):
    """ROADMAP 28.18: as old releases leave support, fewer packages bundle."""
    assert _decide_module().decide("python3.12", minimum, found=found)[0] == choice


def test_decide_bundles_when_there_is_no_python():
    module = _decide_module()
    assert module.decide("/nonexistent/python3.12")[0] == "bundle"


def test_the_bsd_psycopg_c_matches_the_locked_psycopg():
    """psycopg's C speedup (runtime-extras.txt, built on the BSDs where no
    psycopg-binary wheel exists) must be the same release as psycopg in
    requirements-lock.txt, or psycopg refuses to load it.  (The agent has
    no psycopg: both are absent there.)"""
    pins = {}
    for name in ("requirements-lock.txt", "installer/bsd-python/runtime-extras.txt"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for project, version in re.findall(r"^(psycopg(?:-c)?)==(\S+)", text, re.M):
            pins[project] = version
    assert pins.get("psycopg-c") == pins.get("psycopg"), pins
