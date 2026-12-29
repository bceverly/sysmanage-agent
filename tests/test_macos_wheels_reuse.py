# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Intel macOS wheels are rebuilt only when what they are built from
changes (installer/macos-wheels/reuse.py, 2026-12-29).  Otherwise the
release takes the previous release's wheels, held to both published
digests, the signed SHA-512 list and airgap_wheels.py selfbuilt's checks,
and no Mac runner is needed.  No network, no Mac.

Same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
"""

import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WHEELS = REPO / "installer" / "macos-wheels"
sys.path.insert(0, str(REPO / "scripts"))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, WHEELS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reuse = _load("reuse")
record = _load("record")

WHEEL = "bcrypt-5.1.0-cp312-cp312-macosx_11_0_x86_64.whl"
SDIST = "bcrypt-5.1.0.tar.gz"
HELPER = f"""PBS_TAG="20261201"
PBS_PYTHON="3.12.16"
		TRIPLE="aarch64-apple-darwin"
		SHA256="{"a" * 64}" ;;
		TRIPLE="x86_64-apple-darwin"
		SHA256="{"b" * 64}" ;;
"""
PINS = f"""OPENSSL_VERSION=3.5.10
OPENSSL_URL=https://example.invalid/openssl-3.5.10.tar.gz
OPENSSL_SHA256={"c" * 64}
OPENSSL_SHA512={"d" * 128}
PYTHON_VERSION=3.11.15
"""


def _pair(data: bytes):
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def _lock_line(name, version, data):
    sha256, sha512 = _pair(data)
    return (
        f"{name}=={version} \\\n    --hash=sha256:{sha256} \\\n"
        f"    --hash=sha512:{sha512}\n"
    )


@pytest.fixture(name="root")
def _root(tmp_path):
    """A checkout with just what the key reads, and the real scripts."""
    root = tmp_path / "repo"
    for rel in reuse.BUILD_FILES:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(f"# {rel}\n", encoding="utf-8")
    (root / "installer/python").mkdir(parents=True)
    (root / "installer/python/install-python-macos.sh").write_text(HELPER)
    (root / "installer/bsd-python").mkdir(parents=True)
    (root / "installer/bsd-python/pins").write_text(PINS)
    (root / "scripts").mkdir()
    for name in ("airgap_wheels.py", "requirements_lock.py"):
        shutil.copy2(REPO / "scripts" / name, root / "scripts" / name)
    (root / "missing.txt").write_text(_lock_line("bcrypt", "5.1.0", b"sdist"))
    return root


def _key(root):
    return reuse.inputs_key(root, root / "missing.txt")


def test_the_key_follows_the_sources_build_and_toolchain(root):
    first = _key(root)
    assert first == _key(root)
    # The rest of the lock and the other BSD pins are not inputs.
    (root / "requirements-lock.txt").write_text("fastapi==1.0\n")
    pins = root / "installer/bsd-python/pins"
    pins.write_text(
        pins.read_text().replace("PYTHON_VERSION=3.11.15", "PYTHON_VERSION=3.11.16")
    )
    assert _key(root) == first
    changes = [
        ("missing.txt", lambda t: _lock_line("bcrypt", "5.1.0", b"other")),
        ("installer/macos-wheels/build.sh", lambda t: t + "echo\n"),
        ("requirements-lock-build.txt", lambda t: t + "maturin==2\n"),
        ("installer/bsd-python/pins", lambda t: t.replace("3.5.10", "3.5.11")),
        (
            "installer/python/install-python-macos.sh",
            lambda t: t.replace("b" * 64, "e" * 64),
        ),
    ]
    for rel, change in changes:
        path = root / rel
        before = path.read_text()
        path.write_text(change(before))
        assert _key(root) != first, rel
        path.write_text(before)
    assert _key(root) == first


def test_the_real_checkout_has_every_pin_the_key_reads():
    pins = dict(reuse.toolchain_pins(REPO))
    build = (WHEELS / "build.sh").read_text(encoding="utf-8")
    assert pins["PBS_PYTHON"] == reuse.python_version(REPO)
    assert set(pins) >= {
        "PBS_TAG",
        "OPENSSL_SHA512",
        "PYTHON_SHA256_x86_64-apple-darwin",
    }
    # build.sh records the same key the reuse job computes.
    assert 'KEY=$("$PY" -I "$HERE/reuse.py" key "$ROOT" "$WORK/missing.txt")' in build
    assert build.count('"$MACOS_RUST_TOOLCHAIN" "$DT" "$KEY"') == 2


def _previous(tmp_path, root, key, wheel_bytes=b"wheel"):
    """A previous release's files, as gh release download leaves them."""
    prev = tmp_path / "prev"
    prev.mkdir()
    (prev / WHEEL).write_bytes(wheel_bytes)
    sdists = tmp_path / "sdists"
    sdists.mkdir()
    (sdists / SDIST).write_bytes(b"sdist")
    assert (
        record.main(
            [str(prev), str(sdists), "3.12.16", "3.5.10", "1.100.1", "11.0", key]
        )
        == 0
    )
    sums = tmp_path / "SHA512SUMS.txt"
    sums.write_text(
        "".join(
            f"{hashlib.sha512((prev / n).read_bytes()).hexdigest()}  {n}\n"
            for n in (WHEEL, reuse.RECORD)
        )
    )
    (root / "requirements-lock.txt").write_text(_lock_line("bcrypt", "5.1.0", b"sdist"))
    return prev, sums


def _want(root, key, sums):
    return {
        "key": key,
        "projects": reuse.projects_of_missing(root / "missing.txt"),
        "locks": [root / "requirements-lock.txt"],
        "sums": reuse.read_sums([sums]),
    }


def test_same_inputs_reuse_the_previous_wheels(tmp_path, root):
    key = _key(root)
    prev, sums = _previous(tmp_path, root, key)
    out = tmp_path / "out"
    assert reuse.check(root, prev, _want(root, key, sums), out) == []
    assert (out / WHEEL).read_bytes() == b"wheel"
    data = json.loads((out / reuse.RECORD).read_text())
    assert data["inputs_key"] == key and data["wheels"][0]["sdist"] == SDIST


@pytest.mark.parametrize("tamper", ["key", "unsigned", "sidecar", "projects", "sdist"])
def test_anything_that_does_not_check_builds_on_the_mac(tmp_path, root, tamper):
    key = _key(root)
    prev, sums = _previous(tmp_path, root, "f" * 64 if tamper == "key" else key)
    want = _want(root, key, sums)
    if tamper == "unsigned":
        want["sums"] = {}
    elif tamper == "sidecar":
        Path(f"{prev / WHEEL}.sha256").write_text("0" * 64 + f"  {WHEEL}\n")
    elif tamper == "projects":
        want["projects"] = ["bcrypt==5.1.0", "cbor2==6.3.0"]
    elif tamper == "sdist":
        (root / "requirements-lock.txt").write_text(
            _lock_line("bcrypt", "5.1.0", b"new")
        )
    out = tmp_path / "out"
    assert reuse.check(root, prev, want, out)
    assert not out.exists()


def test_the_command_refuses_a_key_that_is_not_this_checkouts(tmp_path, root, capsys):
    key = _key(root)
    prev, sums = _previous(tmp_path, root, key)
    args = [
        "check", str(prev), "0" * 64, str(tmp_path / "out"),
        str(root / "requirements-lock.txt"), "--missing", str(root / "missing.txt"),
        "--root", str(root), "--sums", str(sums),
    ]  # fmt: skip
    assert reuse.main(args) == 1
    assert "Not reused" in capsys.readouterr().out
    args[2] = key
    assert reuse.main(args) == 0


def test_the_workflow_reuses_before_it_asks_for_a_mac():
    flow = yaml.safe_load(
        (REPO / ".github" / "workflows" / "macos-x86_64-wheels.yml").read_text(
            encoding="utf-8"
        )
    )
    jobs = flow["jobs"]
    steps = {s.get("name"): s for s in jobs["reuse"]["steps"]}
    assert "ubuntu" in jobs["reuse"]["runs-on"]
    assert jobs["reuse"]["outputs"]["key"] == "${{ steps.inputs.outputs.key }}"
    assert "reuse.py key" in steps["The inputs key of the wheels"]["run"]
    assert "airgap_wheels.py missing" in steps["The inputs key of the wheels"]["run"]
    release = steps["Reuse the previous release's wheels"]["run"]
    assert "release-pq-sign.sh verify" in release and "--require" in release
    assert "reuse.py check" in release
    text = json.dumps(flow)
    assert "hashFiles" not in text
    for name in ("wheels", "wheels-retry1", "wheels-retry2"):
        assert "reuse" in jobs[name]["needs"], name
    cache = next(s for s in jobs["wheels"]["steps"] if s.get("id") == "cache")
    assert "needs.reuse.outputs.key" in cache["with"]["key"]
    assert (
        jobs["wheels"]["if"]
        == "${{ !cancelled() && needs.reuse.outputs.hit != 'true' }}"
    )
