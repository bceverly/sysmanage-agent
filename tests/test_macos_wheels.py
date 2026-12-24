# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The x86_64 macOS wheels the releases build for Intel Macs (ROADMAP 28.35):
installer/macos-wheels (build.sh, record.py, smoke.py), the media build's
checks (scripts/airgap_wheels.py selfbuilt) and the .pkg postinstall's lock
extension (airgap_wheels.py extend).  No network, no Mac.

Same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
"""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import airgap_wheels as aw  # noqa: E402  # pylint: disable=wrong-import-position
import requirements_lock as rl  # noqa: E402  # pylint: disable=wrong-import-position

WHEELS = REPO / "installer" / "macos-wheels"
SERVER = (REPO / "installer" / "macos" / "postinstall.sh").is_file()


def _load(name):
    spec = importlib.util.spec_from_file_location(name, WHEELS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


record = _load("record")

WHEEL = "bcrypt-5.1.0-cp312-cp312-macosx_11_0_x86_64.whl"
SDIST = "bcrypt-5.1.0.tar.gz"


def _pair(data: bytes):
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def _sidecars(path: Path, data: bytes = None) -> None:
    data = path.read_bytes() if data is None else data
    for algorithm, digest in zip(("sha256", "sha512"), _pair(data)):
        Path(f"{path}.{algorithm}").write_text(
            f"{digest}  {path.name}\n", encoding="utf-8"
        )


def _release(tmp_path, wheel=WHEEL, sdist_bytes=b"sdist", wheel_bytes=b"wheel"):
    """A release folder as build.sh leaves it, and the lock entries."""
    src = tmp_path / "release"
    src.mkdir()
    (src / wheel).write_bytes(wheel_bytes)
    sdists = tmp_path / "sdists"
    sdists.mkdir()
    (sdists / SDIST).write_bytes(sdist_bytes)
    record.main([str(src), str(sdists), "3.12.16", "3.5.10", "1.100.1", "11.0"])
    entries = {
        ("bcrypt", "5.1.0"): {"marker": "", "pairs": [_pair(b"sdist"), _pair(b"arm")]},
        ("cffi", "2.1.1"): {"marker": "", "pairs": [_pair(b"cffi")]},
    }
    dest = tmp_path / "wheels-x86_64"
    dest.mkdir()
    (dest / "MISSING.txt").write_text("bcrypt==5.1.0\n")
    return src, entries, dest


def test_record_names_the_source_archive_and_writes_both_sidecars(tmp_path):
    src, _entries, _dest = _release(tmp_path)
    data = json.loads((src / aw.SELFBUILT_RECORD).read_text(encoding="utf-8"))
    (item,) = data["wheels"]
    assert item["file"] == WHEEL and item["sdist"] == SDIST
    assert (item["sdist_sha256"], item["sdist_sha512"]) == _pair(b"sdist")
    assert data["toolchain"]["openssl"] == "3.5.10"
    assert data["built_by"].startswith("SysManage")
    for name in (WHEEL, aw.SELFBUILT_RECORD):
        assert aw._published_pair(src, name) == []  # pylint: disable=protected-access


def test_record_refuses_a_wheel_without_its_source(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / WHEEL).write_bytes(b"w")
    with pytest.raises(SystemExit):
        record.main(
            [str(out), str(tmp_path / "none"), "3.12.16", "3.5.10", "1", "11.0"]
        )


def test_selfbuilt_copies_the_checked_wheel_and_writes_its_lock(tmp_path):
    src, entries, dest = _release(tmp_path)
    lines, problems = aw.selfbuilt(entries, dest, src, "macos-x86_64", "3.12.16")
    assert problems == []
    assert (dest / WHEEL).read_bytes() == b"wheel"
    assert not (dest / "MISSING.txt").exists()
    assert lines == [
        f"{WHEEL} (built by SysManage from {SDIST}, sha256 {_pair(b'sdist')[0]})"
    ]
    lock = rl.parse((dest / aw.SELFBUILT_LOCK).read_text(encoding="utf-8"))
    assert lock == {("bcrypt", "5.1.0"): {"marker": "", "pairs": [_pair(b"wheel")]}}


@pytest.mark.parametrize(
    "tamper",
    ["wheel_bytes", "sidecar", "record", "sdist", "platform"],
)
def test_selfbuilt_refuses_anything_that_does_not_check(tmp_path, tamper):
    wheel = WHEEL
    if tamper == "platform":
        wheel = WHEEL.replace("x86_64", "arm64")
        (tmp_path / "MISSING").write_text("")
    src, entries, dest = _release(
        tmp_path, wheel=wheel, sdist_bytes=b"other" if tamper == "sdist" else b"sdist"
    )
    if tamper == "wheel_bytes":
        (src / wheel).write_bytes(b"swapped")
        _sidecars(src / wheel, b"wheel")
    elif tamper == "sidecar":
        Path(f"{src / wheel}.sha512").write_text(
            "0" * 128 + f"  {wheel}\n", encoding="utf-8"
        )
    elif tamper == "record":
        (src / aw.SELFBUILT_RECORD).write_text('{"wheels": []}\n')
    lines, problems = aw.selfbuilt(entries, dest, src, "macos-x86_64", "3.12.16")
    assert problems and lines == []
    assert not (dest / wheel).exists() and not (dest / aw.SELFBUILT_LOCK).exists()
    assert (dest / "MISSING.txt").read_text(encoding="utf-8") == "bcrypt==5.1.0\n"


def test_selfbuilt_leaves_what_it_has_no_wheel_for_on_missing(tmp_path):
    src, entries, dest = _release(tmp_path)
    entries[("cbor2", "6.3.0")] = {"marker": "", "pairs": [_pair(b"c")]}
    (dest / "MISSING.txt").write_text("bcrypt==5.1.0\ncbor2==6.3.0\n")
    _lines, problems = aw.selfbuilt(entries, dest, src, "macos-x86_64", "3.12.16")
    assert problems == []
    assert (dest / "MISSING.txt").read_text(encoding="utf-8") == "cbor2==6.3.0\n"


def test_wheel_fits_the_intel_target_only():
    assert aw.wheel_fits(WHEEL, "macos-x86_64", "3.12.16")
    assert aw.wheel_fits(
        "cryptography-51.0.1-cp312-abi3-macosx_11_0_x86_64.whl",
        "macos-x86_64",
        "3.12.16",
    )
    assert not aw.wheel_fits(WHEEL, "macos-x86_64", "3.13.1")
    assert not aw.wheel_fits(
        WHEEL.replace("x86_64", "arm64"), "macos-x86_64", "3.12.16"
    )
    assert not aw.wheel_fits(SDIST, "macos-x86_64", "3.12.16")


def test_extend_adds_digests_only_to_projects_the_lock_pins(tmp_path):
    main = {
        ("bcrypt", "5.1.0"): {
            "marker": "sys_platform != 'win32'",
            "pairs": [_pair(b"s")],
        }
    }
    extra = {("bcrypt", "5.1.0"): {"marker": "", "pairs": [_pair(b"w")]}}
    out, problems = aw.extend(main, extra)
    assert problems == []
    assert out[("bcrypt", "5.1.0")]["pairs"] == [_pair(b"s"), _pair(b"w")]
    assert out[("bcrypt", "5.1.0")]["marker"] == "sys_platform != 'win32'"
    assert main[("bcrypt", "5.1.0")]["pairs"] == [_pair(b"s")]
    _out, problems = aw.extend(main, {("bcrypt", "4.0.0"): extra[("bcrypt", "5.1.0")]})
    assert problems == ["bcrypt==4.0.0: not pinned at that version by the lock"]


def test_extend_command_writes_a_lock_pip_and_verify_read(tmp_path):
    lock = tmp_path / "lock.txt"
    lock.write_text(
        "# header\n"
        + rl.render_entries(
            {("bcrypt", "5.1.0"): {"marker": "", "pairs": [_pair(b"s")]}}, ""
        )
    )
    extra = tmp_path / "extra.txt"
    extra.write_text(
        aw.lock_text({("bcrypt", "5.1.0"): {"marker": "", "pairs": [_pair(b"w")]}})
    )
    out = tmp_path / "out.txt"
    assert aw.main(["extend", str(lock), str(extra), str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# header\n")
    assert rl.parse(out.read_text(encoding="utf-8"))[("bcrypt", "5.1.0")]["pairs"] == [
        _pair(b"s"),
        _pair(b"w"),
    ]
    bad = tmp_path / "bad.txt"
    bad.write_text(
        aw.lock_text({("evil", "1"): {"marker": "", "pairs": [_pair(b"e")]}})
    )
    assert aw.main(["extend", str(lock), str(bad), str(tmp_path / "no.txt")]) == 1
    assert not (tmp_path / "no.txt").exists()


def test_missing_is_what_pip_found_no_wheel_for(tmp_path):
    entries = {
        ("bcrypt", "5.1.0"): {"marker": "", "pairs": [_pair(b"s")]},
        ("cffi", "2.1.1"): {"marker": "", "pairs": [_pair(b"c")]},
    }

    def run(argv):
        return "bcrypt" not in Path(argv[-1]).read_text(encoding="utf-8")

    found = aw.missing(entries, tmp_path / "have", "macos-x86_64", "3.12.16", run)
    assert list(found) == [("bcrypt", "5.1.0")]


def test_build_script_pins_and_cross_build():
    text = (WHEELS / "build.sh").read_text(encoding="utf-8")
    pins = (WHEELS / "pins").read_text(encoding="utf-8")
    assert "RUSTUP_SHA256=" in pins and "RUSTUP_SHA512=" in pins
    assert "MACOS_RUST_TOOLCHAIN=1." in pins  # a stable release, not a nightly
    assert 'ARCHFLAGS="-arch x86_64"' in text
    assert "CARGO_BUILD_TARGET=x86_64-apple-darwin" in text
    assert "OPENSSL_STATIC=1" in text and "no-shared" in text
    # OpenSSL's compiled-in paths: only root can create anything there.
    assert "--openssldir=/var/empty" in text and "OPENSSL_PREFIX=/var/empty/" in text
    assert "--require-hashes" in text and "--build-constraint" in text
    assert "--no-cache-dir" in text
    assert 'requirements_lock.py" verify' in text
    assert "arch -x86_64" in text and "smoke.py" in text
    assert "digests_verify" in text and "/tmp" not in text.replace("never in /tmp", "")


def test_the_release_builds_attaches_and_lists_the_wheels():
    flow = (REPO / ".github" / "workflows" / "macos-x86_64-wheels.yml").read_text(
        encoding="utf-8"
    )
    assert "runs-on: macos-latest" in flow
    assert "sh installer/macos-wheels/build.sh macos-x86_64-wheels" in flow
    assert "macos-x86_64-wheels/macos-x86_64-wheels.json" in flow
    release = (REPO / ".github" / "workflows" / "build-and-release.yml").read_text(
        encoding="utf-8"
    )
    assert "uses: ./.github/workflows/macos-x86_64-wheels.yml" in release
    assert 'find artifacts/macos-x86_64-wheels -name "*.whl"' in release
    assert '"build-macos-x86_64-wheels / *"' in release
    # The release does not wait on them past its bounded wait (2026-12-24);
    # attach-macos-late attaches them when they finish later.
    jobs = yaml.safe_load(release)["jobs"]
    assert "build-macos-x86_64-wheels" not in jobs["release"]["needs"]
    assert "build-macos-x86_64-wheels" in jobs["attach-macos-late"]["needs"]


def test_the_postinstall_extends_the_lock_with_the_media_wheels():
    if SERVER:
        text = (REPO / "installer" / "macos" / "postinstall.sh").read_text(
            encoding="utf-8"
        )
    else:
        text = (REPO / "Makefile").read_text(encoding="utf-8")
        assert "scripts/requirements_lock.py scripts/airgap_wheels.py" in text
    assert "requirements-lock-selfbuilt.txt" in text
    assert "scripts/airgap_wheels.py extend requirements-lock.txt" in text
    assert '-r "$$LOCK"' in text or '-r "$LOCK"' in text


def test_the_pkg_runs_its_scripts_natively_on_apple_silicon():
    """Without hostArchitectures, Installer runs the postinstall under Rosetta
    on an M-series Mac: the arm64 build then happened under x86_64 (seen in
    the 2026-12-23 macbookair install log), and a Mac without Rosetta is asked
    to download it, which an air-gapped one cannot."""
    if SERVER:
        sources = [
            REPO / "installer" / "macos" / "distribution.xml",
            REPO / "installer" / "macos" / "distribution-canary.xml",
        ]
    else:
        sources = [REPO / "Makefile"]
    for source in sources:
        text = source.read_text(encoding="utf-8")
        assert 'hostArchitectures="arm64,x86_64"' in text, source
