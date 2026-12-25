# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which Python an agent package runs on (post-quantum, ROADMAP 28.18)."""

import importlib.util
import io
import re
import subprocess  # nosec B404  # runs this interpreter only
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "pinned_python", ROOT / "installer" / "python" / "pinned_python.py"
)
pinned = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pinned)


@pytest.mark.parametrize(
    "text,capable",
    [
        ("OpenSSL 3.5.9 29 Sep 2026", True),
        ("OpenSSL 3.6.0 1 Oct 2025", True),
        ("OpenSSL 4.0.0 1 Apr 2026", True),
        ("OpenSSL 3.0.13 30 Jan 2024", False),
        ("OpenSSL 3.2.2 4 Jun 2024", False),
        ("LibreSSL 4.4.0", True),
        ("LibreSSL 4.3.0", True),
        ("LibreSSL 4.2.1", False),
        ("OpenSSL 1.1.1w 11 Sep 2023", False),
        ("garbage", False),
    ],
)
def test_which_libraries_can_do_post_quantum(text, capable):
    assert pinned.library_capable(text) is capable


def test_the_decision(monkeypatch):
    cases = {
        "new": ((3, 12), "OpenSSL 3.5.5 27 Jan 2026"),
        "oldssl": ((3, 12), "OpenSSL 3.0.13 30 Jan 2024"),
        "oldpy": ((3, 9), "OpenSSL 3.5.5 27 Jan 2026"),
        "broken": None,
    }
    monkeypatch.setattr(pinned, "probe", cases.get)
    assert pinned.decide("new")[0] == "system"
    assert pinned.decide("oldssl")[0] == "bundle"
    assert "post-quantum" in pinned.decide("oldssl")[1]
    assert pinned.decide("oldpy")[0] == "bundle"
    assert pinned.decide("broken")[0] == "bundle"


def test_this_interpreter_is_probed_for_real():
    found = pinned.probe(sys.executable)
    assert found and found[0] >= (3, 10) and found[1]


def test_every_machine_we_build_for_has_a_pin():
    for system, machine in (
        ("Linux", "x86_64"),
        ("Linux", "aarch64"),
        ("Linux", "ppc64el"),
        ("Linux", "s390x"),
        ("Linux", "riscv64"),
        ("Darwin", "arm64"),
    ):
        triple = pinned.host_triple(system, machine)
        assert re.fullmatch(r"[0-9a-f]{64}", pinned.SHA256[triple]), triple
    assert pinned.host_triple("FreeBSD", "amd64") is None


def test_macos_uses_the_same_pin():
    script = (
        ROOT / "installer" / "macos-python" / "install-python-macos.sh"
    ).read_text()
    assert f'PBS_TAG="{pinned.PBS_TAG}"' in script
    assert f'PBS_PYTHON="{pinned.PBS_PYTHON}"' in script
    for triple in ("aarch64-apple-darwin", "x86_64-apple-darwin"):
        assert pinned.SHA256[triple] in script


def test_macos_applies_the_same_library_rule():
    """install-python-macos.sh keeps a system Python only under decide's rule."""
    import ssl  # pylint: disable=import-outside-toplevel

    script = (
        ROOT / "installer" / "macos-python" / "install-python-macos.sh"
    ).read_text()
    code = script.split("CAPABLE='", 1)[1].split("'", 1)[0].replace("MINOR", "10")
    assert "(3, 5)" in code and "(4, 3)" in code
    done = subprocess.run([sys.executable, "-I", "-c", code], check=False)  # nosec B603
    capable = pinned.library_capable(ssl.OPENSSL_VERSION)
    assert (done.returncode == 0) == (capable and sys.version_info >= (3, 10))


def _archive(tmp_path, members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    path = tmp_path / pinned.archive_name("x86_64-unknown-linux-gnu")
    path.write_bytes(buffer.getvalue())
    return path


def test_fetch_from_a_source_package_checks_the_sha(tmp_path, monkeypatch):
    path = _archive(tmp_path, [("python/bin/python3", b"#!/bin/sh\n")])
    monkeypatch.setitem(
        pinned.SHA256, "x86_64-unknown-linux-gnu", pinned._sha256(str(path))
    )
    python3 = pinned.fetch(
        str(tmp_path / "out"), "x86_64-unknown-linux-gnu", str(tmp_path)
    )
    assert Path(python3).exists()
    stamp = (tmp_path / "out" / "python" / ".sysmanage-agent-python").read_text()
    assert stamp.strip() == path.name

    monkeypatch.setitem(pinned.SHA256, "x86_64-unknown-linux-gnu", "0" * 64)
    with pytest.raises(ValueError, match="sha256"):
        pinned.fetch(str(tmp_path / "out2"), "x86_64-unknown-linux-gnu", str(tmp_path))


def test_an_archive_that_escapes_is_refused(tmp_path, monkeypatch):
    path = _archive(tmp_path, [("../evil", b"x")])
    monkeypatch.setitem(
        pinned.SHA256, "x86_64-unknown-linux-gnu", pinned._sha256(str(path))
    )
    with pytest.raises(ValueError, match="unsafe"):
        pinned.fetch(str(tmp_path / "out"), "x86_64-unknown-linux-gnu", str(tmp_path))


def test_download_vendors_the_verified_archive(tmp_path, monkeypatch):
    source = _archive(tmp_path, [("python/bin/python3", b"#!/bin/sh\n")])

    def verified(_triple, work, _source_dir=None):
        copy = Path(work) / source.name
        copy.write_bytes(source.read_bytes())
        return str(copy)

    monkeypatch.setattr(pinned, "_verified_archive", verified)
    target = pinned.download(str(tmp_path / "vendor"), "x86_64-unknown-linux-gnu")
    assert Path(target).read_bytes() == source.read_bytes()


def test_version_is_the_wheels_abi(capsys):
    assert pinned.main(["version"]) == 0
    assert capsys.readouterr().out.strip() == pinned.PBS_PYTHON.rsplit(".", 1)[0]


def test_the_deb_decides_once_and_never_strips_the_pinned_build():
    rules = (ROOT / "installer" / "ubuntu" / "debian" / "rules").read_text()
    assert "export SYSMANAGE_AGENT_PYTHON := $(AGENT_PYTHON)" in rules
    for helper in ("dh_strip", "dh_dwz", "dh_shlibdeps"):
        assert f"{helper} -Xopt/sysmanage-agent/python" in rules
    postinst = (ROOT / "installer" / "ubuntu" / "debian" / "postinst").read_text()
    assert "/opt/sysmanage-agent/python/bin/python3" in postinst


def test_windows_builds_keep_the_interpreter_at_the_top():
    assert pinned.host_triple("Windows", "AMD64") == "x86_64-pc-windows-msvc"
    assert pinned.host_triple("Windows", "ARM64") == "aarch64-pc-windows-msvc"
    assert pinned.interpreter("C:/x/python", "x86_64-pc-windows-msvc").endswith(
        "python.exe"
    )
    assert pinned.interpreter("/opt/python", "x86_64-unknown-linux-gnu").endswith(
        "bin/python3"
    )


def test_alpine_gets_the_musl_build():
    """Alpine 3.20/3.21's python3 links OpenSSL 3.3: their packages carry the
    pinned musl build, so both processors must be pinned."""
    assert (
        pinned.host_triple("Linux", "x86_64", musl=True) == "x86_64-unknown-linux-musl"
    )
    assert (
        pinned.host_triple("Linux", "aarch64", musl=True)
        == "aarch64-unknown-linux-musl"
    )
    assert (
        pinned.host_triple("Linux", "x86_64", musl=False) == "x86_64-unknown-linux-gnu"
    )
    # No musl build of riscv64 is published: none rather than the glibc one.
    assert pinned.host_triple("Linux", "riscv64", musl=True) is None
    for triple in ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"):
        assert len(pinned.SHA256[triple]) == 64


@pytest.mark.parametrize("snap", ["ubuntu-snap", "ubuntu-snap-strict"])
def test_both_snaps_run_the_pinned_python(snap):
    """Classic and strict snaps both fetch the pinned build and run the agent
    on it (core22's own Python is 3.10 with OpenSSL 3.0; the classic snap ran
    a python3.13 core22 does not have until 2026-12-22)."""
    text = (ROOT / "installer" / snap / "snapcraft.yaml").read_text(encoding="utf-8")
    assert "installer/python/pinned_python.py fetch" in text
    # Hash-pinned (ROADMAP 28.28): the lock, by digest, never the loose list.
    assert "--require-hashes" in text
    assert "-r $REPO_ROOT/requirements-lock.txt" in text
    assert "exec $SNAP/opt/sysmanage-agent/python/bin/python3 " in text
    assert "python3.13" not in text
    assert "plugin: python" not in text


# ---------------------------------------------------------------- download retries


def _http_error(code, retry_after=None):
    import email.message  # pylint: disable=import-outside-toplevel
    import urllib.error  # pylint: disable=import-outside-toplevel

    headers = email.message.Message()
    if retry_after:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://x/y", code, "err", headers, io.BytesIO(b""))


def test_a_429_is_retried_with_backoff_then_succeeds(tmp_path, monkeypatch):

    module = pinned
    answers = [_http_error(429, "40"), _http_error(503), io.BytesIO(b"archive")]

    def fake_urlopen(_url, timeout=0):  # pylint: disable=unused-argument
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    slept = []
    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    target = tmp_path / "a.tar.gz"
    module._download_to("https://x/y", str(target), sleep=slept.append)
    assert target.read_bytes() == b"archive"
    assert slept == [40.0, 30.0]


def test_a_permanent_http_error_is_not_retried(tmp_path, monkeypatch):
    import urllib.error  # pylint: disable=import-outside-toplevel

    module = pinned

    def fake_urlopen(_url, timeout=0):  # pylint: disable=unused-argument
        raise _http_error(404)

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    slept = []
    with pytest.raises(urllib.error.HTTPError) as caught:
        module._download_to("https://x/y", str(tmp_path / "a"), sleep=slept.append)
    caught.value.close()
    assert not slept


def test_retries_stop_after_the_last_attempt(tmp_path, monkeypatch):
    import urllib.error  # pylint: disable=import-outside-toplevel

    module = pinned

    def fake_urlopen(_url, timeout=0):  # pylint: disable=unused-argument
        raise _http_error(429)

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    slept = []
    with pytest.raises(urllib.error.HTTPError) as caught:
        module._download_to("https://x/y", str(tmp_path / "a"), sleep=slept.append)
    caught.value.close()
    assert len(slept) == module.DOWNLOAD_ATTEMPTS - 1
    assert max(slept) <= 300.0
