# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The macOS flat package built on Linux (installer/macos-linux/flatpkg.py).

flatpkg.py stands in for pkgbuild and productbuild so the Makefiles' macOS
package targets (`make installer-pkg` in sysmanage-agent, `make
installer-macos` in sysmanage) run on Linux; the releases ship the result
when no Mac-built package settled in time.  These tests check the formats
themselves (xar header, TOC checksums, odc cpio, the Distribution and the
Resources folder productbuild writes) and the permission rule (a umask 002
build machine never yields a group-writable root:wheel payload).  The Bom
needs bomutils' mkbom; that test is skipped where it is not installed.  Only
a real Mac proves Installer and Gatekeeper accept the result.  Same file in
sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py in sysmanage).
"""

import gzip
import hashlib
import importlib.util
import os
import shutil
import struct
import sys
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "installer" / "macos-linux"

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="symlinks and modes")


def _flatpkg():
    spec = importlib.util.spec_from_file_location("flatpkg", HERE / "flatpkg.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fp = _flatpkg()


def _payload(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "opt" / "app" / "bin").mkdir(parents=True)
    (root / "opt" / "app" / ".stamp").write_text("pinned\n")
    tool = root / "opt" / "app" / "bin" / "tool"
    tool.write_bytes(b"#!/bin/sh\necho hi\n")
    tool.chmod(0o775)
    data = root / "opt" / "app" / "data.txt"
    data.write_text("x" * 3000)
    data.chmod(0o664)
    if sys.platform != "win32":
        (root / "opt" / "app" / "bin" / "link").symlink_to("tool")
    return root


def _read_cpio(blob: bytes) -> dict:
    """{name: (mode, uid, gid, data)} of an odc cpio."""
    out = {}
    pos = 0
    while True:
        assert blob[pos : pos + 6] == b"070707"
        mode = int(blob[pos + 18 : pos + 24], 8)
        uid = int(blob[pos + 24 : pos + 30], 8)
        gid = int(blob[pos + 30 : pos + 36], 8)
        namesize = int(blob[pos + 59 : pos + 65], 8)
        filesize = int(blob[pos + 65 : pos + 76], 8)
        name = blob[pos + 76 : pos + 76 + namesize - 1].decode()
        pos += 76 + namesize
        if name == fp.CPIO_TRAILER:
            return out
        out[name] = (mode, uid, gid, blob[pos : pos + filesize])
        pos += filesize


@posix_only
def test_cpio_is_root_wheel_and_never_group_writable(tmp_path):
    root = _payload(tmp_path)
    blob, count, kbytes = fp.gzip_cpio(root, 1700000000)
    entries = _read_cpio(gzip.decompress(blob))
    assert count == len(entries)
    assert "./opt/app/.stamp" in entries, "dot files are part of the payload"
    for name, (mode, uid, gid, _data) in entries.items():
        assert (uid, gid) == (0, 0), name
        if (mode & 0o170000) != 0o120000:
            assert mode & 0o022 == 0, f"{name} is group/other writable: {mode:o}"
    assert entries["./opt/app/bin/tool"][0] & 0o777 == 0o755
    assert entries["./opt/app/data.txt"][0] & 0o777 == 0o644
    assert entries["./opt/app/bin/link"][3] == b"tool"
    assert kbytes >= 3


@posix_only
def test_cpio_and_gzip_are_reproducible(tmp_path):
    root = _payload(tmp_path)
    first = fp.gzip_cpio(root, 1700000000)[0]
    os.utime(root / "opt" / "app" / "data.txt", (1, 1))
    assert fp.gzip_cpio(root, 1700000000)[0] == first


def test_xar_round_trip_and_header(tmp_path):
    out = tmp_path / "a.pkg"
    tree = [
        {
            "name": "c.pkg",
            "children": [
                {"name": "Payload", "data": b"P" * 100},
                {"name": "PackageInfo", "data": b"<x/>"},
            ],
        },
        {"name": "Distribution", "data": b"<d/>"},
    ]
    fp.write_xar(out, tree, 1700000000)
    blob = out.read_bytes()
    magic, hsize, version, packed_len, toc_len, cksum = struct.unpack_from(
        ">4sHHQQI", blob
    )
    assert (magic, hsize, version, cksum) == (b"xar!", 28, 1, 1)
    packed = blob[28 : 28 + packed_len]
    assert len(zlib.decompress(packed)) == toc_len
    # The xar format's own TOC checksum is SHA-1: checked, not chosen.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    assert blob[28 + packed_len : 28 + packed_len + 20] == hashlib.sha1(packed).digest()
    toc = zlib.decompress(packed).decode()
    # Payload is stored as is (already gzip), the rest compressed, as productbuild does.
    assert "application/octet-stream" in toc and "application/x-gzip" in toc
    back = {p: n.get("data") for p, n in fp.flatten(fp.read_xar(out))}
    assert back["c.pkg/Payload"] == b"P" * 100
    assert back["Distribution"] == b"<d/>"


def test_corrupt_xar_is_refused(tmp_path):
    out = tmp_path / "a.pkg"
    fp.write_xar(out, [{"name": "Distribution", "data": b"<d/>" * 50}], 1)
    blob = bytearray(out.read_bytes())
    blob[-1] ^= 0xFF
    out.write_bytes(bytes(blob))
    with pytest.raises(SystemExit):
        fp.read_xar(out)


def test_distribution_as_productbuild_writes_it():
    info = (
        b'<pkg-info identifier="com.sysmanage.agent" version="1.2.3.4">'
        b'<payload numberOfFiles="3" installKBytes="42"/></pkg-info>'
    )
    xml = (
        b'<installer-gui-script minSpecVersion="1"><pkg-ref id="com.sysmanage.agent"/>'
        b'<pkg-ref id="com.sysmanage.agent" onConclusion="none">c.pkg</pkg-ref></installer-gui-script>'
    )
    out = fp.distribution(xml, {"c.pkg": info}).decode()
    assert 'version="1.2.3.4"' in out and 'installKBytes="42"' in out
    assert ">#c.pkg</pkg-ref>" in out
    assert "<bundle-version" in out
    with pytest.raises(SystemExit):
        fp.distribution(xml, {})


def test_resources_are_a_folder_and_must_hold_what_the_distribution_names(tmp_path):
    """productbuild --resources (sysmanage's server and canary packages):
    the folder goes in as Resources/, and a conclusion file it lacks is
    refused here rather than missing on the Mac."""
    res = tmp_path / "resources"
    (res / "en.lproj").mkdir(parents=True)
    (res / "conclusion.html").write_text("<p>done</p>")
    (res / "en.lproj" / "welcome.html").write_text("<p>hi</p>")
    tree = fp.resource_tree(res)
    names = [path for path, _node in fp.flatten(tree)]
    assert names == ["conclusion.html", "en.lproj", "en.lproj/welcome.html"]
    doc = fp.ElementTree.fromstring(
        '<installer-gui-script><conclusion file="conclusion.html"/>'
        '<welcome file="welcome.html"/></installer-gui-script>'
    )
    fp.check_resources(doc, tree)
    missing = fp.ElementTree.fromstring(
        '<installer-gui-script><readme file="readme.html"/></installer-gui-script>'
    )
    with pytest.raises(SystemExit):
        fp.check_resources(missing, tree)
    with pytest.raises(SystemExit):
        fp.check_resources(missing, [])


@posix_only
def test_a_link_in_resources_is_refused(tmp_path):
    res = tmp_path / "resources"
    res.mkdir()
    (res / "link.html").symlink_to("/etc/passwd")
    with pytest.raises(SystemExit):
        fp.resource_tree(res)


def test_cksum_matches_posix_cksum():
    # `printf abc | cksum` -> 1219131554
    assert fp.cksum(b"abc") == 1219131554
    assert fp.cksum(b"") == 4294967295


@posix_only
def test_bom_list_keeps_dot_files_and_normalizes(tmp_path):
    root = _payload(tmp_path)
    lines = fp.bom_list(root, 1700000000).splitlines()
    names = [line.split("\t")[0] for line in lines]
    assert names[0] == "."
    assert "./opt/app/.stamp" in names, "mkbom DIR would drop it"
    for line in lines:
        fields = line.split("\t")
        assert fields[2] == "0/0"
        mode = int(fields[1], 8)
        if (mode & 0o170000) != 0o120000:
            assert mode & 0o022 == 0, line
    link = next(line for line in lines if line.startswith("./opt/app/bin/link\t"))
    assert link.endswith("\ttool")


def test_only_the_makefile_options_are_accepted():
    with pytest.raises(SystemExit):
        fp.parse(
            [
                "pkgbuild",
                "--root",
                "r",
                "--identifier",
                "i",
                "--version",
                "1",
                "--sign",
                "x",
                "o.pkg",
            ]
        )
    opts = fp.parse(
        ["pkgbuild", "--root", "r", "--scripts", "s", "--identifier", "i", "--version", "1",
         "--install-location", "/", "o.pkg"]
    )  # fmt: skip
    assert opts.output == "o.pkg"


def test_relocated_install_location_is_refused(tmp_path):
    opts = SimpleNamespace(
        install_location="/opt",
        root=str(tmp_path),
        scripts=None,
        identifier="i",
        version="1",
        output="o",
    )
    with pytest.raises(SystemExit):
        fp.cmd_pkgbuild(opts)


@posix_only
@pytest.mark.skipif(
    shutil.which("mkbom") is None, reason="bomutils mkbom not installed"
)
def test_full_package_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    monkeypatch.delenv("FLATPKG_SIGN_PAYLOAD", raising=False)
    root = _payload(tmp_path)
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "postinstall").write_text("#!/bin/sh\nexit 0\n")
    (scripts / "postinstall").chmod(0o755)
    comp = tmp_path / "c.pkg"
    fp.main(["pkgbuild", "--root", str(root), "--scripts", str(scripts), "--identifier", "com.sysmanage.agent",
             "--version", "1.2.3.4", "--install-location", "/", str(comp)])  # fmt: skip
    dist = tmp_path / "distribution.xml"
    dist.write_text(
        '<installer-gui-script minSpecVersion="1">'
        '<conclusion file="conclusion.html" mime-type="text/html"/>'
        '<pkg-ref id="com.sysmanage.agent" onConclusion="none">c.pkg</pkg-ref></installer-gui-script>'
    )
    resources = tmp_path / "resources"
    resources.mkdir()
    (resources / "conclusion.html").write_text("<p>done</p>")
    out = tmp_path / "out.pkg"
    fp.main(
        [
            "productbuild",
            "--distribution",
            str(dist),
            "--resources",
            str(resources),
            "--package-path",
            str(tmp_path),
            str(out),
        ]
    )
    files = dict(fp.flatten(fp.read_xar(out)))
    assert set(files) == {
        "c.pkg",
        "c.pkg/Bom",
        "c.pkg/Payload",
        "c.pkg/Scripts",
        "c.pkg/PackageInfo",
        "Resources",
        "Resources/conclusion.html",
        "Distribution",
    }
    assert files["Resources/conclusion.html"]["data"] == b"<p>done</p>"
    bom = tmp_path / "Bom"
    bom.write_bytes(files["c.pkg/Bom"]["data"])
    payload = _read_cpio(gzip.decompress(files["c.pkg/Payload"]["data"]))
    assert set(fp.read_bom(bom)) == set(payload)
    info = files["c.pkg/PackageInfo"]["data"].decode()
    assert (
        f'numberOfFiles="{len(payload)}"' in info
        and 'postinstall file="./postinstall"' in info
    )
    assert b"#c.pkg" in files["Distribution"]["data"]
    first = out.read_bytes()
    fp.main(
        [
            "productbuild",
            "--distribution",
            str(dist),
            "--resources",
            str(resources),
            "--package-path",
            str(tmp_path),
            str(out),
        ]
    )
    assert out.read_bytes() == first, "same inputs, same bytes"


class _Stop(Exception):
    """Ends cmd_pkgbuild right after the payload step under test."""


def _pkgbuild_payload_step(tmp_path, monkeypatch, env):
    """The argv cmd_pkgbuild runs for the payload, with env set (None: none)."""
    calls = []

    def fake_run(argv, check):
        calls.append((argv, check))

    def stop(*_args):
        raise _Stop

    monkeypatch.setattr(fp.subprocess, "run", fake_run)
    monkeypatch.setattr(fp, "gzip_cpio", stop)
    for name in ("FLATPKG_SIGN_PAYLOAD", "FLATPKG_PAYLOAD_HOOK"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    opts = SimpleNamespace(install_location="/", root=str(tmp_path))
    with pytest.raises(_Stop):
        fp.cmd_pkgbuild(opts)
    return calls


def test_payload_signing_runs_only_the_fixed_script(tmp_path, monkeypatch):
    calls = _pkgbuild_payload_step(tmp_path, monkeypatch, {"FLATPKG_SIGN_PAYLOAD": "1"})
    assert calls == [
        (
            ["bash", str(HERE.resolve() / "sign-linux.sh"), "payload", str(tmp_path)],
            True,
        )
    ]


def test_the_environment_cannot_name_a_command(tmp_path, monkeypatch):
    # The old hook variable named the command to run; it is ignored now.
    hook = {"FLATPKG_PAYLOAD_HOOK": "touch /nonexistent/owned"}
    assert not _pkgbuild_payload_step(tmp_path, monkeypatch, hook)
    assert not _pkgbuild_payload_step(
        tmp_path, monkeypatch, {"FLATPKG_SIGN_PAYLOAD": "yes"}
    )
