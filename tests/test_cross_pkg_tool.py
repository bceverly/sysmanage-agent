# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The cross-built pkg(8) package (installer/cross/build-pkg.sh).

FreeBSD publishes no packages for riscv64 and powerpc64le, so a stock
system there has only the bootstrapper, which cannot fetch pkg.  The release
ships a cross-built pkg the bootstrapper installs from the local file; these
tests hold its manifest to the official package's layout (checksums that
``pkg check -s`` accepts, symlinks, modes, the ldconfig and pkg.conf.sample
scripts) and the build script to its pins and checks.
"""

import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest

CROSS = Path(__file__).resolve().parents[1] / "installer" / "cross"
SCRIPT = CROSS / "pkg_tool_manifest.py"
BUILD = CROSS / "build-pkg.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX modes and symlinks; built on Linux"
)


def _load():
    spec = importlib.util.spec_from_file_location("pkg_tool_manifest", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = _load()


def _stage(root: Path) -> Path:
    """A miniature of what `make install` plus build-pkg.sh stage."""
    local = root / "usr" / "local"
    (local / "sbin").mkdir(parents=True)
    for name in ("pkg", "pkg-static"):
        (local / "sbin" / name).write_bytes(b"\x7fELF " + name.encode())
        (local / "sbin" / name).chmod(0o700)
    (local / "lib" / "compat" / "pkg").mkdir(parents=True)
    (local / "lib" / "libpkg.so.4").write_bytes(b"\x7fELF lib")
    (local / "lib" / "libpkg.so.4").chmod(0o775)
    os.symlink("libpkg.so.4", local / "lib" / "libpkg.so")
    (local / "etc" / "rc.d").mkdir(parents=True)
    (local / "etc" / "rc.d" / "pkg_triggers").write_text("#!/bin/sh\n")
    (local / "etc" / "pkg.conf.sample").write_text("# pkg.conf\n")
    (local / "etc" / "periodic" / "daily").mkdir(parents=True)
    (local / "etc" / "periodic" / "daily" / "411.pkg-backup").write_text("#!/bin/sh\n")
    man = local / "share" / "man" / "man8"
    man.mkdir(parents=True)
    (man / "pkg-delete.8.gz").write_bytes(b"gz")
    os.symlink("pkg-delete.8.gz", man / "pkg-remove.8.gz")
    return root


def _run(tmp_path: Path, *extra: str) -> int:
    return MODULE.main(
        [
            str(tmp_path),
            "2.9.4",
            "FreeBSD:14:riscv64",
            "1405000",
            str(tmp_path / "members"),
            "--require",
            "libc.so.7",
            "--require",
            "libarchive.so.7",
            "--require",
            "libc.so.7",
            "--provide",
            "libpkg.so.4",
            *extra,
        ]
    )


def _manifest(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "+MANIFEST").read_text())


class TestLegacyArch:
    @pytest.mark.parametrize(
        "abi, legacy",
        [
            ("FreeBSD:14:riscv64", "freebsd:14:riscv:64:hf"),
            ("FreeBSD:15:powerpc64le", "freebsd:15:powerpc:64:el"),
            ("FreeBSD:14:aarch64", "freebsd:14:aarch64:64"),
            ("FreeBSD:14:amd64", "freebsd:14:x86:64"),
        ],
    )
    def test_known(self, abi, legacy):
        assert MODULE.legacy_arch(abi) == legacy

    @pytest.mark.parametrize(
        "abi", ["FreeBSD:*:riscv64", "NetBSD:10:aarch64", "FreeBSD:14:mips", "x"]
    )
    def test_refused(self, abi):
        with pytest.raises(ValueError):
            MODULE.legacy_arch(abi)


class TestManifest:
    def test_identity(self, tmp_path):
        assert _run(_stage(tmp_path)) == 0
        full = _manifest(tmp_path)
        compact = json.loads((tmp_path / "+COMPACT_MANIFEST").read_text())
        for doc in (full, compact):
            assert doc["name"] == "pkg"
            assert doc["origin"] == "ports-mgmt/pkg"
            assert doc["version"] == "2.9.4"
            assert doc["abi"] == "FreeBSD:14:riscv64"
            assert doc["arch"] == "freebsd:14:riscv:64:hf"
            assert doc["prefix"] == "/usr/local"
            assert doc["annotations"]["FreeBSD_version"] == "1405000"
        assert "files" not in compact and "scripts" not in compact
        assert full["shlibs_required"] == ["libarchive.so.7", "libc.so.7"]
        assert full["shlibs_provided"] == ["libpkg.so.4"]

    def test_files_checksums_and_modes(self, tmp_path):
        _run(_stage(tmp_path))
        files = _manifest(tmp_path)["files"]
        pkg = files["/usr/local/sbin/pkg"]
        assert pkg["sum"] == "1$" + hashlib.sha256(b"\x7fELF pkg").hexdigest()
        assert (pkg["uname"], pkg["gname"], pkg["perm"]) == ("root", "wheel", "0755")
        assert files["/usr/local/etc/rc.d/pkg_triggers"]["perm"] == "0755"
        assert files["/usr/local/etc/periodic/daily/411.pkg-backup"]["perm"] == "0755"
        assert files["/usr/local/lib/libpkg.so.4"]["perm"] == "0644"
        assert files["/usr/local/etc/pkg.conf.sample"]["perm"] == "0644"
        # The staged files get the modes the manifest names: pkg extracts
        # each with the mode the archive carries.
        local = tmp_path / "usr" / "local"
        assert (local / "sbin" / "pkg").stat().st_mode & 0o7777 == 0o755
        assert (local / "lib" / "libpkg.so.4").stat().st_mode & 0o7777 == 0o644

    def test_symlinks_as_pkg_sums_them(self, tmp_path):
        _run(_stage(tmp_path))
        files = _manifest(tmp_path)["files"]
        link = files["/usr/local/lib/libpkg.so"]
        assert link["symlink_target"] == "libpkg.so.4"
        assert link["sum"] == "1$" + hashlib.sha256(b"libpkg.so.4").hexdigest()
        assert link["perm"] == "0755"
        man = files["/usr/local/share/man/man8/pkg-remove.8.gz"]
        assert man["symlink_target"] == "pkg-delete.8.gz"

    def test_only_empty_directories_claimed(self, tmp_path):
        _run(_stage(tmp_path))
        assert _manifest(tmp_path)["directories"] == {
            "/usr/local/lib/compat/pkg": {
                "uname": "root",
                "gname": "wheel",
                "perm": "0755",
            }
        }

    def test_flatsize_counts_regular_files_only(self, tmp_path):
        _run(_stage(tmp_path))
        sizes = sum(
            path.stat().st_size
            for path in (tmp_path / "usr").rglob("*")
            if path.is_file() and not path.is_symlink()
        )
        assert _manifest(tmp_path)["flatsize"] == sizes

    def test_ports_framework_scripts(self, tmp_path):
        _run(_stage(tmp_path))
        full = _manifest(tmp_path)
        assert "service ldconfig restart" in full["scripts"]["post-install"]
        assert full["scripts"]["post-deinstall"] == full["scripts"]["post-install"]
        assert "pkg.copy(sample_file, target_file)" in (
            full["lua_scripts"]["post-install"][0]
        )
        assert "os.remove(target_file)" in full["lua_scripts"]["pre-deinstall"][0]

    def test_members_manifests_first_then_every_entry(self, tmp_path):
        _run(_stage(tmp_path))
        members = (tmp_path / "members").read_text().splitlines()
        assert members[:2] == ["+COMPACT_MANIFEST", "+MANIFEST"]
        full = _manifest(tmp_path)
        listed = {path.lstrip("/") for path in {**full["files"], **full["directories"]}}
        assert set(members[2:]) == listed
        assert all(not member.startswith("/") for member in members)


class TestRefusals:
    def test_missing_pkg_static(self, tmp_path, capsys):
        (_stage(tmp_path) / "usr/local/sbin/pkg-static").unlink()
        assert _run(tmp_path) == 1
        assert "pkg-static" in capsys.readouterr().out
        assert not (tmp_path / "+MANIFEST").exists()

    def test_file_outside_prefix(self, tmp_path, capsys):
        _stage(tmp_path)
        (tmp_path / "usr" / "bin").mkdir()
        (tmp_path / "usr" / "bin" / "stray").write_text("x")
        assert _run(tmp_path) == 1
        assert "/usr/bin/stray" in capsys.readouterr().out

    def test_bad_abi(self, tmp_path):
        _stage(tmp_path)
        assert (
            MODULE.main([str(tmp_path), "2.9.4", "FreeBSD:*:riscv64", "1405000", "m"])
            == 2
        )

    def test_bad_osversion(self, tmp_path):
        _stage(tmp_path)
        assert (
            MODULE.main([str(tmp_path), "2.9.4", "FreeBSD:14:riscv64", "14.5", "m"])
            == 2
        )


class TestBuildScript:
    TEXT = BUILD.read_text(encoding="utf-8")

    def test_source_pinned_to_ports_distinfo(self):
        # The version watcher (scripts/pinned_cross_refresh.py) moves these
        # three lines together, so their form is held here, not their values.
        assert re.search(r"^PKG_VERSION=\d+(\.\d+)+$", self.TEXT, re.M)
        assert re.search(r"^PKG_SHA256=[0-9a-f]{64}$", self.TEXT, re.M)
        assert re.search(r"^PKG_SHA512=[0-9a-f]{128}$", self.TEXT, re.M)
        assert "ports-mgmt/pkg/distinfo" in self.TEXT
        assert 'digests_verify "freebsd-pkg-${PKG_VERSION}_GH0.tar.gz"' in self.TEXT

    def test_baselines_never_left_to_clang(self):
        assert 'riscv64) BASELINE="-march=rv64gc -mabi=lp64d"' in self.TEXT
        assert 'powerpc64le) BASELINE="-mcpu=power8"' in self.TEXT

    def test_gates(self):
        assert "isa_binary_gate" in self.TEXT
        assert "is not a base library" in self.TEXT
        assert "pkg-static is not static" in self.TEXT

    def test_llvm_tools_by_their_own_names(self):
        # Triple-named links such as riscv64-unknown-freebsd14.5-strip run
        # in the wrong mode (strip as objcopy, readelf as readobj).
        for tool in ("llvm-ar", "llvm-ranlib", "llvm-strip", "llvm-readelf"):
            assert f"=$LLVM_BIN/{tool}\n" in self.TEXT

    def test_documents_the_bootstrapper_name_rule(self):
        assert "pkg_is_pkg_pkg" in self.TEXT
        assert "pkg add ./pkg-VERSION.pkg\n" in self.TEXT
