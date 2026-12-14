# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The NetBSD package is one pkg_add accepts and that works once installed.

3.15.0.23's was refused ("misordered package"), declared five fewer
dependencies than the agent imports, shipped no sudoers file, and its
+INSTALL never ran a step (it read $STAGE; pkg_add passes the stage as $2).
Since ROADMAP 28.18 it carries its own Python (OpenSSL 3.5) and depends on
no pkgsrc Python packages."""

import importlib.util
import io
import re
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "make_package", REPO / "installer" / "netbsd" / "make_package.py"
)
mp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mp)


PRIVATE = "usr/pkg/lib/sysmanage-agent/python"


def _runtime(tmp_path, extra=()):
    """A stand-in for a build-runtime.sh archive (rooted at /, no slash)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    archive = tmp_path / "runtime.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name in (PRIVATE, f"{PRIVATE}/bin", f"{PRIVATE}/lib"):
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(info)
        for name, body in (
            (f"{PRIVATE}/bin/python3.12", b"\x7fELF"),
            (f"{PRIVATE}/lib/os.py", b"# os\n"),
            *extra,
        ):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(body), 0o755
            tar.addfile(info, io.BytesIO(body))
    return archive


def _build(tmp_path):
    target = mp.build("9.9.9.9", tmp_path, _runtime(tmp_path))
    with tarfile.open(target) as tar:
        names = tar.getnames()
        plist = tar.extractfile("+CONTENTS").read().decode().splitlines()
    return names, plist


def test_metadata_comes_first_and_files_follow_the_plist(tmp_path):
    names, plist = _build(tmp_path)
    assert names[:5] == list(mp.METADATA)
    files = [line for line in plist if not line.startswith("@")]
    assert names[5:] == files


def test_plist_header(tmp_path):
    _names, plist = _build(tmp_path)
    assert plist[0] == "@name sysmanage-agent-9.9.9.9"
    cwd = plist.index("@cwd /usr/pkg")
    # No pkgsrc Python: it links OpenSSL 3.0 (no post-quantum key
    # exchange); the package's own Python carries every module.
    assert not [line for line in plist[1:cwd] if "py" in line]


def test_the_private_python_ships(tmp_path):
    _names, plist = _build(tmp_path)
    assert "lib/sysmanage-agent/python/bin/python3.12" in plist
    assert "lib/sysmanage-agent/python/lib/os.py" in plist


def test_a_runtime_reaching_outside_its_directory_is_refused(tmp_path):
    for i, name in enumerate(
        ("usr/pkg/etc/sudoers.d/evil", f"{PRIVATE}/../../../etc/sudoers.d/evil")
    ):
        bad = _runtime(tmp_path / str(i), extra=((name, b"x"),))
        with pytest.raises(ValueError, match="outside"):
            mp.build("9.9.9.9", tmp_path / "out", bad)


def test_an_archive_without_the_interpreter_is_refused(tmp_path):
    archive = tmp_path / "empty.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo(f"{PRIVATE}/lib/os.py")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(ValueError, match="python3.12"):
        mp.build("9.9.9.9", tmp_path / "out", archive)


def test_the_wrapper_and_rc_script_use_the_private_python():
    netbsd = REPO / "installer" / "netbsd"
    python = "/usr/pkg/lib/sysmanage-agent/python/bin/python3.12"
    wrapper = (netbsd / "sysmanage-agent-wrapper.sh").read_text(encoding="utf-8")
    rc = (netbsd / "sysmanage_agent.rc").read_text(encoding="utf-8")
    assert f"exec {python} " in wrapper
    assert f'procname="{python}"' in rc


def test_every_module_and_the_sudoers_ship(tmp_path):
    _names, plist = _build(tmp_path)
    listed = set(plist)
    for path in (REPO / "src").rglob("*.py"):
        if "__pycache__" not in path.parts:
            assert f"lib/sysmanage-agent/{path.relative_to(REPO).as_posix()}" in listed
    assert "share/examples/sudoers.d/sysmanage-agent" in listed
    assert "share/examples/rc.d/sysmanage_agent" in listed


def test_wrapper_puts_pkgsrc_on_the_path():
    # rc's base PATH has no /usr/pkg/bin, where sudo lives (2026-11-30).
    script = (REPO / "installer" / "netbsd" / "sysmanage-agent-wrapper.sh").read_text(
        encoding="utf-8"
    )
    assert ":/usr/pkg/bin" in script and "export PATH=" in script


def test_install_script_reads_the_stage_argument():
    script = (REPO / "installer" / "netbsd" / "+INSTALL").read_text(encoding="utf-8")
    assert "STAGE=${STAGE:-$2}" in script
    assert "sudoers.d" in script


def test_install_moves_an_old_rc_script_to_the_private_python():
    # +INSTALL keeps an operator's /etc/rc.d copy, so an upgrade from a
    # pkgsrc-Python package must fix its procname -- after stopping the old
    # agent, or the restart leaves two running (lab, NetBSD 10.1, 2026-12-07).
    script = (REPO / "installer" / "netbsd" / "+INSTALL").read_text(encoding="utf-8")
    block = script[script.index("RC=/etc/rc.d/sysmanage_agent") :]
    assert block.index("$RC stop") < block.index("if sed ")
    expression = re.search(r"sed '(s\|[^']+)'", block).group(1)
    _, pattern, replacement, _ = expression.split("|")
    old = 'procname="/usr/pkg/bin/python3.12"'
    assert re.sub(pattern, replacement, old) == (
        'procname="/usr/pkg/lib/sysmanage-agent/python/bin/python3.12"'
    )


def test_every_payload_file_is_root_owned(tmp_path):
    # tar kept the build user's uid/gid (1001), which pkg_add restored
    # (lab, NetBSD 10.0, 2026-12-11).
    target = mp.build("9.9.9.9", tmp_path, _runtime(tmp_path))
    with tarfile.open(target) as tar:
        members = tar.getmembers()
    assert {(m.uid, m.gid, m.uname, m.gname) for m in members[5:]} == {
        (0, 0, "root", "wheel")
    }


def test_build_info_names_a_pkg_install_every_supported_release_has():
    # Without it pkg_add warns "lacks pkg_install version data"; newer than
    # the target's pkg_install (NetBSD 10.0/10.1: 20210410) and it refuses.
    info = (REPO / "installer" / "netbsd" / "+BUILD_INFO").read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
    assert values["PKGTOOLS_VERSION"] <= "20210410"
    assert not [line for line in info.splitlines() if line and "=" not in line]


def test_build_info_carries_what_pkg_create_records():
    # ROADMAP 28.16: pkg_add compares the platform and the pkg_install
    # version with the host's; a hand-made package lacked them.
    info = mp.build_info(mp.datetime(2026, 12, 13, 1, 2, 3, tzinfo=mp.timezone.utc))
    values = dict(line.split("=", 1) for line in info.decode().splitlines())
    assert values["OPSYS"] == "NetBSD"
    assert values["MACHINE_ARCH"] == "x86_64"
    assert values["OS_VERSION"].startswith("10.")
    assert values["PKGTOOLS_VERSION"] == values["_PKGTOOLS_VER"]
    assert values["LOCALBASE"] == mp.PREFIX
    assert values["PKG_SYSCONFDIR"] == mp.PREFIX + "/etc"
    assert values["PKGPATH"] == "sysutils/sysmanage-agent"
    assert values["BUILD_DATE"] == "2026-12-13 01:02:03 +0000"
    assert all(key in values for key in mp.BUILD_INFO_REQUIRED)


def test_the_package_carries_the_built_build_info(tmp_path):
    target = mp.build("9.9.9.9", tmp_path, _runtime(tmp_path))
    with tarfile.open(target) as tar:
        info = tar.extractfile("+BUILD_INFO").read().decode()
    assert "BUILD_DATE=" in info and "PKGTOOLS_VERSION=" in info


def test_a_later_release_build_has_its_own_name_and_os_version(tmp_path):
    # NetBSD 11 gets its own file (-netbsd11) recording 11.0; NetBSD 10's
    # keeps the plain name that self-upgrade and older notes use.
    target = mp.build(
        "9.9.9.9", tmp_path, _runtime(tmp_path), os_version="11.0", suffix="-netbsd11"
    )
    assert target.name == "sysmanage-agent-9.9.9.9-netbsd11.tgz"
    with tarfile.open(target) as tar:
        info = tar.extractfile("+BUILD_INFO").read().decode()
        plist = tar.extractfile("+CONTENTS").read().decode().splitlines()
    assert "OS_VERSION=11.0" in info.splitlines()
    assert "@name sysmanage-agent-9.9.9.9" in plist


def test_a_build_info_missing_a_platform_field_is_refused(tmp_path, monkeypatch):
    (tmp_path / "+BUILD_INFO").write_text("OPSYS=NetBSD\n", encoding="utf-8")
    monkeypatch.setattr(mp, "HERE", tmp_path)
    with pytest.raises(ValueError, match="MACHINE_ARCH"):
        mp.build_info()


def test_the_config_holding_the_token_is_not_world_readable():
    # The copy from the example was root:wheel 644 (lab, NetBSD 10.0,
    # 2026-12-11): an enrollment token added to it was world-readable.
    script = (REPO / "installer" / "netbsd" / "+INSTALL").read_text(encoding="utf-8")
    block = script[
        script.index("cp /usr/pkg/etc/sysmanage-agent/config.yaml.example") :
    ]
    assert "chown root:sysmanage-agent $CONFIG" in block
    assert "chmod 640 $CONFIG" in block
    assert "Copy the rc.d script" not in script


def test_another_processor_records_its_machine_arch(tmp_path):
    """28.25: aarch64 and riscv64 builds say so in +BUILD_INFO."""
    target = mp.build(
        "9.9.9.9",
        tmp_path,
        _runtime(tmp_path),
        os_version="11.0",
        suffix="-netbsd11-riscv64",
        machine_arch="riscv64",
    )
    assert target.name == "sysmanage-agent-9.9.9.9-netbsd11-riscv64.tgz"
    with tarfile.open(target) as tar:
        info = tar.extractfile("+BUILD_INFO").read().decode()
    values = dict(line.split("=", 1) for line in info.splitlines())
    assert values["MACHINE_ARCH"] == "riscv64"
    assert values["OS_VERSION"] == "11.0"


def test_an_unknown_machine_arch_is_refused():
    with pytest.raises(ValueError):
        mp.build_info(machine_arch="evbarm")
