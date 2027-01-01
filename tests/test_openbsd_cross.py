# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The OpenBSD cross builds (ROADMAP 28.37): installer/cross/openbsd-targets
and its reader, installer/cross/openbsd_package.py (the packages pkg_add
reads), each product's installer/openbsd/cross-depends against its port,
and the release job that runs them.  The package format was checked on
2026-12-31 against the packing lists of our native 3.16.1.73 (agent) and
3.16.1.71 (server) OpenBSD builds, and every package was read back with
pkg_add's own OpenBSD::PackingList and OpenBSD::Ustar; these tests pin
what those checks found.  Same file in sysmanage and sysmanage-agent."""

import base64
import gzip
import hashlib
import importlib.util
import re
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
CROSS = REPO / "installer" / "cross"
PORT = REPO / "installer" / "openbsd"
WORKFLOW = REPO / ".github" / "workflows" / "build-and-release.yml"
AGENT = (REPO / "src" / "sysmanage_agent").is_dir()
PRODUCT = "sysmanage-agent" if AGENT else "sysmanage"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


targets = _load("openbsd_targets", CROSS / "openbsd_targets.py")
packer = _load("openbsd_package", CROSS / "openbsd_package.py")

SHA256 = "sha256:" + "a" * 64
SHA512 = "sha512:" + "b" * 128
MIRROR = "https://cdn.openbsd.org/pub/OpenBSD"
LLVM = "https://github.com/llvm/llvm-project/releases/download"
SOURCES = (
    f"source openbsd80 {MIRROR}/8.0/src.tar.gz {SHA256} {SHA512}\n"
    f"source openbsd80 {LLVM}/llvmorg-22.1.6/llvm-project-22.1.6.src.tar.xz "
    f"{SHA256} {SHA512}\n"
)


def _table(leg_line=None, extra=""):
    leg = leg_line or (
        "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 20 "
        "-march=armv8-a,-mbranch-protection=standard"
    )
    lines = [leg]
    for name in ("base80.tgz", "comp80.tgz"):
        lines.append(f"set openbsd80 arm64 {MIRROR}/8.0/arm64/{name} {SHA256} {SHA512}")
    for name in ("python-3.14.7p0.tgz", "postgresql-client-18.6.tgz"):
        lines.append(
            f"package openbsd80 arm64 {MIRROR}/8.0/packages/aarch64/{name} {SHA256} {SHA512}"
        )
    return targets.parse("\n".join(lines) + "\n" + SOURCES + extra)


# --- installer/cross/openbsd-targets ----------------------------------------


def test_the_table_is_sound():
    table = targets.load()
    assert targets.problems(table) == []
    # Both supported releases, both processors: never drop a leg.
    assert set(table.legs) == {
        (f"openbsd{r}", m) for r in ("79", "80") for m in ("arm64", "riscv64")
    }


def test_each_leg_has_the_python_of_its_release():
    table = targets.load()
    pythons = {
        key: [u for u, _, _ in table.packages[key] if "/python-" in u][0]
        for key in table.legs
    }
    assert "python-3.13" in pythons[("openbsd79", "arm64")]
    assert "python-3.14" in pythons[("openbsd80", "riscv64")]


def test_a_sound_test_table_has_no_problems():
    assert targets.problems(_table()) == []


@pytest.mark.parametrize(
    "leg, wanted",
    [
        (
            "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 20 -march=armv8-a",
            "lacks -mbranch-protection=standard",
        ),
        (
            "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 arm64 20 "
            "-march=armv8-a,-mbranch-protection=standard",
            "@arch arm64",
        ),
        (
            "leg openbsd80 arm64 8.0 arm64-unknown-openbsd8.0 aarch64,arm64 20 "
            "-march=armv8-a,-mbranch-protection=standard",
            "triple",
        ),
        (
            "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 x "
            "-march=armv8-a,-mbranch-protection=standard",
            "not a number",
        ),
    ],
)
def test_a_bad_leg_is_refused(leg, wanted):
    found = targets.problems(_table(leg))
    assert any(wanted in problem for problem in found), found


def test_a_riscv64_leg_must_say_rv64gc():
    """Ubuntu's clang 21 predefines RVA23 for riscv64-unknown-openbsd."""
    leg = targets.Leg(
        "openbsd80", "riscv64", "8.0", "riscv64-unknown-openbsd8.0", "riscv64", "13", ""
    )
    assert any("rv64gc" in p for p in targets.leg_problems(leg))


def test_unknown_processor_and_name():
    leg = targets.Leg("openbsd80", "sparc64", "8.0", "x", "x", "1", "")
    assert targets.leg_problems(leg) == ["openbsd80 sparc64: unknown processor sparc64"]
    assert targets.download_problems(leg, [], []) == []
    leg = targets.Leg(
        "openbsd8",
        "arm64",
        "8.0",
        "aarch64-unknown-openbsd8.0",
        "aarch64,arm64",
        "1",
        "-march=armv8-a,-mbranch-protection=standard",
    )
    assert any("name is not openbsd80" in p for p in targets.leg_problems(leg))


def test_downloads_are_checked():
    bad = targets.parse(
        "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 20 "
        "-march=armv8-a,-mbranch-protection=standard\n"
        f"set openbsd80 arm64 http://example.org/base80.tgz sha256:00 {SHA512}\n"
        f"package openbsd79 arm64 {MIRROR}/7.9/packages/aarch64/python-3.13.13.tgz "
        f"{SHA256} {SHA512}\n" + SOURCES
    )
    found = " | ".join(targets.problems(bad))
    assert "is not under" in found
    assert "digest sha256:00" in found
    assert "needs ['base80.tgz', 'comp80.tgz']" in found
    assert "needs ['postgresql-client', 'python']" in found
    assert "openbsd79 arm64: downloads for no leg" in found


def test_parse_errors():
    with pytest.raises(targets.TableError, match="cannot read"):
        targets.parse("leg too few\n")
    with pytest.raises(targets.TableError, match="twice"):
        targets.parse("leg a b c d e f g\n" * 2)


def test_package_stem():
    assert (
        targets.package_stem(f"{MIRROR}/8.0/packages/x/python-3.14.7p0.tgz") == "python"
    )
    assert (
        targets.package_stem(f"{MIRROR}/8.0/packages/x/postgresql-client-18.6.tgz")
        == "postgresql-client"
    )


def test_shell_gives_the_leg(capsys):
    assert targets.main(["shell", "openbsd80", "riscv64"]) == 0
    out = capsys.readouterr().out
    assert "TRIPLE=riscv64-unknown-openbsd8.0\n" in out
    assert "CROSS_ARCH=riscv64\n" in out
    assert "OBSD_PLIST_VERSION=13\n" in out
    assert "BASELINE_CFLAGS='-march=rv64gc -mabi=lp64d'" in out
    assert "base80.tgz" in out and "python-3.14.7p0.tgz" in out
    assert targets.main(["shell", "openbsd80", "arm64"]) == 0
    assert "CROSS_ARCH=aarch64\n" in capsys.readouterr().out


def test_command_line(capsys):
    assert targets.main(["check"]) == 0
    assert targets.main(["list"]) == 0
    assert "openbsd79 riscv64" in capsys.readouterr().out
    assert targets.main(["shell", "openbsd99", "arm64"]) == 2
    assert "no leg openbsd99 arm64" in capsys.readouterr().err
    assert targets.main(["frobnicate"]) == 2


def test_shell_refuses_an_unsound_leg():
    table = _table(
        "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 20 -march=armv8-a"
    )
    with pytest.raises(targets.TableError):
        targets.shell(table, "openbsd80", "arm64")


def test_each_release_has_its_own_compiler():
    """OpenBSD 7.9 builds with LLVM 19, 8.0 with LLVM 22: each release's
    packages are compiled by the LLVM of its own source tree."""
    table = targets.load()
    assert set(table.sources) == {"openbsd79", "openbsd80"}
    versions = {n: targets.llvm_version(s) for n, s in table.sources.items()}
    assert versions == {"openbsd79": "19.1.7", "openbsd80": "22.1.6"}
    for name, sources in table.sources.items():
        release = f"{name[-2]}.{name[-1]}"
        assert f"{MIRROR}/{release}/src.tar.gz" in [u for u, _, _ in sources]


@pytest.mark.parametrize(
    "sources, wanted",
    [
        ("", "needs https://cdn.openbsd.org/pub/OpenBSD/8.0/src.tar.gz"),
        (
            f"source openbsd80 {MIRROR}/8.0/src.tar.gz {SHA256} {SHA512}\n",
            "upstream's llvm-project-V.src.tar.xz release",
        ),
        (
            f"source openbsd80 {MIRROR}/7.9/src.tar.gz {SHA256} {SHA512}\n"
            f"source openbsd80 {LLVM}/llvmorg-22.1.6/llvm-project-22.1.6.src.tar.xz "
            f"{SHA256} {SHA512}\n",
            "needs https://cdn.openbsd.org/pub/OpenBSD/8.0/src.tar.gz",
        ),
        (
            f"source openbsd80 {MIRROR}/8.0/src.tar.gz {SHA256} {SHA512}\n"
            f"source openbsd80 {LLVM}/llvmorg-22.1.6/llvm-project-22.1.5.src.tar.xz "
            f"{SHA256} {SHA512}\n",
            "upstream's llvm-project-V.src.tar.xz release",
        ),
        (
            f"source openbsd80 http://x/8.0/src.tar.gz sha256:0 {SHA512}\n",
            "digest sha256:0",
        ),
    ],
)
def test_bad_compiler_sources_are_refused(sources, wanted):
    leg = (
        "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 20 "
        "-march=armv8-a,-mbranch-protection=standard\n"
    )
    table = targets.parse(leg + sources)
    assert any(wanted in p for p in targets.problems(table)), targets.problems(table)
    with pytest.raises(targets.TableError):
        targets.toolchain(table, "openbsd80")


def test_sources_for_no_release_are_refused():
    found = targets.problems(
        _table(extra=f"source openbsd81 {MIRROR}/8.1/src.tar.gz {SHA256} {SHA512}\n")
    )
    assert "openbsd81: sources for no leg" in found


def test_toolchain_gives_the_release(capsys):
    assert targets.main(["toolchain", "openbsd79"]) == 0
    out = capsys.readouterr().out
    assert "OBSD_RELEASE=7.9\n" in out
    assert "OBSD_LLVM_VERSION=19.1.7\n" in out
    assert f"{MIRROR}/7.9/src.tar.gz " in out
    assert "llvm-project-19.1.7.src.tar.xz " in out
    assert targets.main(["toolchain", "openbsd99"]) == 2
    assert targets.main(["shell", "openbsd80", "arm64"]) == 0
    assert "OBSD_LLVM_VERSION=22.1.6\n" in capsys.readouterr().out


def test_check_and_load_report_a_broken_table(tmp_path, monkeypatch, capsys):
    broken = tmp_path / "openbsd-targets"
    broken.write_text("nonsense\n")
    monkeypatch.setattr(targets, "TABLE", broken)
    monkeypatch.setattr(
        targets, "load", lambda path=broken: targets.parse(path.read_text())
    )
    assert targets.main(["check"]) == 1
    assert "cannot read" in capsys.readouterr().err
    bad = tmp_path / "bad"
    bad.write_text(
        "leg openbsd80 arm64 8.0 aarch64-unknown-openbsd8.0 aarch64,arm64 20 -march=armv8-a\n"
    )
    monkeypatch.setattr(
        targets, "load", lambda path=bad: targets.parse(path.read_text())
    )
    assert targets.main(["check"]) == 1
    assert targets.main(["shell", "openbsd80", "arm64"]) == 1


# --- installer/cross/openbsd_package.py -------------------------------------

PLIST = """@comment a template
@rcscript ${RCDIR}/demo
lib/demo/
lib/demo/a.py
@mode 0755
sbin/demo-helper
@mode
share/examples/demo/
share/examples/demo/demo.yaml
@sample ${SYSCONFDIR}/demo.yaml
"""


def _fake(tmp_path: Path) -> Path:
    fake = tmp_path / "fake"
    files = {
        "usr/local/lib/demo/a.py": (b"print('a')\n", 0o644),
        "usr/local/sbin/demo-helper": (b"#!/bin/sh\n", 0o755),
        "usr/local/share/examples/demo/demo.yaml": (b"key: value\n", 0o644),
        "etc/rc.d/demo": (b"#!/bin/ksh\n", 0o755),
    }
    for rel, (body, mode) in files.items():
        path = fake / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(mode)
    return fake


def _args(tmp_path, fake, plist=PLIST, extra=()):
    (tmp_path / "PLIST").write_text(plist)
    (tmp_path / "DESCR").write_text("A demo.\n")
    out = tmp_path / "demo.tgz"
    return out, [
        str(fake),
        str(out),
        "--name",
        "demo-1.0p0",
        "--pkgpath",
        "sysutils/demo",
        "--arch",
        "aarch64,arm64",
        "--version",
        "20",
        "--plist",
        str(tmp_path / "PLIST"),
        "--comment",
        "a demo",
        "--descr",
        str(tmp_path / "DESCR"),
        "--maintainer",
        "Someone <s@example.org>",
        "--www",
        "https://example.org",
        "--depend",
        "lang/python/3,-main:python->=3.14:python-3.14.7p0",
        "--depend",
        "databases/py-a:py3-a-*:py3-a-1.0",
        "--epoch",
        "1798660000",
        *extra,
    ]


def _members(out: Path):
    with tarfile.open(out, "r:gz") as tar:
        return [(m, tar.extractfile(m).read() if m.isfile() else b"") for m in tar]


def _b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def test_the_package_is_what_pkg_add_reads(tmp_path):
    out, args = _args(tmp_path, _fake(tmp_path))
    assert packer.main(args) == 0
    members = _members(out)
    names = [m.name for m, _ in members]
    assert names == [
        "+CONTENTS",
        "+DESC",
        "/etc/rc.d/demo",
        "lib/demo/a.py",
        "sbin/demo-helper",
        "share/examples/demo/demo.yaml",
    ]
    contents = members[0][1].decode().splitlines()
    desc = members[1][1]
    assert desc == (
        b"a demo\nA demo.\n\nMaintainer: Someone <s@example.org>\n\nWWW: https://example.org\n"
    )
    assert contents[:8] == [
        "@name demo-1.0p0",
        "@version 20",
        "@comment pkgpath=sysutils/demo ftp=yes",
        "@arch aarch64,arm64",
        "+DESC",
        f"@sha {_b64(desc)}",
        f"@size {len(desc)}",
        # Sorted, as pkg_create writes them.
        "@depend databases/py-a:py3-a-*:py3-a-1.0",
    ]
    assert contents[9] == "@cwd /usr/local"
    rc = contents.index("@rcscript /etc/rc.d/demo")
    assert contents[rc + 1 : rc + 4] == [
        f"@sha {_b64(b'#!/bin/ksh' + bytes([10]))}",
        "@size 11",
        "@ts 1798660000",
    ]
    assert "@sample /etc/demo.yaml" in contents
    assert "lib/demo/" in contents
    for member, _ in members[2:]:
        assert member.mtime == 0 and member.uname == "root" and member.gname == "bin"
        assert member.uid == 0 and member.gid == 7
    assert dict((m.name, m.mode) for m, _ in members)["sbin/demo-helper"] == 0o755
    assert members[0][0].mode == 0o444 and members[0][0].gname == "wheel"
    # Plain ustar, which OpenBSD::Ustar requires (no pax or GNU headers).
    raw = gzip.decompress(out.read_bytes())
    assert raw[257:265] == b"ustar\x0000"


def test_the_package_is_the_same_bytes_every_time(tmp_path):
    fake = _fake(tmp_path)
    out, args = _args(tmp_path, fake)
    assert packer.main(args) == 0
    first = out.read_bytes()
    assert packer.main(args) == 0
    assert out.read_bytes() == first


def test_display_is_substituted(tmp_path):
    message = tmp_path / "MESSAGE"
    message.write_text("Edit ${SYSCONFDIR}/demo.yaml\n")
    out, args = _args(tmp_path, _fake(tmp_path), extra=("--display", str(message)))
    assert packer.main(args) == 0
    members = dict((m.name, d) for m, d in _members(out))
    assert members["+DISPLAY"] == b"Edit /etc/demo.yaml\n"
    assert "+DISPLAY" in members["+CONTENTS"].decode().splitlines()


@pytest.mark.parametrize(
    "plist, wanted",
    [
        (PLIST + "lib/demo/missing.py\n", "not a file in the fake tree"),
        (PLIST + "lib/demo/a.py\n", "in the PLIST twice"),
        (PLIST + "@sample ${NOWHERE}/x\n", "no value for ${NOWHERE}"),
    ],
)
def test_a_bad_packing_list_is_refused(tmp_path, capsys, plist, wanted):
    _, args = _args(tmp_path, _fake(tmp_path), plist=plist)
    assert packer.main(args) == 1
    assert wanted in capsys.readouterr().err


def test_a_symlink_is_refused(tmp_path, capsys):
    fake = _fake(tmp_path)
    (fake / "usr/local/lib/demo/link").symlink_to("a.py")
    _, args = _args(tmp_path, fake)
    assert packer.main(args) == 1
    assert "is a symlink" in capsys.readouterr().err


def test_files_the_plist_does_not_list_are_left_out(tmp_path, capsys):
    fake = _fake(tmp_path)
    (fake / "usr/local/lib/demo/b.mo").write_bytes(b"x")
    out, args = _args(tmp_path, fake)
    assert packer.main(args) == 0
    assert "1 file(s) of the fake tree are not in the PLIST" in capsys.readouterr().err
    assert "lib/demo/b.mo" not in [m.name for m, _ in _members(out)]


def _elf_so() -> bytes:
    # A 64-bit little-endian ELF header, e_type ET_DYN (3).
    return b"\x7fELF\x02\x01\x01\x0c" + bytes(8) + (3).to_bytes(2, "little") + bytes(46)


def test_generate_completes_a_template_as_update_plist_does(tmp_path, capsys):
    fake = _fake(tmp_path)
    packer.make_mtree(fake)
    (fake / "usr/local/lib/demo/pkg").mkdir()
    (fake / "usr/local/lib/demo/pkg/_x.cpython-314.so").write_bytes(_elf_so())
    (fake / "usr/local/lib/demo/pkg/z.py").write_bytes(b"")
    (fake / "usr/local/lib/demo/pkg/notelf.so").write_bytes(b"text")
    plist = PLIST + "share/doc/demo/\nshare/doc/demo/gone.txt\n"
    out, args = _args(tmp_path, fake, plist=plist, extra=("--generate",))
    assert packer.main(args) == 0
    assert "gone.txt: not in the fake tree; dropped" in capsys.readouterr().err
    contents = dict((m.name, d) for m, d in _members(out))["+CONTENTS"].decode()
    body = [
        line
        for line in contents.splitlines()
        if not line.startswith(("@sha", "@size", "@ts"))
    ]
    tail = body[body.index("@sample /etc/demo.yaml") + 1 :]
    assert tail == [
        "lib/demo/pkg/",
        "@so lib/demo/pkg/_x.cpython-314.so",
        "lib/demo/pkg/notelf.so",
        "lib/demo/pkg/z.py",
    ]
    # The mtree directories (bin/, share/doc/ ...) are never listed.
    assert "bin/" not in body and "share/doc/" not in body


def test_generate_refuses_a_template_ending_in_a_mode_block(tmp_path, capsys):
    fake = _fake(tmp_path)
    (fake / "usr/local/lib/demo/new.py").write_bytes(b"")
    out, args = _args(
        tmp_path, fake, plist=PLIST + "@mode 0600\n", extra=("--generate",)
    )
    assert packer.main(args) == 1
    assert "ends inside an @mode" in capsys.readouterr().err
    assert not out.exists()


def test_entry_paths():
    assert packer.entry_path("lib/x.py") == ("usr/local/lib/x.py", "lib/x.py")
    assert packer.entry_path("lib/x/") is None
    assert packer.entry_path("@so lib/x.so") == ("usr/local/lib/x.so", "lib/x.so")
    assert packer.entry_path("@rcscript /etc/rc.d/x") == ("etc/rc.d/x", "/etc/rc.d/x")
    assert packer.entry_path("@sample /etc/x") is None
    assert packer.entry_path("") is None


def test_is_shared_object(tmp_path):
    good = tmp_path / "a.so"
    good.write_bytes(_elf_so())
    versioned = tmp_path / "libz.so.7.0"
    versioned.write_bytes(_elf_so())
    short = tmp_path / "b.so"
    short.write_bytes(b"\x7fELF")
    assert packer.is_shared_object(good)
    assert not packer.is_shared_object(versioned)
    assert not packer.is_shared_object(short)


def test_mtree_command(tmp_path):
    assert packer.main(["mtree", str(tmp_path / "f")]) == 0
    assert (tmp_path / "f/usr/local/share/examples").is_dir()
    assert (tmp_path / "f/etc").is_dir()


# --- each product's port ----------------------------------------------------


def _depends():
    rows = {}
    for raw in (PORT / "cross-depends").read_text().splitlines():
        if raw.strip() and not raw.startswith("#"):
            release, spec = raw.split()
            rows.setdefault(release, []).append(spec)
    return rows


def _run_depends():
    text = (PORT / "Makefile").read_text().replace("\\\n", " ")
    paths = set()
    for match in re.finditer(r"^RUN_DEPENDS\s*\+?=\s*(.*)$", text, re.M):
        paths.update(
            word.replace("${MODPY_FLAVOR}", "") for word in match.group(1).split()
        )
    return paths


def test_cross_depends_are_the_ports_run_depends():
    """A RUN_DEPENDS added to the port must get its @depend line per release,
    or the cross-built package would install without it."""
    wanted = _run_depends() | {"lang/python/3,-main"}
    rows = _depends()
    releases = {leg.release for leg in targets.load().legs.values()}
    assert set(rows) == releases
    for release, specs in rows.items():
        assert {spec.split(":", 1)[0] for spec in specs} == wanted, release
        assert specs == sorted(specs), release


def test_cross_depends_name_the_pinned_packages():
    """The python (and libpq) the extensions were built against are the
    package's @depend defaults."""
    table = targets.load()
    rows = _depends()
    for key, leg in table.legs.items():
        defaults = {spec.rsplit(":", 1)[1] for spec in rows[leg.release]}
        for url, _, _ in table.packages[key]:
            name = url.rsplit("/", 1)[1].removesuffix(".tgz")
            if name.startswith("python-") or not AGENT:
                assert name in defaults, (key, name)


def test_the_cross_package_script_names_the_package_as_the_release_wants():
    script = (PORT / "cross-package.sh").read_text()
    assert f'"{PRODUCT}-${{VERSION}}p0"' in script
    assert "obsd_check_elf" in script and "obsd_build_pqnative" in script
    assert f"$OUT/{PRODUCT}-$VERSION-openbsd$NODOT-$OBSD_MACHINE.tgz" in script


@pytest.mark.parametrize(
    "script",
    [
        CROSS / "openbsd.sh",
        CROSS / "openbsd-llvm.sh",
        CROSS / "smoke-openbsd.sh",
        PORT / "cross-package.sh",
    ],
)
def test_the_scripts_parse(script):
    assert subprocess.run(["sh", "-n", str(script)], check=False).returncode == 0


# --- the release workflow ---------------------------------------------------


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_the_release_cross_builds_every_leg():
    jobs = _jobs()
    assert "build-openbsd-packages-emulated" not in jobs
    job = jobs["build-openbsd-packages-cross"]
    assert job["continue-on-error"] is True
    legs = {
        (item["name"], item["arch"], item["openbsd-version"])
        for item in job["strategy"]["matrix"]["include"]
    }
    assert legs == {
        (leg.name, leg.machine, leg.release) for leg in targets.load().legs.values()
    }
    assert "build-openbsd-packages-cross" in jobs["release-late"]["needs"]


def test_the_package_is_smoke_tested_before_it_is_uploaded():
    steps = _jobs()["build-openbsd-packages-cross"]["steps"]
    names = [step.get("name", step.get("uses", "")) for step in steps]
    runs = [
        str(step.get("run", "")) + str(step.get("with", {}).get("run", ""))
        for step in steps
    ]
    build = next(
        i for i, r in enumerate(runs) if "installer/openbsd/cross-package.sh" in r
    )
    smoke = next(
        i for i, r in enumerate(runs) if "installer/cross/smoke-openbsd.sh" in r
    )
    upload = next(i for i, n in enumerate(names) if n.startswith("Upload OpenBSD"))
    assert build < smoke < upload
    assert steps[smoke]["uses"].startswith("vmactions/openbsd-vm@")
    assert steps[smoke]["with"]["arch"] == "${{ matrix.vmarch }}"
    # The artifact the release collects, under the name it always had.
    assert steps[upload]["with"]["name"] == (
        f"{PRODUCT}-openbsd-${{{{ matrix.openbsd-version }}}}-${{{{ matrix.arch }}}}-pkg"
    )
    assert "SOURCE_DATE_EPOCH" in runs[build]


# --- OpenBSD's own compiler and its hardening -------------------------------


def test_the_compiler_is_openbsds_own():
    """openbsd-llvm.sh builds the release's gnu/llvm (retguard, execute-only)
    with its OpenBSD-hosted defaults turned on, and openbsd.sh compiles and
    links only with it."""
    recipe = (CROSS / "openbsd-llvm.sh").read_text()
    for needle in (
        "gnu/llvm/llvm gnu/llvm/clang gnu/llvm/lld",
        "-DCMAKE_CXX_FLAGS=-DOPENBSD_TARGET_DEFAULTS",
        '-DLLVM_TARGETS_TO_BUILD="AArch64;RISCV"',
        "-DCLANG_VENDOR=OpenBSD",
        "llvm-config.h.in",
        'HOSTED="clang/lib lld"',
        "a form of the __OpenBSD__ test this script does not know",
    ):
        assert needle in recipe, needle
    build = (CROSS / "openbsd.sh").read_text()
    assert 'exec "$OBSD_LLVM/bin/clang"' in build
    assert '--ld-path="$OBSD_LLVM/bin/ld.lld"' in build
    assert "OpenBSD clang version $OBSD_LLVM_VERSION" in build
    # No stand-ins for what OpenBSD's own toolchain does by itself.
    assert "--execute-only" not in build and "TOOLS/lib" not in build


def test_every_object_is_held_to_openbsds_hardening():
    build = (CROSS / "openbsd.sh").read_text()
    check = build.split("obsd_hardening() {", 1)[1].split("\n}\n", 1)[0]
    assert "' R E | RWE '" in check  # execute-only text, both processors
    assert "OPENBSD_RANDOMIZE" in check
    assert 'grep -qx "Linker: LLD $OBSD_LLVM_VERSION"' in check
    assert 'grep -vx "OpenBSD clang version $OBSD_LLVM_VERSION"' in check
    # retguard, arm64 only: more cookies than OpenBSD's own start files
    # bring (a stock clang's object still has those).
    assert '[ "$CROSS_ARCH" = aarch64 ]' in check
    assert '-gt "${OBSD_CRT_COOKIES:?' in check
    probe = build.split("obsd_retguard_probe() {", 1)[1].split("\n}\n", 1)[0]
    assert "OBSD_CRT_COOKIES=$(obsd_cookies" in probe
    assert "eor[[:space:]]+x15, x15, x30" in probe
    assert "obsd_retguard_probe\n" in build.split("obsd_toolchain() {", 1)[1]
    elf = build.split("obsd_check_elf() {", 1)[1].split("\n}\n", 1)[0]
    assert 'obsd_hardening "$f"' in elf
    program = build.split("obsd_check_program() {", 1)[1].split("\n}\n", 1)[0]
    assert 'obsd_hardening "$1" -' in program


def test_the_smoke_test_uses_one_known_mirror():
    smoke = (CROSS / "smoke-openbsd.sh").read_text()
    assert "echo https://cdn.openbsd.org/pub/OpenBSD > /etc/installurl" in smoke
    assert "unset PKG_PATH" in smoke
    assert smoke.index("/etc/installurl\n") < smoke.index("until pkg_add -I")


def test_the_smoke_test_never_extracts_to_stdout():
    """OpenBSD's tar has no -O for extraction: `tar -xzOf pkg +CONTENTS`
    printed nothing on the VMs and every cross package "had no @name"
    (3.16.1.74 / 3.16.1.76 releases)."""
    smoke = (CROSS / "smoke-openbsd.sh").read_text()
    code = [line for line in smoke.splitlines() if not line.lstrip().startswith("#")]
    assert not [
        line
        for line in code
        if "tar " in line and "O" in line.split("tar ", 1)[1].split()[0]
    ]


def test_the_smoke_test_installs_a_copy_named_after_the_package():
    """pkg_add refuses a file whose name is not its @name ("Package name is
    not consistent ... bad package"): the release's -openbsdNN-ARCH.tgz
    failed on every cross leg of 3.16.1.75 / 3.16.1.77.  Proven on the
    t480: the same package installs under $NAME.tgz."""
    smoke = (CROSS / "smoke-openbsd.sh").read_text()
    code = [line for line in smoke.splitlines() if not line.lstrip().startswith("#")]
    adds = [line for line in code if "pkg_add -" in line]
    assert adds and all('"$ADD/$NAME.tgz"' in line for line in adds), adds
    assert 'cp "$PKG" "$ADD/$NAME.tgz"' in smoke


def _harden(job):
    step = job["steps"][0]
    assert step["uses"].startswith("step-security/harden-runner@")
    return step["with"]


def test_the_packaging_legs_block_egress_but_what_they_need():
    jobs = _jobs()
    hardening = _harden(jobs["build-openbsd-packages-cross"])
    assert hardening["egress-policy"] == "block"
    allowed = set(hardening["allowed-endpoints"].split())
    assert {
        "cdn.openbsd.org:443",
        "release-assets.githubusercontent.com:443",
        "objects.githubusercontent.com:443",
        "archive.ubuntu.com:80",
    } <= allowed
    # Only the one OpenBSD mirror.
    assert [e for e in allowed if "openbsd" in e] == ["cdn.openbsd.org:443"]


def test_the_packaging_legs_take_the_release_compiler():
    jobs = _jobs()
    job = jobs["build-openbsd-packages-cross"]
    needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
    assert "openbsd-llvm" in needs
    if not AGENT:
        assert "build-openbsd-libs" in needs
    assert jobs["openbsd-llvm"]["uses"] == "./.github/workflows/openbsd-llvm.yml"
    steps = job["steps"]
    (download,) = [s for s in steps if s.get("name") == "Download OpenBSD's compiler"]
    assert download["with"]["name"] == "openbsd-llvm-${{ matrix.name }}"
    (build,) = [s for s in steps if "cross-package.sh" in str(s.get("run", ""))]
    assert "OBSD_LLVM=$RUNNER_TEMP/openbsd-llvm" in build["run"]
    assert steps.index(download) < steps.index(build)


def test_the_compiler_workflow_makes_one_per_release():
    workflow = yaml.safe_load(
        (REPO / ".github" / "workflows" / "openbsd-llvm.yml").read_text()
    )
    job = workflow["jobs"]["openbsd-llvm"]
    names = {(i["name"], i["release"]) for i in job["strategy"]["matrix"]["include"]}
    assert names == {(leg.name, leg.release) for leg in targets.load().legs.values()}
    assert job["continue-on-error"] is True
    assert _harden(job)["egress-policy"] == "block"
    steps = {s.get("name", s.get("uses")): s for s in job["steps"]}
    assert steps["Take the toolchain from the prebuilt store"]["with"]["item"] == (
        "openbsd-llvm-${{ matrix.name }}"
    )
    build = steps["Build OpenBSD ${{ matrix.release }}'s clang and lld"]
    assert "installer/cross/openbsd-llvm.sh" in build["run"]
    assert steps["Upload the toolchain"]["with"]["name"] == (
        "openbsd-llvm-${{ matrix.name }}"
    )
    lock = REPO / "prebuilt" / "openbsd-llvm.lock"
    assert lock.read_text().startswith("# The files of the prebuilt store")
