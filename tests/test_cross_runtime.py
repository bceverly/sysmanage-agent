# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The BSD runtime cross build (installer/cross, ROADMAP 28.25).

The same file in sysmanage-agent and sysmanage, as is installer/cross.  The
build itself needs clang, a sysroot download and minutes per leg (CI's
bsd-runtime-cross job runs it); these tests hold the target table, its
parsers and the lessons the 2026-12-15 spike learned, so none slides back.
"""

import hashlib
import importlib.util
import re
import shutil
import struct
import subprocess  # nosec B404  # runs sh on fixed arguments
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CROSS = ROOT / "installer" / "cross"
WORKFLOW = ROOT / ".github" / "workflows" / "build-and-release.yml"
# The BSD private Python's jobs moved to their own workflow, which the
# release calls (2026-12-30, ROADMAP 28.39).
RUNTIME_WORKFLOW = ROOT / ".github" / "workflows" / "bsd-runtime.yml"


def _workflow_text() -> str:
    """The runtime workflow's jobs, then the release workflow's (whose
    bsd-runtime jobs are only calls, so the real ones must be found first)."""
    text = WORKFLOW.read_text(encoding="utf-8")
    if RUNTIME_WORKFLOW.is_file():
        text = RUNTIME_WORKFLOW.read_text(encoding="utf-8") + "\n" + text
    return text


def _module(name: str):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), CROSS / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TARGETS = _module("targets")


def _text(name: str) -> str:
    return (CROSS / name).read_text(encoding="utf-8")


def test_the_table_is_sound():
    assert not TARGETS.problems(TARGETS.load())


def test_every_leg_and_its_static_choice():
    """A cross build cannot ask the target's Python (decide.py), so each
    choice is written down; these are the reasons in the table's header."""
    choices = {key: t.choice for key, t in TARGETS.load().targets.items()}
    assert choices == {
        ("freebsd14", "aarch64"): "bundle",
        ("freebsd14", "riscv64"): "bundle",
        ("freebsd14", "powerpc64le"): "bundle",
        # As amd64: FreeBSD 15's python312 links base OpenSSL 3.5.
        ("freebsd15", "aarch64"): "system",
        # No FreeBSD packages for these processors: no python312 at all.
        ("freebsd15", "riscv64"): "bundle",
        ("freebsd15", "powerpc64le"): "bundle",
        ("netbsd10", "aarch64"): "bundle",
        ("netbsd11", "aarch64"): "bundle",
        ("netbsd11", "riscv64"): "bundle",
    }


def test_every_baseline_is_explicit():
    """Clang 21 defaults riscv64 to RVA23; FreeBSD 14.5 died with SIGILL."""
    for target in TARGETS.load().targets.values():
        flags = target.baseline.split(",")
        assert TARGETS.REQUIRED_BASELINE[target.arch] in flags, target
        if target.arch == "riscv64":
            assert "-mabi=lp64d" in flags


GOOD = (
    "target netbsd11 riscv64 netbsd 11.0 riscv64-unknown-netbsd11.0 "
    "riscv64gc-unknown-netbsd build-std BSD-riscv64 -march=rv64gc,-mabi=lp64d bundle\n"
    "set netbsd11 riscv64 https://x/NetBSD-11.0/sets/base.tgz sha256:"
    + "1" * 64
    + " sha512:"
    + "a" * 128
    + "\n"
    "set netbsd11 riscv64 https://x/NetBSD-11.0/sets/comp.tgz sha256:"
    + "2" * 64
    + " sha512:"
    + "b" * 128
    + "\n"
)


def test_a_minimal_table_parses_clean():
    table = TARGETS.parse("# comment\n\n" + GOOD)
    assert not TARGETS.problems(table)
    assert table.targets[("netbsd11", "riscv64")].openssl == "BSD-riscv64"


@pytest.mark.parametrize(
    "text",
    [
        "target too few fields\n",
        "bogus line here\n",
        GOOD.splitlines()[0] + "\n" + GOOD.splitlines()[0] + "\n",
        # One digest is not enough (decided 2026-12-15).
        "set netbsd11 riscv64 https://x/NetBSD-11.0/base.tgz sha512:" + "a" * 128,
    ],
)
def test_malformed_lines_are_refused(text):
    with pytest.raises(TARGETS.TableError):
        TARGETS.parse(text)


@pytest.mark.parametrize(
    "old,new,needle",
    [
        ("-march=rv64gc,-mabi=lp64d", "-mabi=lp64d", "lacks -march=rv64gc"),
        ("riscv64-unknown-netbsd11.0", "riscv64-unknown-netbsd11", "triple"),
        (" bundle\n", " maybe\n", "CHOICE"),
        ("build-std", "nightly", "RUST_STD"),
        ("BSD-riscv64", "linux-riscv64", "OpenSSL target"),
        ("sha512:" + "a" * 128, "sha512:abc", "digest"),
        ("sha256:" + "1" * 64, "sha256:" + "1" * 63, "digest"),
        # Both algorithms, in their order.
        ("sha256:" + "1" * 64, "sha512:" + "c" * 128, "digest"),
        (
            "https://x/NetBSD-11.0/sets/comp.tgz",
            "http://x/NetBSD-11.0/sets/comp.tgz",
            "not https",
        ),
        ("NetBSD-11.0/sets/base.tgz", "NetBSD-10.1/sets/base.tgz", "not release"),
    ],
)
def test_problems_are_found(old, new, needle):
    found = TARGETS.problems(TARGETS.parse(GOOD.replace(old, new, 1)))
    assert any(needle in problem for problem in found), found


def test_netbsd_needs_the_comp_set():
    """comp holds NetBSD's headers, start files and library linker names."""
    text = "\n".join(line for line in GOOD.splitlines() if "comp.tgz" not in line)
    found = TARGETS.problems(TARGETS.parse(text))
    assert any("needs ['base', 'comp']" in problem for problem in found), found


def test_sets_without_a_target_are_found():
    text = (
        GOOD
        + "set netbsd11 aarch64 https://x/NetBSD-11.0/base.tgz sha256:"
        + "3" * 64
        + " sha512:"
        + "c" * 128
    )
    assert any("sets for no target" in p for p in TARGETS.problems(TARGETS.parse(text)))


def test_shell_assignments_evaluate():
    table = TARGETS.parse(GOOD)
    script = TARGETS.shell(table, "netbsd11", "riscv64")
    script += 'printf "%s|%s|%s" "$TRIPLE" "$BASELINE_CFLAGS" "$CROSS_SETS"\n'
    out = subprocess.run(  # nosec B603 B607  # sh with a fixed script
        ["sh", "-c", script], capture_output=True, text=True, check=True
    ).stdout
    triple, baseline, sets = out.split("|")
    assert triple == "riscv64-unknown-netbsd11.0"
    assert baseline == "-march=rv64gc -mabi=lp64d"
    # URL SHA256 SHA512, per set.
    assert sets.split() == [
        "https://x/NetBSD-11.0/sets/base.tgz",
        "1" * 64,
        "a" * 128,
        "https://x/NetBSD-11.0/sets/comp.tgz",
        "2" * 64,
        "b" * 128,
    ]


def test_an_unsound_leg_gets_no_shell_assignments():
    table = TARGETS.parse(GOOD.replace("sha512:" + "a" * 128, "sha512:abc"))
    with pytest.raises(TARGETS.TableError, match="digest"):
        TARGETS.shell(table, "netbsd11", "riscv64")


def test_the_command_line(capsys):
    assert TARGETS.main(["check"]) == 0
    assert TARGETS.main(["list"]) == 0
    assert "freebsd15 aarch64 system" in capsys.readouterr().out
    assert TARGETS.main(["shell", "freebsd14", "riscv64"]) == 0
    assert "OPENSSL_TARGET=BSD-riscv64" in capsys.readouterr().out
    assert TARGETS.main(["shell", "netbsd10", "riscv64"]) == 2
    assert TARGETS.main([]) == 2


def _job(text: str, name: str) -> str:
    match = re.search(rf"^  {name}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n)", text, re.M | re.S)
    return match.group(1) if match else ""


def _cross_job() -> str:
    if not WORKFLOW.is_file():
        pytest.skip("no release workflow")
    job = _job(_workflow_text(), "bsd-runtime-cross")
    if "installer/cross/build.sh" not in job:
        pytest.skip("this repository's workflow does not cross-build yet")
    return job


def test_the_workflow_builds_every_leg_of_the_table():
    job = _cross_job()
    rows = re.findall(
        r"\{name: (\w+), os: \w+, release: '([\d.]+)',(?: newest: '([\d.]+)',)? arch: (\w+)\}",
        job,
    )
    legs = {(n, r, a) for n, r, _, a in rows}
    table = TARGETS.load().targets
    assert {(n, a) for n, _, a in legs} == set(table)
    for name, release, arch in legs:
        assert table[(name, arch)].release == release
    # newest: the branch's newest minor, smoke-tested as well while the
    # oldest supported one (release:, what the runtime is built against) is
    # still supported -- always a later minor of the same major.
    for _, release, newest, _ in rows:
        if newest:
            major, minor = release.split(".")
            new_major, new_minor = newest.split(".")
            assert new_major == major and int(new_minor) > int(minor)


def test_the_workflow_smoke_tests_every_processor():
    """Every leg, powerpc64le included, boots its release in a vmactions VM.
    FreeBSD riscv64 / powerpc64le images list no rsync (the action refuses an
    unlisted sync method), so those legs copy with scp; powerpc64le is
    "ppc64le" to vmactions."""
    job = _cross_job()
    # Three for release: (FreeBSD rsync, FreeBSD scp, NetBSD) and two more
    # for newest: (FreeBSD rsync, FreeBSD scp).
    assert job.count("sh installer/cross/smoke-test.sh") == 5
    assert job.count("sync: rsync") == 3
    assert job.count("sync: scp") == 2
    assert "sync: nfs" not in job
    assert job.count("timeout-minutes: 60") == 5
    assert job.count("release: ${{ matrix.newest }}") == 2
    assert job.count("&& matrix.newest &&") == 2
    # A runtime cached before newest: was added was never tested on it.
    assert "${{ matrix.release }}-${{ matrix.newest }}-" in job
    assert "matrix.arch == 'powerpc64le' && 'ppc64le' || matrix.arch" in job
    assert "NOT smoke-tested" not in job
    # A runtime is cached only after its smoke test passed: the save step
    # comes after every smoke-test step.
    assert job.index("- name: Save the runtime to the cache") > job.rindex(
        "installer/cross/smoke-test.sh"
    )
    assert "continue-on-error: true" in job
    # The emulated build is gone; the lab scripts stay.
    assert "runtime-leg.sh" not in job
    assert (ROOT / "installer" / "bsd-lab" / "runtime-leg.sh").is_file()


def _matrix_legs(job: str) -> set:
    """(name, processor) of a job's matrix `include` entries, amd64 left out
    (built natively, not cross).  The NetBSD package job of sysmanage names
    pkgsrc's MACHINE_ARCH in `arch` and the runtime's processor in
    `runtime`; the runtime's is the one that matters here."""
    legs = set()
    for item in re.findall(r"^\s+- \{(.*)\}\s*$", job, re.M):
        fields = {
            key: value.strip().strip("'")
            for key, value in re.findall(r"([\w-]+): ('[^']*'|[^,]*)", item)
        }
        arch = fields.get("runtime") or fields.get("arch")
        if arch != "amd64":
            legs.add((fields["name"], arch))
    return legs


def _release_check(text: str) -> set:
    step = re.search(
        r"- name: Check every BSD processor shipped\n(.*?)(?=^      - (?:name|uses):)",
        text,
        re.M | re.S,
    )
    if not step:
        return None
    return set(
        re.findall(r"\b(freebsd\d+|netbsd\d+)-(\w+)\.(?:pkg|tgz)\b", step.group(1))
    )


# Where the workflow lists the cross-built processors, by the job names each
# repository uses (sysmanage-agent's first, sysmanage's second).  The package
# jobs' cross legs are jobs of their own, apart from the required amd64 ones
# (test_release_optional_legs.py).
WORKFLOW_LISTS = {
    "bsd-runtime-cross": ("bsd-runtime-cross",),
    "FreeBSD package job": ("build-freebsd-cross", "build-freebsd-pkg-cross"),
    "NetBSD package job": ("build-netbsd-cross", "build-netbsd-pkg-cross"),
}
PACKAGE_OS = {"freebsd": "FreeBSD", "netbsd": "NetBSD"}


@pytest.mark.parametrize("place", [*WORKFLOW_LISTS, "release check"])
def test_the_workflow_lists_exactly_the_targets(place):
    """Every leg of installer/cross/targets is built, packaged and checked
    for at release, and nothing else is: a leg added to (or dropped from)
    the table and not the workflow, or the other way round, fails here.
    Holds in both repositories, whether their cross job builds with
    installer/cross yet or not."""
    if not WORKFLOW.is_file():
        pytest.skip("no release workflow")
    text = _workflow_text()
    if place == "release check":
        listed = _release_check(text)
    else:
        jobs = [_job(text, name) for name in WORKFLOW_LISTS[place]]
        job = next((j for j in jobs if j), "")
        listed = _matrix_legs(job) if job else None
    assert listed is not None, f"the release workflow has no {place}"
    table = {
        leg
        for leg, target in TARGETS.load().targets.items()
        if not place.endswith("package job") or place.startswith(PACKAGE_OS[target.os])
    }
    assert listed - table == set(), f"{place} lists legs the targets table lacks"
    assert table - listed == set(), f"{place} lacks legs of the targets table"


# The FreeBSD processors pkg.FreeBSD.org has no package repository for: their
# packages carry a private sudo, and the release ships pkg(8) itself.
NO_REPOSITORY = ("riscv64", "powerpc64le")


def test_pkg_and_sudo_ship_for_every_freebsd_leg_without_a_repository():
    """The agent's FreeBSD package job cross-builds sudo and pkg(8) exactly
    for those legs, and the release checks a pkg(8) for each of them."""
    if not WORKFLOW.is_file():
        pytest.skip("no release workflow")
    text = _workflow_text()
    job = _job(text, "build-freebsd")
    if "installer/cross/build-pkg.sh" not in job:
        pytest.skip(
            "this repository's FreeBSD packages carry no cross-built pkg(8) or sudo"
        )
    wanted = {
        f"{name}_{arch}"
        for (name, arch), target in TARGETS.load().targets.items()
        if target.os == "freebsd" and arch in NO_REPOSITORY
    }
    check = re.search(r"for want in (freebsd\d+_\w+(?: freebsd\d+_\w+)*); do", text)
    assert check and set(check.group(1).split()) == wanted
    # Only when the leg's runtime arrived (an optional leg without one is
    # skipped, test_release_optional_legs.py).
    condition = (
        "if: steps.runtime.outcome == 'success' && "
        "(matrix.arch == 'riscv64' || matrix.arch == 'powerpc64le')"
    )
    for step in ("Cross-build the private sudo", "Cross-build pkg(8)"):
        block = job.split(f"- name: {step}\n", 1)[1]
        assert block.lstrip().startswith(condition), step
    assert 'OUT="pkg-${VER}_freebsd${MAJOR}_${ARCH}.pkg"' in job
    for suffix in ("", ".sha256", ".sha512"):
        assert f"installer/dist/pkg-*_freebsd*.pkg{suffix}\n" in job
    assert 'find artifacts/ -name "pkg-*_freebsd*.pkg.sha512"' in text
    assert "release-files/pkg-*_freebsd*.pkg.sha512" in text


def test_the_package_jobs_contract_is_kept():
    """build-freebsd / build-netbsd download sysmanage-python-NAME-ARCH with
    choice-NAME-ARCH and the archive; build.sh writes exactly that."""
    build = _text("build.sh")
    assert 'echo "$CHOICE" > "$OUTDIR/choice-$CROSS_NAME-$CROSS_ARCH"' in build
    assert "ARCHIVE=sysmanage-python-$CROSS_NAME-$CROSS_ARCH.tar.gz" in _text("lib.sh")


def _requirements(name: str) -> list:
    return re.findall(r"^\S.*?(?:\n    .*)*$", _text(name), re.M)


@pytest.mark.parametrize(
    "name", ["tools.txt", "build-backends.txt", "cross-backends.txt"]
)
def test_every_tool_is_pinned_by_version_and_hash(name):
    entries = [e for e in _requirements(name) if not e.startswith("#")]
    assert entries
    for entry in entries:
        assert re.match(r"^[A-Za-z0-9_.-]+==\S+ \\$", entry.splitlines()[0]), entry
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), entry
        # Every SHA-256 line is followed by its file's SHA-512 line.
        hashes = re.findall(r"--hash=(sha\d+):", entry)
        assert hashes == ["sha256", "sha512"] * (len(hashes) // 2), entry
    assert PIP_DIGESTS.main(["lint", str(CROSS / name)]) == 0


PIP_DIGESTS = _module("pip_digests")
WHEEL_A = b"wheel a"
WHEEL_B = b"wheel b"


def _pinned_pair(data):
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def _two_digest_requirements(sha256, sha512):
    return (
        "# tools\n"
        f"demo-tool==1.0 \\\n    --hash=sha256:{sha256} \\\n    --hash=sha512:{sha512}\n"
    )


@pytest.mark.parametrize(
    "pins,failed",
    [
        (_pinned_pair(WHEEL_A), None),
        ((_pinned_pair(WHEEL_A)[0], _pinned_pair(WHEEL_B)[1]), "SHA-512"),
        ((_pinned_pair(WHEEL_B)[0], _pinned_pair(WHEEL_A)[1]), "SHA-256"),
    ],
)
def test_a_wheel_must_match_both_digests(tmp_path, capsys, pins, failed):
    """pip takes a file matching EITHER hash; pip_digests.py holds it to both."""
    req = tmp_path / "req.txt"
    req.write_text(_two_digest_requirements(*pins), encoding="utf-8")
    wheels = tmp_path / "dl"
    wheels.mkdir()
    (wheels / "demo_tool-1.0-py3-none-any.whl").write_bytes(WHEEL_A)
    status = PIP_DIGESTS.main(["check", str(req), str(wheels)])
    err = capsys.readouterr().err
    if failed is None:
        assert status == 0 and "SHA-256 OK" in err and "SHA-512 OK" in err
    else:
        assert status == 1 and f"{failed} MISMATCH" in err
        assert f"{failed} is not the pinned one" in err


@pytest.mark.parametrize(
    "text,needle",
    [
        ("demo==1 \\\n    --hash=sha256:" + "1" * 64 + "\n", "in pairs"),
        ("demo==1 \\\n    --hash=sha512:" + "a" * 128 + "\n", "next"),
        (
            "demo==1 \\\n    --hash=sha256:"
            + "1" * 64
            + " \\\n    --hash=sha512:abc\n",
            "digits",
        ),
        ("demo>=1\n", "cannot read"),
    ],
)
def test_requirements_without_both_digests_are_refused(text, needle):
    with pytest.raises(PIP_DIGESTS.FormatError, match=needle):
        PIP_DIGESTS.parse(text)


def test_an_unpinned_download_is_refused(tmp_path):
    req = tmp_path / "req.txt"
    req.write_text(_two_digest_requirements(*_pinned_pair(WHEEL_A)), encoding="utf-8")
    wheels = tmp_path / "dl"
    wheels.mkdir()
    (wheels / "other-2.0-py3-none-any.whl").write_bytes(WHEEL_A)
    assert PIP_DIGESTS.main(["check", str(req), str(wheels)]) == 1


def test_pip_installs_only_what_was_checked():
    wheels = _text("wheels.sh")
    assert wheels.count("cross_pip_checked ") == 4  # the definition and three uses
    assert '"$@" download --require-hashes -d "$dir" -r "$req"' in wheels
    assert '"$BUILDPY/bin/python$PY_XY" -I "$CROSS_DIR/pip_digests.py" check' in wheels
    assert '"$@" install --require-hashes --no-index --find-links "$dir"' in wheels
    assert " install --require-hashes -r" not in wheels


def test_the_target_side_backends_are_copies():
    host = set(_requirements("build-backends.txt"))
    for entry in _requirements("cross-backends.txt"):
        assert entry.startswith("#") or entry in host, entry


def test_the_cross_pins():
    pins = dict(re.findall(r"^([A-Z0-9_]+)=(\S+)$", _text("pins"), re.M))
    assert re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", pins["RUST_TOOLCHAIN"])
    assert re.fullmatch(r"[0-9a-f]{64}", pins["LIBYAML_SHA256"])
    assert re.fullmatch(r"[0-9a-f]{128}", pins["LIBYAML_SHA512"])
    assert pins["LIBYAML_VERSION"] in pins["LIBYAML_URL"]
    # CPython / OpenSSL / SQLite / libffi only in installer/bsd-python/pins.
    assert not {
        "PY_VERSION",
        "OPENSSL_VERSION",
        "SQLITE_VERSION",
        "LIBFFI_VERSION",
    } & set(pins)


def test_the_recipe_keeps_what_the_spike_found():
    joined = "\n".join(_text(p) for p in sorted(CROSS.glob("*.sh")))
    for needle, why in (
        ("$BASELINE_CFLAGS", "the CPU baseline is in the compiler wrappers"),
        ("isa_binary_gate", "the ISA gate runs over the tree"),
        ("isa_compiler_gate", "the compiler stays at the baseline"),
        ("isa_rust_gate", "rustc stays at the baseline"),
        ('[ "$CROSS_ARCH" = riscv64 ] && asm=no-asm', "OpenSSL no-asm on riscv64"),
        ("--no-build-isolation", "build backends from the build machine"),
        ("--ignore-installed", "pip and packaging land in the tree"),
        ("ensurepip/_bundled/pip-", "pip from the ensurepip wheel"),
        ("PYYAML_FORCE_LIBYAML=1", "PyYAML's C extension or a failure"),
        ("CARGO_UNSTABLE_BUILD_STD=std,panic_abort", "tier-3 Rust std from source"),
        ("--require-hashes", "build tools by hash"),
        ("SYSMANAGE-OS-PACKAGES", "the runtime names the OS packages it links"),
        ("--owner=0 --group=0", "the archive is root's"),
        ("defined(_WIN32) || defined(__NetBSD__)", "libffi links on NetBSD aarch64"),
        ("-D__SIG_ATOMIC_TYPE__=int", "NetBSD riscv64 headers need GCC's macros"),
        ("-D__WCHAR_MIN__=", "NetBSD riscv64 <stdint.h> under clang"),
    ):
        assert needle in joined, why
    # crossenv's --sysroot leaked the BSD's libc into the build machine's links.
    command = re.search(r"-m crossenv (.*?)>&2", _text("wheels.sh"), re.S).group(1)
    assert "--cc" in command and "--sysroot" not in command


def test_native_and_cross_builds_link_the_same_way():
    """-Wl,--exclude-libs in both (the riscv64 R_RISCV_JAL link error)."""
    native = (ROOT / "installer" / "bsd-python" / "build-runtime.sh").read_text(
        encoding="utf-8"
    )
    flag = re.search(r'^\s*EXCLUDE_LIBS="([^"]+)"', _text("lib.sh"), re.M).group(1)
    assert f'EXCLUDE_LIBS="{flag}"' in native
    assert native.count("$EXCLUDE_LIBS") == 2


def test_the_smoke_test_runs_the_native_checks():
    native = (ROOT / "installer" / "bsd-python" / "build-runtime.sh").read_text(
        encoding="utf-8"
    )
    smoke = _text("smoke-test.sh")
    for needle in (
        "-W error -W ignore::DeprecationWarning",
        'assert ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5.")',
        'assert backend.openssl_version_text().startswith("OpenSSL 3.5.")',
        'assert kex == ["kex=X25519MLKEM768"], kex',
        "-I -m venv",
        "-m pip freeze --all",
        "RUNTIME_IMPORTS=${RUNTIME_IMPORTS:-aiohttp aiofiles alembic cryptography "
        "defusedxml mako packaging psutil sqlalchemy websockets yaml}",
    ):
        assert needle in smoke and needle in native, needle


PATCH = _module("patch-configure-bsd")


def test_the_configure_patch():
    text = f"x\n{PATCH.SYSTEM_OLD}\ny\n{PATCH.CPU_OLD}\nz\n"
    patched = PATCH.patch(text)
    assert PATCH.SYSTEM_NEW in patched and PATCH.CPU_NEW in patched
    assert PATCH.patch(patched) == patched
    with pytest.raises(ValueError):
        PATCH.patch("no anchors here")


def test_the_configure_patch_command_line(tmp_path):
    configure = tmp_path / "configure"
    configure.write_text(f"{PATCH.SYSTEM_OLD}\n{PATCH.CPU_OLD}\n", encoding="utf-8")
    assert PATCH.main([str(configure)]) == 0
    assert PATCH.MARKER in configure.read_text(encoding="utf-8")
    configure.write_text("nothing", encoding="utf-8")
    assert PATCH.main([str(configure)]) == 1
    assert PATCH.main([]) == 2


PARITY = _module("parity")


def test_parity_compares_names_and_versions(tmp_path, capsys):
    report = tmp_path / "report.json"
    report.write_text(
        '{"install": [{"metadata": {"name": "PyYAML", "version": "6.0.3"}},'
        ' {"metadata": {"name": "ruamel.yaml", "version": "1"}}]}',
        encoding="utf-8",
    )
    site = tmp_path / "site"
    (site / "pyyaml-6.0.2.dist-info").mkdir(parents=True)
    (site / "pip-25.0.1.dist-info").mkdir()
    (site / "extra_thing-1.dist-info").mkdir()
    bundled = tmp_path / "bundled"
    bundled.mkdir()
    (bundled / "pip-25.0.1-py3-none-any.whl").write_bytes(b"")
    assert PARITY.main([str(report), str(site), str(bundled)]) == 1
    out = capsys.readouterr().out
    assert "MISSING ruamel-yaml 1" in out
    assert "EXTRA   extra-thing 1" in out
    assert "VERSION pyyaml: tree 6.0.2, resolves now to 6.0.3" in out
    (site / "ruamel.yaml-1.dist-info").mkdir()
    assert PARITY.main([str(report), str(site), str(bundled)]) == 0
    assert PARITY.main([]) == 2


SIBLINGS = [ROOT.parent / name for name in ("sysmanage", "sysmanage-agent")]
# The Python runtime's cross build (a tool built on its toolchain, such as
# build-sudo.sh, keeps its own list).
RUNTIME_FILES = (
    "assemble.sh",
    "pip_digests.py",
    "build-backends.txt",
    "build.sh",
    "config.site-bsd",
    "cross-backends.txt",
    "deps.sh",
    "elf_segments.py",
    "isa-gate.sh",
    "lib.sh",
    "parity.py",
    "parity.sh",
    "patch-configure-bsd.py",
    "pins",
    "python.sh",
    "smoke-test.sh",
    "targets",
    "targets.py",
    "toolchain.sh",
    "tools.txt",
    "wheels.sh",
)


@pytest.mark.parametrize(
    "relative",
    [f"installer/cross/{name}" for name in RUNTIME_FILES]
    + ["tests/test_cross_runtime.py"],
)
def test_both_repositories_carry_the_same_copy(relative):
    copies = [p / relative for p in SIBLINGS if (p / relative).is_file()]
    if len(copies) < 2:
        pytest.skip("the other repository is not checked out beside this one")
    assert copies[0].read_bytes() == copies[1].read_bytes()


@pytest.mark.parametrize("name", RUNTIME_FILES)
def test_every_file_says_it_is_shared(name):
    assert "Same file in sysmanage and sysmanage-agent." in _text(name)


# --- Both digests of every download (decided 2026-12-15) --------------------

DIGESTS_SH = ROOT / "installer" / "bsd-python" / "digests.sh"
SOURCE = b"a pinned source tarball"
SOURCE_SHA256, SOURCE_SHA512 = _pinned_pair(SOURCE)


def _sh(script, env=None):
    return subprocess.run(  # nosec B603 B607  # sh with a fixed script
        ["sh", "-c", script], capture_output=True, text=True, check=False, env=env
    )


@pytest.mark.parametrize(
    "sha256,sha512,failed",
    [
        (SOURCE_SHA256, SOURCE_SHA512, None),
        ("0" * 64, SOURCE_SHA512, "SHA-256"),
        (SOURCE_SHA256, "0" * 128, "SHA-512"),
        (SOURCE_SHA256, "", "SHA-512"),
    ],
)
@pytest.mark.parametrize("tools", ["coreutils", "openssl"])
def test_digests_verify_needs_both(tmp_path, sha256, sha512, failed, tools):
    """The same check natively (no sha256sum: openssl dgst, as on NetBSD)
    and on Linux; it names the digest that failed."""
    source = tmp_path / "src.tar.gz"
    source.write_bytes(SOURCE)
    env = None
    if tools == "openssl":
        if sys.platform == "win32":
            pytest.skip("a PATH of symlinked tools does not run on Windows")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        for tool in ("sh", "cut", "sed", "openssl"):
            found = subprocess.run(  # nosec B603 B607
                ["sh", "-c", f"command -v {tool}"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            (bin_dir / tool).symlink_to(found)
        env = {"PATH": str(bin_dir)}
    done = _sh(
        f'. "{DIGESTS_SH}"; digests_verify src "{source}" "{sha256}" "{sha512}"; '
        f'echo "status=$?"; digests_match "{source}" "{sha256}" "{sha512}" && echo match',
        env,
    )
    if failed is None:
        assert "status=0" in done.stdout and "match" in done.stdout.split("status")[1]
        assert "src: SHA-256 OK" in done.stderr and "src: SHA-512 OK" in done.stderr
    else:
        assert "status=1" in done.stdout and "match" not in done.stdout
        assert f"src: {failed} MISMATCH" in done.stderr
        other = "SHA-512" if failed == "SHA-256" else "SHA-256"
        assert f"src: {other} OK" in done.stderr


@pytest.mark.parametrize(
    "served,stops", [(SOURCE, False), (SOURCE + b"x", True), (b"", True)]
)
def test_cross_fetch_stops_on_either_digest(tmp_path, served, stops):
    """lib.sh's cross_fetch, with a curl that serves ``served``."""
    if sys.platform == "win32":
        pytest.skip("a stub curl script on PATH does not run on Windows")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "served").write_bytes(served)
    curl = bin_dir / "curl"
    curl.write_text(
        '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
        f'cp "{tmp_path / "served"}" "$out"\n',
        encoding="utf-8",
    )
    curl.chmod(0o755)
    target = tmp_path / "dl" / "src.tar.gz"
    done = _sh(
        f'CROSS_DIR="{CROSS}"; . "$CROSS_DIR/lib.sh"; '
        f'cross_fetch https://example.org/src.tar.gz "{target}" '
        f'"{SOURCE_SHA256}" "{SOURCE_SHA512}" && echo fetched',
        {"PATH": f"{bin_dir}:/usr/bin:/bin"},
    )
    if stops:
        assert done.returncode == 1 and "fetched" not in done.stdout
        assert "MISMATCH" in done.stderr and "refusing it" in done.stderr
        assert not target.exists() and not target.with_name("src.tar.gz.part").exists()
    else:
        assert "fetched" in done.stdout, done.stderr
        assert target.read_bytes() == SOURCE
        assert "SHA-256 OK" in done.stderr and "SHA-512 OK" in done.stderr


def _assignments(path):
    return dict(
        re.findall(r"^([A-Z0-9_]+)=(\S+)$", path.read_text(encoding="utf-8"), re.M)
    )


@pytest.mark.parametrize(
    "path",
    [
        ROOT / "installer" / "bsd-python" / "pins",
        CROSS / "pins",
        CROSS / "build-sudo.sh",
        CROSS / "build-pkg.sh",
    ],
)
def test_every_source_pin_has_both_digests(path):
    pins = _assignments(path)
    pinned = [name[: -len("_SHA256")] for name in pins if name.endswith("_SHA256")]
    assert pinned, path
    for name in pinned:
        assert re.fullmatch(r"[0-9a-f]{64}", pins[f"{name}_SHA256"]), name
        assert re.fullmatch(r"[0-9a-f]{128}", pins.get(f"{name}_SHA512", "")), name
    assert not [n for n in pins if n.endswith("_SHA512") and n[:-7] not in pinned]


def test_every_download_is_held_to_both_digests():
    native = (ROOT / "installer" / "bsd-python" / "build-runtime.sh").read_text(
        encoding="utf-8"
    )
    for name in ("OPENSSL", "LIBFFI", "SQLITE", "PY"):
        assert f'"${name}_SHA256" "${name}_SHA512"' in native, name
    assert 'digests_verify "$1" "$file" "$3" "$4"' in native
    assert "openssl dgst -sha256" not in native  # one helper, not a second copy
    for name, var in (("deps.sh", "LIBYAML"), ("python.sh", "PY")):
        assert f'"${var}_SHA256" "${var}_SHA512"' in _text(name)
    assert 'cross_fetch "$1" "$file" "$2" "$3"' in _text("lib.sh")
    for name, var in (("build-sudo.sh", "SUDO"), ("build-pkg.sh", "PKG")):
        text = _text(name)
        assert f'"${var}_SHA256" "${var}_SHA512"' in text, name
        assert '. "$HERE/../bsd-python/digests.sh"' in text, name
        assert "sha256_of" not in text, name


# --- NetBSD's two PT_LOAD segments (2026-12-16) ------------------------------

PHDR = struct.Struct("<IIQQQQQQ")


def _elf(loads, gap=b"\0", e_type=3, extra=((6, 4),)):
    """A 64-bit little-endian ELF image: header, program headers, then bytes.

    LOADS are (flags, offset, vaddr, filesz, memsz); EXTRA are (type, flags)
    of headers placed after them (PT_PHDR first, so its size can be checked).
    """
    phdrs = [(t, f, 64, 64, 64, 0, 0, 8) for t, f in extra[:1]]
    phdrs += [(1, f, o, v, v, fs, ms, 0x1000) for f, o, v, fs, ms in loads]
    phdrs += [(t, f, 0, 0, 0, 0, 0, 1) for t, f in extra[1:]]
    end = max(o + fs for _, o, _, fs, _ in loads)
    data = bytearray(gap * (end + 0x100))[: end + 0x100]
    data[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        data,
        16,
        e_type,
        183,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        len(phdrs),
        64,
        0,
        0,
    )
    for i, p in enumerate(phdrs):
        PHDR.pack_into(data, 64 + i * 56, *p)
    return data


def _phdrs(data):
    count = struct.unpack_from("<H", data, 56)[0]
    return [PHDR.unpack_from(data, 64 + i * 56) for i in range(count)]


def _segments_module():
    spec = importlib.util.spec_from_file_location(
        "elf_segments", CROSS / "elf_segments.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LLD_NETBSD = [
    (5, 0, 0, 0x790, 0x790),
    (6, 0x1000, 0x1000, 0x188, 0x1000),
    (6, 0x2000, 0x2000, 0x50, 0xA8),
]


def test_lld_s_writable_segments_become_one(tmp_path):
    path = tmp_path / "t.so"
    path.write_bytes(_elf(LLD_NETBSD, extra=((6, 4), (0x6474E552, 4))))
    assert _segments_module().fix(str(path)) is None
    phdrs = _phdrs(path.read_bytes())
    loads = [p for p in phdrs if p[0] == 1]
    assert [(p[1], p[2], p[3], p[5], p[6]) for p in loads] == [
        (5, 0, 0, 0x790, 0x790),
        (6, 0x1000, 0x1000, 0x1050, 0x10A8),
    ]
    assert phdrs[0][0] == 6 and phdrs[0][5] == len(phdrs) * 56  # PT_PHDR
    assert phdrs[-1][0] == 0x6474E552  # PT_GNU_RELRO kept


@pytest.mark.parametrize(
    "loads,gap,needle",
    [
        # lld's default layout: the second writable segment is a page further
        # on in memory than in the file.
        (
            [
                (5, 0, 0, 0x790, 0x790),
                (6, 0x790, 0x10790, 0x188, 0x870),
                (6, 0x918, 0x20918, 0x50, 0xA8),
            ],
            b"\0",
            "different amounts",
        ),
        (LLD_NETBSD, b"\xff", "not zero"),
        (LLD_NETBSD[:1] * 2 + LLD_NETBSD[2:], b"\0", "same flags"),
        ([(4, 0, 0, 0x100, 0x100)] + LLD_NETBSD, b"\0", "4 PT_LOAD"),
    ],
)
def test_layouts_it_cannot_join_are_refused_untouched(tmp_path, loads, gap, needle):
    path = tmp_path / "t.so"
    image = bytes(_elf(loads, gap=gap))
    path.write_bytes(image)
    assert needle in _segments_module().fix(str(path))
    assert path.read_bytes() == image


def test_two_segments_objects_and_non_elf_files_are_left_alone(tmp_path):
    module = _segments_module()
    two = tmp_path / "two.so"
    two.write_bytes(_elf(LLD_NETBSD[:2]))
    rel = tmp_path / "python.o"
    rel.write_bytes(_elf(LLD_NETBSD, e_type=1))
    text = tmp_path / "README"
    text.write_bytes(b"not an object")
    before = {p: p.read_bytes() for p in (two, rel, text)}
    assert module.main([str(p) for p in before]) == 0
    assert {p: p.read_bytes() for p in before} == before


def test_netbsd_objects_are_linked_and_checked_for_two_segments():
    lib, assemble = _text("lib.sh"), _text("assemble.sh")
    assert "--no-rosegment -Wl,-z,separate-loadable-segments" in lib
    assert "elf_segments.py" in assemble
    assert "NetBSD loads 2 only" in assemble


def test_netbsd_alloca_is_the_compiler_builtin():
    """NetBSD's <stdlib.h> leaves alloca to GCC's builtin; under clang and
    -std=c11 it became a call to a function libc lacks (CI 2026-12-16)."""
    lib = _text("lib.sh")
    block = lib[lib.index('if [ "$CROSS_OS" = netbsd ]; then\n\t\tgccdefs=') :]
    assert block.startswith(
        'if [ "$CROSS_OS" = netbsd ]; then\n\t\tgccdefs="$gccdefs -Dalloca=__builtin_alloca"'
    )
    assert "$gccdefs" in lib[lib.index('exec "$LLVM_BIN/$driver"') :]


def test_assemble_checks_every_undefined_symbol():
    assemble = _text("assemble.sh")
    check = assemble[assemble.index("cross_check_elf() {") :]
    assert 'cross_check_symbols "$root" || bad=1' in check
    body = assemble[assemble.index("cross_check_symbols() {") :]
    body = body[: body.index("\n}\n")]
    # sort and comm must agree on the order, whatever the build's locale.
    assert body.count("LC_ALL=C sort") == 4 and "LC_ALL=C comm" in body
    assert '$1 == "U"' in body  # weak symbols may stay undefined


def _llvm_nm():
    found = shutil.which("llvm-nm")
    if found:
        return Path(found).parent
    for candidate in sorted(Path("/usr/lib").glob("llvm-*/bin/llvm-nm"), reverse=True):
        return candidate.parent
    return None


@pytest.mark.skipif(
    _llvm_nm() is None or shutil.which("cc") is None or sys.platform != "linux",
    reason="needs cc and llvm-nm on Linux",
)
@pytest.mark.parametrize("define_missing", [False, True])
def test_the_symbol_check_finds_what_nothing_defines(tmp_path, define_missing):
    """cross_check_symbols itself, on real shared objects: a symbol the
    base system's libraries define passes, one nothing defines fails."""
    sysroot = tmp_path / "sysroot"
    (sysroot / "lib").mkdir(parents=True)
    (sysroot / "usr" / "lib").mkdir(parents=True)
    root = tmp_path / "stage"
    root.mkdir()
    base_src = "int base_fn(void) { return 1; }\n"
    if define_missing:
        base_src += "int missing_fn(void) { return 2; }\n"
    (tmp_path / "base.c").write_text(base_src, encoding="utf-8")
    (tmp_path / "ext.c").write_text(
        "int base_fn(void); int missing_fn(void);\n"
        "int ext_fn(void) { return base_fn() + missing_fn(); }\n",
        encoding="utf-8",
    )
    for src, out in (
        ("base.c", sysroot / "usr" / "lib" / "libbase.so.1"),
        ("ext.c", root / "ext.so"),
    ):
        subprocess.run(  # nosec B603 B607  # the host's cc on fixed arguments
            ["cc", "-shared", "-fPIC", "-o", str(out), str(tmp_path / src)],
            check=True,
        )
    function = re.search(
        r"^cross_check_symbols\(\) \{\n.*?^\}\n", _text("assemble.sh"), re.M | re.S
    ).group(0)
    script = (
        'die() { echo "die: $*" >&2; exit 2; }\n'
        + function
        + 'find "$1" -type f > "$LEGDIR/files"\ncross_check_symbols "$1"\n'
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "LEGDIR": str(tmp_path),
        "SYSROOT": str(sysroot),
        "LLVM_BIN": str(_llvm_nm()),
    }
    result = subprocess.run(  # nosec B603  # sh on a script from this repository
        ["sh", "-c", script, "sh", str(root)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if define_missing:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode == 1, result.stderr
        assert "ext.so takes symbols nothing here defines: missing_fn" in result.stderr
        assert "base_fn" not in result.stderr.split("defines:")[1]
