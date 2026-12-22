# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The FreeBSD package manifest lists every file and installable dependencies.

3.12.1.4's package installed 0 bytes (no ``files`` section), depended on
``py311-*`` packages FreeBSD no longer builds, and its post-install created
an account the rc script does not run as (found on a fresh FreeBSD 14.5 VM,
2026-11-05).  Since ROADMAP 28.18 the package carries its own Python (OpenSSL 3.5) where
the release's own cannot do post-quantum key exchange, and depends on the
release's python312 and py312-* modules where it can.
"""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "installer"
    / "freebsd"
    / "build_pkg_manifest.py"
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX file modes; the package is built on Linux"
)


def _load():
    spec = importlib.util.spec_from_file_location("build_pkg_manifest", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUNTIME_PYTHON = "/usr/local/lib/sysmanage-agent/python/bin/python3.12"
PRIVATE_SUDO = "/usr/local/lib/sysmanage-agent/sudo/bin/sudo"
PRIVATE_SUDOERS = "/usr/local/lib/sysmanage-agent/sudo/etc/sudoers"
PRIVATE_SUDO_CONF = "/usr/local/lib/sysmanage-agent/sudo/etc/sudo.conf"


def _stage_private_sudo(root: Path) -> None:
    """What installer/cross/build-sudo.sh's archive unpacks to (with the
    modes a non-root extraction leaves)."""
    sudo = root / PRIVATE_SUDO.lstrip("/")
    sudo.parent.mkdir(parents=True)
    sudo.write_bytes(b"\x7fELF sudo")
    sudo.chmod(0o755)
    sudoers = root / PRIVATE_SUDOERS.lstrip("/")
    sudoers.parent.mkdir(parents=True)
    sudoers.write_text("@include /usr/local/etc/sudoers.d/sysmanage-agent\n")
    sudoers.chmod(0o644)
    (root / PRIVATE_SUDO_CONF.lstrip("/")).write_text("Set disable_coredump true\n")


def _stage(root: Path, runtime: bool = True, private_sudo: bool = False) -> Path:
    lib = root / "usr/local/lib/sysmanage-agent"
    lib.mkdir(parents=True)
    if private_sudo:
        _stage_private_sudo(root)
    if runtime:
        python = root / RUNTIME_PYTHON.lstrip("/")
        python.parent.mkdir(parents=True)
        python.write_bytes(b"\x7fELF")
        python.chmod(0o755)
    (lib / "main.py").write_text("print('agent')\n")
    wrapper = lib / "sysmanage-agent-wrapper.sh"
    wrapper.write_text("#!/bin/sh\n")
    wrapper.chmod(0o775)
    sudoers = root / "usr/local/etc/sudoers.d/sysmanage-agent"
    sudoers.parent.mkdir(parents=True)
    sudoers.write_text("sysmanage-agent ALL=(ALL) NOPASSWD: /usr/sbin/pkg update\n")
    return root


def test_every_file_is_listed_with_its_checksum_and_mode(tmp_path, monkeypatch):
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.12.1.99"])
    assert _load().main() == 0
    manifest = json.loads((staging / "+MANIFEST").read_text())
    files = manifest["files"]
    main = "/usr/local/lib/sysmanage-agent/main.py"
    assert set(files) == {
        main,
        "/usr/local/lib/sysmanage-agent/sysmanage-agent-wrapper.sh",
        "/usr/local/etc/sudoers.d/sysmanage-agent",
        RUNTIME_PYTHON,
    }
    assert files[RUNTIME_PYTHON]["perm"] == "0755"
    digest = hashlib.sha256((staging / main.lstrip("/")).read_bytes()).hexdigest()
    assert files[main]["sum"] == f"1${digest}"
    assert files[main]["perm"] == "0644"
    assert (
        files["/usr/local/lib/sysmanage-agent/sysmanage-agent-wrapper.sh"]["perm"]
        == "0755"
    )
    assert files["/usr/local/etc/sudoers.d/sysmanage-agent"]["perm"] == "0440"
    # The archive carries the staged modes, so they must match the manifest.
    wrapper = staging / "usr/local/lib/sysmanage-agent/sysmanage-agent-wrapper.sh"
    assert oct(wrapper.stat().st_mode & 0o777) == "0o755"
    compact = json.loads((staging / "+COMPACT_MANIFEST").read_text())
    assert "files" not in compact and compact["flatsize"] > 0


def test_the_package_owns_its_directories_but_not_the_systems(tmp_path, monkeypatch):
    staging = _stage(tmp_path / "staging")
    (staging / "usr/local/share/doc/sysmanage-agent/sbom").mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.12.1.99"])
    assert _load().main() == 0
    directories = json.loads((staging / "+MANIFEST").read_text())["directories"]
    assert set(directories) == {
        "/usr/local/etc/sudoers.d",
        "/usr/local/lib/sysmanage-agent",
        "/usr/local/lib/sysmanage-agent/python",
        "/usr/local/lib/sysmanage-agent/python/bin",
        "/usr/local/share/doc",
        "/usr/local/share/doc/sysmanage-agent",
        "/usr/local/share/doc/sysmanage-agent/sbom",
    }
    assert directories["/usr/local/lib/sysmanage-agent"] == {
        "uname": "root",
        "gname": "wheel",
        "perm": "0755",
    }


def test_no_freebsd_python_dependencies(tmp_path, monkeypatch):
    # FreeBSD's Pythons link base OpenSSL 3.0 (no post-quantum key
    # exchange); the package's own Python carries every module.
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.12.1.99"])
    assert _load().main() == 0
    deps = json.loads((staging / "+MANIFEST").read_text())["deps"]
    assert set(deps) == {"sudo"}


def test_a_package_without_its_python_is_refused(tmp_path, monkeypatch):
    staging = _stage(tmp_path / "staging", runtime=False)
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.12.1.99"])
    assert _load().main() == 1
    assert not (staging / "+MANIFEST").exists()


def test_the_wrapper_prefers_the_private_python():
    """The bundled package's Python first; the system's only when the
    package carries none (the system-Python form)."""
    wrapper = (SCRIPT.parent / "sysmanage-agent-wrapper.sh").read_text()
    private = wrapper.index(f"PYTHON={RUNTIME_PYTHON}")
    fallback = wrapper.index('[ -x "$PYTHON" ] || PYTHON=/usr/local/bin/python3.12')
    assert private < fallback
    assert 'exec "$PYTHON" /usr/local/lib/sysmanage-agent/main.py' in wrapper


def _system(tmp_path, monkeypatch, runtime=False, major="15", private_sudo=False):
    staging = _stage(tmp_path / "staging", runtime=runtime, private_sudo=private_sudo)
    monkeypatch.setattr(
        sys, "argv", ["x", str(staging), "3.16.0.9", "--system-python", major]
    )
    return staging, _load().main()


def test_the_system_python_form_depends_on_the_releases_python(tmp_path, monkeypatch):
    """ROADMAP 28.18: where a release's own python312 links OpenSSL 3.5
    (FreeBSD 15), the package uses it and its py312-* modules."""
    staging, result = _system(tmp_path, monkeypatch)
    assert result == 0
    manifest = json.loads((staging / "+MANIFEST").read_text())
    deps = manifest["deps"]
    assert deps["python312"] == {"origin": "lang/python312"}
    assert deps["py312-cryptography"] == {"origin": "security/py-cryptography"}
    assert "py312-sqlite3" in deps and "sudo" in deps
    # Only that major's repository has the right python312.
    assert manifest["arch"] == "FreeBSD:15:amd64"
    compact = json.loads((staging / "+COMPACT_MANIFEST").read_text())
    assert compact["arch"] == "FreeBSD:15:amd64"


def test_the_system_python_form_covers_every_runtime_requirement():
    """Every module requirements-prod.txt names has a py312-* dependency
    (Mako and idna arrive with alembic and aiohttp)."""
    module = _load()
    # requirements-prod.txt is generated (not in the repository): parse
    # requirements.txt the way its generator does.
    spec = importlib.util.spec_from_file_location(
        "update_requirements_prod",
        SCRIPT.parents[2] / "scripts" / "update-requirements-prod.py",
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    production, _dev = generator.parse_requirements(
        SCRIPT.parents[2] / "requirements.txt"
    )
    names = {
        line.split(">")[0].split("=")[0].split("<")[0].split("[")[0].strip().lower()
        for line in production
        if line.strip() and not line.lstrip().startswith("#")
    }
    covered = {name[len("py312-") :] for name in module.SYSTEM_DEPS}
    aliases = {"pyyaml": "pyyaml", "sqlalchemy": "sqlalchemy20"}
    missing = {
        name
        for name in names - {"mako", "idna"}
        if aliases.get(name, name) not in covered
    }
    assert not missing


def test_the_system_python_form_refuses_a_staged_private_python(tmp_path, monkeypatch):
    staging, result = _system(tmp_path, monkeypatch, runtime=True)
    assert result == 1
    assert not (staging / "+MANIFEST").exists()


def test_a_bad_system_python_argument_is_refused(tmp_path, monkeypatch):
    staging = _stage(tmp_path / "staging", runtime=False)
    monkeypatch.setattr(
        sys, "argv", ["x", str(staging), "3.16.0.9", "--system-python", "fifteen"]
    )
    assert _load().main() == 2


def test_the_bundled_form_runs_on_any_major(tmp_path, monkeypatch):
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 0
    assert json.loads((staging / "+MANIFEST").read_text())["arch"] == "FreeBSD:*:amd64"


def test_the_post_install_creates_the_account_the_rc_script_uses(tmp_path, monkeypatch):
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.12.1.99"])
    assert _load().main() == 0
    script = json.loads((staging / "+MANIFEST").read_text())["scripts"]["post-install"]
    rc = (SCRIPT.parent / "sysmanage-agent.rc").read_text()
    assert ': ${sysmanage_agent_user:="sysmanage-agent"}' in rc
    assert "pw useradd sysmanage-agent" in script
    assert "/etc/sysmanage-agent" in script
    assert "-P ${sysmanage_agent_pidfile}" in rc


def test_an_empty_staging_directory_is_refused(tmp_path, monkeypatch):
    (tmp_path / "staging" / "usr").mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["x", str(tmp_path / "staging"), "3.12.1.99"])
    assert _load().main() == 1


@pytest.mark.parametrize("arch", ["aarch64", "riscv64", "powerpc64le"])
def test_other_processors_name_their_abi(tmp_path, monkeypatch, arch):
    """28.25: the ABI names the processor the runtime was built on."""
    monkeypatch.setenv("FREEBSD_ABI_ARCH", arch)
    staging = _stage(
        tmp_path / "staging", private_sudo=arch in ("riscv64", "powerpc64le")
    )
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 0
    assert (
        json.loads((staging / "+MANIFEST").read_text())["arch"] == f"FreeBSD:*:{arch}"
    )
    compact = json.loads((staging / "+COMPACT_MANIFEST").read_text())
    assert compact["arch"] == f"FreeBSD:*:{arch}"


def test_the_system_python_form_names_major_and_processor(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEBSD_ABI_ARCH", "riscv64")
    staging, result = _system(tmp_path, monkeypatch, private_sudo=True)
    assert result == 0
    assert (
        json.loads((staging / "+MANIFEST").read_text())["arch"] == "FreeBSD:15:riscv64"
    )


def test_an_unknown_processor_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEBSD_ABI_ARCH", "powerpc64")
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 2


# FreeBSD publishes no package repository for riscv64 or powerpc64le (only
# base and kmods), so security/sudo can never be installed there: those
# packages carry their own (installer/cross/build-sudo.sh).


def _manifest(staging: Path) -> dict:
    return json.loads((staging / "+MANIFEST").read_text())


@pytest.mark.parametrize("arch", ["riscv64", "powerpc64le"])
def test_processors_without_packages_carry_a_private_sudo(tmp_path, monkeypatch, arch):
    monkeypatch.setenv("FREEBSD_ABI_ARCH", arch)
    staging = _stage(tmp_path / "staging", private_sudo=True)
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 0
    manifest = _manifest(staging)
    # No dependency pkg could never satisfy.
    assert "sudo" not in manifest["deps"]
    files = manifest["files"]
    assert files[PRIVATE_SUDO]["uname"] == "root"
    assert files[PRIVATE_SUDO]["gname"] == "wheel"
    assert files[PRIVATE_SUDO]["perm"] == "4511"
    assert files[PRIVATE_SUDOERS]["perm"] == "0440"
    assert files[PRIVATE_SUDO_CONF]["perm"] == "0644"
    # The archive carries the staged modes: setuid, never writable.
    sudo = staging / PRIVATE_SUDO.lstrip("/")
    assert oct(sudo.stat().st_mode & 0o7777) == "0o4511"
    sudoers = staging / PRIVATE_SUDOERS.lstrip("/")
    assert oct(sudoers.stat().st_mode & 0o7777) == "0o440"
    directories = manifest["directories"]
    for directory in ("sudo", "sudo/bin", "sudo/etc"):
        entry = directories[f"/usr/local/lib/sysmanage-agent/{directory}"]
        assert entry == {"uname": "root", "gname": "wheel", "perm": "0755"}


@pytest.mark.parametrize("arch", ["riscv64", "powerpc64le"])
def test_a_private_sudo_package_without_it_is_refused(tmp_path, monkeypatch, arch):
    monkeypatch.setenv("FREEBSD_ABI_ARCH", arch)
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 1
    assert not (staging / "+MANIFEST").exists()


@pytest.mark.parametrize("arch", ["amd64", "aarch64"])
def test_processors_with_packages_keep_security_sudo(tmp_path, monkeypatch, arch):
    monkeypatch.setenv("FREEBSD_ABI_ARCH", arch)
    staging = _stage(tmp_path / "staging")
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 0
    manifest = _manifest(staging)
    assert manifest["deps"] == {"sudo": {"origin": "security/sudo"}}
    assert not any("/sudo/" in path for path in manifest["files"])
    assert not any(
        entry["perm"].startswith("4") for entry in manifest["files"].values()
    )


@pytest.mark.parametrize("arch", ["amd64", "aarch64"])
def test_processors_with_packages_refuse_a_private_sudo(tmp_path, monkeypatch, arch):
    """Never ship a setuid binary of our own where security/sudo exists."""
    monkeypatch.setenv("FREEBSD_ABI_ARCH", arch)
    staging = _stage(tmp_path / "staging", private_sudo=True)
    monkeypatch.setattr(sys, "argv", ["x", str(staging), "3.16.0.9"])
    assert _load().main() == 1
    assert not (staging / "+MANIFEST").exists()


def test_the_system_python_form_drops_sudo_only_where_it_is_private(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("FREEBSD_ABI_ARCH", "powerpc64le")
    staging, result = _system(tmp_path, monkeypatch, private_sudo=True)
    assert result == 0
    deps = _manifest(staging)["deps"]
    assert "sudo" not in deps and "python312" in deps


def test_the_rc_script_puts_the_private_sudo_first():
    """The agent runs bare ``sudo`` (core/agent_privileges.elevate) through
    PATH, so the rc script must put the private sudo's directory ahead of
    /usr/local/bin -- and only when it is there."""
    rc = (SCRIPT.parent / "sysmanage-agent.rc").read_text()
    base = rc.index(
        'export PATH="/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"'
    )
    guard = rc.index("if [ -x /usr/local/lib/sysmanage-agent/sudo/bin/sudo ]; then")
    prepend = rc.index('export PATH="/usr/local/lib/sysmanage-agent/sudo/bin:${PATH}"')
    assert base < guard < prepend


def test_the_private_sudoers_includes_only_the_packages_rules():
    """The private sudo's own sudoers grants nothing and never reads a shared
    directory: only an @include of the file the package ships."""
    script = (SCRIPT.parents[1] / "cross" / "build-sudo.sh").read_text()
    sudoers = script.split('cat >"$ROOT/etc/sudoers" <<SUDOERS\n', 1)[1].split(
        "\nSUDOERS\n", 1
    )[0]
    rules = [line for line in sudoers.splitlines() if line and not line.startswith("#")]
    assert rules == [
        'Defaults secure_path="$SECURE_PATH"',
        "Defaults env_reset",
        "@include $RULES",
    ]
    assert "RULES=/usr/local/etc/sudoers.d/sysmanage-agent" in script
    assert "@includedir" not in sudoers
    for option in ("--disable-shared", "--enable-static-sudoers", "--with-noexec=no",
                   "--disable-intercept", "--without-sendmail", "--without-ldap",
                   "--without-sssd", "--sysconfdir=$SYSCONFDIR"):  # fmt: skip
        assert f"\n{option}\n" in script
    # One recipe for every target: on FreeBSD the sudoers lives inside the
    # private prefix, never in a shared etc another sudo reads.
    freebsd = script.split("\tfreebsd*)\n", 1)[1].split(";;", 1)[0]
    assert "SYSCONFDIR=$SUDO_PREFIX/etc" in freebsd
    assert 'chmod 4511 "$ROOT/bin/sudo"' in script
    assert "SUDOERS_FILE=$ROOT/etc/sudoers" in script
    assert 'chmod 0440 "$SUDOERS_FILE"' in script
