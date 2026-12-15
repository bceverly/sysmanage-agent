#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Write +COMPACT_MANIFEST and +MANIFEST for the FreeBSD agent package.

The release builds the FreeBSD .pkg on a Linux runner with bsdtar, so it
cannot run FreeBSD's ``pkg create``.  It has to write the manifests itself,
and until 2026-11-05 it got four things wrong, so the package installed
nothing a fresh FreeBSD host could run (found by installing 3.12.1.4 on a
new FreeBSD 14.5 VM):

  * no ``files`` section -- ``pkg`` registers and extracts only the files
    the manifest lists, so the package installed 0 bytes;
  * Python 3.11 dependencies (``py311-*``) -- FreeBSD's repository now
    builds these modules for Python 3.12 only, so ``pkg add`` stopped at
    "Missing dependency";
  * five runtime modules not declared at all (psutil, bcrypt, aiofiles,
    defusedxml, packaging);
  * a post-install that created a ``sysmanage`` account while the rc script
    runs the agent as ``sysmanage-agent``.

This script lists every staged file with its SHA-256 (``1$<hex>``, a
checksum form ``pkg`` accepts), declares the dependencies the agent imports,
and runs the post-install from ``post-install.sh`` beside it.  The archive
must then be packed with ABSOLUTE member paths (``bsdtar -P -s ',^usr,/usr,'``):
``pkg`` matches archive entries to the manifest by their full path, and a
relative ``usr/...`` entry matches nothing.

Two forms, chosen per FreeBSD release by the release job (ROADMAP 28.18:
bundle only where the OS's own Python cannot do post-quantum key exchange,
so the bundling disappears as old releases leave support):

  * bundled (default): the package carries its own Python
    (installer/bsd-python/build-runtime.sh) and runs on any FreeBSD major
    from the one it was built on;
  * ``--system-python MAJOR``: that release's own ``python312`` links an
    OpenSSL that can (``installer/bsd-python/decide.py`` said
    "system" in a VM of it), so the package depends on it and the py312-*
    modules instead, and is marked for that major only.

On riscv64 and powerpc64le (FREEBSD_ABI_ARCH) the package also carries its
own sudo (installer/cross/build-sudo.sh, under
/usr/local/lib/sysmanage-agent/sudo): FreeBSD publishes no package
repository for those processors (pkg.FreeBSD.org has only base and kmods
there), so a dependency on security/sudo could never be met.  Those
packages drop that dependency; every other processor keeps it and must not
carry the private sudo.

Usage: build_pkg_manifest.py <staging dir> <version> [--system-python MAJOR]
"""

import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# FreeBSD packages the agent needs at run time.  Not Python: the package
# carries its own (installer/bsd-python/build-runtime.sh, staged under
# /usr/local/lib/sysmanage-agent/python), because every FreeBSD 14 Python
# links base OpenSSL 3.0, which cannot negotiate post-quantum key exchange
# (ROADMAP 28.18).  That runtime holds every module requirements-prod.txt
# names, so the py312-* dependencies this list used to carry are gone.
DEPS = {
    # The agent runs as sysmanage-agent and reaches privileged commands
    # through the sudoers file this package ships.
    "sudo": "security/sudo",
}

# The system-Python form's dependencies: the OS's Python 3.12 and every
# module requirements-prod.txt names (Mako and idna come with alembic and
# aiohttp).  FreeBSD's Python leaves sqlite3 out; the agent's database needs it.
SYSTEM_DEPS = {
    **DEPS,
    "python312": "lang/python312",
    "py312-sqlite3": "databases/py-sqlite3",
    "py312-websockets": "devel/py-websockets",
    "py312-pyyaml": "devel/py-pyyaml",
    "py312-aiohttp": "www/py-aiohttp",
    "py312-cryptography": "security/py-cryptography",
    "py312-psutil": "sysutils/py-psutil",
    "py312-bcrypt": "security/py-bcrypt",
    "py312-aiofiles": "devel/py-aiofiles",
    "py312-sqlalchemy20": "databases/py-sqlalchemy20",
    "py312-alembic": "databases/py-alembic",
    "py312-defusedxml": "devel/py-defusedxml",
    "py312-netifaces": "net/py-netifaces",
    "py312-packaging": "devel/py-packaging",
}

# The private Python's interpreter: a bundled package without it would
# install an agent that cannot start (and a system-Python one must not
# carry it).
RUNTIME_PYTHON = "/usr/local/lib/sysmanage-agent/python/bin/python3.12"

# The private sudo of the processors FreeBSD builds no packages for
# (installer/cross/build-sudo.sh).  Its own sudoers holds only an @include
# of the rules file above, and it never touches a ports-built security/sudo.
SUDO_PREFIX = "/usr/local/lib/sysmanage-agent/sudo"
PRIVATE_SUDO = f"{SUDO_PREFIX}/bin/sudo"
PRIVATE_SUDOERS = f"{SUDO_PREFIX}/etc/sudoers"
PRIVATE_SUDO_ARCHS = ("riscv64", "powerpc64le")

# Files that need something other than 0644 / 0755.  sudo refuses a sudoers
# file that is not root's or is writable by anyone else; the private sudo is
# setuid root, readable and writable by root alone (security/sudo installs
# its own the same way, minus the read bit for others).
PERMS = {
    "/usr/local/etc/sudoers.d/sysmanage-agent": "0440",
    PRIVATE_SUDO: "4511",
    PRIVATE_SUDOERS: "0440",
}

COMMON = {
    "name": "sysmanage-agent",
    "origin": "sysutils/sysmanage-agent",
    "comment": "System management agent for SysManage",
    "arch": "FreeBSD:*:amd64",
    "maintainer": "bryan@theeverlys.com",
    "prefix": "/usr/local",
    "www": "https://github.com/bceverly/sysmanage-agent",
}


def file_entries(staging: Path) -> dict:
    """Every staged file, keyed by its installed path."""
    entries = {}
    for path in sorted((staging / "usr").rglob("*")):
        if not path.is_file():
            continue
        installed = "/" + str(path.relative_to(staging))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        perm = PERMS.get(installed) or ("0755" if os.access(path, os.X_OK) else "0644")
        # pkg extracts each file with the mode the ARCHIVE carries, so make
        # the staged file match what the manifest says (a builder's umask
        # would otherwise leave group-writable files owned by root).
        path.chmod(int(perm, 8))
        entries[installed] = {
            "sum": f"1${digest}",
            "uname": "root",
            "gname": "wheel",
            "perm": perm,
        }
    return entries


# Directories every FreeBSD system already has (hier(7) / BSD.local.dist);
# the package never claims them, so deinstalling it never tries to remove them.
SYSTEM_DIRS = frozenset(
    {
        "/usr",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/etc",
        "/usr/local/etc/rc.d",
        "/usr/local/lib",
        "/usr/local/sbin",
        "/usr/local/share",
    }
)


def directory_entries(staging: Path) -> dict:
    """Every staged directory the package creates, keyed by its installed
    path.  Without them pkg extracted each directory the system lacked with
    "Directory ... not specified in the manifest, skipping" (lab, 2026-12-04:
    the alembic, doc and sbom directories on an upgrade from 3.5.1.10)."""
    entries = {}
    for path in sorted((staging / "usr").rglob("*")):
        installed = "/" + str(path.relative_to(staging))
        if path.is_dir() and installed not in SYSTEM_DIRS:
            path.chmod(0o755)
            entries[installed] = {"uname": "root", "gname": "wheel", "perm": "0755"}
    return entries


def _arguments(argv):
    """``(staging, version, system_major)``; system_major is None for the
    bundled form.  Raises ValueError on anything else."""
    if len(argv) == 2:
        return Path(argv[0]), argv[1], None
    if len(argv) == 4 and argv[2] == "--system-python" and argv[3].isdigit():
        return Path(argv[0]), argv[1], argv[3]
    raise ValueError("usage")


# The processors FreeBSD packages are built for, by their pkg ABI names
# (28.25).  The CI leg says which in FREEBSD_ABI_ARCH; amd64 by default.
ABI_ARCHS = ("amd64", "aarch64", "riscv64", "powerpc64le")


def abi_arch(environ=None) -> str:
    """The package's processor (FREEBSD_ABI_ARCH); ValueError for one
    FreeBSD packages are not built for."""
    arch = (os.environ if environ is None else environ).get(
        "FREEBSD_ABI_ARCH"
    ) or "amd64"
    if arch not in ABI_ARCHS:
        raise ValueError(
            f"FREEBSD_ABI_ARCH={arch!r} is not one of {', '.join(ABI_ARCHS)}"
        )
    return arch


def _staging_error(files: dict, system_major, arch: str):
    """Why this staging directory must not become a package, or None."""
    if not files:
        return "no files under <staging>/usr -- refusing to build an empty package"
    if system_major and RUNTIME_PYTHON in files:
        return (
            f"{RUNTIME_PYTHON} is staged but the package uses the system "
            "Python -- stage it without the private Python"
        )
    if not system_major and RUNTIME_PYTHON not in files:
        return (
            f"{RUNTIME_PYTHON} is not staged -- unpack the private Python "
            "(installer/bsd-python/build-runtime.sh) into the staging directory first"
        )
    private = sorted(path for path in files if path.startswith(SUDO_PREFIX + "/"))
    if arch in PRIVATE_SUDO_ARCHS and not {PRIVATE_SUDO, PRIVATE_SUDOERS} <= set(
        private
    ):
        return (
            f"{PRIVATE_SUDO} and {PRIVATE_SUDOERS} are not staged -- FreeBSD has "
            f"no sudo package for {arch}: unpack sysmanage-sudo-NAME-{arch}.tar.gz "
            "(installer/cross/build-sudo.sh) into the staging directory first"
        )
    if arch not in PRIVATE_SUDO_ARCHS and private:
        return (
            f"{private[0]} is staged, but {arch} packages depend on security/sudo "
            "-- a setuid sudo of our own ships only for "
            + ", ".join(PRIVATE_SUDO_ARCHS)
        )
    return None


def package_deps(system_major, arch: str) -> dict:
    """The dependencies: the system Python's where the package uses it, and
    security/sudo except where the package carries its own."""
    deps = SYSTEM_DEPS if system_major else DEPS
    if arch in PRIVATE_SUDO_ARCHS:
        deps = {name: origin for name, origin in deps.items() if name != "sudo"}
    return deps


def main() -> int:
    try:
        staging, version, system_major = _arguments(sys.argv[1:])
    except ValueError:
        print(__doc__.strip().splitlines()[-1])
        return 2
    try:
        arch = abi_arch()
    except ValueError as exc:
        print(f"ERROR: {exc}")
        return 2
    files = file_entries(staging)
    error = _staging_error(files, system_major, arch)
    if error:
        print(f"ERROR: {error}")
        return 1
    flatsize = sum((staging / path.lstrip("/")).stat().st_size for path in files)
    deps = package_deps(system_major, arch)
    compact = {**COMMON, "version": version, "flatsize": flatsize}
    # Only that major's repository has a python312 that links OpenSSL 3.5.
    compact["arch"] = f"FreeBSD:{system_major or '*'}:{arch}"
    full = {
        **compact,
        "desc": "SysManage Agent: inventory, updates, monitoring, security policy, "
        "certificates, firewall and remote commands, managed from a SysManage server.",
        "categories": ["sysutils", "python"],
        "licenselogic": "single",
        "licenses": ["AGPLv3"],
        "deps": {name: {"origin": origin} for name, origin in deps.items()},
        "files": files,
        "directories": directory_entries(staging),
        "scripts": {
            "post-install": (HERE / "post-install.sh").read_text(encoding="utf-8"),
            "pre-deinstall": "#!/bin/sh\nservice sysmanage_agent stop 2>/dev/null || true\n",
        },
    }
    (staging / "+COMPACT_MANIFEST").write_text(
        json.dumps(compact, indent=2) + "\n", encoding="utf-8"
    )
    (staging / "+MANIFEST").write_text(
        json.dumps(full, indent=2) + "\n", encoding="utf-8"
    )
    form = f"system Python, FreeBSD {system_major}" if system_major else "bundled"
    if arch in PRIVATE_SUDO_ARCHS:
        form += ", private sudo"
    print(f"+MANIFEST ({form}): {len(files)} files, {len(deps)} dependencies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
