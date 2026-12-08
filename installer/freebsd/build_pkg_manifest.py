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

Usage: build_pkg_manifest.py <staging dir> <version>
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

# The private Python's interpreter: a package without it would install an
# agent that cannot start.
RUNTIME_PYTHON = "/usr/local/lib/sysmanage-agent/python/bin/python3.12"

# Files that need something other than 0644 / 0755.
PERMS = {"/usr/local/etc/sudoers.d/sysmanage-agent": "0440"}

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


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[-1])
        return 2
    staging, version = Path(sys.argv[1]), sys.argv[2]
    files = file_entries(staging)
    if not files:
        print(
            f"ERROR: no files under {staging}/usr -- refusing to build an empty package"
        )
        return 1
    if RUNTIME_PYTHON not in files:
        print(
            f"ERROR: {RUNTIME_PYTHON} is not staged -- unpack the private Python "
            "(installer/bsd-python/build-runtime.sh) into the staging directory first"
        )
        return 1
    flatsize = sum((staging / path.lstrip("/")).stat().st_size for path in files)
    compact = {**COMMON, "version": version, "flatsize": flatsize}
    full = {
        **compact,
        "desc": "SysManage Agent: inventory, updates, monitoring, security policy, "
        "certificates, firewall and remote commands, managed from a SysManage server.",
        "categories": ["sysutils", "python"],
        "licenselogic": "single",
        "licenses": ["AGPLv3"],
        "deps": {name: {"origin": origin} for name, origin in DEPS.items()},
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
    print(f"+MANIFEST: {len(files)} files, {len(DEPS)} dependencies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
