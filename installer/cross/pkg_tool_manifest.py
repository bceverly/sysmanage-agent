#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Write +COMPACT_MANIFEST and +MANIFEST for a cross-built pkg(8) package.

FreeBSD publishes no package repository for riscv64 and powerpc64le
(pkg.FreeBSD.org has only base and kmods there), so a stock system has only
the bootstrapper /usr/sbin/pkg, which cannot fetch the real pkg.
installer/cross/build-pkg.sh cross-builds ports-mgmt/pkg on Linux and this
script describes the staged tree the way the official package does (checked
against pkg-2.9.4.pkg from pkg.FreeBSD.org/FreeBSD:14:amd64, 2026-12-15):
name pkg, origin ports-mgmt/pkg, every file and symlink with its SHA-256,
root:wheel, 0755 for programs, scripts and symlinks, 0644 for the rest, the
empty /usr/local/lib/compat/pkg directory, and the ports framework's
ldconfig and pkg.conf.sample scripts.  installer/freebsd/build_pkg_manifest.py
is the agent's own manifest and cannot describe symlinks, so it is not used.

Checksums are ``1$<hex>`` (pkg's SHA256_HEX form).  A symlink's checksum
is the SHA-256 of its target with leading slashes removed, as pkg computes
it (libpkg/pkg_checksum.c, pkg_checksum_symlink_readlink).

Usage:
  pkg_tool_manifest.py STAGE VERSION ABI OSVERSION MEMBERS
      [--require LIB]... [--provide LIB]...

  STAGE      the DESTDIR the build installed into (STAGE/usr/local/...)
  VERSION    pkg's version (2.9.4)
  ABI        FreeBSD:MAJOR:ARCH (FreeBSD:14:riscv64)
  OSVERSION  __FreeBSD_version of the sysroot (1405000)
  MEMBERS    file to write the archive's member list to, in order
  --require  a shared library the binaries need (base libraries only)
  --provide  a shared library the package provides (libpkg.so.4)
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PREFIX = "/usr/local"

# The processors this helper describes, with pkg's legacy "arch" spelling
# (libpkg/pkg_abi.c): the official package carries both forms.
LEGACY_ARCH = {
    "aarch64": "aarch64:64",
    "riscv64": "riscv:64:hf",
    "powerpc64le": "powerpc:64:el",
    "amd64": "x86:64",
}

# Installed with mode 0755 (as the official package); everything else 0644.
EXECUTABLE_PREFIXES = (
    f"{PREFIX}/sbin/",
    f"{PREFIX}/etc/periodic/",
    f"{PREFIX}/etc/rc.d/",
)

# A package without these is not pkg.
REQUIRED = (
    f"{PREFIX}/sbin/pkg",
    f"{PREFIX}/sbin/pkg-static",
    f"{PREFIX}/etc/pkg.conf.sample",
)

# USE_LDCONFIG's scripts, verbatim from the official package.
LDCONFIG_SCRIPT = (
    "if ! /usr/sbin/service ldconfig restart >/dev/null; then\n"
    '\t\tif [ -z "${INSTALL_AS_USER}" ]; then\n'
    "\t\t\texit 1\n"
    "\t\tfi\n"
    "\tfi"
)

# The @sample etc/pkg.conf.sample keyword's Lua scripts, verbatim from the
# official package: install pkg.conf from the sample when there is none,
# remove it on deinstall only while it is unchanged.
_SAMPLE_ARGS = (
    "-- args: etc/pkg.conf.sample\n"
    "  args = {}\n"
    '  for arg in string.gmatch("etc/pkg.conf.sample", "%S+") do\n'
    "    table.insert(args, arg)\n"
    "  end\n"
    "  sample_file = pkg.prefixed_path(args[1])\n"
    "  if args[2] == nil then\n"
    "    target_file = string.gsub(sample_file,'%.sample$', \"\")\n"
    "  else\n"
    "    target_file = pkg.prefixed_path(args[2])\n"
    "  end\n"
)
SAMPLE_POST_INSTALL = (
    _SAMPLE_ARGS + "  if not pkg.stat(target_file) then\n"
    "    pkg.copy(sample_file, target_file)\n"
    "    if pkg_metalog ~= nil and pkg.metalog_copy ~= nil then\n"
    "      pkg.metalog_copy(sample_file, target_file)\n"
    "    end\n"
    "  end"
)
SAMPLE_PRE_DEINSTALL = (
    _SAMPLE_ARGS + "  if pkg.filecmp(sample_file, target_file) == 0 then\n"
    "    os.remove(target_file)\n"
    "  else\n"
    "    if not pkg.pkg_upgrade then\n"
    '      pkg.print_msg("You may need to manually remove " .. target_file .. '
    '" if it is no longer needed.")\n'
    "    end\n"
    "  end"
)


def legacy_arch(abi: str) -> str:
    """``freebsd:14:riscv:64:hf`` for ``FreeBSD:14:riscv64``; ValueError
    for anything that is not FreeBSD:MAJOR:ARCH with a known ARCH."""
    parts = abi.split(":")
    if (
        len(parts) != 3
        or parts[0] != "FreeBSD"
        or not parts[1].isdigit()
        or parts[2] not in LEGACY_ARCH
    ):
        raise ValueError(f"ABI {abi!r} is not FreeBSD:MAJOR:ARCH")
    return f"freebsd:{parts[1]}:{LEGACY_ARCH[parts[2]]}"


def _perm(installed: str, is_link: bool) -> str:
    if is_link or installed.startswith(EXECUTABLE_PREFIXES):
        return "0755"
    return "0644"


def _entry(path: Path, installed: str) -> dict:
    """One file or symlink's manifest entry; sets a file's mode to match,
    since pkg extracts each file with the mode the archive carries."""
    perm = _perm(installed, path.is_symlink())
    entry = {"uname": "root", "gname": "wheel", "perm": perm}
    if path.is_symlink():
        target = os.readlink(path)
        entry["sum"] = "1$" + hashlib.sha256(target.lstrip("/").encode()).hexdigest()
        entry["symlink_target"] = target
    else:
        path.chmod(int(perm, 8))
        entry["sum"] = "1$" + hashlib.sha256(path.read_bytes()).hexdigest()
    return entry


def scan(stage: Path):
    """``(files, directories, flatsize)``: every file and symlink under
    STAGE/usr, the empty directories the package claims (pkg creates the
    others as parents of files), and the bytes the regular files hold."""
    files, directories, flatsize = {}, {}, 0
    for path in sorted((stage / "usr").rglob("*")):
        installed = "/" + path.relative_to(stage).as_posix()
        if path.is_symlink() or path.is_file():
            files[installed] = _entry(path, installed)
            if not path.is_symlink():
                flatsize += path.stat().st_size
        elif path.is_dir() and not any(path.iterdir()):
            path.chmod(0o755)
            directories[installed] = {"uname": "root", "gname": "wheel", "perm": "0755"}
    return files, directories, flatsize


def stage_error(files: dict, version: str):
    """Why the staged tree must not become the pkg package, or None."""
    missing = [path for path in REQUIRED if path not in files]
    library = f"{PREFIX}/lib/libpkg.so.4"
    if library not in files:
        missing.append(library)
    if missing:
        return "not staged: " + ", ".join(missing)
    unexpected = sorted(path for path in files if not path.startswith(PREFIX + "/"))
    if unexpected:
        return f"outside {PREFIX}: {unexpected[0]}"
    if not version or not version[0].isdigit():
        return f"version {version!r} is not a version"
    return None


def manifests(args, files: dict, directories: dict, flatsize: int):
    """``(compact, full)``: the two manifests as dictionaries."""
    compact = {
        "name": "pkg",
        "origin": "ports-mgmt/pkg",
        "version": args.version,
        "comment": "Package manager",
        "maintainer": "pkg@FreeBSD.org",
        "www": "https://github.com/freebsd/pkg",
        "abi": args.abi,
        "arch": legacy_arch(args.abi),
        "prefix": PREFIX,
        "flatsize": flatsize,
        "licenselogic": "single",
        "licenses": ["BSD2CLAUSE"],
        "desc": "Package management tool",
        "categories": ["ports-mgmt"],
        "shlibs_required": sorted(set(args.require)),
        "shlibs_provided": sorted(set(args.provide)),
        "options": {"DOCS": "on"},
        "annotations": {
            "FreeBSD_version": args.osversion,
            "build_timestamp": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S+0000"
            ),
            "built_by": "sysmanage-agent installer/cross/build-pkg.sh (cross-built)",
        },
    }
    full = {
        **compact,
        "files": files,
        "directories": directories,
        "scripts": {"post-install": LDCONFIG_SCRIPT, "post-deinstall": LDCONFIG_SCRIPT},
        "lua_scripts": {
            "post-install": [SAMPLE_POST_INSTALL],
            "pre-deinstall": [SAMPLE_PRE_DEINSTALL],
        },
    }
    return compact, full


def _parser():
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("stage", type=Path)
    parser.add_argument("version")
    parser.add_argument("abi")
    parser.add_argument("osversion")
    parser.add_argument("members", type=Path)
    parser.add_argument("--require", action="append", default=[])
    parser.add_argument("--provide", action="append", default=[])
    return parser


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        legacy_arch(args.abi)
    except ValueError as exc:
        print(f"ERROR: {exc}")
        return 2
    if not args.osversion.isdigit():
        print(f"ERROR: OSVERSION {args.osversion!r} is not __FreeBSD_version")
        return 2
    files, directories, flatsize = scan(args.stage)
    error = stage_error(files, args.version)
    if error:
        print(f"ERROR: {error}")
        return 1
    compact, full = manifests(args, files, directories, flatsize)
    (args.stage / "+COMPACT_MANIFEST").write_text(
        json.dumps(compact, indent=2) + "\n", encoding="utf-8"
    )
    (args.stage / "+MANIFEST").write_text(
        json.dumps(full, indent=2) + "\n", encoding="utf-8"
    )
    # The manifests first (pkg reads +COMPACT_MANIFEST before anything
    # else), then each member by its path under STAGE.
    members = ["+COMPACT_MANIFEST", "+MANIFEST"]
    members += [path.lstrip("/") for path in sorted({**files, **directories})]
    args.members.write_text("\n".join(members) + "\n", encoding="utf-8")
    print(
        f"+MANIFEST (pkg {args.version}, {args.abi}): {len(files)} files, "
        f"{len(directories)} directories, {flatsize} bytes"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
