#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Pack a cross-built tree as a FreeBSD ``.pkg`` or a NetBSD binary package.

The cross builds (sysmanage-nginx, the PostgreSQL server, NetBSD's sudo)
run on Linux, where neither ``pkg create`` nor ``pkg_create`` exists, so
this writes the packages the way installer/cross/pkg_tool_manifest.py and
installer/netbsd/make_package.py already do for pkg(8) and the server:

FreeBSD   +COMPACT_MANIFEST and +MANIFEST (JSON) first, then every file by
          its ABSOLUTE path (pkg matches archive entries to the manifest by
          full path), root:wheel, each with its SHA-256 (``1$<hex>``) and
          mode; ``arch`` FreeBSD:*:ARCH, as the server package's bundled
          form (built against the oldest supported major, it runs on all).
          xz-compressed (pkg reads any compression libarchive does).
NetBSD    +CONTENTS first (@name, @pkgdep, @pkgcfl, @cwd, then each file
          relative to the prefix with its ``@comment MD5:``), +COMMENT,
          +DESC, the optional +INSTALL / +DEINSTALL, +BUILD_INFO (OPSYS,
          OS_VERSION, MACHINE_ARCH) and +SIZE_PKG, in pkg_add's order; then
          the files in +CONTENTS order; gzip.

The tree's own modes are kept (set them before packing: setuid sudo,
0440 sudoers); everything is owned by root.  Symlinks are refused: every
cross build ships regular files only.

Usage:
  package_cross.py freebsd ROOT OUT --name N --version V --arch A
      --origin O --comment C --desc FILE [--dep NAME=ORIGIN]...
      [--script post-install=FILE]...
      [--license L]... [--dir PATH]...
  package_cross.py netbsd ROOT OUT --name N --version V --arch A
      --os-version R --comment C --desc FILE [--dep PATTERN]...
      [--conflict PATTERN]... [--install FILE] [--deinstall FILE]

ROOT is the tree as installed (ROOT/usr/local/..., ROOT/usr/pkg/...).
"""

import argparse
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

PREFIX = {"freebsd": "/usr/local", "netbsd": "/usr/pkg"}
FREEBSD_ARCHS = ("aarch64", "riscv64", "powerpc64le", "amd64")
NETBSD_ARCHS = ("x86_64", "aarch64", "riscv64")
FREEBSD_SCRIPTS = ("pre-install", "post-install", "pre-deinstall", "post-deinstall")


class PackageError(Exception):
    """The tree or the arguments cannot make a package."""


def tree_files(root: Path) -> list:
    """Every regular file under ``root`` as an installed absolute path,
    sorted; PackageError on a symlink or other special file."""
    found = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise PackageError(f"{path} is a symlink; ship regular files only")
        if path.is_file():
            found.append("/" + path.relative_to(root).as_posix())
        elif not path.is_dir():
            raise PackageError(f"{path} is not a regular file")
    if not found:
        raise PackageError(f"no files under {root}")
    return found


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o7777


def _info(name: str, size: int, mode: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode
    info.uid = info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    return info


def _add_bytes(tar, name: str, data: bytes, mode: int = 0o644) -> None:
    tar.addfile(_info(name, len(data), mode), io.BytesIO(data))


def _add_file(tar, name: str, path: Path) -> None:
    with path.open("rb") as handle:
        tar.addfile(_info(name, path.stat().st_size, _mode(path)), handle)


def _under_prefix(files: list, prefix: str) -> None:
    outside = [f for f in files if not f.startswith(prefix + "/")]
    if outside:
        raise PackageError(f"{outside[0]} is outside the prefix {prefix}")


def _freebsd_files(root: Path, files: list):
    """({installed path: entry}, flatsize)."""
    entries, flatsize = {}, 0
    for installed in files:
        path = root / installed.lstrip("/")
        entries[installed] = {
            "sum": "1$" + hashlib.sha256(path.read_bytes()).hexdigest(),
            "uname": "root",
            "gname": "wheel",
            "perm": f"{_mode(path):04o}",
        }
        flatsize += path.stat().st_size
    return entries, flatsize


def _freebsd_deps(args) -> dict:
    deps = {}
    for dep in args.dep:
        name, _, origin = dep.partition("=")
        if not origin:
            raise PackageError(f"--dep {dep!r} is not NAME=ORIGIN")
        deps[name] = {"origin": origin}
    return deps


def _freebsd_scripts(args) -> dict:
    scripts = {}
    for item in args.script:
        stage, _, script = item.partition("=")
        if stage not in FREEBSD_SCRIPTS or not script:
            raise PackageError(
                f"--script {item!r} is not STAGE=FILE ({FREEBSD_SCRIPTS})"
            )
        scripts[stage] = Path(script).read_text(encoding="utf-8")
    return scripts


def freebsd_manifests(args, root: Path, files: list):
    """(compact, full) manifests as dictionaries."""
    if args.arch not in FREEBSD_ARCHS:
        raise PackageError(f"--arch {args.arch!r} is not one of {FREEBSD_ARCHS}")
    if args.conflict:
        # pkg registers a manifest's conflicts by the name of an INSTALLED
        # package and failed on a pattern ("NOT NULL constraint failed:
        # pkg_conflicts.conflict_id", pkg 2.9.4, lab 2026-12-22); it finds
        # file conflicts itself.
        raise PackageError("--conflict is for NetBSD only (pkg finds file conflicts)")
    entries, flatsize = _freebsd_files(root, files)
    deps = _freebsd_deps(args)
    compact = {
        "name": args.name,
        "origin": args.origin,
        "version": args.version,
        "comment": args.comment,
        "maintainer": "bryan@theeverlys.com",
        "www": "https://sysmanage.org",
        "arch": f"FreeBSD:*:{args.arch}",
        "prefix": PREFIX["freebsd"],
        "flatsize": flatsize,
        "licenselogic": "and" if len(args.license) > 1 else "single",
        "licenses": args.license or ["AGPLv3"],
        "desc": args.desc.read_text(encoding="utf-8").strip(),
        "categories": args.category or ["sysutils"],
    }
    if deps:
        compact["deps"] = deps
    full = {**compact, "files": entries}
    if args.dir:
        full["directories"] = {
            d: {"uname": "root", "gname": "wheel", "perm": "0755"} for d in args.dir
        }
    scripts = _freebsd_scripts(args)
    if scripts:
        full["scripts"] = scripts
    return compact, full


def pack_freebsd(args, root: Path, out: Path) -> int:
    files = tree_files(root)
    _under_prefix(files, PREFIX["freebsd"])
    compact, full = freebsd_manifests(args, root, files)
    with tarfile.open(out, "w:xz", format=tarfile.PAX_FORMAT) as tar:
        _add_bytes(
            tar, "+COMPACT_MANIFEST", (json.dumps(compact, indent=2) + "\n").encode()
        )
        _add_bytes(tar, "+MANIFEST", (json.dumps(full, indent=2) + "\n").encode())
        for installed in files:
            _add_file(tar, installed, root / installed.lstrip("/"))
    return len(files)


def netbsd_contents(args, root: Path, files: list) -> str:
    """The +CONTENTS text."""
    prefix = PREFIX["netbsd"]
    lines = [f"@name {args.name}-{args.version}"]
    lines += [f"@pkgdep {dep}" for dep in args.dep]
    lines += [f"@pkgcfl {cfl}" for cfl in args.conflict]
    lines.append(f"@cwd {prefix}")
    for installed in files:
        lines.append(installed[len(prefix) + 1 :])
        digest = hashlib.md5(  # nosec B324 - pkg_install's own file check format
            (root / installed.lstrip("/")).read_bytes(), usedforsecurity=False
        ).hexdigest()
        lines.append(f"@comment MD5:{digest}")
    return "\n".join(lines) + "\n"


def pack_netbsd(args, root: Path, out: Path) -> int:
    if args.arch not in NETBSD_ARCHS:
        raise PackageError(f"--arch {args.arch!r} is not one of {NETBSD_ARCHS}")
    if not args.os_version:
        raise PackageError("--os-version is required for NetBSD")
    files = tree_files(root)
    prefix = PREFIX["netbsd"]
    _under_prefix(files, prefix)
    size = sum((root / f.lstrip("/")).stat().st_size for f in files)
    # pkg_add reads the metadata in one fixed order and stops with
    # "misordered package" at any other (lab 2026-12-22): +CONTENTS,
    # +COMMENT, +DESC, +INSTALL, +DEINSTALL, ..., +BUILD_INFO, +SIZE_PKG.
    meta = [
        ("+CONTENTS", netbsd_contents(args, root, files).encode(), 0o644),
        ("+COMMENT", (args.comment + "\n").encode(), 0o644),
        ("+DESC", args.desc.read_bytes(), 0o644),
    ]
    if args.install:
        meta.append(("+INSTALL", args.install.read_bytes(), 0o755))
    if args.deinstall:
        meta.append(("+DEINSTALL", args.deinstall.read_bytes(), 0o755))
    build_info = (
        f"OPSYS=NetBSD\nOS_VERSION={args.os_version}\nMACHINE_ARCH={args.arch}\n"
    )
    meta.append(("+BUILD_INFO", build_info.encode(), 0o644))
    meta.append(("+SIZE_PKG", f"{size}\n".encode(), 0o644))
    with tarfile.open(out, "w:gz", format=tarfile.PAX_FORMAT) as tar:
        for name, data, mode in meta:
            _add_bytes(tar, name, data, mode)
        for installed in files:
            _add_file(tar, installed[len(prefix) + 1 :], root / installed.lstrip("/"))
    return len(files)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    p.add_argument("os", choices=("freebsd", "netbsd"))
    p.add_argument("root", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--name", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--arch", required=True)
    p.add_argument("--comment", required=True)
    p.add_argument("--desc", type=Path, required=True)
    p.add_argument("--dep", action="append", default=[])
    p.add_argument("--conflict", action="append", default=[])
    # FreeBSD only.
    p.add_argument("--origin", default="")
    p.add_argument("--script", action="append", default=[])
    p.add_argument("--license", action="append", default=[])
    p.add_argument("--category", action="append", default=[])
    p.add_argument("--dir", action="append", default=[])
    # NetBSD only.
    p.add_argument("--os-version", default="")
    p.add_argument("--install", type=Path)
    p.add_argument("--deinstall", type=Path)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if not args.version or not args.version[0].isdigit():
        print(
            f"package_cross.py: version {args.version!r} is not a version",
            file=sys.stderr,
        )
        return 2
    if args.os == "freebsd" and not args.origin:
        print("package_cross.py: --origin is required for FreeBSD", file=sys.stderr)
        return 2
    try:
        if args.os == "freebsd":
            count = pack_freebsd(args, args.root, args.out)
        else:
            count = pack_netbsd(args, args.root, args.out)
    except (PackageError, OSError) as exc:
        args.out.unlink(missing_ok=True)
        print(f"package_cross.py: {exc}", file=sys.stderr)
        return 1
    print(f"{args.out}: {args.name}-{args.version}, {count} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
