#!/usr/bin/env python3
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Pack a port's fake tree as an OpenBSD binary package, on Linux.

The OpenBSD cross builds (installer/cross/openbsd.sh, ROADMAP 28.37) run
the port's own do-install into a fake tree, where pkg_create(1) does not
exist, so this writes what ``make package`` would, in pkg_add(1)'s format
(OpenBSD::PackingList, OpenBSD::Ustar), checked against the packing lists
of our native 3.16.1.73 builds:

  +CONTENTS  first: @name, @version, @comment pkgpath=P ftp=yes, @arch,
             +DESC (and +DISPLAY) each with @sha / @size, the @depend
             lines sorted, @cwd /usr/local, then the port's PLIST with its
             ${VARS} substituted and every file followed by @sha (base64
             SHA-256), @size and @ts
  +DESC      COMMENT, pkg/DESCR, "Maintainer: ..." and "WWW: ..."
  +DISPLAY   pkg/MESSAGE, when the port has one
  the files  in packing-list order: relative to /usr/local, an @rcscript by
             its absolute path; ustar, root:bin, the fake tree's modes,
             time 0 (the real time is @ts)

Unsigned: scripts/sign-release-packages.sh signs it (signify -z) with the
native ones.  Deterministic: every time is --epoch.

--generate does the part of ``make update-plist`` the server's port relies
on (its PLIST is a template, because the bundled pip packages and the
frontend's hashed names change every release): the template's entries
whose files exist are kept in place, and every other file of the fake tree
is added after them, sorted, each directory before its contents, an ELF
shared object as ``@so``.  Without it a PLIST file the fake tree lacks is
an error, and fake files the PLIST does not list are left out (as
pkg_create does) and counted.

Usage:
  openbsd_package.py mtree FAKE
  openbsd_package.py FAKE OUT --name N --pkgpath P --arch A --version V
      --plist FILE --comment C --descr FILE [--maintainer M] [--www W]
      [--display FILE] [--depend SPEC]... [--subst NAME=VALUE]...
      [--epoch N] [--generate]

FAKE is the fake tree (FAKE/usr/local/..., FAKE/etc/rc.d/...).
"""

import argparse
import base64
import gzip
import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

PREFIX = "/usr/local"
# Annotations naming a file to pack: relative to @cwd, or absolute.
FILE_KEYWORDS = ("@so", "@bin", "@lib", "@file", "@static-lib", "@shell")
ABSOLUTE_FILE_KEYWORDS = ("@rcscript",)
# What the ports framework writes for these (SUBST_VARS, bsd.port.mk).
DEFAULT_SUBST = {
    "PREFIX": PREFIX,
    "TRUEPREFIX": PREFIX,
    "LOCALBASE": PREFIX,
    "SYSCONFDIR": "/etc",
    "LOCALSTATEDIR": "/var",
    "RCDIR": "/etc/rc.d",
}
# The directories the ports framework's fake tree starts with (mtree's
# BSD.local.dist, the part these ports install into): do-install relies on
# them, and neither a PLIST nor update-plist lists them.
MTREE_DIRS = (
    "bin",
    "include",
    "info",
    "lib",
    "libdata",
    "libexec",
    "man",
    "sbin",
    "share",
    "share/doc",
    "share/examples",
)
ELF_MAGIC = b"\x7fELF"
ET_DYN = 3


class PackageError(Exception):
    """The tree, the packing list or the arguments cannot make a package."""


def substitute(text: str, subst: dict) -> str:
    """${NAME} -> its value; an unknown name is an error."""

    def one(match):
        name = match.group(1)
        if name not in subst:
            raise PackageError(f"no value for ${{{name}}} (give --subst {name}=...)")
        return subst[name]

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", one, text)


def entry_path(line: str):
    """(installed path relative to FAKE, the name stored in the archive)
    for a packing-list line naming a file, else None.  Directories (a
    trailing slash) name no file."""
    if line.startswith("@"):
        keyword, _, rest = line.partition(" ")
        rest = rest.strip()
        if keyword in FILE_KEYWORDS:
            return f"{PREFIX.lstrip('/')}/{rest}", rest
        if keyword in ABSOLUTE_FILE_KEYWORDS:
            return rest.lstrip("/"), rest
        return None
    if not line or line.endswith("/"):
        return None
    return f"{PREFIX.lstrip('/')}/{line}", line


def is_shared_object(path: Path) -> bool:
    """An ELF ET_DYN file named *.so (not a versioned lib*.so.N.M)."""
    if not path.name.endswith(".so"):
        return False
    with path.open("rb") as handle:
        head = handle.read(18)
    if len(head) < 18 or head[:4] != ELF_MAGIC:
        return False
    order = "little" if head[5] == 1 else "big"
    return int.from_bytes(head[16:18], order) == ET_DYN


def _tree(fake: Path) -> dict:
    """Relative path -> Path for every file and directory under FAKE/usr/local."""
    root = fake / PREFIX.lstrip("/")
    found = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise PackageError(f"{path} is a symlink; the packages ship none")
        if path.is_dir():
            found[rel + "/"] = path
        elif path.is_file():
            found[rel] = path
        else:
            raise PackageError(f"{path} is not a regular file")
    return found


def _listed(lines: list) -> set:
    """Every /usr/local-relative path the lines name (files and dirs)."""
    names = set()
    for line in lines:
        if line.startswith("@"):
            keyword, _, rest = line.partition(" ")
            if keyword in FILE_KEYWORDS:
                names.add(rest.strip())
        elif line:
            names.add(line)
    return names


def _keep(line: str, fake: Path, tree: dict) -> bool:
    """Whether generate keeps a template line: not when it names a file or
    directory the fake tree lacks (warned about)."""
    named = entry_path(line)
    if named:
        missing = named[1] if not (fake / named[0]).is_file() else None
    else:
        is_dir = not line.startswith("@") and line.endswith("/")
        missing = line if is_dir and line not in tree else None
    if missing:
        print(
            f"openbsd_package.py: {missing}: not in the fake tree; dropped",
            file=sys.stderr,
        )
    return missing is None


def generate(lines: list, fake: Path) -> list:
    """The template with its missing files dropped and the fake tree's
    other files added (see the module docstring)."""
    tree = {
        rel: path
        for rel, path in _tree(fake).items()
        if rel.rstrip("/") not in MTREE_DIRS
    }
    kept = [line for line in lines if _keep(line, fake, tree)]
    listed = _listed(kept)
    added = []
    for rel, path in tree.items():
        if rel in listed:
            continue
        if not rel.endswith("/") and is_shared_object(path):
            added.append(f"@so {rel}")
        else:
            added.append(rel)
    if added and kept and kept[-1].startswith(("@mode ", "@owner ", "@group ")):
        raise PackageError("the template ends inside an @mode/@owner/@group block")
    return kept + added


def _sha(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _info(name: str, size: int, mode: int, group: str, mtime: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode
    info.uid, info.gid = 0, (0 if group == "wheel" else 7)
    info.uname, info.gname = "root", group
    info.mtime = mtime
    return info


def build_contents(options, lines: list, meta: list) -> tuple:
    """(+CONTENTS text, [(archive name, Path)]) for the packing list."""
    head = [
        f"@name {options.name}",
        f"@version {options.version}",
        f"@comment pkgpath={options.pkgpath} ftp=yes",
        f"@arch {options.arch}",
    ]
    for name, data in meta:
        head += [name, f"@sha {_sha(data)}", f"@size {len(data)}"]
    head += [f"@depend {spec}" for spec in sorted(options.depend)]
    head.append(f"@cwd {PREFIX}")
    body, files, seen = [], [], set()
    for line in lines:
        body.append(line)
        named = entry_path(line)
        if not named:
            continue
        path = options.fake / named[0]
        if not path.is_file() or path.is_symlink():
            raise PackageError(
                f"{named[1]} is in the PLIST, not a file in the fake tree"
            )
        if named[1] in seen:
            raise PackageError(f"{named[1]} is in the PLIST twice")
        seen.add(named[1])
        data = path.read_bytes()
        body += [f"@sha {_sha(data)}", f"@size {len(data)}", f"@ts {options.epoch}"]
        files.append((named[1], path))
    return "\n".join(head + body) + "\n", files


def write_package(options, contents: str, meta: list, files: list) -> None:
    """The gzipped ustar archive, +CONTENTS first."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in [("+CONTENTS", contents.encode("utf-8"))] + meta:
            tar.addfile(
                _info(name, len(data), 0o444, "wheel", options.epoch), io.BytesIO(data)
            )
        for name, path in files:
            data = path.read_bytes()
            mode = path.stat().st_mode & 0o7777
            try:
                tar.addfile(_info(name, len(data), mode, "bin", 0), io.BytesIO(data))
            except ValueError as error:  # longer than ustar holds
                raise PackageError(f"{name}: {error}") from error
    with options.out.open("wb") as handle:
        with gzip.GzipFile(fileobj=handle, mode="wb", mtime=0, filename="") as out:
            out.write(raw.getvalue())


def parse_args(argv):
    """The command line (see the module docstring)."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("fake", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--name", required=True)
    parser.add_argument("--pkgpath", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--plist", type=Path, required=True)
    parser.add_argument("--comment", required=True)
    parser.add_argument("--descr", type=Path, required=True)
    parser.add_argument("--maintainer", default="")
    parser.add_argument("--www", default="")
    parser.add_argument("--display", type=Path)
    parser.add_argument("--depend", action="append", default=[])
    parser.add_argument("--subst", action="append", default=[])
    parser.add_argument("--epoch", type=int, default=0)
    parser.add_argument("--generate", action="store_true")
    return parser.parse_args(argv)


def describe(options, subst: dict) -> list:
    """[(+DESC, bytes), (+DISPLAY, bytes)?] as the ports framework writes them."""
    desc = options.comment + "\n" + options.descr.read_text(encoding="utf-8")
    if options.maintainer:
        desc += f"\nMaintainer: {options.maintainer}\n"
    if options.www:
        desc += f"\nWWW: {options.www}\n"
    meta = [("+DESC", desc.encode("utf-8"))]
    if options.display:
        text = substitute(options.display.read_text(encoding="utf-8"), subst)
        meta.append(("+DISPLAY", text.encode("utf-8")))
    return meta


def make_mtree(fake: Path) -> None:
    """FAKE/usr/local's MTREE_DIRS and FAKE/etc, as the ports framework
    makes them before do-install."""
    for rel in MTREE_DIRS:
        (fake / PREFIX.lstrip("/") / rel).mkdir(parents=True, exist_ok=True)
    (fake / "etc").mkdir(parents=True, exist_ok=True)


def main(argv=None) -> int:
    """Write the package; 0 on success, 1 on a PackageError.  ``mtree FAKE``
    makes the fake tree's starting directories instead."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["mtree"] and len(argv) == 2:
        make_mtree(Path(argv[1]))
        return 0
    options = parse_args(argv)
    subst = dict(DEFAULT_SUBST)
    for item in options.subst:
        key, _, value = item.partition("=")
        subst[key] = value
    try:
        lines = [
            substitute(line.rstrip("\n"), subst)
            for line in options.plist.read_text(encoding="utf-8").splitlines()
        ]
        if options.generate:
            lines = generate(lines, options.fake)
        meta = describe(options, subst)
        contents, files = build_contents(options, lines, meta)
        if not options.generate:
            extra = {rel for rel in _tree(options.fake) if not rel.endswith("/")} - {
                name for name, _ in files
            }
            if extra:
                print(
                    f"openbsd_package.py: {len(extra)} file(s) of the fake tree "
                    f"are not in the PLIST and are left out, e.g. {sorted(extra)[0]}",
                    file=sys.stderr,
                )
        write_package(options, contents, meta, files)
    except PackageError as error:
        print(f"openbsd_package.py: {error}", file=sys.stderr)
        return 1
    print(f"openbsd_package.py: {options.out} ({options.name}, {len(files)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
