#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Build macOS flat installer packages on Linux (pkgbuild / productbuild).

    flatpkg.py pkgbuild --root DIR --scripts DIR --identifier ID --version V
                        --install-location / OUT.pkg
    flatpkg.py productbuild --distribution XML [--resources DIR]
                            --package-path DIR OUT.pkg
    flatpkg.py list PKG          the files of a flat package (xar TOC)
    flatpkg.py extract PKG DIR   unpack a flat package

Only the options the Makefiles' macOS package targets pass (`make
installer-pkg` in sysmanage-agent; `make installer-macos` and
`installer-macos-canary` in sysmanage, which add --resources) are accepted;
anything else is refused rather than ignored.  installer/macos-linux/bin/
pkgbuild and productbuild call this, so those targets run unchanged on Linux.
Same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py in
sysmanage keeps the copy equal).

A flat package is a xar archive: a 28-byte header, a zlib-compressed XML
table of contents, then the heap (the TOC's SHA-1, then each file).  A
component package holds Bom (mkbom, from bomutils: the receipt's file list),
Payload (gzip of an odc cpio of the root, every entry owned by root:wheel),
Scripts (the same, of the scripts folder) and PackageInfo; a product package
holds the component package as a folder plus Distribution (and, with
--resources, the Resources folder the Distribution's conclusion, welcome,
readme, license and background files are read from), as productbuild
writes them.  Signing (the Developer ID Installer signature in the TOC) is
rcodesign's job afterwards (installer/macos-linux/sign-linux.sh).

Reproducible: with SOURCE_DATE_EPOCH set, every timestamp is that value and
nothing of the build machine (inode, device, user name) is recorded.
"""

import argparse
import gzip
import hashlib
import io
import os
import shutil
import stat
import struct
import subprocess  # nosec B404 # runs mkbom only, with a fixed argument list
import sys
import tempfile
import time
import zlib
from pathlib import Path
from xml.etree import ElementTree
from xml.sax.saxutils import escape

XAR_MAGIC = b"xar!"
XAR_HEADER = struct.Struct(">4sHHQQI")
XAR_CKSUM_SHA1 = 1
SHA1_SIZE = 20
ZLIB = "application/x-gzip"
STORED = "application/octet-stream"
# Already gzip-compressed: stored as they are, as productbuild does.
NOT_COMPRESSED = ("Payload", "Scripts")
CPIO_TRAILER = "TRAILER!!!"
SIGN_LINUX = Path(__file__).resolve().parent / "sign-linux.sh"


def _xar_sha1(data: bytes):
    """The checksum the xar format records for the TOC and each file.

    SHA-1 because that is what a flat package carries (productbuild writes
    the same) and what read_xar checks; it guards against corruption, not
    tampering: the package's integrity comes from the Developer ID signature
    rcodesign adds afterwards and the release's own signatures."""
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- xar format checksum, not a security use (see the docstring)
    return hashlib.sha1(data, usedforsecurity=False)


def epoch() -> int:
    """SOURCE_DATE_EPOCH when set, else now."""
    value = os.environ.get("SOURCE_DATE_EPOCH")
    return int(value) if value else int(time.time())


# ---------------------------------------------------------------- cpio


def _odc_header(fields: dict, name: bytes, size: int) -> bytes:
    """One odc (POSIX.1 portable, magic 070707) header plus the name."""
    return (
        b"070707"
        + b"%06o" % 0  # dev
        + b"%06o" % fields["ino"]
        + b"%06o" % fields["mode"]
        + b"%06o" % 0  # uid root
        + b"%06o" % 0  # gid wheel
        + b"%06o" % fields["nlink"]
        + b"%06o" % 0  # rdev
        + b"%011o" % fields["mtime"]
        + b"%06o" % (len(name) + 1)
        + b"%011o" % size
        + name
        + b"\0"
    )


def walk(root: Path):
    """Every path under root (root first), sorted, as (relative name, path)."""
    yield ".", root
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        base = Path(dirpath)
        for name in sorted(dirnames + filenames):
            full = base / name
            yield "./" + full.relative_to(root).as_posix(), full


def entries(root: Path):
    """(name, mode, data, path) of every path under root: data is a file's bytes,
    a link's target, or b"" for a folder.  Group and other write are
    cleared: the payload is root:wheel, and a build machine's umask 002
    (Ubuntu's default) must not make it writable by the wheel group."""
    for name, path in walk(root):
        if "\n" in name or "\t" in name:
            raise SystemExit(f"flatpkg: {name!r}: a tab or newline in a payload name")
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            yield name, mode & 0o177777, os.readlink(path).encode(), path
            continue
        if stat.S_ISREG(mode):
            data = path.read_bytes()
        elif stat.S_ISDIR(mode):
            data = b""
        else:
            raise SystemExit(f"flatpkg: {path} is not a file, folder or link")
        yield name, mode & 0o177755, data, path


def write_cpio(root: Path, out, mtime: int) -> tuple:
    """An odc cpio of root on out; returns (entries, install KiB)."""
    count = 0
    kbytes = 0
    for ino, (name, mode, data, _path) in enumerate(entries(root), start=1):
        if stat.S_ISREG(mode):
            kbytes += (len(data) + 1023) // 1024
        fields = {
            "ino": ino,
            "mode": mode,
            "nlink": 2 if stat.S_ISDIR(mode) else 1,
            "mtime": mtime,
        }
        out.write(_odc_header(fields, name.encode(), len(data)))
        out.write(data)
        count += 1
    out.write(
        _odc_header(
            {"ino": 0, "mode": 0, "nlink": 1, "mtime": 0}, CPIO_TRAILER.encode(), 0
        )
    )
    return count, kbytes


def gzip_cpio(root: Path, mtime: int) -> tuple:
    """(gzip bytes, entries, install KiB) of an odc cpio of root."""
    raw = io.BytesIO()
    count, kbytes = write_cpio(root, raw, mtime)
    buf = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=buf, mtime=mtime, compresslevel=9
    ) as gz:
        gz.write(raw.getvalue())
    return buf.getvalue(), count, kbytes


# ---------------------------------------------------------------- xar


def _stamp(mtime: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime))


def _file_xml(node: dict, ident: list, heap: list, offset: list, mtime: int) -> str:
    """The TOC <file> element of node (and its children), filling the heap."""
    ident[0] += 1
    name = escape(node["name"])
    common = (
        f"<uid>0</uid><user>root</user><gid>0</gid><group>wheel</group>"
        f"<mtime>{_stamp(mtime)}</mtime>"
    )
    if "children" in node:
        inner = "".join(
            _file_xml(c, ident, heap, offset, mtime) for c in node["children"]
        )
        return (
            f'<file id="{ident[0]}"><name>{name}</name><type>directory</type>'
            f"<mode>0755</mode>{common}{inner}</file>"
        )
    data = node["data"]
    stored = node["name"] in NOT_COMPRESSED
    archived = data if stored else zlib.compress(data, 9)
    heap.append(archived)
    xml = (
        f'<file id="{ident[0]}"><name>{name}</name><type>file</type>'
        f"<mode>0644</mode>{common}<data>"
        f'<archived-checksum style="sha1">{_xar_sha1(archived).hexdigest()}</archived-checksum>'
        f'<extracted-checksum style="sha1">{_xar_sha1(data).hexdigest()}</extracted-checksum>'
        f'<encoding style="{STORED if stored else ZLIB}"/>'
        f"<size>{len(data)}</size><offset>{offset[0]}</offset><length>{len(archived)}</length>"
        f"</data></file>"
    )
    offset[0] += len(archived)
    return xml


def write_xar(out: Path, tree: list, mtime: int) -> None:
    """A xar archive of tree: [{"name", "data"} | {"name", "children"}]."""
    heap: list = []
    ident = [0]
    offset = [SHA1_SIZE]
    body = "".join(_file_xml(node, ident, heap, offset, mtime) for node in tree)
    toc = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
        f'<checksum style="sha1"><offset>0</offset><size>{SHA1_SIZE}</size></checksum>'
        f"<creation-time>{_stamp(mtime)[:-1]}</creation-time>"
        f"{body}</toc></xar>\n"
    ).encode()
    packed = zlib.compress(toc, 9)
    header = XAR_HEADER.pack(
        XAR_MAGIC, XAR_HEADER.size, 1, len(packed), len(toc), XAR_CKSUM_SHA1
    )
    with open(out, "wb") as handle:
        handle.write(header)
        handle.write(packed)
        handle.write(_xar_sha1(packed).digest())
        for chunk in heap:
            handle.write(chunk)


def read_xar(path: Path) -> list:
    """The tree of a xar archive (as write_xar takes it), checksums checked."""
    blob = path.read_bytes()
    magic, hsize, _, packed_len, _, cksum = XAR_HEADER.unpack_from(blob)
    if magic != XAR_MAGIC or cksum != XAR_CKSUM_SHA1:
        raise SystemExit(f"flatpkg: {path} is not a SHA-1 xar archive")
    packed = blob[hsize : hsize + packed_len]
    heap = hsize + packed_len
    toc = ElementTree.fromstring(
        zlib.decompress(packed)
    )  # nosec B314 # our own build output
    want = blob[heap : heap + SHA1_SIZE]
    if _xar_sha1(packed).digest() != want:
        raise SystemExit(f"flatpkg: {path}: the TOC checksum does not match")

    def node_of(elem) -> dict:
        name = elem.findtext("name")
        if elem.findtext("type") == "directory":
            return {
                "name": name,
                "children": [node_of(c) for c in elem.findall("file")],
            }
        data_el = elem.find("data")
        start = heap + int(data_el.findtext("offset"))
        archived = blob[start : start + int(data_el.findtext("length"))]
        if _xar_sha1(archived).hexdigest() != data_el.findtext("archived-checksum"):
            raise SystemExit(
                f"flatpkg: {path}: {name} does not match its archived checksum"
            )
        style = data_el.find("encoding").get("style")
        data = zlib.decompress(archived) if style == ZLIB else archived
        if _xar_sha1(data).hexdigest() != data_el.findtext("extracted-checksum"):
            raise SystemExit(f"flatpkg: {path}: {name} does not match its checksum")
        return {"name": name, "data": data}

    return [node_of(f) for f in toc.find("toc").findall("file")]


def flatten(tree: list, prefix: str = ""):
    """(path, node) of every file and folder of tree."""
    for node in tree:
        path = prefix + node["name"]
        yield path, node
        if "children" in node:
            yield from flatten(node["children"], path + "/")


# ---------------------------------------------------------------- packages


def _crc_table() -> list:
    table = []
    for i in range(256):
        crc = i << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
        table.append(crc & 0xFFFFFFFF)
    return table


CRC_TABLE = _crc_table()


def cksum(data: bytes) -> int:
    """POSIX cksum CRC (the checksum a Bom records), as bomutils computes it."""
    crc = 0
    for byte in data:
        crc = CRC_TABLE[byte ^ (crc >> 24)] ^ ((crc << 8) & 0xFFFFFFFF)
    length = len(data)
    while length:
        crc = CRC_TABLE[(length & 0xFF) ^ (crc >> 24)] ^ ((crc << 8) & 0xFFFFFFFF)
        length >>= 8
    return crc ^ 0xFFFFFFFF


def file_cksums(paths: list) -> dict:
    """{path: cksum} of regular files, by coreutils cksum (cksum() is the
    same algorithm in Python, too slow for the 150 MB payload)."""
    tool = shutil.which("cksum")
    if not tool:
        return {p: cksum(p.read_bytes()) for p in paths}
    sums = {}
    for start in range(0, len(paths), 500):
        chunk = paths[start : start + 500]
        out = subprocess.run(  # nosec B603 # fixed tool, our own payload paths
            [tool, "--", *map(str, chunk)], check=True, capture_output=True
        ).stdout.splitlines()
        for path, line in zip(chunk, out):
            sums[path] = int(line.split()[0])
    return sums


def bom_list(root: Path, mtime: int) -> str:
    """The file list `mkbom -i` reads (ls4mkbom's format), root:wheel.

    Written here rather than by `mkbom DIR`, which skips every name that
    starts with a dot (the pinned Python's .sysmanage-agent-python stamp
    among them), and so that modes and times match the Payload exactly."""
    items = list(entries(root))
    sums = file_cksums([path for _n, mode, _d, path in items if stat.S_ISREG(mode)])
    lines = []
    for name, mode, data, path in items:
        line = f"{name}\t{mode:o}\t0/0\t{mtime}"
        if stat.S_ISREG(mode):
            line += f"\t{len(data)}\t{sums[path]}"
        elif stat.S_ISLNK(mode):
            line += f"\t{len(data)}\t{cksum(data)}\t{data.decode()}"
        lines.append(line + "\n")
    return "".join(lines)


def make_bom(root: Path, out: Path, mtime: int) -> None:
    """Bom of root: mkbom (bomutils) from bom_list."""
    mkbom = shutil.which("mkbom")
    if not mkbom:
        raise SystemExit(
            "flatpkg: mkbom (bomutils) is not on PATH: set MACPKG_TOOLS_BIN (see build-pkg.sh)."
        )
    listing = out.with_suffix(".list")
    listing.write_text(bom_list(root, mtime), encoding="utf-8")
    subprocess.run([mkbom, "-i", str(listing), str(out)], check=True)  # nosec B603


def package_info(opts, files: int, kbytes: int, has: set) -> bytes:
    """The PackageInfo pkgbuild writes."""
    scripts = "".join(
        f'<{kind} file="./{kind}" timeout="600"/>'
        for kind in ("preinstall", "postinstall")
        if kind in has
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<pkg-info overwrite-permissions="true" relocatable="false" identifier="{escape(opts.identifier)}" '
        f'postinstall-action="none" version="{escape(opts.version)}" format-version="2" '
        f'generator-version="sysmanage-flatpkg" install-location="{escape(opts.install_location)}" auth="root">\n'
        f'    <payload numberOfFiles="{files}" installKBytes="{kbytes}"/>\n'
        "    <bundle-version/>\n    <upgrade-bundle/>\n    <update-bundle/>\n"
        "    <atomic-update-bundle/>\n    <strict-identifier/>\n    <relocate/>\n"
        f"    <scripts>{scripts}</scripts>\n</pkg-info>\n"
    ).encode()


def cmd_pkgbuild(opts) -> None:
    """A component package (Bom, Payload, Scripts, PackageInfo)."""
    if opts.install_location != "/":
        raise SystemExit("flatpkg: only --install-location / is supported")
    mtime = epoch()
    root = Path(opts.root)
    if os.environ.get("FLATPKG_SIGN_PAYLOAD") == "1":
        # The Developer ID codesigning of every Mach-O in the payload
        # (sign-linux.sh payload, beside this file), after the Makefile
        # staged it.  A fixed command: the environment only switches it on
        # (build-pkg.sh), it never names what runs.
        subprocess.run(
            ["bash", str(SIGN_LINUX), "payload", str(root)], check=True
        )  # nosec B603 B607 # fixed script beside this file, no shell
    payload, files, kbytes = gzip_cpio(root, mtime)
    tree = []
    with tempfile.TemporaryDirectory() as tmp:
        bom = Path(tmp) / "Bom"
        make_bom(root, bom, mtime)
        tree.append({"name": "Bom", "data": bom.read_bytes()})
    tree.append({"name": "Payload", "data": payload})
    has: set = set()
    if opts.scripts:
        sdir = Path(opts.scripts)
        has = {p.name for p in sdir.iterdir()}
        for name in has & {"preinstall", "postinstall"}:
            if not os.access(sdir / name, os.X_OK):
                raise SystemExit(f"flatpkg: {sdir / name} is not executable")
        scripts, _n, _k = gzip_cpio(sdir, mtime)
        tree.append({"name": "Scripts", "data": scripts})
    tree.append({"name": "PackageInfo", "data": package_info(opts, files, kbytes, has)})
    write_xar(Path(opts.output), tree, mtime)


def _pkg_ref_version(info: bytes, attr: str) -> str:
    elem = ElementTree.fromstring(info)  # nosec B314 # our own build output
    if attr == "installKBytes":
        return elem.find("payload").get("installKBytes")
    return elem.get(attr)


def distribution(xml: bytes, components: dict) -> bytes:
    """The Distribution productbuild writes: each pkg-ref with its version,
    installKBytes and a #name reference to the component inside."""
    doc = ElementTree.fromstring(xml)  # nosec B314 # our own Makefile's file
    for ref in doc.findall("pkg-ref"):
        name = (ref.text or "").strip()
        if not name:
            continue
        if name not in components:
            raise SystemExit(
                f"flatpkg: the Distribution names {name}, which --package-path does not hold"
            )
        info = components[name]
        ref.set("version", _pkg_ref_version(info, "version"))
        ref.set("installKBytes", _pkg_ref_version(info, "installKBytes"))
        ref.text = "#" + name
        bundle = ElementTree.SubElement(doc, "pkg-ref", {"id": ref.get("id")})
        ElementTree.SubElement(bundle, "bundle-version")
    return (
        b'<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n'
        + ElementTree.tostring(doc)
    )


# The Distribution elements whose file= names a file of the Resources folder.
RESOURCE_ELEMENTS = ("welcome", "readme", "license", "conclusion", "background")


def resource_tree(base: Path) -> list:
    """The xar tree of a --resources folder (every file and folder, sorted)."""
    tree = []
    for path in sorted(base.iterdir()):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise SystemExit(f"flatpkg: {path}: only files and folders go in Resources")
        if path.is_dir():
            tree.append({"name": path.name, "children": resource_tree(path)})
        else:
            tree.append({"name": path.name, "data": path.read_bytes()})
    return tree


def check_resources(doc, resources: list) -> None:
    """Every file the Distribution names is in Resources (or a .lproj in it),
    as Installer looks for it: refused here rather than missing on the Mac."""
    have = {path.split("/")[-1] for path, node in flatten(resources) if "data" in node}
    for tag in RESOURCE_ELEMENTS:
        for elem in doc.findall(tag):
            name = elem.get("file")
            if name and name not in have:
                raise SystemExit(
                    f"flatpkg: the Distribution's <{tag}> names {name}, which"
                    " --resources does not hold"
                )


def cmd_productbuild(opts) -> None:
    """A product package: the component packages as folders + Distribution,
    and the Resources folder when --resources is given."""
    mtime = epoch()
    xml = Path(opts.distribution).read_bytes()
    doc = ElementTree.fromstring(xml)  # nosec B314 # our own Makefile's file
    resources = resource_tree(Path(opts.resources)) if opts.resources else []
    check_resources(doc, resources)
    tree = []
    infos = {}
    for ref in doc.findall("pkg-ref"):
        name = (ref.text or "").strip()
        if not name or name in infos:
            continue
        inner = read_xar(Path(opts.package_path) / name)
        infos[name] = next(n["data"] for n in inner if n["name"] == "PackageInfo")
        tree.append({"name": name, "children": inner})
    if resources:
        tree.append({"name": "Resources", "children": resources})
    tree.append({"name": "Distribution", "data": distribution(xml, infos)})
    write_xar(Path(opts.output), tree, mtime)


def cmd_list(opts) -> None:
    for path, node in flatten(read_xar(Path(opts.package))):
        size = "-" if "children" in node else len(node["data"])
        print(f"{size}\t{path}")


def cmd_extract(opts) -> None:
    dest = Path(opts.dest)
    for path, node in flatten(read_xar(Path(opts.package))):
        target = dest / path
        if ".." in Path(path).parts or Path(path).is_absolute():
            raise SystemExit(f"flatpkg: refusing the path {path}")
        if "children" in node:
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(node["data"])


# ---------------------------------------------------------------- Bom


def read_bom(path: Path) -> dict:
    """{path: (type, mode, uid, gid, size, link)} of a Bom's Paths tree.

    bomutils' own lsbom crashes on current compilers, so the check that a
    Bom lists the payload is done here.  Format: "BOMStore", a block index,
    named variables; "Paths" is a B-tree whose leaves pair a file record
    (parent id + name) with a path record (type, mode, owner, size...).
    """
    blob = path.read_bytes()
    if blob[:8] != b"BOMStore":
        raise SystemExit(f"flatpkg: {path} is not a Bom")
    index_off, _, vars_off = struct.unpack_from(">III", blob, 16)

    def block(i: int) -> bytes:
        addr, length = struct.unpack_from(">II", blob, index_off + 4 + 8 * i)
        return blob[addr : addr + length]

    named = {}
    pos = vars_off + 4
    for _ in range(struct.unpack_from(">I", blob, vars_off)[0]):
        idx, nlen = struct.unpack_from(">IB", blob, pos)
        named[blob[pos + 5 : pos + 5 + nlen].decode()] = idx
        pos += 5 + nlen
    tree = block(named["Paths"])
    node_idx = struct.unpack_from(">I", tree, 8)[0]
    names: dict = {}
    records: dict = {}
    node = block(node_idx)
    while struct.unpack_from(">H", node, 0)[0] == 0:  # down the leftmost branch
        node = block(struct.unpack_from(">I", node, 12)[0])
    while True:
        _leaf, count, forward = struct.unpack_from(">HHI", node, 0)
        for k in range(count):
            info1, fileref = struct.unpack_from(">II", node, 12 + 8 * k)
            fid, info2 = struct.unpack_from(">II", block(info1), 0)
            rec = block(fileref)
            parent = struct.unpack_from(">I", rec, 0)[0]
            names[fid] = (parent, rec[4:].split(b"\0", 1)[0].decode())
            kind, _u, _arch, mode, uid, gid, _mt, size = struct.unpack_from(
                ">BBHHIIII", block(info2), 0
            )
            link = b""
            p2 = block(info2)
            if kind == 3 and len(p2) > 31:
                link_len = struct.unpack_from(">I", p2, 27)[0]
                link = p2[31 : 31 + link_len].rstrip(b"\0")
            records[fid] = (kind, mode, uid, gid, size, link.decode())
        if not forward:
            break
        node = block(forward)

    def full(fid: int) -> str:
        parent, name = names[fid]
        return name if parent == 0 else full(parent) + "/" + name

    return {full(fid): rec for fid, rec in records.items()}


def cmd_bom(opts) -> None:
    for name, (kind, mode, uid, gid, size, link) in sorted(
        read_bom(Path(opts.bom)).items()
    ):
        print(
            f"{name}\t{kind}\t{mode:o}\t{uid}/{gid}\t{size}"
            + (f"\t{link}" if link else "")
        )


def parse(argv: list):
    parser = argparse.ArgumentParser(prog="flatpkg.py", allow_abbrev=False)
    sub = parser.add_subparsers(dest="cmd", required=True)
    pkg = sub.add_parser("pkgbuild", allow_abbrev=False)
    pkg.add_argument("--root", required=True)
    pkg.add_argument("--scripts")
    pkg.add_argument("--identifier", required=True)
    pkg.add_argument("--version", required=True)
    pkg.add_argument("--install-location", default="/")
    pkg.add_argument("output")
    prod = sub.add_parser("productbuild", allow_abbrev=False)
    prod.add_argument("--distribution", required=True)
    prod.add_argument("--resources")
    prod.add_argument("--package-path", required=True)
    prod.add_argument("output")
    lst = sub.add_parser("list")
    lst.add_argument("package")
    ext = sub.add_parser("extract")
    ext.add_argument("package")
    ext.add_argument("dest")
    bom = sub.add_parser("bom")
    bom.add_argument("bom")
    return parser.parse_args(argv)


COMMANDS = {
    "pkgbuild": cmd_pkgbuild,
    "productbuild": cmd_productbuild,
    "list": cmd_list,
    "extract": cmd_extract,
    "bom": cmd_bom,
}


def main(argv: list) -> int:
    opts = parse(argv)
    COMMANDS[opts.cmd](opts)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
