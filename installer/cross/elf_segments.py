#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Join the two writable PT_LOAD segments lld writes into one, for NetBSD.

Same file in sysmanage and sysmanage-agent.

NetBSD's run-time linker (ld.elf_so, map_object.c) loads an object only if it
has exactly two PT_LOAD segments, text and data: "wrong number of segments
(4 != 2)" refused every extension module of the cross-built runtime on
NetBSD 10.1 aarch64 (CI, 2026-12-16).  GNU ld, NetBSD's own linker, puts the
RELRO part of the data and the rest in one writable segment and marks the
RELRO part with PT_GNU_RELRO; lld always gives them separate segments.  The
wrapper links NetBSD objects with --no-rosegment (read-only data shares the
text segment, as GNU ld does) and -z separate-loadable-segments, so that
every segment's file offset and address differ by the same amount; the two
writable segments can then be described by one header without moving a byte.
PT_GNU_RELRO is left as it was, so the loader still makes that part
read-only after relocation.

Usage: elf_segments.py FILE...   (64-bit little-endian ELF only; others,
relocatable objects and objects with two segments already are left alone).
Exits non-zero naming any object it cannot bring to two segments.
"""

import struct
import sys

PT_NULL, PT_LOAD = 0, 1
PF_W = 2
ET_EXEC, ET_DYN = 2, 3
PHDR = struct.Struct("<IIQQQQQQ")  # type flags offset vaddr paddr filesz memsz align


def _loads(phdrs):
    return [i for i, p in enumerate(phdrs) if p[0] == PT_LOAD]


def _join(data, phdrs, first, second):
    """Join writable PT_LOAD SECOND into FIRST, or say why not."""
    a, b = list(phdrs[first]), phdrs[second]
    if not (a[1] & PF_W and b[1] & PF_W and a[1] == b[1]):
        return "the segments to join are not both writable with the same flags"
    if b[2] - a[2] != b[3] - a[3]:
        return (
            "the writable segments' offsets and addresses differ by different amounts"
        )
    if a[2] + a[5] > b[2] or a[3] + a[6] > b[3]:
        return "the writable segments overlap"
    # Memory the first segment zero-fills now comes from the file: those
    # bytes must be zero there.
    if any(data[a[2] + a[5] : b[2]]):
        return "the bytes between the writable segments are not zero"
    a[5] = b[2] + b[5] - a[2]
    a[6] = b[3] + b[6] - a[3]
    a[7] = max(a[7], b[7])
    phdrs[first] = tuple(a)
    del phdrs[second]
    return None


def fix(path):
    """Bring PATH to two PT_LOAD segments; None when done, else the reason."""
    with open(path, "rb") as handle:
        data = bytearray(handle.read())
    if data[:4] != b"\x7fELF":
        return None
    if data[4] != 2 or data[5] != 1:
        return "not a 64-bit little-endian ELF file"
    e_type = struct.unpack_from("<H", data, 16)[0]
    if e_type not in (ET_EXEC, ET_DYN):
        return None
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize != PHDR.size:
        return f"unexpected program header size {e_phentsize}"
    phdrs = [PHDR.unpack_from(data, e_phoff + i * PHDR.size) for i in range(e_phnum)]
    loads = _loads(phdrs)
    if len(loads) == 2:
        return None
    if len(loads) != 3 or loads[2] != loads[1] + 1:
        return f"{len(loads)} PT_LOAD segments, laid out as this tool does not expect"
    if phdrs[loads[0]][1] & PF_W:
        return "the first PT_LOAD segment is writable"
    why = _join(data, phdrs, loads[1], loads[2])
    if why:
        return why
    # One header fewer: the table shrinks in place and its last slot is
    # zeroed; a PT_PHDR entry describing the table is shortened to match.
    for i, p in enumerate(phdrs):
        if p[0] == 6:  # PT_PHDR
            q = list(p)
            q[5] = q[6] = len(phdrs) * PHDR.size
            phdrs[i] = tuple(q)
    for i, p in enumerate(phdrs):
        PHDR.pack_into(data, e_phoff + i * PHDR.size, *p)
    PHDR.pack_into(data, e_phoff + len(phdrs) * PHDR.size, PT_NULL, 0, 0, 0, 0, 0, 0, 0)
    struct.pack_into("<H", data, 56, len(phdrs))
    with open(path, "wb") as handle:
        handle.write(data)
    return None


def main(paths):
    failed = 0
    for path in paths:
        why = fix(path)
        if why:
            print(f"elf_segments.py: {path}: {why}", file=sys.stderr)
            failed = 1
    return failed


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
