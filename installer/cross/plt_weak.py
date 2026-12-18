#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Unbind PLT slots of weak symbols nothing defines, for NetBSD riscv64.

Same file in sysmanage and sysmanage-agent.

NetBSD 11's riscv run-time linker (ld.elf_so, arch/riscv/mdreloc.c) binds
every PLT slot at load time under RTLD_NOW -- how Python loads an extension
module -- and its _rtld_relocate_plt_object() returns -1 for a weak symbol
that nothing defines, without an error message: dlopen() fails with
"unknown dlopen() error".  Its aarch64 linker, and every other system, binds
such a slot to zero.  gRPC's cygrpc module (CI and beast, 2026-12-16) calls
five of them, each only after testing its address, which comes from a GOT
entry of its own (an R_RISCV_64 relocation, bound to zero without trouble):
the _ZTH... initialization hooks clang emits for an `extern thread_local`
variable (clang has no -fno-extern-tls-init), and __gcov_dump/__gcov_flush.

Each such R_RISCV_JUMP_SLOT relocation is pointed at symbol 0, the null
symbol, which the linker binds without a lookup (to the object's own base
address).  The slot is never called -- its address test reads the other,
zero GOT entry -- and nothing else changes: a weak symbol something does
define (libc's __libc_mutex_lock, say) keeps its relocation.

Usage: plt_weak.py --lib DIR [--lib DIR ...] PATH...
Each PATH is an object or a directory, walked for objects; all are read in
one run, since a symbol is "defined" when the dynamic symbol table of a
shared library in a --lib directory, or of ANY of the objects, defines it.  Only 64-bit
little-endian RISC-V objects are changed; others are left alone.  Prints one
line per slot it unbinds; with --check, changes nothing and fails naming
every such slot still bound (assemble.sh's checks).
"""

import argparse
import os
import struct
import sys

EM_RISCV = 243
R_RISCV_JUMP_SLOT = 5
STB_WEAK = 2
SHN_UNDEF = 0
PT_LOAD, PT_DYNAMIC = 1, 2
SHT_DYNSYM = 11
DT_NULL, DT_PLTRELSZ, DT_STRTAB, DT_PLTREL, DT_RELA, DT_JMPREL = 0, 2, 5, 20, 7, 23
EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
PHDR = struct.Struct("<IIQQQQQQ")
SHDR = struct.Struct("<IIQQQQIIQQ")
SYM = struct.Struct("<IBBHQQ")
RELA = struct.Struct("<QQq")
DYN = struct.Struct("<qQ")


class Elf:
    """A 64-bit little-endian ELF object's dynamic symbols and PLT relocations."""

    def __init__(self, data):
        self.data = data
        ehdr = EHDR.unpack_from(data, 0)
        self.machine = ehdr[2]
        phoff, shoff, phnum, shnum = ehdr[5], ehdr[6], ehdr[10], ehdr[12]
        self.phdrs = [
            PHDR.unpack_from(data, phoff + i * PHDR.size) for i in range(phnum)
        ]
        self.shdrs = [
            SHDR.unpack_from(data, shoff + i * SHDR.size) for i in range(shnum)
        ]

    @staticmethod
    def read(path):
        """The object at path, or None when it is not a 64-bit little-endian ELF."""
        with open(path, "rb") as f:
            data = bytearray(f.read())
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            return None
        return Elf(data)

    def offset(self, vaddr):
        """The file offset of a virtual address, from the PT_LOAD headers."""
        for p in self.phdrs:
            if p[0] == PT_LOAD and p[3] <= vaddr < p[3] + p[5]:
                return vaddr - p[3] + p[2]
        raise ValueError(f"address {vaddr:#x} is in no loaded segment")

    def symbols(self):
        """[(name, bind, shndx)] of the dynamic symbol table, by index."""
        for s in self.shdrs:
            if s[1] == SHT_DYNSYM:
                strtab = self.shdrs[s[6]][4]
                out = []
                for i in range(s[5] // SYM.size):
                    name, info, _other, shndx, _value, _size = SYM.unpack_from(
                        self.data, s[4] + i * SYM.size
                    )
                    end = self.data.index(b"\0", strtab + name)
                    out.append(
                        (self.data[strtab + name : end].decode(), info >> 4, shndx)
                    )
                return out
        return []

    def plt_relocations(self):
        """[(file offset of the Elf64_Rela, info)] of the PLT relocations."""
        dyn = {}
        for p in self.phdrs:
            if p[0] != PT_DYNAMIC:
                continue
            for off in range(p[2], p[2] + p[4], DYN.size):
                tag, val = DYN.unpack_from(self.data, off)
                if tag == DT_NULL:
                    break
                dyn[tag] = val
        if DT_JMPREL not in dyn:
            return []
        if dyn.get(DT_PLTREL) != DT_RELA:
            raise ValueError("PLT relocations are not RELA")
        start = self.offset(dyn[DT_JMPREL])
        return [
            (off, RELA.unpack_from(self.data, off)[1])
            for off in range(start, start + dyn[DT_PLTRELSZ], RELA.size)
        ]


def _defined(objects):
    names = set()
    for elf in objects:
        names.update(
            name for name, _bind, shndx in elf.symbols() if shndx != SHN_UNDEF and name
        )
    return names


def _libraries(dirs):
    out = []
    for d in dirs:
        for entry in sorted(os.listdir(d)):
            path = os.path.join(d, entry)
            if ".so" in entry and os.path.isfile(path) and not os.path.islink(path):
                elf = Elf.read(path)
                if elf is not None:
                    out.append(elf)
    return out


def _candidate_paths(top):
    """Every file path under ``top`` (or ``top`` itself), in walk order."""
    walk = os.walk(top) if os.path.isdir(top) else [("", [], [top])]
    for here, _dirs, names in walk:
        for name in sorted(names):
            yield os.path.join(here, name)


def _objects(paths):
    out = []
    for top in paths:
        for path in _candidate_paths(top):
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            elf = Elf.read(path)
            if elf is not None:
                out.append((path, elf))
    return out


def unbind(path, elf, defined, write=True):
    """Point the PLT slots of weak symbols nothing defines at symbol 0."""
    if elf.machine != EM_RISCV:
        return []
    syms = elf.symbols()
    done = []
    for off, info in elf.plt_relocations():
        index, rtype = info >> 32, info & 0xFFFFFFFF
        if rtype != R_RISCV_JUMP_SLOT or index == 0:
            continue
        name, bind, shndx = syms[index]
        if bind == STB_WEAK and shndx == SHN_UNDEF and name not in defined:
            struct.pack_into("<Q", elf.data, off + 8, rtype)
            done.append(name)
    if done and write:
        with open(path, "r+b") as f:
            f.write(elf.data)
    return done


def main(argv):
    """Unbind every object's PLT slots of weak symbols nothing defines."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lib", action="append", default=[], required=True)
    parser.add_argument(
        "--check",
        action="store_true",
        help="change nothing; fail if any such slot is left",
    )
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args(argv)
    files = _objects(args.paths)
    defined = _defined(_libraries(args.lib)) | _defined(elf for _path, elf in files)
    if not defined:
        print(
            "plt_weak.py: no defined symbols read; is --lib the sysroot's?",
            file=sys.stderr,
        )
        return 1
    left = 0
    for path, elf in files:
        for name in unbind(path, elf, defined, write=not args.check):
            if args.check:
                print(
                    f"  {path}: PLT slot of weak {name} (defined nowhere) is bound",
                    file=sys.stderr,
                )
                left += 1
            else:
                print(f"{path}: PLT slot of weak {name} (defined nowhere) unbound")
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
