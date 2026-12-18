#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Opaque-content gate: content a reviewer cannot read needs a stated reason.

WHY
---
The xz backdoor (2024) hid its payload in "test" binary files and a build
script that no reviewer read, because nobody reads a blob.  This gate refuses
content that cannot be reviewed by eye unless the repository's allowlist
(``supply-chain-opaque-allow.txt``) names it and says why:

  * ``binary``   -- a file with NUL bytes or that is not valid UTF-8 text
  * ``disguised`` -- a binary whose extension promises a format (``.png``,
    ``.gz``, ``.exe``...) that its first bytes do not match
  * ``minified`` -- ``*.min.js``/``*.min.css``, or text whose lines are so
    long that it is plainly machine-written (a bundle, not source)
  * ``base64``   -- a run of base64 of at least ``BASE64_RUN`` characters on
    one line, or ``BASE64_BLOCK_LINES`` consecutive base64-only lines (an
    encoded payload, a key, an embedded file)
  * ``entropy``  -- a token of at least ``ENTROPY_MIN_LEN`` characters whose
    Shannon entropy is at least ``ENTROPY_BITS`` bits per character (random
    data: an encoded payload, a key or a credential).  Pure hex is left
    alone: it is how hashes and commit pins are written, and it cannot carry
    more than 4 bits per character anyway.

Files are those a commit could contain: the tree walked with the
``.gitignore`` rules applied (see ``supply_chain_tree.py``).  This file is
identical in all four repositories except for its license header; the
master copy is ``sysmanage/scripts/check_opaque_content.py``.

Usage:
  python3 scripts/check_opaque_content.py            # check the repo
  python3 scripts/check_opaque_content.py --list     # every finding, allowed too
"""

import argparse
import math
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# pylint: disable=wrong-import-position
import supply_chain_tree as tree  # noqa: E402

KINDS = ("binary", "disguised", "minified", "base64", "entropy")
ALLOWLIST = "supply-chain-opaque-allow.txt"

MINIFIED_LINE = 1000  # a line this long ...
MINIFIED_SHARE = 0.5  # ... holding this share of the file's bytes = minified
BASE64_RUN = 200
BASE64_BLOCK_LINES = 8
BASE64_LINE = re.compile(rb"^\s*[A-Za-z0-9+/]{60,}={0,2}\s*\Z")
BASE64_RUN_RE = re.compile(rb"[A-Za-z0-9+/_-]{%d,}={0,2}" % BASE64_RUN)
ENTROPY_MIN_LEN = 40
ENTROPY_BITS = 4.9
TOKEN_RE = re.compile(rb"[A-Za-z0-9+/=_-]{%d,}" % ENTROPY_MIN_LEN)
HEX_RE = re.compile(rb"^[0-9a-fA-F]+\Z")
# A token must mix all three to count: random data nearly always does, while
# long paths, identifiers and words almost never carry digits AND both cases.
CLASSES = (re.compile(rb"[0-9]"), re.compile(rb"[a-z]"), re.compile(rb"[A-Z]"))
# An alphabet written out ("abcdef...", "23456789ABC...") is high-entropy by
# arithmetic but plainly readable; this share of +1 steps marks one.
SEQUENTIAL_SHARE = 0.5
# Binary files whose name promises a format must start with its signature: a
# ".png" that is not a PNG is how a payload hides among test fixtures.
MAGIC = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00",),
    ".gz": (b"\x1f\x8b",),
    ".bz2": (b"BZh",),
    ".xz": (b"\xfd7zXZ\x00",),
    ".zip": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",),
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".pdf": (b"%PDF-",),
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".ttf": (b"\x00\x01\x00\x00", b"true"),
    ".otf": (b"OTTO",),
    ".mo": (b"\xde\x12\x04\x95", b"\x95\x04\x12\xde"),
    ".exe": (b"MZ",),
    ".dll": (b"MZ",),
    ".webp": (b"RIFF",),
}
MAX_TEXT_BYTES = 32 * 1024 * 1024


def shannon_bits(data):
    """Shannon entropy of ``data`` in bits per symbol."""
    counts = Counter(data)
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def is_binary(data):
    """True for NUL bytes or invalid UTF-8."""
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def looks_sequential(token):
    """True for a written-out alphabet such as ``abcdef...`` or ``0123...``."""
    steps = sum(1 for a, b in zip(token, token[1:]) if b - a == 1)
    return steps >= SEQUENTIAL_SHARE * (len(token) - 1)


def random_looking(token):
    """True for a token that reads as random data, not text."""
    if HEX_RE.match(token) or len(token) < ENTROPY_MIN_LEN:
        return False
    if not all(cls.search(token) for cls in CLASSES) or looks_sequential(token):
        return False
    return shannon_bits(token) >= ENTROPY_BITS


def disguised(rel, data):
    """The promised format when a binary's signature does not match it."""
    suffix = Path(rel).suffix.lower()
    signatures = MAGIC.get(suffix)
    if signatures and not data.startswith(signatures):
        return suffix
    return None


def is_minified(rel, data):
    """A ``.min.`` file, or one dominated by very long lines."""
    name = rel.rsplit("/", 1)[-1]
    if re.search(r"\.min\.(js|css|mjs)$", name):
        return True
    if not data:
        return False
    long_bytes = sum(
        len(line) for line in data.split(b"\n") if len(line) >= MINIFIED_LINE
    )
    return long_bytes / len(data) >= MINIFIED_SHARE


def base64_hits(data):
    """Line numbers carrying a long base64 run or opening a base64 block."""
    hits = []
    block_start, block_len = 0, 0
    for lineno, line in enumerate(data.split(b"\n"), 1):
        if BASE64_RUN_RE.search(line) and not HEX_RE.match(line.strip()):
            hits.append(lineno)
        if BASE64_LINE.match(line):
            block_start = block_start if block_len else lineno
            block_len += 1
            if block_len == BASE64_BLOCK_LINES:
                hits.append(block_start)
        else:
            block_len = 0
    return sorted(set(hits))


def entropy_hits(data):
    """(line number, token preview) for every high-entropy token."""
    hits = []
    for lineno, line in enumerate(data.split(b"\n"), 1):
        for match in TOKEN_RE.finditer(line):
            token = match.group(0).strip(b"=")
            if random_looking(token):
                preview = token[:12].decode("ascii", "replace") + "..."
                hits.append((lineno, preview))
    return hits


def findings_for(root, rel):
    """(kind, detail) pairs for one file."""
    data = tree.read_bytes(root, rel)
    if data is None:
        return []
    if is_binary(data):
        promised = disguised(rel, data)
        if promised:
            return [("disguised", f"named {promised} but is not one")]
        return [("binary", f"{len(data)} bytes")]
    if len(data) > MAX_TEXT_BYTES:
        return [("minified", f"{len(data)} bytes of text")]
    if is_minified(rel, data):
        return [("minified", "machine-written lines")]
    out = [("base64", f"line {n}") for n in base64_hits(data)]
    out += [("entropy", f"line {n}: {p}") for n, p in entropy_hits(data)]
    return out


def scan(root, entries):
    """(refused, allowed) lists of (path, kind, detail)."""
    refused, allowed = [], []
    for rel in tree.walk_files(root):
        for kind, detail in findings_for(root, rel):
            bucket = allowed if tree.is_allowed(entries, rel, kind) else refused
            bucket.append((rel, kind, detail))
    return refused, allowed


def explain(refused, root):
    """Print the refusal with plain, numbered fix steps."""
    print(
        f"\nOPAQUE CONTENT: {len(refused)} finding(s) a reviewer cannot read"
        " by eye:\n",
        file=sys.stderr,
    )
    for rel, kind, detail in refused:
        print(f"    {kind:9} {rel}  ({detail})", file=sys.stderr)
    print(
        "\nThis may be new content in your change, or a file that was always"
        " here and is now being checked.\nTo fix it:\n"
        "  1. Look at each file above.  If you did not expect it (a blob in a"
        " test directory, a\n     long encoded string in a script), stop and"
        " find out where it came from.\n"
        "  2. If it is generated or local only, add it to .gitignore instead.\n"
        f"  3. If it is legitimate, add a line to {Path(root).resolve().name}/{ALLOWLIST}:\n"
        "         <path-or-glob> <kind> <why it is safe and where it comes from>\n"
        "     e.g. 'frontend/public/logo.png binary product logo (PNG image)'.\n"
        "  4. Re-run: make lint-opaque-content",
        file=sys.stderr,
    )


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--list", action="store_true", help="show allowed too")
    args = parser.parse_args(argv)
    root = Path(args.root)
    entries, errors = tree.parse_allowlist(root / ALLOWLIST, KINDS)
    for error in errors:
        print(f"ALLOWLIST ERROR {error}", file=sys.stderr)
    refused, allowed = scan(root, entries)
    if args.list:
        for rel, kind, detail in allowed:
            print(f"  allowed  {kind:9} {rel}  ({detail})")
    for entry in tree.unused_entries(entries):
        print(
            f"  note: {ALLOWLIST}:{entry.lineno} '{entry.glob}' matched nothing;"
            " delete it if the file is gone"
        )
    if refused:
        explain(refused, root)
    if errors or refused:
        return 1
    print(f"OK: no unexplained opaque content ({len(allowed)} allowlisted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
