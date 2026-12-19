#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Hidden-character gate: text must read the same to a reviewer and a compiler.

WHY
---
"Trojan Source" (CVE-2021-42574): Unicode bidi controls reorder how a line is
DISPLAYED without changing the bytes, so a reviewer sees ``if is_admin`` while
the interpreter runs something else.  Zero-width characters hide text
entirely, Unicode tag characters smuggle invisible ASCII, and look-alike
letters (a Cyrillic ``a`` in ``admin``) make two different identifiers look
identical.  This gate refuses all of them in the files a commit could
contain, unless ``supply-chain-hidden-allow.txt`` names the file and says why.

Kinds (also the allowlist's kind names):

  * ``bidi``       U+202A-U+202E embeddings/overrides, U+2066-U+2069
    isolates.  Refused everywhere, except that in a right-to-left locale file
    (Arabic, Hebrew, Persian, Urdu) an embedding or isolate is allowed when
    it is closed again on the same line -- translators use them to keep a
    Latin placeholder in order, and a closed run cannot leak into anything
    after it.  The overrides U+202D/U+202E have no translation use and are
    refused there too.
  * ``bidi-mark``  U+200E/U+200F/U+061C directional marks: legitimate only
    in right-to-left locale files and on a line that holds right-to-left
    letters (an Arabic string in a translation table).  A mark cannot
    reorder letters, only move neutral characters next to them, so outside
    right-to-left text it has no use and is refused.
  * ``zero-width`` U+200B-U+200D, U+2060-U+2064, U+00AD, U+180E, U+034F, a
    U+FEFF that is not the first character, and variation selectors that do
    not follow a symbol.  Allowed in locale files (ZWJ/ZWNJ are part of how
    Persian and Indic scripts are written).
  * ``tag``        U+E0000-U+E007F: invisible ASCII.  Refused everywhere.
  * ``control``    C0/C1 control characters other than tab, newline,
    carriage return and form feed (an ESC can rewrite a terminal line).
  * ``confusable`` in CODE files only: a letter from another script inside a
    Latin word, fullwidth ASCII, mathematical alphanumerics, non-ASCII
    spaces and Unicode dashes.  Locale files and prose (Markdown, HTML,
    text) are exempt: other scripts are their job.

This file is identical in all four repositories except for its license
header; the master copy is ``sysmanage/scripts/check_hidden_chars.py``.

Usage:
  python3 scripts/check_hidden_chars.py            # check the repo
  python3 scripts/check_hidden_chars.py --list     # every finding, allowed too
"""

import argparse
import re
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# pylint: disable=wrong-import-position
import supply_chain_tree as tree  # noqa: E402

KINDS = ("bidi", "bidi-mark", "zero-width", "tag", "control", "confusable")
ALLOWLIST = "supply-chain-hidden-allow.txt"

BIDI_OPEN_EMBED = {"\u202a", "\u202b", "\u202d", "\u202e"}  # closed by U+202C
BIDI_OPEN_ISOLATE = {"\u2066", "\u2067", "\u2068"}  # closed by U+2069
BIDI_OVERRIDES = {"\u202d", "\u202e"}
BIDI_ALL = BIDI_OPEN_EMBED | BIDI_OPEN_ISOLATE | {"\u202c", "\u2069"}
BIDI_MARKS = {"\u200e", "\u200f", "\u061c"}
ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
    "\u00ad",
    "\u180e",
    "\u034f",
    "\ufeff",
}
VARIATION = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
# C0 and C1 control characters (Unicode category Cc: U+0000-U+001F and
# U+007F-U+009F) except tab, line feed, form feed and carriage return.
CONTROL_OK = frozenset("\t\n\x0c\r")


def first_control(text):
    """The first control character in ``text`` that is not allowed, or None."""
    for char in text:
        if char not in CONTROL_OK and unicodedata.category(char) == "Cc":
            return char
    return None


NON_ASCII = re.compile("[^\x00-\x7f]")
SPACES = re.compile("[\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")
DASHES = re.compile("[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]")
FULLWIDTH = re.compile("[\uff10-\uff19\uff21-\uff3a\uff41-\uff5a]")
MATH_ALNUM = re.compile("[\U0001d400-\U0001d7ff]")
WORD = re.compile(r"\w+")
# Scripts whose letters pass for Latin ones (a Cyrillic "a", a Greek "o").
# CJK, Arabic, Devanagari and the rest look nothing like Latin, so a word
# that mixes them with ASCII (a placeholder beside a translation) is fine.
HOMOGLYPH_SCRIPTS = {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC", "LISU"}
# Latin letters outside ASCII that are drawn like ASCII ones.
LATIN_LOOKALIKES = set("\u0237\u0251\u0261\u026a\u0274\u0280\u028f")

RTL_LANGS = {"ar", "he", "iw", "fa", "ur", "yi", "ps", "sd", "ug", "dv", "ckb"}
LOCALE_DIRS = {"locales", "locale", "i18n", "lc_messages", "translations"}
LOCALE_SUFFIXES = {".po", ".pot"}
PROSE_SUFFIXES = {".md", ".markdown", ".html", ".htm", ".txt", ".rst", ".adoc"}
TEXT_SKIP_BYTES = 32 * 1024 * 1024


def _lang_tokens(rel):
    """Lower-cased path pieces that could name a language (``ar``, ``ar_SA``)."""
    tokens = set()
    for part in rel.lower().split("/"):
        stem = part.split(".", 1)[0]
        tokens.add(stem)
        tokens.add(re.split(r"[-_]", stem, maxsplit=1)[0])
    return tokens


def classify(rel):
    """(``code``|``locale``|``prose``, is_rtl_locale) for a repo path."""
    lower = rel.lower()
    parts = lower.split("/")
    suffix = Path(lower).suffix
    is_locale = suffix in LOCALE_SUFFIXES or bool(LOCALE_DIRS & set(parts[:-1]))
    if is_locale:
        return "locale", bool(RTL_LANGS & _lang_tokens(rel))
    if suffix in PROSE_SUFFIXES or parts[-1] in {"license", "notice"}:
        return "prose", False
    return "code", False


def bidi_problems(line, rtl):
    """Detail strings for bidi controls on one line."""
    found = [c for c in line if c in BIDI_ALL]
    if not found:
        return []
    if not rtl:
        return [f"bidi control U+{ord(found[0]):04X}"]
    if any(c in BIDI_OVERRIDES for c in found):
        return ["bidi override in a translation"]
    stack = []
    for char in found:
        if char in BIDI_OPEN_EMBED or char in BIDI_OPEN_ISOLATE:
            stack.append("\u2069" if char in BIDI_OPEN_ISOLATE else "\u202c")
        elif not stack or stack.pop() != char:
            return ["bidi control closed without being opened"]
    return ["bidi control left open at end of line"] if stack else []


def _is_symbol(char):
    """True for a pictographic symbol (an emoji or its presentation selector)."""
    return char == "\ufe0f" or unicodedata.category(char) in {"So", "Sk"}


def _in_emoji_sequence(line, index):
    """True when the ZWJ at ``index`` joins two emoji (a visible sequence)."""
    if index == 0 or index + 1 >= len(line):
        return False
    return _is_symbol(line[index - 1]) and _is_symbol(line[index + 1])


def zero_width_problems(line, lineno):
    """Detail strings for invisible characters on one line."""
    out = []
    for index, char in enumerate(line):
        if char not in ZERO_WIDTH:
            continue
        if char == "\ufeff" and lineno == 1 and index == 0:
            continue  # a byte-order mark at the very start is a BOM
        if char == "\u200d" and _in_emoji_sequence(line, index):
            continue
        out.append(f"invisible U+{ord(char):04X}")
    for match in VARIATION.finditer(line):
        before = line[match.start() - 1] if match.start() else ""
        if not before or ord(before) < 0x80 or VARIATION.match(before):
            out.append(f"variation selector U+{ord(match.group(0)):04X}")
    return out


def _mixed_script(word):
    """True for a word mixing ASCII letters with Latin lookalike letters."""
    has_ascii = has_lookalike = False
    for char in word:
        if char.isascii():
            has_ascii = has_ascii or char.isalpha()
        elif char in LATIN_LOOKALIKES:
            has_lookalike = True
        elif unicodedata.name(char, "").split(" ", 1)[0] in HOMOGLYPH_SCRIPTS:
            has_lookalike = True
    return has_ascii and has_lookalike


def confusable_problems(line):
    """Detail strings for look-alike characters on one line of code."""
    if not NON_ASCII.search(line):
        return []
    out = []
    for pattern, label in (
        (SPACES, "non-ASCII space"),
        (DASHES, "Unicode dash (use an ASCII hyphen)"),
        (FULLWIDTH, "fullwidth ASCII look-alike"),
        (MATH_ALNUM, "mathematical letter look-alike"),
    ):
        match = pattern.search(line)
        if match:
            out.append(f"{label} U+{ord(match.group(0)):04X}")
    for word in WORD.findall(line):
        if NON_ASCII.search(word) and _mixed_script(word):
            out.append(f"mixed-script word {ascii(word)}")
            break
    return out


def _has_rtl_letters(line):
    """True when the line holds right-to-left letters (Arabic, Hebrew...)."""
    return any(unicodedata.bidirectional(c) in {"R", "AL"} for c in line)


def line_findings(line, lineno, kind, rtl):
    """(kind, detail) pairs for one decoded line.

    In a locale file a line holding right-to-left letters is treated like a
    line of a right-to-left locale: that covers bundles that carry every
    language in one file.
    """
    if kind == "locale" and not rtl and NON_ASCII.search(line):
        rtl = _has_rtl_letters(line)
    out = [("bidi", d) for d in bidi_problems(line, rtl)]
    marks = [c for c in BIDI_MARKS if c in line]
    if marks and not (rtl or _has_rtl_letters(line)):
        out.append(("bidi-mark", f"directional mark U+{ord(marks[0]):04X}"))
    if any(0xE0000 <= ord(c) <= 0xE007F for c in line):
        out.append(("tag", "Unicode tag character (invisible ASCII)"))
    control = first_control(line)
    if control:
        out.append(("control", f"control character U+{ord(control):04X}"))
    if kind != "locale":
        out += [("zero-width", d) for d in zero_width_problems(line, lineno)]
    if kind == "code":
        out += [("confusable", d) for d in confusable_problems(line)]
    return out


def findings_for(root, rel):
    """(kind, detail) pairs for one file; binaries are another gate's job."""
    data = tree.read_bytes(root, rel)
    if not data or b"\x00" in data or len(data) > TEXT_SKIP_BYTES:
        return []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    if text.isascii() and not first_control(text):
        return []
    kind, rtl = classify(rel)
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for finding, detail in line_findings(line, lineno, kind, rtl):
            out.append((finding, f"line {lineno}: {detail}"))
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
        f"\nHIDDEN CHARACTERS: {len(refused)} place(s) where text may not read"
        " the way it runs:\n",
        file=sys.stderr,
    )
    for rel, kind, detail in refused[:200]:
        print(f"    {kind:10} {rel}  ({detail})", file=sys.stderr)
    if len(refused) > 200:
        print(f"    ... and {len(refused) - 200} more", file=sys.stderr)
    print(
        "\nThis may be text pasted from a web page, a word processor or a"
        " chat, or a deliberate\nattempt to make code read differently from"
        " how it runs.\nTo fix it:\n"
        "  1. Open each line above.  If you did not put the character there,"
        " find out who did\n     before changing anything.\n"
        "  2. Otherwise replace it with plain ASCII (a hyphen, a space,"
        " straight quotes), or write\n     it as an escape such as \\u00a0"
        " where the program really needs that character.\n"
        f"  3. Only if it must stay, add a line to {Path(root).resolve().name}/{ALLOWLIST}:\n"
        "         <path-or-glob> <kind> <why this character is needed here>\n"
        "  4. Re-run: make lint-hidden-chars",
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
            print(f"  allowed  {kind:10} {rel}  ({detail})")
    for entry in tree.unused_entries(entries):
        print(
            f"  note: {ALLOWLIST}:{entry.lineno} '{entry.glob}' matched nothing;"
            " delete it if the file is gone"
        )
    if refused:
        explain(refused, root)
    if errors or refused:
        return 1
    print(f"OK: no hidden characters ({len(allowed)} allowlisted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
