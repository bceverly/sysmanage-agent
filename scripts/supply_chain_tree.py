#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Shared helpers for the supply-chain content gates.

Used by ``check_hidden_chars.py`` and ``check_opaque_content.py``.  This file
is identical in all four repositories (only the license header differs);
``sysmanage/scripts/sync_supply_chain_tooling.py`` copies it out and
``--check`` fails the build when a copy drifts.

Two jobs:

  * **List the files a commit could contain** without running git: walk the
    tree and drop what the ``.gitignore`` files exclude (nested ones too).
    This is deliberately git-free -- the gates must run on machines where
    git is not available to tooling.  A file that is tracked even though a
    ``.gitignore`` pattern matches it is missed; that case is rare and the
    CI copy of the gate sees the same tree a reviewer does.
  * **Read an allowlist** whose every entry must say why it is there:
    ``<glob> <kind>[,<kind>...] <reason...>``.  ``*`` as the kind allows every
    check for that glob.  Globs are matched against the repo-relative path
    with ``/`` separators; ``**`` crosses directories, ``*`` does not.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

# Never part of a commit, whatever .gitignore says.
ALWAYS_SKIPPED_DIRS = {".git", ".hg", ".svn"}


def _class_end(pattern, start):
    """Index just past the ``]`` closing a ``[`` class, or -1 if unclosed."""
    j = start + 1
    if j < len(pattern) and pattern[j] in "!^":
        j += 1
    if j < len(pattern) and pattern[j] == "]":
        j += 1
    while j < len(pattern) and pattern[j] != "]":
        j += 1
    return j + 1 if j < len(pattern) else -1


def _translate_class(body):
    """A glob ``[...]`` body as a regex class."""
    if body[:1] in "!^":
        body = "^" + body[1:]
    return "[" + body.replace("\\", "\\\\") + "]"


def _translate_star(pattern, i):
    """(regex, next index) for a ``*`` or ``**`` at ``i``."""
    if pattern.startswith("**", i):
        before_ok = i == 0 or pattern[i - 1] == "/"
        after = pattern[i + 2 : i + 3]
        if before_ok and after == "/":
            return "(?:.*/)?", i + 3
        if before_ok and after == "":
            return ".*", i + 2
    return "[^/]*", i + 1


def glob_to_regex(pattern):
    """Translate a gitignore-style glob (no leading ``/``) to a regex body."""
    out = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "*":
            piece, i = _translate_star(pattern, i)
            out.append(piece)
            continue
        if char == "?":
            out.append("[^/]")
        elif char == "[" and _class_end(pattern, i) != -1:
            end = _class_end(pattern, i)
            out.append(_translate_class(pattern[i + 1 : end - 1]))
            i = end
            continue
        elif char == "\\" and i + 1 < len(pattern):
            i += 1
            out.append(re.escape(pattern[i]))
        else:
            out.append(re.escape(char))
        i += 1
    return "".join(out)


@dataclass
class IgnoreRule:
    """One compiled .gitignore line."""

    regex: re.Pattern
    negated: bool
    dir_only: bool


def parse_ignore_line(line, base):
    """Compile one .gitignore line relative to ``base`` (``""`` = repo root).

    Returns None for blanks and comments.
    """
    line = line.rstrip("\n").rstrip("\r")
    if not line.strip() or line.startswith("#"):
        return None
    if not line.endswith("\\ "):
        line = line.rstrip(" ")
    negated = line.startswith("!")
    if negated:
        line = line[1:]
    elif line.startswith("\\!") or line.startswith("\\#"):
        line = line[1:]
    dir_only = line.endswith("/")
    line = line.rstrip("/")
    if not line:
        return None
    anchored = "/" in line
    line = line.lstrip("/")
    body = glob_to_regex(line)
    prefix = re.escape(base + "/") if base else ""
    if anchored:
        regex = "^" + prefix + body + "$"
    else:
        regex = "^" + prefix + "(?:.*/)?" + body + "$"
    return IgnoreRule(re.compile(regex), negated, dir_only)


@dataclass
class IgnoreSet:
    """Every .gitignore rule seen so far, in precedence order."""

    rules: list = field(default_factory=list)

    def load(self, gitignore, base):
        """Append the rules of one .gitignore file whose directory is ``base``."""
        try:
            text = gitignore.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        for line in text.splitlines():
            rule = parse_ignore_line(line, base)
            if rule is not None:
                self.rules.append(rule)

    def ignored(self, rel, is_dir):
        """True when the last matching rule ignores ``rel``."""
        verdict = False
        for rule in self.rules:
            if rule.dir_only and not is_dir:
                continue
            if rule.regex.match(rel):
                verdict = not rule.negated
        return verdict


def _rel(rel_dir, name):
    """``rel_dir/name`` (or ``name`` at the root)."""
    return f"{rel_dir}/{name}" if rel_dir else name


def _kept_dirs(cur, rel_dir, dirs, ignores):
    """The subdirectories of ``cur`` that the walk should descend into."""
    kept = []
    for name in sorted(dirs):
        if name in ALWAYS_SKIPPED_DIRS or (cur / name).is_symlink():
            continue
        if not ignores.ignored(_rel(rel_dir, name), True):
            kept.append(name)
    return kept


def walk_files(root):
    """Repo-relative POSIX paths of every file git would consider, sorted."""
    root = Path(root)
    ignores = IgnoreSet()
    found = []
    for current, dirs, files in os.walk(root):
        cur = Path(current)
        rel_dir = "" if cur == root else cur.relative_to(root).as_posix()
        if (cur / ".gitignore").is_file():
            ignores.load(cur / ".gitignore", rel_dir)
        dirs[:] = _kept_dirs(cur, rel_dir, dirs, ignores)
        found.extend(
            _rel(rel_dir, name)
            for name in files
            if not ignores.ignored(_rel(rel_dir, name), False)
        )
    return sorted(found)


@dataclass
class AllowEntry:
    """One allowlist line: which paths, which checks, and why."""

    glob: str
    kinds: frozenset
    reason: str
    lineno: int
    regex: re.Pattern
    used: bool = False


def parse_allowlist(path, known_kinds):
    """(entries, errors) for an allowlist file; a missing file is empty."""
    entries, errors = [], []
    path = Path(path)
    if not path.is_file():
        return entries, errors
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            errors.append(f"{path}:{lineno}: needs '<glob> <kind> <reason>'")
            continue
        glob, kinds_text, reason = parts
        kinds = frozenset(kinds_text.split(","))
        unknown = sorted(kinds - set(known_kinds) - {"*"})
        if unknown:
            errors.append(
                f"{path}:{lineno}: unknown kind {', '.join(unknown)}"
                f" (known: {', '.join(sorted(known_kinds))}, or *)"
            )
            continue
        regex = re.compile("^" + glob_to_regex(glob.lstrip("/")) + "$")
        entries.append(AllowEntry(glob, kinds, reason, lineno, regex))
    return entries, errors


def is_allowed(entries, rel, kind):
    """True (and the entry marked used) when an entry covers ``rel``/``kind``."""
    for entry in entries:
        if ("*" in entry.kinds or kind in entry.kinds) and entry.regex.match(rel):
            entry.used = True
            return True
    return False


def unused_entries(entries):
    """Allowlist entries that matched nothing on this run."""
    return [entry for entry in entries if not entry.used]


def read_bytes(root, rel, limit=None):
    """File contents (at most ``limit`` bytes), or None if unreadable."""
    try:
        with open(Path(root) / rel, "rb") as handle:
            return handle.read() if limit is None else handle.read(limit)
    except OSError:
        return None
