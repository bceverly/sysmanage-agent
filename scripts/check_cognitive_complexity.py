#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Fail on any Python function whose cognitive complexity is over 15.

SonarQube's rule (python:S3776) at SonarQube's threshold, enforced locally
in ``make lint`` so a complex function is refused before it is pushed, the
same way the frontend's eslint sonarjs gate and the 1000-line limit work
(ROADMAP 28.34).  There is no per-function suppression: refactor instead
(complexipy's ``# complexipy: ignore`` comments are not honored here).

Cython engine sources (.pyx / .pxi) are measured through their Python-level
form: each line is turned into Python where it is Cython (``cdef`` / ``cpdef``
functions and classes, typed parameters, ``cdef`` variables, ``include``), so
line numbers stay where they are.

    check_cognitive_complexity.py [--max 15] PATH...

PATH is a file or a directory (searched for .py, .pyx and .pxi; test files,
which SonarQube leaves out too, are skipped).  The same
file is in sysmanage, sysmanage-agent and sysmanage-professional-plus; keep
the copies identical.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_MAX = 15
SKIP_DIRS = {
    ".venv",
    ".venv-semgrep",
    "venv",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    "htmlcov",
    "alembic",
}

# -- Cython to Python, line for line -----------------------------------------

_C_TYPES = (
    r"(?:unsigned\s+)?(?:bint|int|long|double|float|str|dict|list|object|"
    r"tuple|set|bytes|bool|size_t|Py_ssize_t|char\s*\*)"
)
_INCLUDE = re.compile(r"^(\s*)include\s+[\"'].*[\"']\s*\Z")
_CIMPORT = re.compile(r"^(\s*)(?:from\s+\S+\s+)?cimport\s")
_CDEF_CLASS = re.compile(r"^(\s*)c(?:p)?def\s+class\s+")
_CDEF_FUNC = re.compile(r"^(\s*)c(?:p)?def\s+(?:inline\s+)?(?:\w+\s*\*?\s+)?(\w+)\s*\(")
_CDEF_VAR = re.compile(r"^(\s*)cdef\s+" + _C_TYPES + r"\s+(.*)\Z")
_DEF = re.compile(r"^\s*(?:async\s+)?def\s")
_TYPED_PARAM = re.compile(r"(?<![\w.\"'])" + _C_TYPES + r"\s+(?=\w)")
_EXCEPT_CLAUSE = re.compile(r"\)\s*(?:noexcept|except\s*[-*?]?\s*\S*)\s*:")


def _signature_line(line: str) -> tuple[str, bool]:
    """A ``def`` line (or a signature continuation) with Cython typing dropped."""
    line = _EXCEPT_CLAUSE.sub("):", _TYPED_PARAM.sub("", line))
    return line, not line.rstrip().endswith(":")


def _decythonize_line(line: str, in_signature: bool) -> tuple[str, bool]:
    """One line in Python form, and whether a signature continues past it."""
    if _INCLUDE.match(line) or _CIMPORT.match(line):
        indent = line[: len(line) - len(line.lstrip())]
        return f"{indent}pass", in_signature
    if _CDEF_CLASS.match(line):
        return _CDEF_CLASS.sub(r"\1class ", line), in_signature
    func = _CDEF_FUNC.match(line)
    if func:
        rest = _TYPED_PARAM.sub("", line[func.end() :])
        line = _EXCEPT_CLAUSE.sub("):", f"{func.group(1)}def {func.group(2)}(" + rest)
        return line, not line.rstrip().endswith(":")
    if in_signature or _DEF.match(line):
        return _signature_line(line)
    var = _CDEF_VAR.match(line)
    if var:
        body = var.group(2)
        return (
            f"{var.group(1)}{body}" if "=" in body else f"{var.group(1)}pass"
        ), in_signature
    return line, in_signature


def decythonize(text: str) -> str:
    """Python that a parser can read, with every line where it was."""
    out = []
    in_signature = False
    for line in text.splitlines():
        line, in_signature = _decythonize_line(line, in_signature)
        out.append(line)
    return "\n".join(out) + "\n"


# -- the measurement ---------------------------------------------------------


def files(paths):
    """Every .py / .pyx / .pxi under the given paths, skipping build output."""
    for path in map(Path, paths):
        if path.is_file():
            yield path
            continue
        for found in sorted(path.rglob("*")):
            if found.suffix not in (".py", ".pyx", ".pxi") or not found.is_file():
                continue
            if SKIP_DIRS.intersection(found.parts) or is_test(found):
                continue
            yield found


def is_test(path: Path) -> bool:
    """Test code, which SonarQube leaves out too (``**/test_*.py``)."""
    name = path.name
    return (
        name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"
    )


def measure(path: Path):
    """``[(function, line, complexity)]`` for one file, or raises SyntaxError."""
    import complexipy  # noqa: PLC0415  # a dev dependency, only for this gate

    text = path.read_text(encoding="utf-8")
    if path.suffix in (".pyx", ".pxi"):
        text = decythonize(text)
    try:
        result = complexipy.code_complexity(text, no_ignore=True, with_plans=False)
    except TypeError:  # older complexipy: no keyword arguments
        result = complexipy.code_complexity(text)
    except Exception as error:  # pylint: disable=broad-except
        raise SyntaxError(str(error)) from error
    return [(f.name, f.line_start, f.complexity) for f in result.functions]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--max", type=int, default=DEFAULT_MAX)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args(argv)
    try:
        import complexipy  # noqa: F401,PLC0415  # pylint: disable=unused-import
    except ImportError:
        print(
            "[FAIL] complexipy is not installed in this Python.\n"
            "Fix: 1) install the dev requirements: pip install -r requirements-dev.txt\n"
            "     2) run make lint again.",
            file=sys.stderr,
        )
        return 2
    over, unreadable, checked = [], [], 0
    for path in files(args.paths):
        try:
            found = measure(path)
        except SyntaxError as error:
            unreadable.append((path, str(error).splitlines()[0] if str(error) else ""))
            continue
        checked += 1
        over.extend((path, *f) for f in found if f[2] > args.max)
    for path, reason in unreadable:
        print(f"[FAIL] {path}: could not be read as Python ({reason})")
    for path, name, line, complexity in sorted(over, key=lambda o: (-o[3], str(o[0]))):
        print(
            f"[FAIL] {path}:{line} {name}: cognitive complexity {complexity} (max {args.max})"
        )
    if over or unreadable:
        print(
            f"\n{len(over)} function(s) over {args.max}, {len(unreadable)} unreadable file(s).\n"
            "Fix: 1) split each function named above into smaller ones (helpers for each\n"
            "        branch, early returns, a lookup table in place of if/elif chains);\n"
            "     2) suppressions are not honored -- refactor, as for the 1000-line limit;\n"
            "     3) run make lint again.",
        )
        return 1
    print(f"[OK] {checked} file(s): no function over cognitive complexity {args.max}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
