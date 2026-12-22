#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Find log calls that would write a secret (ROADMAP 28.5).

A log call is flagged when one of its values is a variable, attribute or
mapping entry NAMED like a secret -- ``password``, ``token``, ``api_key``,
``client_secret``, ``smtp_password``, ``vault_token`` -- passed as an
argument, interpolated in an f-string or ``%``-formatted into the message.
A value passed through any function first (``bool(token)``,
``fingerprint(token)``, ``len(password)``) is not flagged: that function
decides what is shown.  ``str()`` and ``repr()`` are looked through.

The server also redacts every record it logs (backend/utils/log_redaction.py)
and ``make scan-test-logs`` scans a full test run's logs; this catches the
mistake where it is written.  A deliberate exception carries its reason on
the call's line or the line above:

    # secret-log-ok: <why this is safe>

A line already reviewed for Semgrep's ``logger-credential-leak`` rule
(``nosemgrep: ...logger-credential-leak...``) counts as well.

Usage: check_secret_logging.py [PATH ...]   (default: whichever of backend,
src, module-source and scripts exist -- the same file serves sysmanage,
sysmanage-agent and sysmanage-professional-plus)
Exit 0 clean, 1 with findings.  Python files only; a file that does not
parse as Python (a Cython .pyx with C declarations) is skipped and named.
"""

import ast
import re
import sys
from pathlib import Path
from typing import Iterator, List, Optional, Sequence, Tuple

LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)
_LOGGER = re.compile(r"(?i)(^|_)(log|logger|logging)\Z")
SECRET_NAME = re.compile(
    r"(?i)^(?:.*_)?(password|passwd|passphrase|secret|token|api_?key|apikey"
    r"|private_?key|client_secret|credentials?|unseal_keys?|bearer"
    r"|authorization|cookie|license_key|registration_key)\Z"
)
# Names that end like a secret but are not one.
NOT_SECRETS = frozenset({"platform_token", "release_token", "next_token"})
_LOOK_THROUGH = frozenset({"str", "repr", "format"})
_OK_MARK = "secret-log-ok:"
_REVIEWED_MARK = "logger-credential-leak"
DEFAULT_ROOTS = ("backend", "src", "module-source", "scripts")
SKIP_DIRS = frozenset(
    {".venv", "node_modules", "tests", "__pycache__", "build", "dist", ".git"}
)


def _is_logger(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return bool(_LOGGER.search(node.id))
    if isinstance(node, ast.Attribute):
        return bool(_LOGGER.search(node.attr))
    return False


def _terminal_name(node: ast.expr):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ):
        return node.args[0].value
    return None


def _children(node: ast.expr) -> Optional[List[ast.expr]]:
    """The parts a log argument is built from, or None for a leaf."""
    if isinstance(node, ast.JoinedStr):
        return [p.value for p in node.values if isinstance(p, ast.FormattedValue)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return [node.right]
    if isinstance(node, (ast.Tuple, ast.List)):
        return list(node.elts)
    if isinstance(node, ast.Dict):
        return list(node.values)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _LOOK_THROUGH
    ):
        return list(node.args)
    return None


def _values(node: ast.expr) -> Iterator[ast.expr]:
    """The values a log argument shows."""
    children = _children(node)
    if children is None:
        yield node
        return
    for child in children:
        yield from _values(child)


def _secret_values(call: ast.Call) -> List[str]:
    found = []
    for arg in list(call.args) + [kw.value for kw in call.keywords]:
        for value in _values(arg):
            name = _terminal_name(value)
            if name and SECRET_NAME.search(name) and name not in NOT_SECRETS:
                found.append(name)
    return found


def _allowed(lines: Sequence[str], call: ast.Call) -> bool:
    first = max(call.lineno - 2, 0)
    last = getattr(call, "end_lineno", call.lineno) or call.lineno
    for text in lines[first:last]:
        if _OK_MARK in text or _REVIEWED_MARK in text:
            return True
    return False


def scan_source(source: str, path: str = "<source>") -> List[Tuple[str, int, str]]:
    """``(path, line, name)`` for every log call showing a secret-named value."""
    tree = ast.parse(source, filename=path)
    lines = source.splitlines()
    findings = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in LOG_METHODS
            and _is_logger(node.func.value)
        ):
            continue
        names = _secret_values(node)
        if names and not _allowed(lines, node):
            findings.append((path, node.lineno, ", ".join(sorted(set(names)))))
    return findings


_CY_TYPES = r"(?:str|int|dict|list|bint|object|bool|double|float|long|tuple|set|bytes)"
_CY_INCLUDE = re.compile(
    r"^(\s*)(?:include\s+\"[^\"]+\"|cimport\s.*|from\s+\S+\s+cimport\s.*)\Z"
)
_CY_FUNC = re.compile(rf"^(\s*)c?p?def\s+(?:inline\s+)?(?:{_CY_TYPES}\s+)?(\w+\s*\()")
_CY_VAR = re.compile(rf"^(\s*)cdef\s+(?:public\s+)?{_CY_TYPES}\s+(\w+\s*=)")
_CY_DECL = re.compile(rf"^(\s*)cdef\s+(?:public\s+)?{_CY_TYPES}\s+([\w\s,]+)\Z")
_CY_CLASS = re.compile(r"^(\s*)cdef\s+class\s")
_CY_ARG = re.compile(rf"\b{_CY_TYPES}\s+(\w+)(?=\s*(?:[,)=]|\Z))")


def _python_line(line: str) -> str:
    klass = _CY_CLASS.match(line)
    if klass:
        return f"{klass.group(1)}class " + line[klass.end() :]
    func = _CY_FUNC.match(line)
    if func and line.lstrip().startswith(("cdef", "cpdef", "def")):
        line = f"{func.group(1)}def {func.group(2)}" + line[func.end() :]
    else:
        var = _CY_VAR.match(line)
        decl = _CY_DECL.match(line)
        if var:
            line = f"{var.group(1)}{var.group(2)}" + line[var.end() :]
        elif decl:
            names = [name.strip() for name in decl.group(2).split(",")]
            line = decl.group(1) + " = ".join(names + ["None"])
    return _CY_ARG.sub(r"\1", line)


def python_from_cython(source: str) -> str:
    """The Python reading of a .pyx/.pxi file, line for line: ``include`` and
    ``cimport`` become ``pass``, ``cdef``/``cpdef`` functions and typed
    variables lose their C types.  Enough for the engines' Python-style
    sources; a file that still does not parse is skipped."""
    out = []
    for line in source.splitlines():
        found = _CY_INCLUDE.match(line)
        if found:
            out.append(f"{found.group(1)}pass")
            continue
        out.append(_python_line(line))
    return "\n".join(out)


def _files(paths: Sequence[str]) -> Iterator[Path]:
    for raw in paths:
        root = Path(raw)
        if root.is_file():
            yield root
            continue
        for path in sorted(root.rglob("*")):
            if path.suffix not in (".py", ".pyx", ".pxi"):
                continue
            if SKIP_DIRS.intersection(path.parts) or path.name.startswith("test_"):
                continue
            yield path


def main(argv=None) -> int:
    paths = list(argv if argv is not None else sys.argv[1:]) or [
        name for name in DEFAULT_ROOTS if Path(name).is_dir()
    ]
    findings, skipped = [], []
    for path in _files(paths):
        try:
            source = path.read_text(encoding="utf-8")
            if path.suffix in (".pyx", ".pxi"):
                source = python_from_cython(source)
            findings.extend(scan_source(source, str(path)))
        except (SyntaxError, UnicodeDecodeError):
            skipped.append(str(path))
    for path, line, names in findings:
        print(
            # codeql[py/clear-text-logging-sensitive-data] the gate's own report: a file, a line and the secret-like NAMES it found, never a value
            f"{path}:{line}: a log call shows a secret-named value ({names}).  "
            "Log a fingerprint, a flag or the name instead, or put the reason "
            "on the line: # secret-log-ok: <why>"
        )
    if skipped:
        print(f"(not Python, not checked: {len(skipped)} file(s))")
    if findings:
        print(f"{len(findings)} log call(s) may write a secret.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
