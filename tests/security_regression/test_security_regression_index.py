# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The security regression index stays true (ROADMAP 28.7): every entry is
complete, every id is unique, and every test it names still exists -- so a
regression test cannot be deleted or renamed without this failing."""

import ast
from collections import Counter

from tests.security_regression import suite


def _definitions(body):
    """Classes and functions defined directly in ``body``, by name."""
    kinds = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    return {node.name: node for node in body if isinstance(node, kinds)}


def _ref_problem(ref):
    """Why a node id names nothing (None when it names a test)."""
    path, *names = suite.bare_ref(ref).split("::")
    source = suite.REPO_ROOT / path
    if not source.is_file():
        return f"{ref}: no file {path}"
    if not names:
        return None
    if source.suffix != ".py":  # a frontend (vitest) test: its quoted name
        found = any(
            f"{q}{names[-1]}{q}" in source.read_text(encoding="utf-8") for q in "'\"`"
        )
        return None if found else f"{ref}: no test named {names[-1]!r} in {path}"
    body = ast.parse(source.read_text(encoding="utf-8")).body
    for name in names:
        node = _definitions(body).get(name)
        if node is None:
            return f"{ref}: no {name} in {path}"
        body = getattr(node, "body", [])
    last = names[-1]
    if not (last.startswith("test") or last.startswith("Test")):
        return f"{ref}: {last} is not a test (test_* or Test*)"
    return None


def test_the_index_is_not_empty():
    """The suite exists and lists findings."""
    assert suite.finding_files(), "no findings/*.yaml"
    assert suite.load_findings(), "the index lists no finding"


def test_every_entry_is_complete():
    """id, date, found_in, finding and at least one test, well formed."""
    problems = []
    for entry in suite.load_findings():
        where = entry.get("_file", "?") if isinstance(entry, dict) else "?"
        problems += [f"{where}: {p}" for p in suite.entry_problems(entry)]
    assert not problems, "\n".join(problems)


def test_ids_are_unique():
    """An id names one finding forever."""
    ids = Counter(e.get("id") for e in suite.load_findings() if isinstance(e, dict))
    assert not [i for i, n in ids.items() if n > 1]


def test_every_listed_test_exists():
    """A listed test that was deleted or renamed fails here."""
    problems = [p for p in map(_ref_problem, sorted(suite.all_refs())) if p]
    assert not problems, "\n".join(problems)


def test_marking_matches_files_classes_and_tests():
    """A file or class entry covers what is inside it; nothing else."""
    refs = {"tests/a.py", "tests/b.py::TestB", "tests/c.py::test_c"}
    assert suite.matches("tests/a.py::test_x", refs)
    assert suite.matches("tests/b.py::TestB::test_y[1]", refs)
    assert suite.matches("tests/c.py::test_c[case]", refs)
    assert not suite.matches("tests/c.py::test_cc", refs)
    assert not suite.matches("tests/b.py::TestBB::test_y", refs)


def test_a_malformed_entry_is_reported():
    """Negative control for the completeness check."""
    assert suite.entry_problems({"id": "Bad Id", "date": "17/12/2026"})
    assert suite.entry_problems("text")
    good = {
        "id": "x-1",
        "date": "2026-12-17",
        "found_in": "28.7",
        "finding": "f",
        "tests": ["tests/a.py::test_a"],
    }
    assert not suite.entry_problems(good)
