# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The security regression suite: one test per fixed security finding, kept
forever (ROADMAP 28.7).

The tests stay where they were written, next to the code they guard.  This
package is the index: ``findings/*.yaml`` lists every fixed finding, the day
it was fixed and the tests that reproduce it.  Each entry::

    - id: apt-repository-trusted-yes   # unique, lowercase, never reused
      date: 2026-12-17                 # the day the fix landed
      found_in: 28.2 handler review    # what found it
      finding: >-                      # what an attacker could do, plainly
        add_third_party_repository accepted a deb line with [trusted=yes].
      tests:                           # pytest node ids from the repo root
        - tests/test_x.py::TestY::test_z

A node id may name a file, a class or a test; a parametrized test is named
without its ``[...]``.  A fix whose test is a frontend (vitest) test names it
as ``<file>::<the test's name>``: the gate checks that it exists, and the
frontend suite runs it.  ``test_security_regression_index.py`` fails when an
entry is malformed or names a test that no longer exists, so a regression
test cannot be deleted or renamed without the index noticing.

``register`` (called from the test tree's ``conftest.py``) marks every listed
test ``security_regression`` at collection, so the suite runs on its own with
``pytest -m security_regression`` (``make test-security-regression``), and
prints a one-line count at the end of every run.  In CI the tests run in the
normal suite, once (no separate job).
"""

import datetime
import re
from pathlib import Path

import pytest
import yaml

MARKER = "security_regression"
FINDINGS_DIR = Path(__file__).resolve().parent / "findings"
REPO_ROOT = Path(__file__).resolve().parents[2]
ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]*")
REQUIRED = ("id", "date", "found_in", "finding", "tests")


def finding_files():
    """The index files, in a stable order."""
    return sorted(FINDINGS_DIR.glob("*.yaml"))


def load_findings():
    """Every entry of every index file, each with ``_file`` set to its file."""
    found = []
    for path in finding_files():
        entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(entries, list):
            raise ValueError(f"{path.name}: the file must be a YAML list")
        for entry in entries:
            if isinstance(entry, dict):
                entry = dict(entry, _file=path.name)
            found.append(entry)
    return found


def entry_problems(entry):
    """What is wrong with one index entry (an empty list when nothing)."""
    if not isinstance(entry, dict):
        return [f"not a mapping: {entry!r}"]
    problems = [f"missing {key}" for key in REQUIRED if not entry.get(key)]
    ident = str(entry.get("id") or "")
    if ident and not ID_PATTERN.fullmatch(ident):
        problems.append(f"id {ident!r} must be lowercase letters, digits, hyphens")
    when = entry.get("date")
    if when and not isinstance(when, datetime.date):
        try:
            datetime.date.fromisoformat(str(when))
        except ValueError:
            problems.append(f"date {when!r} is not YYYY-MM-DD")
    tests = entry.get("tests")
    if tests and (
        not isinstance(tests, list)
        or not all(isinstance(t, str) and t.strip() for t in tests)
    ):
        problems.append("tests must be a list of pytest node ids")
    return problems


def bare_ref(ref):
    """A node id without a trailing parametrize id."""
    ref = ref.strip()
    return ref.split("[", 1)[0] if ref.endswith("]") else ref


def all_refs():
    """Every node id the index names."""
    refs = set()
    for entry in load_findings():
        if isinstance(entry, dict) and isinstance(entry.get("tests"), list):
            refs.update(bare_ref(t) for t in entry["tests"] if isinstance(t, str))
    return refs


def matches(nodeid, refs):
    """Is the collected ``nodeid`` one of ``refs``, or inside one of them?"""
    base = bare_ref(nodeid)
    if base in refs:
        return True
    parts = base.split("::")
    return any("::".join(parts[:n]) in refs for n in range(1, len(parts)))


class SecurityRegressionPlugin:
    """Marks the listed tests and counts their results."""

    def __init__(self):
        self.refs = all_refs()
        self.outcomes = {"passed": 0, "failed": 0, "skipped": 0}

    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(self, items):
        """Mark before ``-m`` deselects (tryfirst)."""
        for item in items:
            if matches(item.nodeid, self.refs):
                item.add_marker(MARKER)
                # Reports carry user_properties (across xdist too); their
                # keywords also hold this package's name, so they cannot tell.
                item.user_properties.append((MARKER, True))

    def pytest_runtest_logreport(self, report):
        """Count each listed test once (its call phase, or a setup skip)."""
        if (MARKER, True) not in getattr(report, "user_properties", ()):
            return
        if report.when == "call" or (report.when == "setup" and not report.passed):
            self.outcomes[report.outcome] = self.outcomes.get(report.outcome, 0) + 1

    def pytest_terminal_summary(self, terminalreporter):
        """One line, so a CI log shows the suite ran."""
        if not any(self.outcomes.values()):
            return
        counts = ", ".join(f"{n} {k}" for k, n in self.outcomes.items() if n)
        terminalreporter.write_line(f"security regression suite: {counts}")


def register(config):
    """Declare the marker and plug the suite in (from ``conftest.py``)."""
    config.addinivalue_line(
        "markers",
        f"{MARKER}: a fixed security finding's regression test, listed in "
        "tests/security_regression/findings (ROADMAP 28.7)",
    )
    if not config.pluginmanager.has_plugin(MARKER):
        config.pluginmanager.register(SecurityRegressionPlugin(), MARKER)
