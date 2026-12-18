# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Fuzzing the agent's message door and validators (ROADMAP 28.2).

Every message from the server is hostile until a validator says otherwise.
These property tests (hypothesis) throw arbitrary JSON-shaped input -- wrong
types, missing keys, huge strings, nested junk, unknown types, unicode, NUL,
newlines -- at the dispatcher and at every validator, and check that

* nothing raises out of them;
* a refused message runs no program and writes no file (``guard``);
* a refusal is logged;
* what a validator accepts meets its documented rule, and what its grammar
  allows is accepted (so a validator that refuses everything fails too);
* a batch with one bad element runs nothing (never half-applied).

Profiles (``HYPOTHESIS_PROFILE``):

``ci`` (default)  a modest, derandomized example count, so the normal
                  ``pytest tests/`` run (CI, every OS) stays fast and gives
                  the same answer on every run.
``fuzz``          ``make fuzz``: many random examples, with hypothesis's
                  example database, for a deep local run.
"""

import os

import pytest
from hypothesis import HealthCheck, settings

# The autouse fixtures of tests/conftest.py are function-scoped; they set up
# the environment once per test, which is what these tests want.
_SUPPRESSED = [HealthCheck.function_scoped_fixture, HealthCheck.too_slow]

settings.register_profile(
    "ci",
    max_examples=40,
    deadline=None,
    derandomize=True,
    database=None,
    print_blob=True,
    suppress_health_check=_SUPPRESSED,
)
settings.register_profile(
    "fuzz",
    max_examples=int(os.environ.get("FUZZ_EXAMPLES") or 5000),
    deadline=None,
    print_blob=True,
    suppress_health_check=_SUPPRESSED + [HealthCheck.filter_too_much],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))


def _encodable(text: str) -> str:
    """``text`` with lone surrogates escaped: pytest-xdist cannot send a
    report holding one ("strings must be utf-8 encodable"), and a fuzz
    failure's captured log often does -- the run died with INTERNALERROR
    instead of naming the failing example."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):  # pylint: disable=unused-argument
    """Make every fuzz report UTF-8 clean before xdist serializes it."""
    outcome = yield
    report = outcome.get_result()
    report.sections = [(name, _encodable(text)) for name, text in report.sections]
    if report.longrepr is not None:
        text = str(report.longrepr)
        if _encodable(text) != text:
            report.longrepr = _encodable(text)
