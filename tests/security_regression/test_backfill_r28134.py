# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backfilled regression tests for ROADMAP 28.1 / 28.3 / 28.4 findings that
had no test failing on the old code (security regression suite, 28.7)."""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOAS = REPO / "installer" / "openbsd" / "files" / "sysmanage_agent.doas"

# A doas rule for the agent's account with no ``cmd``: root for anything.
BLANKET = re.compile(
    r"permit\s+(?:nopass\s+)?(?:keepenv\s+|setenv\s+\{[^}]*\}\s+)?"
    r"_sysmanage\s+as\s+root(?!\s+cmd\b)"
)


def test_the_doas_file_never_tells_operators_to_add_a_blanket_rule():
    """r283-doas-header-blanket-rule: the OpenBSD doas file's header told
    operators to add ``permit nopass keepenv _sysmanage as root``, a rule
    that makes anything running as the agent's account root (and keeps its
    environment).  Now the file names a blanket rule only to forbid it."""
    text = DOAS.read_text(encoding="utf-8")
    assert "keepenv" not in text
    for match in BLANKET.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        context = text[max(0, line_start - 200) : match.start()]
        assert "Never" in context, text[line_start : match.end()]


def test_no_doas_rule_for_the_agent_runs_without_a_command():
    """r283-doas-header-blanket-rule: every rule line names its command."""
    rules = [
        line
        for line in DOAS.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("permit")
    ]
    assert rules
    assert not [line for line in rules if BLANKET.search(line)]
