# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""No workflow string that contains a GitHub expression may near 21000 chars.

GitHub treats a whole value as one expression as soon as it holds a single
``${{ ... }}``, and refuses the entire workflow file when that expression is
longer than 21000 characters ("Exceeded max expression length 21000").
actionlint does not check this.  The release job's 21796-character publish
script did it on 2026-12-29: the file was rejected and no tagged release could
have started.  Keep long run scripts free of expressions (pass values through
``env:`` and use variables such as ``$GITHUB_WORKSPACE``).
"""

from pathlib import Path

import pytest
import yaml

WORKFLOWS = sorted(
    (Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.yml")
)
LIMIT = 20000  # GitHub's is 21000; fail early, with room to grow


def _strings(node, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _strings(value, f"{path}[{index}]")
    elif isinstance(node, str):
        yield path, node


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_no_expression_value_nears_githubs_limit(workflow):
    data = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    too_long = [
        f"{path}: {len(text)} characters"
        for path, text in _strings(data)
        if "${{" in text and len(text) > LIMIT
    ]
    assert not too_long, (
        f"{workflow.name}: these values hold a ${{{{ }}}} expression and are over "
        f"{LIMIT} characters, so GitHub may refuse the whole file (limit 21000). "
        "Move the expressions into env: and use the variables instead:\n  "
        + "\n  ".join(too_long)
    )


def test_the_check_sees_the_workflows():
    assert WORKFLOWS, "no workflow files found"
