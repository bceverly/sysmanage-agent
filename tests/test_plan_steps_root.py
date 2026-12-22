# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A plan step for an agent that runs as root (ROADMAP 28.3, 2026-12-22): a
plan's ``sudo X`` runs as X (OpenBSD has no sudo), and sha256sum becomes
the base sha256 on NetBSD and OpenBSD, as the root helper maps it for an
unprivileged agent."""

import ast
from pathlib import Path

import pytest

from src.sysmanage_agent.operations import plan_steps

ISO = "/var/lib/sysmanage-airgap/staging/run-1/disc-1.iso"
LIST = "/var/lib/sysmanage-airgap/staging/run-1.checks/catalog.sha256"
HELPER = Path(__file__).resolve().parents[1] / "installer/common/agent-helper-plan"


@pytest.mark.parametrize(
    "system,argv,expected",
    [
        ("OpenBSD", ["sudo", "sha256sum", ISO], ["sha256", "-r", "--", ISO]),
        ("OpenBSD", ["sudo", "-n", "sha256sum", "-c", "--quiet", LIST],
         ["sha256", "-q", "-c", "--", LIST]),
        ("NetBSD", ["sudo", "sha256sum", "--", ISO], ["sha256", "-n", "--", ISO]),
        ("NetBSD", ["sha256sum", "-c", "--quiet", LIST], ["sha256", "-c", "--", LIST]),
        ("OpenBSD", ["doas", "pkg_add", "-u"], ["pkg_add", "-u"]),
        ("OpenBSD", ["sudo", "sha256sum", "--tag", ISO], ["sha256sum", "--tag", ISO]),
        ("Linux", ["sudo", "sha256sum", ISO], ["sha256sum", ISO]),
        ("FreeBSD", ["sudo", "-n", "sha256sum", "-c", "--quiet", LIST],
         ["sha256sum", "-c", "--quiet", LIST]),
        ("Linux", ["systemctl", "restart", "x"], ["systemctl", "restart", "x"]),
    ],
)  # fmt: skip
def test_a_root_agent_runs_the_step_without_sudo_and_with_its_own_tool(
    system, argv, expected
):
    assert plan_steps.as_root(argv, system) == expected


def test_a_bare_escalator_is_left_alone():
    assert plan_steps.as_root(["sudo"], "OpenBSD") == ["sudo"]


def test_the_table_is_the_helpers():
    """The root path and the helper map the same forms."""
    tree = ast.parse(HELPER.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == (
            "BSD_SHA256"
        ):
            helper = ast.literal_eval(node.value)
            assert {k: tuple(v) for k, v in helper.items()} == plan_steps.BSD_SHA256
            return
    pytest.fail("agent-helper-plan has no BSD_SHA256")
