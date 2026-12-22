# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A server plan's ``sudo sha256sum`` step on NetBSD and OpenBSD (ROADMAP
28.3, 2026-12-22): neither has sha256sum, so the root helper's plan_step
found no tool and refused every air-gap ISO digest and catalog check
(``no_tool``).  It now runs the base sha256 in the equivalent form
(agent-helper-plan, native_step); every other form is refused there, and
nothing changes on Linux or FreeBSD."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import os

import pytest

from src.security import pq_channel
from tests.agent_helper_files_support import server  # noqa: F401
from tests.agent_helper_support import _helper  # noqa: F401
from tests.test_agent_helper_plan import env  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytestmark = pytest.mark.skip(reason="no ML-DSA-87 on this host")

ISO = "/var/lib/sysmanage-airgap/staging/run-1/disc-1.iso"
LIST = "/var/lib/sysmanage-airgap/staging/run-1.checks/security-catalog.sha256"
APK = [
    "/srv/mirror/alpine/x86_64/APKINDEX.tar.gz",
    "/srv/mirror/alpine/aarch64/APKINDEX.tar.gz",
]


def _run(env, system, argv):
    env.part["SYSTEM"] = system
    commands = [{"argv": argv, "timeout": 600}]
    return env.call(
        env.signed("plan_step", {"plan": {"commands": commands}}, argv=argv)
    )


def _refused(env, system, argv):
    env.part["SYSTEM"] = system
    commands = [{"argv": argv, "timeout": 600}]
    request = env.signed("plan_step", {"plan": {"commands": commands}}, argv=argv)
    return env.refused(request)


@pytest.mark.parametrize(
    "system,argv,ran",
    [
        ("openbsd8", ["sudo", "sha256sum", ISO], ["/fake/sha256", "-r", "--", ISO]),
        ("openbsd8", ["sudo", "sha256sum", "-c", "--quiet", LIST],
         ["/fake/sha256", "-q", "-c", "--", LIST]),
        ("openbsd8", ["sudo", "sha256sum", *APK], ["/fake/sha256", "-r", "--", *APK]),
        ("netbsd10", ["sudo", "sha256sum", ISO], ["/fake/sha256", "-n", "--", ISO]),
        ("netbsd10", ["sudo", "-n", "sha256sum", "--", ISO], ["/fake/sha256", "-n", "--", ISO]),
        ("netbsd10", ["sudo", "sha256sum", "-c", "--quiet", LIST],
         ["/fake/sha256", "-c", "--", LIST]),
        ("linux", ["sudo", "sha256sum", ISO], ["/fake/sha256sum", ISO]),
        ("linux", ["sudo", "sha256sum", "-c", "--quiet", LIST],
         ["/fake/sha256sum", "-c", "--quiet", LIST]),
        ("freebsd14", ["sudo", "sha256sum", "-c", "--quiet", LIST],
         ["/fake/sha256sum", "-c", "--quiet", LIST]),
    ],
)  # fmt: skip
def test_the_plans_forms_run_as_the_base_tool(env, system, argv, ran):
    answer = _run(env, system, argv)
    assert answer["ok"]
    assert env.runner.calls == [(ran, 600)]


@pytest.mark.parametrize("system", ["openbsd8", "netbsd10"])
@pytest.mark.parametrize(
    "argv",
    [
        ["sudo", "sha256sum", "--tag", ISO],
        ["sudo", "sha256sum", "-b", ISO],
        ["sudo", "sha256sum", "-c", LIST],
        ["sudo", "sha256sum", "-c", "--quiet", "-", LIST],
        ["sudo", "sha256sum", "-c", "--quiet", "--", LIST],
        ["sudo", "sha256sum", "-c", "--quiet", "-h"],
        ["sudo", "sha256sum", "--quiet", "-c", LIST],
        ["sudo", "sha256sum", "-c", "-"],
        ["sudo", "sha256sum", "--", "-h"],
        ["sudo", "sha256sum"],
    ],
)
def test_every_other_form_is_refused_on_the_bsds(env, system, argv):
    assert _refused(env, system, argv) == "bad_option"
    assert not env.runner.calls


def test_a_step_the_plan_does_not_sign_is_refused_first(env):
    """The mapping happens only after the signature names this exact step."""
    env.part["SYSTEM"] = "openbsd8"
    signed = ["sudo", "sha256sum", ISO]
    request = env.signed("plan_step", {"plan": {"commands": [{"argv": signed}]}},
                         argv=["sudo", "sha256sum", "-c", "--quiet", LIST])  # fmt: skip
    assert env.refused(request) == "not_signed"


def test_no_base_tool_is_no_tool(env, monkeypatch):
    monkeypatch.setitem(env.part["HELPER"], "find_tool", lambda names, path=None: None)
    assert _refused(env, "netbsd10", ["sudo", "sha256sum", ISO]) == "no_tool"
