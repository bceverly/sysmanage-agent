# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""OpenBSD's doas grants the root helper with no arguments; the relay hands
it the argv on standard input (ROADMAP 28.3, Bryan's decision 2026-12-18)."""

import json
import subprocess
from unittest.mock import Mock, patch

from src.sysmanage_agent.core import agent_privileges, helper_relay, root_helper

HELPER = "/usr/local/sbin/sysmanage-agent-helper"


def _run(code=0):
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, code)

    return run, calls


def test_the_relay_gives_the_argv_to_doas_helper_on_standard_input():
    run, calls = _run(3)

    def exists(path):
        return path in (HELPER, helper_relay.DOAS)

    assert helper_relay.main(["--", "rcctl", "start", "x"], run, exists) == 3
    argv, kwargs = calls[0]
    assert argv == ["/usr/bin/doas", "-n", HELPER]
    assert json.loads(kwargs["input"]) == {"op": "run", "argv": ["rcctl", "start", "x"]}


def test_the_relay_with_nothing_to_run_or_no_helper_runs_nothing():
    run, calls = _run()
    assert helper_relay.main(["--"], run, lambda p: True) == 127
    assert helper_relay.main(["--", "rcctl"], run, lambda p: False) == 127
    assert not calls


def test_the_relay_is_where_elevate_says():
    assert agent_privileges.HELPER_RELAY == helper_relay.__file__


def test_the_doas_probe_wants_the_helpers_own_refusal():
    probe = agent_privileges._doas_helper_answers  # pylint: disable=protected-access
    answer = json.dumps({"ok": False, "code": "unknown_op"}).encode()
    run = Mock(return_value=subprocess.CompletedProcess([], 64, answer, b""))
    with patch.object(root_helper, "find_helper", return_value=HELPER):
        assert probe(run)
        args = run.call_args
        assert args.args[0][-1] == HELPER and args.kwargs["input"] == b'{"op": "probe"}'
        # doas said no: no JSON from the helper.
        run.return_value = subprocess.CompletedProcess(
            [], 1, b"", b"doas: not permitted"
        )
        assert not probe(run)
        run.side_effect = OSError("no doas")
        assert not probe(run)
    with patch.object(root_helper, "find_helper", return_value=None):
        assert not probe(run)
