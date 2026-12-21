# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""No log call in the agent shows a secret-named value (ROADMAP 28.5).

scripts/check_secret_logging.py is the same file as the server's (and Pro+'s):
a variable, attribute or mapping entry named like a secret (password, token,
api_key, ...) passed to a log call is a finding unless it goes through a
function first or carries ``# secret-log-ok: <why>``.  The agent's
RedactingFilter (utils/log_redaction.py) is the net under it."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "check_secret_logging", ROOT / "scripts" / "check_secret_logging.py"
)
checker = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(checker)


def test_the_checker_finds_a_secret_and_leaves_a_flag_alone():
    assert checker.scan_source("logger.info('t %s', host_token)")
    assert not checker.scan_source("logger.info('t %s', bool(host_token))")


def test_no_log_call_in_the_agent_shows_a_secret(capsys):
    assert (
        checker.main([str(ROOT / "src"), str(ROOT / "scripts")]) == 0
    ), capsys.readouterr().out
