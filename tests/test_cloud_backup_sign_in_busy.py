# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Apple refusing a NEW sign-in is told apart from Apple throttling a
download (cloud_backup/runner.py, production 2026-12-29)."""

import sys

import pytest

from src.sysmanage_agent.cloud_backup import runner

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")


def _classified(*lines, action="reconcile"):
    outcome = runner.Outcome()
    for line in lines:
        runner.classify_line(outcome, line, action, lambda text: text)
    return outcome


# Production, 2026-12-29: every run for one account, reconcile and Connect.
_SIGN_IN_REFUSED = (
    "2026-12-29 09:00:00 INFO     Processing user: someone@example.com",
    "2026-12-29 09:00:01 ERROR    Authentication required for Account. (421)",
    "2026-12-29 09:00:02 INFO     Apple iCloud is temporary refusing to serve icloudpd",
)


@pytest.mark.parametrize("action", ["reconcile", "download", "connect"])
def test_apple_refusing_the_new_sign_in_is_not_download_throttling(action):
    """The session ran out (421) and Apple refused the sign-in with the
    password: a new sign-in is needed, so no cooldown retry."""
    outcome = _classified(*_SIGN_IN_REFUSED, action=action)
    outcome.exit_code = 1
    runner.judge(outcome, action)
    assert (outcome.status, outcome.reason) == (
        runner.NEEDS_SIGN_IN,
        "apple_sign_in_busy",
    )
    assert "refusing sign-ins" in outcome.message


def test_the_421_line_is_matched_without_its_status_code():
    outcome = _classified(
        "2026-12-29 09:00:01 ERROR    Authentication required for Account",
        "2026-12-29 09:00:02 INFO     Apple iCloud is temporary refusing to serve icloudpd",
    )
    outcome.exit_code = 1
    runner.judge(outcome, "reconcile")
    assert outcome.reason == "apple_sign_in_busy"


def test_a_refusal_after_a_good_new_sign_in_is_still_throttling():
    """Signed in again, then Apple stopped the download: the plain cooldown."""
    outcome = _classified(
        "2026-12-29 09:00:01 ERROR    Authentication required for Account. (421)",
        "2026-12-29 09:00:05 INFO     Authentication completed successfully",
        "2026-12-29 09:10:00 INFO     Downloaded /srv/x/IMG_1.HEIC",
        "2026-12-29 09:20:00 INFO     Apple iCloud is temporary refusing to serve icloudpd",
    )
    outcome.exit_code = 1
    runner.judge(outcome, "reconcile")
    assert (outcome.status, outcome.reason) == (runner.FAILED, "apple_busy")


def test_a_refusal_without_a_lapsed_session_is_still_throttling():
    outcome = _classified(
        "2026-12-29 09:20:00 INFO     Apple iCloud is temporary refusing to serve icloudpd",
    )
    outcome.exit_code = 1
    runner.judge(outcome, "download")
    assert (outcome.status, outcome.reason) == (runner.FAILED, "apple_busy")


def test_a_lapsed_session_alone_still_needs_sign_in():
    outcome = _classified(
        "2026-12-29 09:00:01 ERROR    Authentication required for Account. (421)",
    )
    outcome.exit_code = 1
    runner.judge(outcome, "reconcile")
    assert (outcome.status, outcome.reason) == (runner.NEEDS_SIGN_IN, "auth_failed")
