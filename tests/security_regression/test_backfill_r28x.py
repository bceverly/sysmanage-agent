# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backfilled regression tests for Phase 28 fixes that had none (server
ROADMAP 28.7, security regression suite)."""

import pytest

from tests.sudoers_policy import SUDOERS_BY_FAMILY, doas_allows, matching_rules

_BINS = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/usr/pkg/bin/")
_TRICKLE_SHELLS = [
    [prefix + "trickle", *args]
    for prefix in _BINS
    for args in (
        ["sh"],
        ["/bin/sh", "-c", "id"],
        ["-s", "-d", "100", "/bin/sh"],
        ["-u", "50", "/usr/bin/env", "sh"],
    )
]


@pytest.mark.parametrize("family", sorted(SUDOERS_BY_FAMILY))
def test_no_sudoers_lets_trickle_run_a_root_shell(family):
    """r28x-sudo-trickle-root-shell: trickle runs whatever command follows
    it, so a trickle grant made ``sudo trickle sh`` a root shell.  No
    installer's sudoers may allow trickle in any form."""
    leaks = [argv for argv in _TRICKLE_SHELLS if matching_rules(family, argv)]
    assert not leaks, f"{family} lets trickle run as root: {leaks}"


def test_openbsd_doas_does_not_let_trickle_run_a_root_shell():
    """r28x-sudo-trickle-root-shell: the same for OpenBSD's doas file."""
    leaks = [argv for argv in _TRICKLE_SHELLS if doas_allows(argv)]
    assert not leaks, f"doas lets trickle run as root: {leaks}"
