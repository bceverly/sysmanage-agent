# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Ubuntu release upgrades follow the host's own Prompt= policy and only
ever go up (2026-12-20)."""

from unittest.mock import MagicMock, patch

import pytest

from src.sysmanage_agent.collection import ubuntu_release_policy as policy
from src.sysmanage_agent.collection.linux_system_update_detectors import (
    LinuxSystemUpdateDetector,
)


@pytest.mark.parametrize("text, expected", [
    ("[DEFAULT]\nPrompt=lts\n", "lts"),
    ("[DEFAULT]\nPrompt = normal\n", "normal"),
    ("[DEFAULT]\nPrompt=never\n", "never"),
    ("# Prompt=never\n[DEFAULT]\nPrompt=lts\n", "lts"),
    ("", "normal"),
    ("[DEFAULT]\nPrompt=sometimes\n", "normal"),
])  # fmt: skip
def test_the_policy_is_read_from_the_file(text, expected):
    assert policy.prompt(lambda _path: text) == expected


def test_lts_releases_are_even_year_aprils():
    assert policy.is_lts("26.04") and policy.is_lts("24.04 LTS")
    assert not policy.is_lts("26.10") and not policy.is_lts("25.04")


@pytest.mark.parametrize("current, target, prompt, expected", [
    ("26.04", "26.10", "lts", False),
    ("26.04", "26.10", "normal", True),
    ("24.04", "26.04", "lts", True),
    ("26.04", "26.04", "normal", False),
    ("26.10", "26.04", "normal", False),
    ("24.04", "26.04", "never", False),
    ("Unknown", "26.04", "normal", False),
])  # fmt: skip
def test_allowed(current, target, prompt, expected):
    assert policy.allowed(current, target, prompt) is expected


def _run(outputs):
    def fake(argv, **_kwargs):
        return MagicMock(returncode=0, stdout=outputs[argv[0]])

    return fake


@pytest.mark.parametrize("prompt, expected", [("lts", []), ("normal", ["26.10"])])
def test_detection_drops_an_interim_release_on_an_lts_only_host(prompt, expected):
    outputs = {
        "do-release-upgrade": "New release '26.10' available.\n",
        "lsb_release": "26.04\n",
    }
    with patch(
        "src.sysmanage_agent.collection.linux_system_update_detectors.subprocess.run",
        side_effect=_run(outputs),
    ), patch.object(policy, "prompt", return_value=prompt):
        found = LinuxSystemUpdateDetector.detect_ubuntu_release_upgrades()
    assert [u["available_version"] for u in found] == expected
