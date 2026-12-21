# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Ubuntu's next release from its meta-release file (production 2026-12-20).

Every 24.04 host read "Up to date" while ``do-release-upgrade -c`` said
"New release '26.04.1 LTS' available": the upgrader's announcement file was
there but empty, and the update scan's regex wanted a quote straight after
"26.04".  The update scan now reads the meta-release file the tool reads,
and the probe falls back to it.
"""

# pylint: disable=missing-function-docstring

import io
import subprocess
from unittest.mock import patch

import pytest

from src.sysmanage_agent.collection import release_targets as rt
from src.sysmanage_agent.collection.linux_system_update_detectors import (
    LinuxSystemUpdateDetector,
)
from src.sysmanage_agent.operations import release_upgrade as ru
from src.sysmanage_agent.operations import release_upgrade_probe as probe

# Abridged from https://changelogs.ubuntu.com/meta-release-lts (2026-12-20).
META_RELEASE_LTS = """Dist: focal
Name: Focal Fossa
Version: 20.04.6 LTS
Date: Thu, 23 April 2020 20:04:00 UTC
Supported: 0
Description: This is the 20.04.6 LTS release
Release-File: http://archive.ubuntu.com/ubuntu/dists/focal-updates/Release

Dist: jammy
Name: Jammy Jellyfish
Version: 22.04.5 LTS
Date: Thu, 21 April 2022 22:04:00 UTC
Supported: 1
Description: This is the 22.04.5 LTS release
Release-File: http://archive.ubuntu.com/ubuntu/dists/jammy-updates/Release

Dist: noble
Name: Noble Numbat
Version: 24.04.5 LTS
Date: Thu, 25 April 2024 00:24:04 UTC
Supported: 1
Description: This is the 24.04.5 LTS release
Release-File: http://archive.ubuntu.com/ubuntu/dists/noble-updates/Release

Dist: resolute
Name: Resolute Raccoon
Version: 26.04.1 LTS
Date: Thu, 23 April 2026 00:26:04 UTC
Supported: 1
Description: This is the 26.04.1 LTS release
Release-File: http://archive.ubuntu.com/ubuntu/dists/resolute-updates/Release
"""
META_RELEASE = META_RELEASE_LTS + """
Dist: questing
Name: Questing Quokka
Version: 25.10
Date: Thu, 09 October 2025 12:00:00 UTC
Supported: 1
Description: This is the 25.10 release
"""


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _opener(text, seen):
    def opener(request, timeout):
        seen.append(request.full_url)
        return _Response(text.encode())

    return opener


def _ubuntu(version):
    return {"system": "Linux", "id": "ubuntu", "version": version}


def test_meta_release_lists_supported_releases_without_point_release():
    assert rt.ubuntu_versions(META_RELEASE_LTS) == ["22.04", "24.04", "26.04"]
    assert rt.ubuntu_versions(META_RELEASE_LTS.replace("\n", "\r\n"))[-1] == "26.04"
    assert rt.ubuntu_versions("") == []


@pytest.mark.parametrize("current, policy, text, url, expected", [
    ("24.04", "lts", META_RELEASE_LTS, "meta-release-lts", ["26.04"]),
    # One LTS at a time, as do-release-upgrade offers 24.04.5 from 22.04.
    ("22.04", "lts", META_RELEASE_LTS, "meta-release-lts", ["24.04"]),
    ("26.04", "lts", META_RELEASE_LTS, "meta-release-lts", []),
    ("24.04", "normal", META_RELEASE, "meta-release", ["25.10"]),
])  # fmt: skip
def test_discover_reads_the_policys_meta_release(current, policy, text, url, expected):
    seen = []
    with patch.object(rt.ubuntu_release_policy, "prompt", return_value=policy):
        found = rt.discover("Linux", _ubuntu(current), _opener(text, seen))
    assert seen == [f"https://changelogs.ubuntu.com/{url}"]
    assert found["method"] == ru.UBUNTU and found["targets"] == expected


def test_prompt_never_asks_nothing():
    with patch.object(rt.ubuntu_release_policy, "prompt", return_value="never"):
        assert rt.plan("Linux", _ubuntu("24.04")) is None


def test_refresh_saves_and_rows_the_next_release(tmp_path):
    seen = []
    with patch.object(rt.ubuntu_release_policy, "prompt", return_value="lts"):
        rows = rt.refresh("Linux", _ubuntu("24.04"),
                          _opener(META_RELEASE_LTS, seen), str(tmp_path))  # fmt: skip
    assert rows[0]["package_manager"] == "ubuntu-release"
    assert rows[0]["available_version"] == "26.04"
    assert rt.cached(ru.UBUNTU, "24.04", str(tmp_path)) == ["26.04"]
    assert rt.known(ru.UBUNTU, "24.04", str(tmp_path))
    assert not rt.known(ru.UBUNTU, "26.04", str(tmp_path))


def test_an_unreachable_index_keeps_the_last_answer(tmp_path):
    rt.save({"method": ru.UBUNTU, "current": "24.04", "targets": ["26.04"]},
            str(tmp_path))  # fmt: skip

    def broken(_request, timeout):
        raise OSError("unreachable")

    with patch.object(rt.ubuntu_release_policy, "prompt", return_value="lts"):
        assert rt.refresh("Linux", _ubuntu("24.04"), broken, str(tmp_path)) == []
    assert rt.cached(ru.UBUNTU, "24.04", str(tmp_path)) == ["26.04"]


# ------------------------------------------------------------------ probe


def _files(marker, prompt_line="Prompt=lts"):
    files = {"/etc/update-manager/release-upgrades": f"[DEFAULT]\n{prompt_line}\n"}
    if marker is not None:
        files[probe.UBUNTU_ANNOUNCEMENT] = marker
    return lambda path: files.get(path, "")


def _probe(version, read, state_dir):
    ident = {"system": "Linux", "family": "debian", "id": "ubuntu",
             "id_like": "debian", "version": version, "codename": ""}  # fmt: skip
    return probe.report(system="Linux", ident=ident, read=read, state_dir=state_dir,
                        lookup=lambda name: name == "do-release-upgrade")  # fmt: skip


def test_an_empty_marker_falls_back_to_the_meta_release(tmp_path):
    rt.save({"method": ru.UBUNTU, "current": "24.04", "targets": ["26.04"]},
            str(tmp_path))  # fmt: skip
    block = _probe("24.04", _files(""), str(tmp_path))
    assert block["supported"] and block["targets"] == ["26.04"]
    assert block["targets_unknown"] is False


def test_a_marker_with_content_still_wins(tmp_path):
    rt.save({"method": ru.UBUNTU, "current": "24.04", "targets": ["26.04"]},
            str(tmp_path))  # fmt: skip
    block = _probe("24.04", _files("New release '26.04.1 LTS' available.\n"),
                   str(tmp_path))  # fmt: skip
    assert block["targets"] == ["26.04"]


def test_never_read_is_unknown_not_up_to_date(tmp_path):
    block = _probe("24.04", _files(""), str(tmp_path))
    assert block["targets"] == [] and block["targets_unknown"] is True
    # Read, and nothing newer: up to date.
    rt.save({"method": ru.UBUNTU, "current": "26.04", "targets": []}, str(tmp_path))
    current = _probe("26.04", _files(""), str(tmp_path))
    assert current["targets"] == [] and current["targets_unknown"] is False


def test_prompt_never_offers_nothing_and_is_not_unknown(tmp_path):
    rt.save({"method": ru.UBUNTU, "current": "24.04", "targets": ["26.04"]},
            str(tmp_path))  # fmt: skip
    block = _probe("24.04", _files("", "Prompt=never"), str(tmp_path))
    assert block["targets"] == [] and block["targets_unknown"] is False


# ------------------------------------------------------------ update scan


def test_the_scan_reads_a_point_release_with_lts():
    # do-release-upgrade -c on a 24.04 host, production 2026-12-20.
    outputs = {
        "do-release-upgrade": "Checking for a new Ubuntu release\n"
        "New release '26.04.1 LTS' available.\n"
        "Run 'do-release-upgrade' to upgrade to it.\n",
        "lsb_release": "24.04\n",
    }

    def run(cmd, **_kwargs):
        return subprocess.CompletedProcess(cmd, 0, outputs[cmd[0]], "")

    with (
        patch("subprocess.run", side_effect=run),
        patch.object(rt.ubuntu_release_policy, "prompt", return_value="lts"),
    ):  # fmt: skip
        found = LinuxSystemUpdateDetector.detect_ubuntu_release_upgrades()
    assert found[0]["available_version"] == "26.04"
