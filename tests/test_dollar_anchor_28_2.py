# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.2: a validator written ``^...$`` and applied with ``match``
also accepts the value followed by one newline (Python's ``$`` matches just
before a final ``"\\n"``), so ``"halt\\n"`` passed and the newline reached a
file, argv, a path or PowerShell.  Each validator now ends in ``\\Z``: the
good value still passes, the same value with a final newline does not."""

# pylint: disable=protected-access

import pytest

from src.security import certificate_store
from src.sysmanage_agent.backup import (
    av_exclusion,
    drill_probe,
    equip_release,
    gone_repos,
    key_files,
    replicas,
    restate_contract,
    seal_retention,
    storage_reach,
)
from src.sysmanage_agent.cloud_backup import layout
from src.sysmanage_agent.collection import (
    bsd_disks,
    compliance_evidence_parsers,
    hardware_identity,
    malware_quarantine,
    network_names,
    role_detection_package_managers,
    role_detection_service_status,
    update_detection_windows_apply,
)
from src.sysmanage_agent.core import macos_console
from src.sysmanage_agent.operations import (
    clock_resync,
    fips_switch,
    package_cleanup_snaps,
    release_upgrade_probe,
    script_operations,
    swap_cow,
)

UUID = "0f8fad5b-d9cb-469f-a165-70867728950e"
HEX64 = "a" * 64

PATTERNS = [
    (certificate_store._HEX64, HEX64),
    (layout._DIR, "icloud-0123abcd"),
    (layout._EMAIL, "someone@example.com"),
    (layout._LIBRARY, "PrimarySync"),
    (macos_console._SAFE_NAME, "bryan"),
    (fips_switch._UUID, UUID),
    (clock_resync._SERVER_RE, "pool.ntp.org"),
    (swap_cow._POOL, "rpool"),
    (script_operations._SHELL_NAME, "bash"),
    (package_cleanup_snaps._ITEM, "snap:core22@1234"),
    (storage_reach._HOST_NAME, "storage.example.com"),
    (key_files._KEY_NAME, UUID + "-1.key"),
    (replicas._IPV4_LIKE, "10.0.0.5"),
    (seal_retention._SEAL_NAME, seal_retention.SEAL_PREFIX + UUID),
    (drill_probe._UNIT, "nginx.service"),
    (drill_probe._HEX, HEX64),
    (restate_contract._HOOK, "pre_backup"),
    (gone_repos._ID, "b" * 32),
    (gone_repos._NAME, "web01"),
    (gone_repos._UUID, UUID),
    (av_exclusion._EXE, "c:\\Program Files\\restate\\restate.exe"),
    (bsd_disks._DISK_NAME, "ada0"),
    (malware_quarantine._ID, "deadbeef"),
    (malware_quarantine._SHA256, HEX64),
    (hardware_identity._UUID, UUID),
    (update_detection_windows_apply._KB, "KB5034441"),
    (network_names._ID_LIKE, "0123456789ab"),
    (compliance_evidence_parsers._WORD, "yes"),
    (equip_release._TAG, "/releases/tag/v1.2.3.4"),
]


@pytest.mark.parametrize("pattern,good", PATTERNS)
def test_the_value_passes_and_a_final_newline_does_not(pattern, good):
    assert pattern.match(good) or pattern.search(good)
    assert not pattern.match(good + "\n") and not pattern.search(good + "\n")


def test_values_that_reach_argv_files_and_paths():
    """The callers refuse what their validator refuses."""
    assert package_cleanup_snaps.parse("snap:core22@1234") == ("core22", "1234")
    assert package_cleanup_snaps.parse("snap:core22@1234\n") is None
    with pytest.raises(layout.LayoutError):
        layout.dir_name("icloud-0123abcd\n")
    with pytest.raises(layout.LayoutError):
        layout.apple_id("someone@example.com\n")
    with pytest.raises(layout.LayoutError):
        layout.library("PrimarySync\n")
    assert drill_probe._one({"kind": "service", "unit": "nginx.service"})
    with pytest.raises(drill_probe.v.PolicyError):
        drill_probe._one({"kind": "service", "unit": "nginx.service\n"})
    with pytest.raises(malware_quarantine.QuarantineError):
        malware_quarantine._check_id("deadbeef\n")
    assert av_exclusion.valid_exe("c:\\restate\\restate.exe")
    assert not av_exclusion.valid_exe("c:\\restate\\restate.exe\n")
    assert (
        storage_reach._proxy({"proxy": {"port": 443, "pin_sha256": HEX64 + "\n"}})[
            "pin_sha256"
        ]
        is None
    )
    assert restate_contract.present_hooks({"hooks": ["pre_backup\n"]}) == []
    assert release_upgrade_probe._openbsd_next("7.9\n") == []
    assert equip_release.version_from_url("/releases/tag/v1.2.3.4\n") is None
    for module in (role_detection_package_managers, role_detection_service_status):
        assert module.is_valid_unix_username("bryan")
        assert not module.is_valid_unix_username("bryan\n")


@pytest.mark.parametrize(
    "params",
    [
        {"repository": "/srv/backup/web01", "repo_id": "b" * 32 + "\n"},
        {"repository": "/srv/backup/web01\n", "repo_id": "b" * 32},
        {"repository": "/srv/backup/we\nb01", "repo_id": "b" * 32},
    ],
)
def test_gone_repository_with_a_newline_is_refused(params):
    with pytest.raises(gone_repos.GoneRefused):
        gone_repos.check_destroy(params)
