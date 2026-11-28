# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Packages removed with their config files left ("rc") are not installed.

On production they were reported as installed: 280 old kernel packages on
one host, and a removed libssl3 that kept raising HIGH alerts.
"""

import subprocess
from unittest.mock import MagicMock, patch

import pytest

from src.sysmanage_agent.collection.dpkg_status import dpkg_installed
from src.sysmanage_agent.collection.software_inventory_linux import (
    LinuxSoftwareInventoryCollector,
)


@pytest.mark.parametrize("status", ["ii ", "hi ", "iU ", "iF ", "iW ", "it ", "iH", ""])
def test_files_on_the_system_count_as_installed(status):
    assert dpkg_installed(status)


@pytest.mark.parametrize("status", ["rc ", "pc ", "un ", "pn "])
def test_config_only_and_not_installed_do_not(status):
    assert not dpkg_installed(status)


def _dpkg(stdout):
    return MagicMock(returncode=0, stdout=stdout, stderr="")


def test_the_inventory_leaves_out_removed_packages():
    out = (
        "libssl3t64\t3.0.13-0ubuntu3.6\tamd64\tSecure Sockets Layer\t100\topenssl\tii \n"
        "libssl3\t3.0.2-0ubuntu1.19\tamd64\tSecure Sockets Layer\t100\topenssl\trc \n"
        "linux-image-5.15.0-112-generic\t5.15.0-112.122\tamd64\tLinux kernel\t1\tlinux\trc \n"
    )
    collector = LinuxSoftwareInventoryCollector()
    with patch("subprocess.run", return_value=_dpkg(out)):
        collector._collect_apt_packages()  # pylint: disable=protected-access
    assert [p["package_name"] for p in collector.collected_packages] == ["libssl3t64"]
    assert collector.collected_packages[0]["source_package"] == "openssl"


def test_the_inventory_asks_dpkg_for_the_status():
    collector = LinuxSoftwareInventoryCollector()
    with patch("subprocess.run", return_value=_dpkg("")) as run:
        collector._collect_apt_packages()  # pylint: disable=protected-access
    assert run.call_args.args[0][2].endswith(
        "\t${db:Status-Abbrev}\t${source:Version}\n"
    )


def test_the_inventory_reports_the_source_version():
    # advisories give the SOURCE's fixed version; libtalloc2's own differs
    out = (
        "libtalloc2\t2:2.4.3+samba4.23.6+dfsg-1ubuntu2.2\tamd64\ttalloc\t60\ttalloc\tii "
        "\t2:4.23.6+dfsg-1ubuntu2.2\n"
    )
    collector = LinuxSoftwareInventoryCollector()
    with patch("subprocess.run", return_value=_dpkg(out)):
        collector._collect_apt_packages()  # pylint: disable=protected-access
    assert (
        collector.collected_packages[0]["source_version"] == "2:4.23.6+dfsg-1ubuntu2.2"
    )


def test_role_detection_leaves_out_removed_packages():
    from src.sysmanage_agent.collection import (  # pylint: disable=import-outside-toplevel
        role_detection_package_managers as rdpm,
    )

    detector = rdpm.PackageManagerDetector
    instance = detector.__new__(detector)
    instance.logger = MagicMock()
    instance._get_command_path = (
        lambda name: "/usr/bin/dpkg-query"
    )  # pylint: disable=protected-access
    out = "postgresql-16\t16.4-1\tii \npostgresql-14\t14.9-1\trc \n"
    with patch.object(subprocess, "run", return_value=_dpkg(out)):
        found = instance._get_dpkg_packages()  # pylint: disable=protected-access
    assert found == {"postgresql-16": "16.4-1"}
