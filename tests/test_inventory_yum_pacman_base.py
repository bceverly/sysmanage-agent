# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""yum-only hosts (Amazon Linux 2, EL7) are inventoried from rpm, and pacman
packages carry their pkgbase (28.16): the vulnerability feeds for those
families had nothing to match without them."""

from types import SimpleNamespace
from unittest.mock import patch

from src.sysmanage_agent.collection import software_inventory_linux as inv

RPM_OUT = (
    "openssl-libs\t1:1.0.2k-24.amzn2.0.12\tx86_64\topenssl-1.0.2k-24.amzn2.0.12.src.rpm"
    "\tA general purpose cryptography library\n"
    "bash\t4.2.46-34.amzn2\tx86_64\tbash-4.2.46-34.amzn2.src.rpm\tThe GNU shell\n"
    "gpg-pubkey\tc87f5b1a-593863f8\t(none)\t(none)\tgpg(Amazon Linux)\n"
)


def _collector(managers):
    collector = inv.LinuxSoftwareInventoryCollector()
    collector._package_managers = managers
    return collector


def test_yum_only_host_lists_packages_from_rpm():
    collector = _collector(["yum"])
    done = SimpleNamespace(returncode=0, stdout=RPM_OUT)
    with patch.object(inv.subprocess, "run", return_value=done):
        collector._collect_yum_packages()
    got = {p["package_name"]: p for p in collector.collected_packages}
    assert set(got) == {"openssl-libs", "bash"}
    assert got["openssl-libs"]["version"] == "1:1.0.2k-24.amzn2.0.12"
    assert got["openssl-libs"]["source_package"] == "openssl"
    assert got["openssl-libs"]["package_manager"] == "yum"
    assert got["bash"]["architecture"] == "x86_64"


def test_a_host_with_dnf_is_not_listed_twice():
    collector = _collector(["yum", "dnf"])
    with patch.object(inv.subprocess, "run") as run:
        collector._collect_yum_packages()
    run.assert_not_called()
    assert not collector.collected_packages


def test_rpm_failure_lists_nothing():
    collector = _collector(["yum"])
    with patch.object(inv.subprocess, "run", side_effect=OSError("no rpm")):
        collector._collect_yum_packages()
    assert not collector.collected_packages


def _desc(root, entry, name, base):
    path = root / entry
    path.mkdir()
    (path / "desc").write_text(
        f"%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%BASE%\n{base}\n\n", encoding="utf-8"
    )


def test_pacman_packages_carry_their_pkgbase(tmp_path):
    _desc(tmp_path, "libxml2-2.13.5-1", "libxml2", "libxml2")
    _desc(tmp_path, "python-pip-24.3-1", "python-pip", "python-pip")
    _desc(tmp_path, "gcc-libs-14.2.1-3", "gcc-libs", "gcc")
    (tmp_path / "ALPM_DB_VERSION").write_text("9\n", encoding="utf-8")
    bases = inv.pacman_bases(str(tmp_path))
    assert bases == {
        "libxml2": "libxml2",
        "python-pip": "python-pip",
        "gcc-libs": "gcc",
    }
    package = _collector(["pacman"])._parse_pacman_package_line(
        ["gcc-libs", "14.2.1-3"], bases
    )
    assert package["source_package"] == "gcc"


def test_missing_pacman_database_gives_no_bases(tmp_path):
    assert inv.pacman_bases(str(tmp_path / "absent")) == {}
