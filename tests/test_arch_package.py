# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The AUR package runs as built (ROADMAP 28.16, found 2026-12-01).

Until then the PKGBUILD installed openSUSE's unit, which runs
``/opt/sysmanage-agent/.venv/bin/python3`` while the package puts the agent
in ``/usr/lib/sysmanage-agent``, as a ``sysmanage-agent`` user nothing
created, with no sudoers file.  These checks read the PKGBUILD and the files
under installer/arch/ and make sure they agree with each other."""

import configparser
import re
from pathlib import Path

from src.sysmanage_agent.core.sudo_allowlist import SUDOERS_FILES

REPO = Path(__file__).resolve().parents[1]
PKGBUILD = (REPO / "packaging" / "aur" / "PKGBUILD").read_text(encoding="utf-8")
ARCH = REPO / "installer" / "arch"
LIB = "/usr/lib/sysmanage-agent"


def _unit(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str  # keys are case-sensitive in systemd units
    parser.read_string(path.read_text(encoding="utf-8"))
    return parser


def _installs() -> dict:
    """``{source in the tree: destination under $pkgdir}`` for every
    ``install ... SOURCE \\\n "${pkgdir}/DEST"`` in package()."""
    joined = PKGBUILD.replace("\\\n", " ")
    found = {}
    for source, dest in re.findall(
        r"install\s+-\S+\s+(?:\d{3,4}\s+)?(\S+)\s+\"\$\{pkgdir\}([^\"]+)\"", joined
    ):
        found[source] = dest.replace("${pkgname}", "sysmanage-agent")
    return found


SERVICE = _unit(ARCH / "sysmanage-agent.service")["Service"]


def test_the_package_installs_the_arch_files_not_another_distros():
    installs = _installs()
    assert "installer/opensuse" not in PKGBUILD.split("package()", 1)[1]
    assert installs["installer/arch/sysmanage-agent.service"] == (
        "/usr/lib/systemd/system/sysmanage-agent.service"
    )
    assert installs["installer/arch/sysmanage-agent.sysusers"] == (
        "/usr/lib/sysusers.d/sysmanage-agent.conf"
    )
    assert installs["installer/arch/sysmanage-agent.tmpfiles"] == (
        "/usr/lib/tmpfiles.d/sysmanage-agent.conf"
    )
    assert installs["installer/arch/sysmanage-agent.sudoers"] == (
        "/etc/sudoers.d/sysmanage-agent"
    )
    for source in installs:
        assert (REPO / source).is_file(), source


def test_the_unit_runs_the_agent_where_the_package_puts_it():
    assert 'install -d "${pkgdir}/usr/lib/${pkgname}"' in PKGBUILD
    assert '"${pkgdir}/usr/lib/${pkgname}/main.py"' in PKGBUILD
    assert SERVICE["WorkingDirectory"] == LIB
    python, script = SERVICE["ExecStart"].split()
    assert script == f"{LIB}/main.py"
    # Arch packages the agent's dependencies for its system Python.
    assert python == "/usr/bin/python3"
    assert f"exec /usr/bin/python3 {LIB}/main.py" in PKGBUILD
    unit = (ARCH / "sysmanage-agent.service").read_text(encoding="utf-8")
    assert "/opt/" not in unit and ".venv" not in unit


def test_the_account_the_unit_runs_as_is_created():
    sysusers = (ARCH / "sysmanage-agent.sysusers").read_text(encoding="utf-8")
    users = [
        line.split()[1]
        for line in sysusers.splitlines()
        if line.strip() and not line.startswith("#") and line.split()[0] == "u"
    ]
    assert SERVICE["User"] in users
    # ``u`` also makes the group of the same name.
    assert SERVICE["Group"] == SERVICE["User"]


def test_the_state_directories_belong_to_the_agent():
    tmpfiles = (ARCH / "sysmanage-agent.tmpfiles").read_text(encoding="utf-8")
    rows = [line.split() for line in tmpfiles.splitlines() if line[:1] in "dz"]
    owned = {row[1]: (row[3], row[4]) for row in rows}
    home = SERVICE["Environment"]
    assert '"HOME=/var/lib/sysmanage-agent"' in home or "HOME=" not in home
    for path in ("/var/lib/sysmanage-agent", "/var/log/sysmanage-agent"):
        assert owned[path] == ("sysmanage-agent", "sysmanage-agent"), path
    # The config the agent reads (enrollment token): its group, not world.
    assert owned["/etc/sysmanage-agent.yaml"] == ("root", "sysmanage-agent")
    assert (
        "backup=('etc/sysmanage-agent.yaml' 'etc/sysmanage-agent-helper.json')"
        in PKGBUILD
    )


def test_the_unit_keeps_what_the_other_linux_units_have():
    for distro in ("ubuntu", "centos", "opensuse"):
        other = _unit(REPO / "installer" / distro / "sysmanage-agent.service")
        other = other["Service"]
        for key in (
            "SupplementaryGroups",
            "AmbientCapabilities",
            "KillMode",
            "RestartPreventExitStatus",
        ):
            assert SERVICE[key] == other[key], (distro, key)
    assert SERVICE["SupplementaryGroups"] == "systemd-journal"


def test_the_sudoers_file_is_the_one_the_allowlist_checks():
    # tests/test_sudoers_allowlist.py checks every file SUDOERS_FILES names.
    assert SUDOERS_FILES["arch"] == "installer/arch/sysmanage-agent.sudoers"
    assert "install -Dm 0440 installer/arch/sysmanage-agent.sudoers" in PKGBUILD


def test_the_helpers_the_sudoers_file_grants_are_shipped():
    sudoers = (ARCH / "sysmanage-agent.sudoers").read_text(encoding="utf-8")
    installs = _installs().values()
    for helper in ("sysmanage-malware-scan", "sysmanage-drill-firewall"):
        if helper in sudoers:
            assert f"/usr/bin/{helper}" in installs, helper


def test_translations_are_compiled_at_build_time():
    # .mo is gitignored, so the release tarball carries only the catalogs.
    assert "msgfmt" in PKGBUILD.split("build()", 1)[1].split("package()", 1)[0]
    assert "'gettext'" in PKGBUILD


def test_srcinfo_lists_the_pkgbuild_dependencies():
    srcinfo = (REPO / "packaging" / "aur" / ".SRCINFO").read_text(encoding="utf-8")
    block = PKGBUILD.split("\ndepends=(", 1)[1].split("\n)", 1)[0]
    block = "\n".join(line.split("#", 1)[0] for line in block.splitlines())
    wanted = set(re.findall(r"'([^']+)'", block))
    listed = set(re.findall(r"^\tdepends = (.+)$", srcinfo, re.MULTILINE))
    assert wanted == listed
