# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every SysManage program a package's sudoers (or doas) policy grants is a
file that package installs, with the root helper's parts beside it.

The FreeBSD port's sudoers granted /usr/local/sbin/sysmanage-agent-helper
(16 lines), sysmanage-drill-firewall and sysmanage-malware-scan, and the
port installed none of them: every grant ran a missing file (lab,
2026-12-22).  The release packages installed them; nothing checked the port.
"""

import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
COMMON = REPO / "installer" / "common"
FREEBSD_PORT = REPO / "packaging" / "freebsd-ports" / "sysutils" / "sysmanage-agent"
OPENBSD_PORT = REPO / "packaging" / "openbsd-ports" / "sysutils" / "sysmanage-agent"
NETBSD_PKGSRC = REPO / "packaging" / "netbsd-pkgsrc" / "sysutils" / "sysmanage-agent"

# A granted SysManage program: an absolute path ending in sysmanage-<word>.
_GRANTED = re.compile(r"(/usr/(?:local/|pkg/)?s?bin/sysmanage-[a-z0-9-]+)")

# (policy file, recipe that installs the package's files)
RELEASE_PACKAGES = (
    ("installer/ubuntu/sysmanage-agent.sudoers", "installer/ubuntu/debian/rules"),
    (
        "installer/centos/sysmanage-agent.sudoers",
        "installer/centos/sysmanage-agent.spec",
    ),
    (
        "installer/opensuse/sysmanage-agent.sudoers",
        "installer/opensuse/sysmanage-agent.spec",
    ),
    ("installer/arch/sysmanage-agent.sudoers", "packaging/aur/PKGBUILD"),
    ("installer/alpine/sysmanage-agent.sudoers", "installer/alpine/APKBUILD"),
    ("installer/freebsd/sysmanage-agent.sudoers", "Makefile"),
    ("installer/netbsd/sysmanage_agent.sudoers", "installer/netbsd/make_package.py"),
    ("installer/openbsd/files/sysmanage_agent.doas", "installer/openbsd/Makefile"),
)


def _granted(policy: pathlib.Path) -> set:
    names = set()
    for line in policy.read_text(encoding="utf-8").splitlines():
        if not line.lstrip().startswith("#"):
            names.update(_GRANTED.findall(line))
    return names


def _helper_parts() -> list:
    return sorted(
        path.name[len("agent-helper-") :]
        for path in COMMON.glob("agent-helper-*")
        if path.is_file() and "." not in path.name
    )


def test_the_helper_has_parts_to_install():
    assert {"crypto", "plan", "run"} <= set(_helper_parts())


def test_the_freebsd_port_lists_every_program_its_sudoers_grants():
    plist = (FREEBSD_PORT / "pkg-plist").read_text(encoding="utf-8").splitlines()
    granted = _granted(REPO / "installer" / "freebsd" / "sysmanage-agent.sudoers")
    assert granted, "the sweep found no granted program"
    missing = sorted(
        path for path in granted if path[len("/usr/local/") :] not in plist
    )
    assert not missing, f"granted by the port's sudoers, not in pkg-plist: {missing}"


def test_the_freebsd_port_installs_every_file_its_plist_names():
    makefile = (FREEBSD_PORT / "Makefile").read_text(encoding="utf-8")
    plist = (FREEBSD_PORT / "pkg-plist").read_text(encoding="utf-8").splitlines()
    for entry in plist:
        if entry.startswith("sbin/sysmanage-agent-helper-"):
            part = entry.rsplit("-", 1)[1]
            loop = re.search(r"^\.for part in (.*)$", makefile, re.M)
            assert loop and part in loop.group(1).split(), entry
        elif entry.startswith(("sbin/", "etc/")) or entry.startswith("@sample etc/"):
            assert "${PREFIX}/" + entry.split()[-1] in makefile, entry


def test_the_freebsd_port_carries_every_helper_part():
    plist = (FREEBSD_PORT / "pkg-plist").read_text(encoding="utf-8").splitlines()
    for part in _helper_parts():
        assert f"sbin/sysmanage-agent-helper-{part}" in plist, part
    assert "@sample etc/sysmanage-agent-helper.json.sample" in plist


def test_the_freebsd_port_runs_its_python_helpers_on_its_own_python():
    makefile = (FREEBSD_PORT / "Makefile").read_text(encoding="utf-8")
    for source, target in (
        ("agent-helper", "sysmanage-agent-helper"),
        ("drill-firewall-pf", "sysmanage-drill-firewall"),
    ):
        assert (
            "${SED} -e '1s|.*|#!${PYTHON_CMD} -IS|' "
            f"${{WRKSRC}}/installer/common/{source} \\\n"
            f"\t\t> ${{STAGEDIR}}${{PREFIX}}/sbin/{target}"
        ) in makefile


def test_the_freebsd_port_makes_the_agents_credential_directory():
    plist = (FREEBSD_PORT / "pkg-plist").read_text(encoding="utf-8").splitlines()
    assert "@dir(sysmanage-agent,sysmanage-agent,0700) /etc/sysmanage-agent" in plist


@pytest.mark.parametrize("policy,recipe", RELEASE_PACKAGES)
def test_every_release_package_installs_what_its_policy_grants(policy, recipe):
    text = (REPO / recipe).read_text(encoding="utf-8")
    granted = _granted(REPO / policy)
    assert granted, policy
    missing = sorted(path for path in granted if path.rsplit("/", 1)[1] not in text)
    assert not missing, f"{policy} grants, {recipe} never installs: {missing}"
    if any(path.endswith("/sysmanage-agent-helper") for path in granted):
        for part in _helper_parts():
            assert f"helper-{part}" in text or f'"{part}"' in text, (recipe, part)


@pytest.mark.parametrize("port", (OPENBSD_PORT, NETBSD_PKGSRC))
def test_the_other_ports_grant_nothing_they_do_not_install(port):
    # Neither ships a sudoers or doas policy (both run the agent as root), so
    # neither may name a granted program it does not carry.
    for path in port.rglob("*"):
        if path.is_file():
            assert not _GRANTED.findall(path.read_text(encoding="utf-8")), path
