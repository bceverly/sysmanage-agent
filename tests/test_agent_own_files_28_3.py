# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own files (ROADMAP 28.3), on every package format.

The configuration is root's and only readable by the agent (so neither the
agent's account nor a server commanding it can change what the host
accepts); the database and logs belong to the agent and no other local
user; the key directory is the agent's alone.  Each installer applies that
on every install AND upgrade, so existing hosts are corrected too.
"""

import pathlib
import re

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parents[1]
INSTALLER = REPO / "installer"


def _read(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "script",
    [
        "installer/ubuntu/debian/postinst",
        "installer/centos/sysmanage-agent.spec",
        "installer/opensuse/sysmanage-agent.spec",
    ],
)
def test_linux_packages_make_the_configuration_roots_on_every_run(script):
    text = _read(script)
    # Never the agent's own any more.
    assert "chown sysmanage-agent:sysmanage-agent /etc/sysmanage-agent.yaml" not in text
    # Outside the "create it" branch, so an upgrade corrects an existing one.
    fix = re.search(
        r"if \[ -f /etc/sysmanage-agent\.yaml \]; then\s+"
        r"chown root:sysmanage-agent /etc/sysmanage-agent\.yaml\s+"
        r"chmod 640 /etc/sysmanage-agent\.yaml",
        text,
    )
    assert fix, script
    for line in (
        "chmod 750 /var/lib/sysmanage-agent",
        "chmod 750 /var/log/sysmanage-agent",
        "chmod 700 /etc/sysmanage-agent",
    ):
        assert line in text, (script, line)
    assert "chmod 755 /var/lib/sysmanage-agent" not in text


def test_arch_tmpfiles_set_every_one_of_the_agents_paths():
    rows = {
        row[1]: row
        for row in (
            line.split()
            for line in _read("installer/arch/sysmanage-agent.tmpfiles").splitlines()
            if line[:1] in "dz"
        )
    }
    assert rows["/var/lib/sysmanage-agent"][2:5] == [
        "0750",
        "sysmanage-agent",
        "sysmanage-agent",
    ]
    assert rows["/var/log/sysmanage-agent"][2] == "0750"
    assert rows["/etc/sysmanage-agent"][2:5] == [
        "0700",
        "sysmanage-agent",
        "sysmanage-agent",
    ]
    assert rows["/etc/sysmanage-agent.yaml"][2:5] == ["0640", "root", "sysmanage-agent"]


def test_alpine_root_agent_keeps_its_configuration_and_keys_from_other_users():
    text = _read("installer/alpine/sysmanage-agent.initd")
    assert 'chmod 0644 "$SYSMANAGE_CONFIG"' not in text
    assert 'chmod 0600 "$SYSMANAGE_CONFIG"' in text
    assert (
        "checkpath --directory --mode 0700 --owner root:root /etc/sysmanage-agent"
        in text
    )


def test_freebsd_fixes_whichever_configuration_file_is_real():
    text = _read("installer/freebsd/post-install.sh")
    loop = text[text.index('for f in /etc/sysmanage-agent.yaml "$CONF"; do') :]
    assert 'chown root:sysmanage-agent "$f"' in loop
    assert 'chmod 0640 "$f"' in loop
    assert '[ ! -L "$f" ]' in loop


def test_netbsd_configuration_and_directories():
    text = _read("installer/netbsd/+INSTALL")
    assert "chown root:sysmanage-agent /etc/sysmanage-agent.yaml" in text
    assert "chmod 700 /etc/sysmanage-agent" in text
    assert "chmod 750 /var/log/sysmanage-agent" in text


def test_openbsd_root_agent_configuration_is_roots_alone():
    text = _read("installer/openbsd/files/sysmanage_agent.rc")
    assert "chmod 0644 ${SYSMANAGE_CONFIG}" not in text
    assert "chown root:wheel ${SYSMANAGE_CONFIG}" in text


def test_openbsd_sysmanage_agent_reads_its_configuration_and_owns_its_state():
    """28.3 lab proof 2026-12-18: run as _sysmanage, the agent could not read
    the root:wheel 0600 configuration nor create /etc/sysmanage-agent."""
    text = _read("installer/openbsd/files/sysmanage_agent.rc")
    assert "_owner=${daemon_user:-root}" in text
    assert "chown root:${_group} ${SYSMANAGE_CONFIG}" in text
    assert "chmod 0640 ${SYSMANAGE_CONFIG}" in text
    assert "install -d -o ${_owner} -g ${_group} -m 0700 /etc/sysmanage-agent" in text
    assert "[ ! -L ${SYSMANAGE_CONFIG} ]" in text


def test_openbsd_sample_configuration_is_roots_alone():
    """28.3 (2026-12-22): the example's copy in /etc came out world-readable;
    filled in, it holds the server and its enrollment token."""
    lines = _read("installer/openbsd/pkg/PLIST").splitlines()
    sample = lines.index("@sample ${SYSCONFDIR}/sysmanage-agent-system.yaml")
    before = lines[sample - 3 : sample]
    assert before == ["@mode 0600", "@owner root", "@group wheel"]
    assert lines[sample - 4].endswith("/sysmanage-agent-system.yaml")


def test_netbsd_pidfile_is_written_by_root_not_the_agent():
    """28.3 (2026-12-22): the agent's account wrote the pidfile root's
    ``stop`` signals.  Root writes it now, in /var/run, and only for a
    process of the agent's account running the agent's Python."""
    text = _read("installer/netbsd/sysmanage_agent.rc")
    assert ': ${sysmanage_agent_pidfile:="/var/run/sysmanage_agent.pid"}' in text
    start = text.split("sysmanage_agent_start()", 1)[1].split("\n}\n", 1)[0]
    inside_su = start.split("su -m", 1)[1].split('"\n', 1)[0]
    assert "${pidfile}" not in inside_su
    assert "> ${sysmanage_agent_handoff}" in inside_su
    assert "ps -o uid= -p ${_pid}" in start
    assert '"${_cmd%% *}" = "${procname}"' in start
    assert start.rstrip().endswith("(umask 022; echo ${_pid} > ${pidfile})")


def test_macos_postinstall_closes_the_database_and_configuration():
    text = _read("Makefile")
    assert "'chmod 700 /var/lib/sysmanage-agent' \\" in text
    assert "'chmod 755 /var/lib/sysmanage-agent' \\" not in text
    assert "chmod 600 /etc/sysmanage-agent.yaml" in text


def test_windows_restricts_programdata_to_system_and_administrators():
    text = _read("installer/windows/install.ps1")
    assert (
        '/inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"'
        in text
    )
    assert "/reset /T /C /Q" in text


@pytest.mark.parametrize("distro", ["ubuntu", "centos", "opensuse", "arch"])
def test_the_units_say_why_each_sandbox_option_is_not_set(distro):
    unit = _read(f"installer/{distro}/sysmanage-agent.service")
    settings = [
        line.split("=", 1)[0]
        for line in unit.splitlines()
        if line and not line.startswith("#") and "=" in line
    ]
    # sudo is how the agent reaches root: none of these may be set.
    for option in (
        "NoNewPrivileges",
        "CapabilityBoundingSet",
        "ProtectSystem",
        "SystemCallFilter",
        "LockPersonality",
        "RestrictNamespaces",
        "ProtectKernelModules",
        "PrivateDevices",
    ):
        assert option not in settings, (distro, option)
        assert option in unit, (distro, option, "explained in a comment")
    assert "PrivateTmp" in settings and "ProtectHome" in settings


def _examples():
    return sorted(
        list(INSTALLER.glob("*/sysmanage-agent*.yaml.example"))
        + list(INSTALLER.glob("*/config.yaml.example"))
        + [REPO / "sysmanage-agent-system.yaml"]
    )


@pytest.mark.parametrize(
    "path", _examples(), ids=lambda p: p.parent.name + "/" + p.name
)
def test_every_example_configuration_shows_how_to_narrow_it(path):
    text = path.read_text(encoding="utf-8")
    assert "# command_policy:\n#   allow: all\n" in text
    assert "# allow: [inventory]" in text
    assert "# allow: [inventory, updates]" in text
    # Commented out: the default (everything) stays the default.
    assert "command_policy" not in (yaml.safe_load(text) or {})
