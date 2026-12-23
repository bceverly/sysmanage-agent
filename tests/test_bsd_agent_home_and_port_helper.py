# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""An unprivileged BSD agent gets a HOME it can write, and the FreeBSD port
installs the malware scan helper its sudoers policy grants.

rc.subr runs the agent with ``su -m``, which keeps the caller's environment:
HOME was "/" at boot, so every command of a deployment plan failed with
"Permission denied: '/.sysmanage-agent'" (the in-flight journal lives under
~/.sysmanage-agent) and the antivirus deploy never started clamd (FreeBSD
lab, 2026-12-22).  The port's sudoers granted /usr/local/sbin/
sysmanage-malware-scan, which the port never installed.
"""

import os
import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
RC_SCRIPTS = (
    "installer/freebsd/sysmanage-agent.rc",
    "packaging/freebsd-ports/sysutils/sysmanage-agent/files/sysmanage-agent.in",
    "installer/netbsd/sysmanage_agent.rc",
)
PORT = REPO / "packaging" / "freebsd-ports" / "sysutils" / "sysmanage-agent"

pytestmark = pytest.mark.skipif(os.name == "nt", reason="BSD rc scripts are sh")


def _home_block(script: str) -> str:
    text = (REPO / script).read_text(encoding="utf-8")
    match = re.search(
        r'^if \[ "\$\{sysmanage_agent_user\}" != "root" \]; then\n.*?^fi\n',
        text,
        re.M | re.S,
    )
    assert match, f"{script} sets no HOME for the agent's account"
    return match.group(0)


def _home_after(script: str, user: str, extra: str = "") -> str:
    shell = (
        f"HOME=/; sysmanage_agent_user={user}; "
        "sysmanage_agent_dbpath=/var/db/sysmanage-agent/agent.db; "
        f'{extra}{_home_block(script)}printf %s "$HOME"'
    )
    return subprocess.run(
        ["sh", "-c", shell], capture_output=True, text=True, check=True
    ).stdout


@pytest.mark.parametrize("script", RC_SCRIPTS)
def test_the_agents_account_gets_its_state_directory_as_home(script):
    assert _home_after(script, "sysmanage-agent") == "/var/db/sysmanage-agent"


@pytest.mark.parametrize("script", RC_SCRIPTS)
def test_a_root_agent_keeps_roots_home_and_its_quarantine(script):
    assert _home_after(script, "root") == "/"


@pytest.mark.parametrize("script", RC_SCRIPTS)
def test_an_operator_can_name_the_home(script):
    extra = "sysmanage_agent_home=/srv/agent-home; "
    assert _home_after(script, "sysmanage-agent", extra) == "/srv/agent-home"


@pytest.mark.parametrize("script", RC_SCRIPTS)
def test_home_is_exported_before_the_agent_starts(script):
    text = (REPO / script).read_text(encoding="utf-8")
    # Top-level code: it runs before run_rc_command starts the agent.
    assert text.index(_home_block(script)) < text.rindex("run_rc_command")


def test_the_port_installs_the_malware_scan_helper_its_sudoers_grants():
    sudoers = (REPO / "installer" / "freebsd" / "sysmanage-agent.sudoers").read_text(
        encoding="utf-8"
    )
    assert "/usr/local/sbin/sysmanage-malware-scan" in sudoers
    makefile = " ".join((PORT / "Makefile").read_text(encoding="utf-8").split())
    assert (
        "${INSTALL_SCRIPT} ${WRKSRC}/installer/common/malware-scan \\ "
        "${STAGEDIR}${PREFIX}/sbin/sysmanage-malware-scan"
    ) in makefile
    plist = (PORT / "pkg-plist").read_text(encoding="utf-8").splitlines()
    assert "sbin/sysmanage-malware-scan" in plist


OPENBSD_RC_SCRIPTS = (
    "installer/openbsd/files/sysmanage_agent.rc",
    "packaging/openbsd-ports/sysutils/sysmanage-agent/pkg/sysmanage-agent.rc",
)


def _openbsd_start_env(script: str, user: str) -> str:
    """The command rc_start hands rc_exec, rc.subr stubbed out."""
    text = (REPO / script).read_text(encoding="utf-8")
    start = re.search(r"^rc_start\(\) \{\n.*?^\}\n", text, re.M | re.S).group(0)
    program = (
        "rc_exec() { printf '%s\\n' \"$*\"; }\n"
        f"daemon_user={user}\n"
        "SYSMANAGE_CONFIG=/etc/sysmanage-agent.yaml\n"
        "SYSMANAGE_DB_PATH=/var/db/sysmanage-agent/agent.db\n"
        "SYSMANAGE_LOG_DIR=/var/log/sysmanage-agent\n"
        "daemon=python3\n" + start + "rc_start\n"
    )
    return subprocess.run(
        ["sh", "-c", program], capture_output=True, text=True, check=True
    ).stdout


@pytest.mark.parametrize("script", OPENBSD_RC_SCRIPTS)
def test_an_openbsd_agent_account_gets_its_state_directory_as_home(script):
    # rc.subr's "su -l" sets the account's own HOME (/nonexistent).
    assert "env HOME=/var/db/sysmanage-agent " in _openbsd_start_env(
        script, "_sysmanage"
    )


@pytest.mark.parametrize("script", OPENBSD_RC_SCRIPTS)
def test_a_root_openbsd_agent_keeps_roots_home(script):
    assert "env HOME=/root " in _openbsd_start_env(script, "root")


def test_the_openbsd_port_defaults_to_an_account_that_exists():
    # The port creates no _sysmanage account and ships no doas policy.
    text = (REPO / OPENBSD_RC_SCRIPTS[1]).read_text(encoding="utf-8")
    assert not re.search(r"^daemon_user=", text, re.M)
