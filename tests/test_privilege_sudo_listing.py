# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A packaged agent cannot read its own sudoers fragment (sudo requires
/etc/sudoers.d to be root-only), so it asks sudo for its grants with
``sudo -n -l``.  Before 2026-10-15 it fell through to ``sudo -n true`` --
never on the allowlist -- and every packaged agent reported itself
unprivileged, which disabled reboot, roles, accounts and more in the UI.
The listing below is RECORDED from a PPA-installed Ubuntu 26.04 agent."""

from pathlib import Path
from unittest.mock import patch

from src.sysmanage_agent.core import agent_privileges as ap

LISTING = (
    Path(__file__).parent / "fixtures" / "privileges" / "ubuntu_sudo_listing.txt"
).read_text()


def _check(listing):
    with patch.object(ap, "_read_sudoers_file", return_value=None), patch.object(
        ap, "_sudo_listing", return_value=listing
    ), patch.object(ap, "_test_sudo_access", return_value=False) as fallback:
        return ap._check_sudoers_privileges("sysmanage-agent"), fallback


def test_the_packaged_ubuntu_allowlist_is_privileged():
    assert ap._parse_sudo_listing(LISTING) == {"apt", "apt-get", "systemctl"}
    privileged, fallback = _check(LISTING)
    assert privileged is True
    fallback.assert_not_called()


def test_a_package_manager_without_service_control_is_not_enough():
    only_apt = "    (ALL) NOPASSWD: /usr/bin/apt, /usr/bin/apt-get\n"
    assert _check(only_apt)[0] is False


def test_rpm_hosts_count_too():
    # constructed text: an RPM allowlist names dnf, never apt
    rpm = (
        "    (ALL) NOPASSWD: /usr/bin/dnf\n"
        "    (ALL) NOPASSWD: /usr/bin/systemctl restart *, /usr/bin/systemctl start *\n"
    )
    assert _check(rpm)[0] is True
    sudoers_file = (
        "sysmanage-agent ALL=(ALL) NOPASSWD: /usr/bin/zypper, /usr/bin/systemctl\n"
    )
    assert ap._grants_suffice(
        ap._parse_sudoers_content(sudoers_file, "sysmanage-agent")
    )


def test_full_sudo_is_privileged():
    assert _check("    (ALL : ALL) NOPASSWD: ALL\n")[0] is True


def test_no_listing_falls_back_to_the_sudo_probe():
    privileged, fallback = _check(None)
    assert privileged is False
    fallback.assert_called_once()


def test_netbsd_allowlist_is_privileged():
    # The NetBSD package's grants (production, 2026-11-30: reported "No").
    netbsd = (
        "    (ALL) NOPASSWD: /usr/pkg/bin/pkgin *\n"
        "    (ALL) NOPASSWD: /usr/sbin/pkg_add *\n"
        "    (ALL) NOPASSWD: /usr/pkg/bin/rsync\n"
        "    (ALL) NOPASSWD: /etc/rc.d/* start\n"
    )
    assert ap._parse_sudo_listing(netbsd) == {"pkgin", "pkg_add", "rc.d"}
    assert _check(netbsd)[0] is True


def test_freebsd_and_alpine_allowlists_are_privileged():
    freebsd = "    (ALL) NOPASSWD: /usr/sbin/pkg *, /usr/sbin/service * restart\n"
    alpine = "    (ALL) NOPASSWD: /sbin/apk *, /sbin/rc-service * start\n"
    assert _check(freebsd)[0] is True
    assert _check(alpine)[0] is True


def test_freebsd_regex_helper_run_is_privileged():
    """28.3 lab proof 2026-12-18: FreeBSD's pkg goes only through the helper's
    ``run``, granted as a regex rule (``^run -- ...$``); the probe read the
    verb as ``^run`` and the agent reported itself unprivileged (no pin, no
    package installs).  Recorded from a FreeBSD 15 package's ``sudo -n -l``."""
    freebsd = (
        "    (ALL) NOPASSWD: /usr/local/sbin/sysmanage-agent-helper ^run -- "
        "(/usr/sbin/)?freebsd-update [A-Za-z0-9 ./_-]+$\n"
        "    (ALL) NOPASSWD: /usr/local/sbin/sysmanage-agent-helper ^run -- "
        "(/usr(/local)?/sbin/)?pkg [A-Za-z0-9 ._@,+~-]+$\n"
        "    (ALL) NOPASSWD: /usr/sbin/service ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63} "
        "(start|stop|restart)$\n"
    )
    assert "sysmanage-agent-helper run" in ap._parse_sudo_listing(freebsd)
    assert _check(freebsd)[0] is True
    # A rule for another verb is not ``run``.
    assert (
        _check("    (ALL) NOPASSWD: /usr/local/sbin/sysmanage-agent-helper ^runx$\n")[0]
        is False
    )


def test_a_pkgsrc_path_is_not_a_package_manager():
    # /usr/pkg/bin/rsync must not count as "pkg".
    listing = "    (ALL) NOPASSWD: /usr/pkg/bin/rsync, /etc/rc.d/* start\n"
    assert _check(listing)[0] is False


def test_netbsd_sudoers_file_is_privileged():
    content = (
        "sysmanage-agent ALL=(ALL) NOPASSWD: /usr/pkg/bin/pkgin *\n"
        "sysmanage-agent ALL=(ALL) NOPASSWD: /etc/rc.d/* restart\n"
    )
    assert ap._grants_suffice(ap._parse_sudoers_content(content, "sysmanage-agent"))


def test_a_missing_sudoers_file_still_asks_sudo(tmp_path):
    # NetBSD: pkgsrc's sudo has no /etc/sudoers.d at all.
    assert ap._read_sudoers_file(str(tmp_path / "absent")) is None
