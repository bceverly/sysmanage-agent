# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Packaged OpenBSD, NetBSD, macOS and Windows agents know their version.

Before 2026-11-30 only dpkg, rpm and FreeBSD's pkg were asked, so every one
of these hosts reported "unknown" to production."""

from src.sysmanage_agent.core import version as ver


def _only(answers):
    """A _try_run that answers the listed argv[0]s and fails everything else."""

    def run(argv):
        return answers.get(argv[0])

    return run


def test_openbsd_pkg_info(monkeypatch):
    monkeypatch.setattr(
        ver,
        "_try_run",
        _only({"/usr/sbin/pkg_info": "inst:sysmanage-agent-3.15.0.23p0"}),
    )
    assert ver._from_os_package_manager() == "3.15.0.23p0"


def test_netbsd_pkg_info(monkeypatch):
    monkeypatch.setattr(
        ver, "_try_run", _only({"/usr/sbin/pkg_info": "sysmanage-agent-3.15.0.23"})
    )
    assert ver._from_os_package_manager() == "3.15.0.23"


def test_another_package_name_is_not_ours(monkeypatch):
    monkeypatch.setattr(
        ver, "_try_run", _only({"/usr/sbin/pkg_info": "inst:other-1.0"})
    )
    assert ver._from_pkg_info() is None


def test_macos_receipt(monkeypatch):
    receipt = "package-id: com.sysmanage.agent\nversion: 3.15.0.23\nvolume: /\n"
    monkeypatch.setattr(ver, "_try_run", _only({"/usr/sbin/pkgutil": receipt}))
    assert ver._from_os_package_manager() == "3.15.0.23"


def test_nothing_installed_is_none(monkeypatch):
    monkeypatch.setattr(ver, "_try_run", _only({}))
    monkeypatch.setattr(ver, "_from_windows_registry", lambda: None)
    assert ver._from_os_package_manager() is None


def test_windows_registry_off_windows_is_none():
    # winreg exists only on Windows; elsewhere the lookup quietly declines.
    import sys  # pylint: disable=import-outside-toplevel

    if sys.platform != "win32":
        assert ver._from_windows_registry() is None


def test_the_pattern_is_one_openbsd_accepts(monkeypatch):
    """t480, 2026-12-01: OpenBSD's pkg_info reads -e as a regex, refused
    "sysmanage-agent-[0-9]*" and the agent reported "unknown"."""
    seen = []

    def run(argv):
        seen.append(argv)
        return "inst:sysmanage-agent-helper-1.0\ninst:sysmanage-agent-3.15.0.28p0"

    monkeypatch.setattr(ver, "_try_run", run)
    assert ver._from_pkg_info() == "3.15.0.28p0"
    assert "[" not in seen[0][-1]
