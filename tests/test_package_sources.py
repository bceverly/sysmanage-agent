# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every enabled package source a host installs from (server 27.2): a
restore drill's sandbox may reach these and nothing else."""

from src.sysmanage_agent.collection import package_sources as ps

FILES = {
    "/etc/apt/sources.list": (
        "# deb http://commented.example/ubuntu noble main\n"
        "deb http://us.archive.ubuntu.com/ubuntu noble main\n"
        "deb [arch=amd64 signed-by=/k.gpg] https://ppa.example.com/x noble main\n"
        "deb-src [trusted=yes] http://src.example.org/u noble main\n"
    ),
    "/etc/apt/sources.list.d/ubuntu.sources": (
        "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/ http://mirror.lab/ubuntu\n"
        "Suites: resolute\nComponents: main\n\n"
        "Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: resolute-security\n\n"
        "Enabled: no\nTypes: deb\nURIs: http://disabled.example/ubuntu\n"
    ),
    "/etc/yum.repos.d/epel.repo": (
        "[epel]\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel\nenabled=1\n"
        "[epel-testing]\nbaseurl=http://off.example/epel\nenabled=0\n"
    ),
    "/etc/zypp/repos.d/oss.repo": "[oss]\nbaseurl=http://download.opensuse.org/oss\n",
}


def _listing(pattern):
    head, _sep, tail = pattern.rpartition("*")
    return [p for p in FILES if p.startswith(head) and p.endswith(tail)]


def test_every_enabled_source_and_no_disabled_one():
    found = ps.collect(FILES.get, _listing)
    urls = [f["url"] for f in found]
    assert "http://us.archive.ubuntu.com/ubuntu" in urls
    assert "https://ppa.example.com/x" in urls and "http://src.example.org/u" in urls
    assert (
        "http://archive.ubuntu.com/ubuntu/" in urls
        and "http://mirror.lab/ubuntu" in urls
    )
    assert "http://security.ubuntu.com/ubuntu/" in urls
    assert "https://mirrors.fedoraproject.org/metalink?repo=epel" in urls
    assert "http://download.opensuse.org/oss" in urls
    for gone in ("commented.example", "disabled.example", "off.example"):
        assert not any(gone in url for url in urls)
    assert {f["kind"] for f in found} == {"apt", "dnf", "zypper"}


def test_a_host_without_package_files_reports_none():
    assert not ps.collect(lambda path: None, lambda pattern: [])
