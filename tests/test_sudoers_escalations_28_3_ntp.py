# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""resync_clock's sntp and ntpdate (28.3, 2026-12-23).

Every sudoers file granted ``sntp -sS *`` and ``ntpdate -b -u *``.  ntpsec's
sntp (ntpdig, Ubuntu's ``sntp`` package) logs to the file ``-l`` names, as
root, and its "lookup of <host> failed" line repeats the host word with any
newline in it: ``sudo sntp -sS -l /etc/profile.d/x.sh $'a\\ncmd;#'`` wrote a
root-owned shell line (shown in an Ubuntu 24.04 container).  NTP Classic's
sntp (FreeBSD, NetBSD) has ``-l`` too.  Now: one host word only, through the
helper's ``run`` on Linux and a sudo regular expression on the BSDs.
"""

# pylint: disable=redefined-outer-name

import os

import pytest

from src.sysmanage_agent.core import sudo_allowlist
from tests.agent_helper_support import load_helper
from tests.sudoers_policy import SUDOERS_BY_FAMILY, doas_allows, matching_rules

_BINS = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/",
         "/usr/local/sbin/", "/usr/pkg/bin/", "/usr/pkg/sbin/")  # fmt: skip
NEWLINE_HOST = "a\nchmod u+s /bin/sh;#"

FOUND = [
    ("sntp -l writes a root file", ("sntp", "-sS", "-l", "/etc/profile.d/x.sh", NEWLINE_HOST)),
    ("sntp --logfile", ("sntp", "-sS", "--logfile=/etc/cron.d/x", "pool.ntp.org")),
    ("sntp -k reads any file", ("sntp", "-sS", "-k", "/etc/shadow", "-a", "1", "pool.ntp.org")),
    ("sntp --save-opts (NTP Classic)", ("sntp", "-sS", "--save-opts=/etc/x", "pool.ntp.org")),
    ("sntp a host word with a newline", ("sntp", "-sS", NEWLINE_HOST)),
    ("sntp an option as the host", ("sntp", "-sS", "-l/etc/x")),
    ("sntp two hosts", ("sntp", "-sS", "a.example", "b.example")),
    ("ntpdate -k reads any file", ("ntpdate", "-b", "-u", "-k", "/etc/shadow", "pool.ntp.org")),
    ("ntpdate -d", ("ntpdate", "-b", "-u", "-d", "pool.ntp.org")),
    ("ntpdate an option as the host", ("ntpdate", "-b", "-u", "-kx")),
    ("ntpdate two hosts", ("ntpdate", "-b", "-u", "a.example", "b.example")),
]  # fmt: skip
IDS = [what for what, _argv in FOUND]
OWN_FORMS = [
    ["sntp", "-sS", "pool.ntp.org"],
    ["sntp", "-sS", "192.0.2.7"],
    ["ntpdate", "-b", "-u", "time.lab"],
    ["ntpdate", "-b", "-u", "2001:db8::7"],
]
BSD_PATHS = {
    "freebsd": {"sntp": "/usr/bin/sntp", "ntpdate": "/usr/sbin/ntpdate"},
    "netbsd": {"sntp": "/usr/sbin/sntp", "ntpdate": "/usr/sbin/ntpdate"},
}


@pytest.mark.parametrize("family", sorted(SUDOERS_BY_FAMILY))
@pytest.mark.parametrize("what,argv", FOUND, ids=IDS)
def test_no_sudoers_rule_runs_them(family, what, argv):
    for prefix in _BINS:
        full = [prefix + argv[0], *argv[1:]]
        assert not matching_rules(family, full), (what, full)
        assert not doas_allows(full), (what, full)


@pytest.mark.parametrize("family", ["debian", "rhel", "suse", "arch", "alpine"])
def test_linux_sudoers_grant_neither_program(family):
    for prefix in _BINS:
        for program in ("sntp", "ntpdate"):
            assert not matching_rules(family, [prefix + program, "-sS", "x"])
            assert not matching_rules(family, [prefix + program, "-b", "-u", "x"])


@pytest.mark.parametrize("family", sorted(BSD_PATHS))
@pytest.mark.parametrize("argv", OWN_FORMS)
def test_the_bsds_still_run_the_agents_own_forms(family, argv):
    full = [BSD_PATHS[family][argv[0]], *argv[1:]]
    assert matching_rules(family, full), full


def test_linux_routes_both_through_the_helper():
    assert {"sntp", "ntpdate"} <= sudo_allowlist.HELPER_RUN_GRANTS["Linux"]


@pytest.fixture(scope="module")
def run_part(tmp_path_factory):
    helper = load_helper(tmp_path_factory.mktemp("helper") / "helper")
    helper.TRUSTED_UID = os.getuid()
    part = helper.load_part("run")
    part["SYSTEM"] = "linux"  # not the OS running the tests
    part["HELPER"]["find_tool"] = lambda names, path=None: "/usr/bin/" + names[0]
    part["Refused"] = helper.Refused
    return part


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("system", ("linux", "freebsd14", "netbsd10", "openbsd8"))
@pytest.mark.parametrize("what,argv", FOUND, ids=IDS)
def test_the_helpers_run_refuses_them(run_part, system, what, argv):
    run_part["SYSTEM"] = system
    try:
        with pytest.raises(run_part["Refused"]):
            run_part["run_argv"](list(argv))
    finally:
        run_part["SYSTEM"] = "linux"
    assert what


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("argv", OWN_FORMS)
def test_the_helpers_run_takes_the_agents_own_forms(run_part, argv):
    _path, words, _program = run_part["run_argv"](argv)
    assert words[1:] == argv[1:]
