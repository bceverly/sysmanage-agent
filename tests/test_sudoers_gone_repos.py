# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups of hosts that are gone (server ROADMAP 28.24): NO sudoers file
lets the agent's account run restate repos or restate destroy, in any form.

They were trailing-wildcard rules (``restate --json repos *``, ``restate
--json [--dry-run] [--even-protected] destroy *``) until 2026-12-14: sudo's
``*`` matches spaces and restate's getopt permutes its arguments, so the
account could add ``--even-protected`` anywhere, or ``--result FILE`` (which
restate writes as root) -- even through the "read-only" repos rule.  A sudo
agent now goes through its root helper (installer/common/agent-helper-repos),
which builds every argv from the server's signed command; the restate-proxy
reload it did through its own rule went there too."""

from pathlib import Path

import pytest

from src.sysmanage_agent.backup import gone_repos as gone
from tests.sudoers_rules import allows

ROOT = "/srv/backups/restate"
REPO = "/srv/backups/restate/host-a"
RID = "0123456789abcdef0123456789abcdef"
SUDOERS = Path(__file__).resolve().parent.parent / "installer"

# Alpine is not a family of tests/sudoers_rules (its file is checked line by
# line below).
FAMILIES = ("debian", "rhel", "suse", "arch", "freebsd", "netbsd")
RESTATES = ("/usr/sbin/restate", "/usr/local/sbin/restate", "/usr/pkg/sbin/restate")
FILES = [
    "ubuntu/sysmanage-agent.sudoers",
    "centos/sysmanage-agent.sudoers",
    "opensuse/sysmanage-agent.sudoers",
    "arch/sysmanage-agent.sudoers",
    "alpine/sysmanage-agent.sudoers",
    "freebsd/sysmanage-agent.sudoers",
    "netbsd/sysmanage_agent.sudoers",
]


def _forms(restate):
    yield gone.repos_argv(restate, ROOT)
    for even_protected in (False, True):
        for dry_run in (False, True):
            yield gone.destroy_argv(restate, REPO, RID, even_protected, dry_run)
    # What the wildcard rules let through.
    yield [restate, "--json", "repos", ROOT, "--result", "/etc/sudoers.d/x"]
    yield [restate, "--json", "repos", "--result=/etc/shadow", ROOT]
    yield [restate, "--json", "destroy", REPO, "--confirm", RID, "--even-protected"]
    yield [restate, "--json", "destroy", REPO, "--confirm", RID, "--result", "/etc/x"]


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("restate", RESTATES)
def test_no_restate_repos_or_destroy_through_sudo(family, restate):
    for argv in _forms(restate):
        assert not allows(family, argv), (family, argv)


@pytest.mark.parametrize("family", ["debian", "rhel", "suse", "arch"])
def test_no_proxy_reload_rule_either(family):
    for systemctl in ("/usr/bin/systemctl", "/bin/systemctl"):
        assert not allows(family, [systemctl, "reload", "restate-proxy.service"])


@pytest.mark.parametrize("relative", FILES)
def test_no_rule_line_names_repos_or_destroy(relative):
    for line in (SUDOERS / relative).read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#") or "restate" not in line:
            continue
        assert " repos " not in line and " destroy " not in line, line
        assert "--even-protected" not in line and "--json" not in line, line
