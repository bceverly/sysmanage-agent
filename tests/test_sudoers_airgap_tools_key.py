# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The server's air-gap repoint pins the SysManage tools repository's key on
openSUSE (server ROADMAP 28.5): it deploys the key to one path, imports it with
``rpm --import`` and refreshes zypper WITHOUT --gpg-auto-import-keys.  The
openSUSE sudoers grants that import at exactly that path and no other."""

from tests.sudoers_rules import allows

KEY = "/etc/pki/rpm-gpg/RPM-GPG-KEY-sysmanage-tools"


def test_the_opensuse_sudoers_admits_the_pinned_key_import():
    assert allows("suse", ["rpm", "--import", KEY])


def test_no_other_key_can_be_imported():
    assert not allows("suse", ["rpm", "--import", "/tmp/evil.asc"])
    assert not allows("suse", ["rpm", "--import", KEY, "/tmp/evil.asc"])
