# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""28.2 argument injection: the storage argvs that put a repository path
where find / restate / chown read options refuse anything that is not an
absolute plain path (find has no portable ``--``)."""

import pytest

from src.sysmanage_agent.backup import storage_prepare, storage_retire

BAD = ["-delete", "--help", "relative/path", "", "/x\nfoo", "/x\x00y", None]


@pytest.mark.parametrize("bad", BAD)
def test_find_and_restate_argvs_refuse_a_non_absolute_path(bad):
    with pytest.raises(ValueError):
        storage_prepare.peek_argv(bad)
    with pytest.raises(ValueError):
        storage_prepare.init_argv("/usr/bin/restate", bad, None)
    with pytest.raises(ValueError):
        storage_prepare.init_owner_argv(bad, "restate")
    if bad is None or not str(bad).startswith("/"):
        with pytest.raises(ValueError):
            storage_retire.probe_argv(bad)


def test_chown_refuses_an_owner_that_reads_as_an_option():
    with pytest.raises(ValueError):
        storage_prepare.init_owner_argv("/srv/backups/h", "--reference=/etc/shadow")


def test_good_paths_still_build():
    assert storage_prepare.peek_argv("/srv/backups/h")[1] == "/srv/backups/h"
    assert storage_retire.probe_argv("/srv/backups/h")[1] == "/srv/backups/h"
    argv = storage_prepare.init_argv("/usr/bin/restate", "/srv/b", "KEY")
    assert argv == ["/usr/bin/restate", "init", "--encrypt-to", "KEY", "/srv/b"]
