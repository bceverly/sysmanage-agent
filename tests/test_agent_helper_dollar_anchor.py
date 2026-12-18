# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.2: the root helper's name checks ended in ``$``, which also
matches before a final newline, so ``"<uuid>-1.key\\n"`` passed as a file
the helper may write or remove.  They end in ``\\Z`` now: the good name
still passes, the same name with a final newline does not."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import os

import pytest

from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")

U = "0f8fad5b-d9cb-469f-a165-70867728950e"

# (part, name, good value)
NAMED = [
    ("files", "KEY_NAME", U + "-1.key"),
    ("files", "RUN_DIR", "/etc/restate/clone/" + U),
    ("files", "REPO_FILE", "docker.list"),
    ("files", "RM_OPTION", "-rf"),
    ("files", "POOL", "rpool"),
    ("files", "DATASET", "rpool/backup"),
    ("files", "SEAL", "sysmanage-" + U),
    ("files", "OFFSITE", "sysmanage-offsite-20261217T120000Z"),
    ("backup", "KEY_NAME", U + "-1.key"),
    ("backup", "RUN_DIR", "/etc/restate/transfer/" + U),
    ("backup", "CLOUD_ACCOUNT", "icloud-0123abcd"),
    ("repos", "_ID", "b" * 32),
    ("repos", "_NAME", "web01"),
    ("repos", "_DATASET", "tank/restate/web01"),
    ("repos", "_GRANT", "client1.conf"),
]

# (part, directory, good name) for the families of files a plan may touch
FAMILY = [
    ("files", "/etc/restate/jobs.d", U + ".nightly.conf"),
    ("files", "/etc/restate/keys", U + ".trusted.asc"),
    ("files", "/etc/restate/rules.d", U + ".self.rules"),
    ("files", "/etc/restate/tokens", U + ".token"),
    ("files", "/etc/restate/proxy-ca", U + ".pem"),
    ("files", "/etc/restate/proxy.d", "client1.conf"),
    ("files", "/var/lib/pacman", "db.lck"),
]


def _part(helper, name):
    return helper.load_part(name)


@pytest.mark.parametrize("part,name,good", NAMED)
def test_a_final_newline_is_refused(helper, part, name, good):
    pattern = _part(helper, part)[name]
    assert pattern.match(good)
    assert not pattern.match(good + "\n")


@pytest.mark.parametrize("part,directory,good", FAMILY)
def test_family_names_refuse_a_final_newline(helper, part, directory, good):
    families = dict(_part(helper, part)["FAMILIES"])
    assert families[directory].match(good)
    assert not families[directory].match(good + "\n")


def test_run_files_refuse_a_final_newline(helper):
    run_files = _part(helper, "files")["RUN_FILES"]
    assert run_files["clone"].match("token") and not run_files["clone"].match("token\n")
    assert not run_files["transfer"].match("signer.asc\n")
