# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's host-change part (installer/common/agent-helper-ops)
under test: the part loaded once with every fixed path moved into a
temporary tree, every program (snap, useradd, pw, findmnt) a recording stub,
and a server that signs commands the helper checks under its pin."""

# pylint: disable=redefined-outer-name  # pytest fixtures

import json
import os
from types import SimpleNamespace

import pytest

from tests.agent_helper_files_support import HOST, sign

PATHS = ("FSTAB", "GRUB", "UFW_DEFAULT", "UFW_BEFORE", "SYSCTL_DROP_IN", "APT_DIR",
         "OS_RELEASE", "SHELLS", "RC_D", "RC_EXAMPLES", "RC_CONF", "FREEBSD_REPOS")  # fmt: skip


class Stub:
    """Programs: argv recorded, answers scripted."""

    def __init__(self):
        self.calls = []
        self.exit = 0
        self.stdout = ""

    def __call__(self, argv, seconds=600):
        del seconds
        self.calls.append(list(argv))
        return {"exit_code": self.exit, "stdout": self.stdout, "stderr": ""}


def _move(part, base):
    for name in PATHS:
        part[name] = str(base) + part[name]
    part["REPO_DIRS"] = [str(base) + d for d in part["REPO_DIRS"]]
    part["REPO_FILES"] = [str(base) + f for f in part["REPO_FILES"]]
    part["OWNER"] = (os.getuid(), os.getgid())
    for name in ("GRUB", "UFW_BEFORE", "SYSCTL_DROP_IN", "SHELLS", "RC_CONF"):
        os.makedirs(os.path.dirname(part[name]), exist_ok=True)
    os.makedirs(os.path.join(part["APT_DIR"], "sources.list.d"), exist_ok=True)
    os.makedirs(part["RC_D"], exist_ok=True)
    os.makedirs(part["RC_EXAMPLES"], exist_ok=True)
    for path in part["REPO_FILES"]:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    # nosemgrep: insecure-file-permissions -- fixture tree in a pytest tmp dir, given the root-owned 0755 layout a real host has; codeql[py/overly-permissive-file] a fixture tree in a pytest temp dir
    os.chmod(base, 0o755)
    for where, dirs, _files in os.walk(base):  # root's alone, as on a host
        for name in dirs:
            # nosemgrep: insecure-file-permissions -- fixture tree in a pytest tmp dir, given the root-owned 0755 layout a real host has; codeql[py/overly-permissive-file] a fixture tree in a pytest temp dir
            os.chmod(os.path.join(where, name), 0o755)


@pytest.fixture
def env(helper, server, tmp_path, monkeypatch):
    part = helper.load_part("ops")
    real = helper.load_part
    monkeypatch.setattr(helper, "load_part",
                        lambda name: part if name == "ops" else real(name))  # fmt: skip
    monkeypatch.setattr(
        helper, "find_tool", lambda names, path=None: "/fake/" + names[0]
    )
    stub = Stub()
    part["run"] = stub
    base = tmp_path / "root"
    base.mkdir()
    _move(part, base)
    homes = base / "home"
    homes.mkdir()
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": HOST},
             "host_changes": {"enabled": True, "home_roots": [str(homes)]}}  # fmt: skip
    ns = SimpleNamespace(helper=helper, server=server, part=part, stub=stub, base=base,
                         homes=homes, rules=rules, tmp=tmp_path)  # fmt: skip

    def call(request):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps(ns.rules), encoding="utf-8")
        path.chmod(0o644)
        return helper.handle_request(request, str(path), str(tmp_path / "state"))

    def refused(request):
        with pytest.raises(helper.Refused) as caught:
            call(request)
        return caught.value.code

    def signed(op, parameters, command_type, **fields):
        return {"op": op, "envelope": sign(server, parameters, command_type),
                "announcement": server["document"], **fields}  # fmt: skip

    ns.call, ns.refused, ns.signed = call, refused, signed
    return ns


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    # codeql[py/overly-permissive-file] a fixture file in a pytest temp dir; tests pass loose modes on purpose to prove the helper refuses them
    os.chmod(path, mode)
    return str(path)


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()
