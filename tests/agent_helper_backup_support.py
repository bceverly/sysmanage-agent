# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's backup part (installer/common/agent-helper-backup) under
test: the part loaded once with its fixed directories moved into a temporary
tree, every program (zfs, chattr, setfacl) a recording stub, accounts faked,
owner changes recorded (and made as this test's user), and a server that
signs commands the helper checks under its pin (agent_helper_files_support)."""

# pylint: disable=redefined-outer-name  # pytest fixtures

import json
import os
import re
from types import SimpleNamespace

import pytest

from tests.agent_helper_files_support import HOST, UUID, Stub, sign

ACCOUNT_IDS = {"restate": (4242, 4343), "rooty": (0, 0), "halfroot": (4244, 0)}


def _fake_accounts():
    def getpwnam(name):
        if name not in ACCOUNT_IDS:
            raise KeyError(name)
        return SimpleNamespace(pw_uid=ACCOUNT_IDS[name][0], pw_gid=ACCOUNT_IDS[name][1])

    def getgrnam(name):
        if name not in ACCOUNT_IDS:
            raise KeyError(name)
        return SimpleNamespace(gr_gid=ACCOUNT_IDS[name][1])

    return SimpleNamespace(getpwnam=getpwnam), SimpleNamespace(getgrnam=getgrnam)


def _move(part, base):
    """The part's fixed directories, moved under ``base``."""
    restate = str(base / "etc-restate")
    old = part["RESTATE"]

    def moved(where):
        for prefix, new in ((old, restate), ("/run/", f"{base}/run/"),
                            ("/var/run/", f"{base}/var-run/"),
                            ("/etc/systemd/", f"{base}/systemd/")):  # fmt: skip
            if where.startswith(prefix):
                return new + where[len(prefix) :]
        return where

    part["RESTATE"] = restate
    part["FAMILIES"] = tuple((moved(w), p, m) for w, p, m in part["FAMILIES"])
    part["RUN_DIR"] = re.compile(rf"^{re.escape(restate)}/(clone|transfer)/({UUID})$")
    part["PROXY_KEY"] = moved(part["PROXY_KEY"])
    part["DROP_IN"] = moved(part["DROP_IN"])
    part["KEY_DIR"] = moved(part["KEY_DIR"])
    part["MAKE_BASES"] = tuple(moved(b) for b in part["MAKE_BASES"])
    for where, _pattern, _mode in part["FAMILIES"]:
        os.makedirs(where, exist_ok=True)
    os.makedirs(base / "run", exist_ok=True)
    os.makedirs(base / "var-run", exist_ok=True)
    os.makedirs(base / "systemd" / "system", exist_ok=True)
    srv = base / "srv"
    srv.mkdir()
    part["BACKUP_ROOTS"] = (str(srv),)
    return srv


def _recorder(seen, monkeypatch):
    """os.chown / os.fchown recorded as ``(inode, uid, gid)``, then made with
    this test's own ids (it cannot give a file away)."""
    real_chown, real_fchown = os.chown, os.fchown
    me = (os.getuid(), os.getgid())

    def chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        info = os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        seen.append((info.st_ino, uid, gid))
        real_chown(path, *me, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def fchown(fd, uid, gid):
        seen.append((os.fstat(fd).st_ino, uid, gid))
        real_fchown(fd, *me)

    monkeypatch.setattr(os, "chown", chown)
    monkeypatch.setattr(os, "fchown", fchown)


@pytest.fixture
def env(helper, server, tmp_path, monkeypatch):
    umask = os.umask(0o022)  # directories made here: writable by their owner alone
    part = helper.load_part("backup")
    real = helper.load_part
    monkeypatch.setattr(helper, "load_part",
                        lambda name: part if name == "backup" else real(name))  # fmt: skip
    monkeypatch.setattr(
        helper, "find_tool", lambda names, path=None: "/fake/" + names[0]
    )
    for name in ("SUDO_UID", "SUDO_GID", "DOAS_USER"):
        monkeypatch.delenv(name, raising=False)
    stub = Stub()
    part["run"] = stub
    part["OWNER_UID"], part["OWNER_GID"] = os.getuid(), os.getgid()
    part["pwd"], part["grp"] = _fake_accounts()
    base = tmp_path / "root"
    base.mkdir()
    srv = _move(part, base)
    owners = []
    _recorder(owners, monkeypatch)
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": HOST},
             "backup_files": {"enabled": True},
             "backup_storage": {"enabled": True, "roots": []}}  # fmt: skip
    ns = SimpleNamespace(helper=helper, server=server, part=part, stub=stub, base=base,
                         srv=srv, rules=rules, tmp=tmp_path, owners=owners)  # fmt: skip

    def call(request):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps(ns.rules), encoding="utf-8")
        path.chmod(0o644)
        return helper.handle_request(request, str(path), str(tmp_path / "state"))

    def refused(request):
        with pytest.raises(helper.Refused) as caught:
            call(request)
        return caught.value.code

    def prepare(op, repository, account="restate", parameters=None, **fields):
        params = {"policy_id": "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                  "action": "prepare", **(parameters or {})}  # fmt: skip
        return {"op": op, "repository": str(repository), "account": account,
                "envelope": sign(server, params, fields.pop("command_type", "backup_run")),
                "announcement": server["document"], **fields}  # fmt: skip

    def owned(path):
        """The ``(uid, gid)`` the part gave ``path`` last, or None."""
        ino = os.lstat(path).st_ino
        found = [(uid, gid) for seen, uid, gid in owners if seen == ino]
        return found[-1] if found else None

    ns.call, ns.refused, ns.prepare, ns.owned = call, refused, prepare, owned
    yield ns
    os.umask(umask)


def family(env, index):
    return env.part["FAMILIES"][index][0]
