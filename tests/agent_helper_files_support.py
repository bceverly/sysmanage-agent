# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's removal part (installer/common/agent-helper-files) under
test: the part loaded once with its fixed directories moved into a temporary
tree, every program (zfs, btrfs, chattr) a recording stub, and a server that
signs commands the helper checks under its pin."""

# pylint: disable=redefined-outer-name  # pytest fixtures

import json
import os
import re
import time
from types import SimpleNamespace

import pytest

from src.security import pq_channel, signed_command

HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"
RUN = "5f0c2b1e-8d4a-4c3b-9e2f-1a2b3c4d5e6f"
PID = "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


@pytest.fixture(scope="module")
def server():
    # pylint: disable-next=import-outside-toplevel
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    ed_key = Ed25519PrivateKey.generate()
    mldsa_key = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    ed_pub = ed_key.public_key().public_bytes_raw()
    ml_pub = mldsa_key.public_key().public_bytes_raw()
    kid = signed_command.key_id(ed_pub, ml_pub)
    public = signed_command.CommandKey(kid, ed_pub, ml_pub, int(time.time()) - 10)
    identity = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    document = signed_command.announcement([public], identity, int(time.time()))
    pin = pq_channel.key_sha256(identity.public_key().public_bytes_raw())
    return {"signing": (ed_key, mldsa_key, kid), "document": document, "pin": pin}


def sign(server, parameters, command_type):
    envelope = {"message_type": "command", "message_id": "m-1",
                "data": {"command_type": command_type, "parameters": parameters}}  # fmt: skip
    now = int(time.time())
    envelope["signature"] = signed_command.sign(
        envelope, HOST, server["signing"], now, now + 3600
    )
    return json.loads(json.dumps(envelope))


class Stub:
    """zfs / btrfs / chattr: argv recorded, zfs listings scripted."""

    def __init__(self):
        self.calls = []
        self.listing = {}  # argv[1] ("list") -> stdout
        self.exit = 0

    def __call__(self, argv, seconds=600):
        del seconds
        self.calls.append(list(argv))
        if argv[1:2] == ["list"]:
            key = "snapshot" if "snapshot" in argv else "filesystem"
            return {"exit_code": 0, "stdout": self.listing.get(key, ""), "stderr": ""}
        return {"exit_code": self.exit, "stdout": "", "stderr": ""}


def _move_families(part, base):
    """The part's fixed directories, moved under ``base``."""
    restate = str(base / "etc-restate")

    def moved(where):
        # Whole prefixes only: a substring replace of "/run/" turned
        # /var/run/... into "/var" + base + "/run/...", which is the writable
        # /var/tmp on Linux but /var/private on macOS (CI, 2026-12-15).
        for prefix, new in (("/etc/restate", restate), ("/run/", f"{base}/run/"),
                            ("/var/run/", f"{base}/var-run/"),
                            ("/var/lib/", f"{base}/var-lib/")):  # fmt: skip
            if where.startswith(prefix):
                return new + where[len(prefix) :]
        return where

    part["RESTATE"] = restate
    part["FAMILIES"] = tuple(
        (moved(where), pattern) for where, pattern in part["FAMILIES"]
    )
    part["RUN_DIR"] = re.compile(rf"^{re.escape(restate)}/(clone|transfer)/({UUID})$")
    for where, _pattern in part["FAMILIES"]:
        os.makedirs(where, exist_ok=True)


@pytest.fixture
def env(helper, server, tmp_path, monkeypatch):
    part = helper.load_part("files")
    real = helper.load_part
    monkeypatch.setattr(helper, "load_part",
                        lambda name: part if name == "files" else real(name))  # fmt: skip
    monkeypatch.setattr(
        helper, "find_tool", lambda names, path=None: "/fake/" + names[0]
    )
    stub = Stub()
    part["run"] = stub
    part["active_swaps"] = set
    base = tmp_path / "root"
    base.mkdir()
    _move_families(part, base)
    repos = base / "yum.repos.d"
    repos.mkdir()
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": HOST},
             "agent_files": {"enabled": True},
             "repository_files": {"enabled": True, "directories": [str(repos)]},
             "plan_removals": {"enabled": True, "deny_prefixes": [str(base / "deny")]},
             "swap": {"enabled": True},
             "backup_storage": {"enabled": True, "roots": [], "seal_min_age_days": 1}}  # fmt: skip
    ns = SimpleNamespace(helper=helper, server=server, part=part, stub=stub, base=base,
                         repos=repos, rules=rules, tmp=tmp_path)  # fmt: skip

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


def touch(path, text="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return str(path)
