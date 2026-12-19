# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper obeys a signed command only when the server signed it for
THIS host (ROADMAP 28.3, installer/common/agent-helper-crypto): the host id is
recorded with the server identity pin at enrollment, or by root
(``bind-host``), cleared only by root (``reset-pin``), and never changed by
the agent's account."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os
import re
import sqlite3
import time
from pathlib import Path

import pytest

from src.security import pq_channel, signed_command
from tests.agent_helper_files_support import HOST, server  # noqa: F401
from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytestmark = pytest.mark.skip(reason="no ML-DSA-87 on this host")

OTHER = "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"
PLAYBOOK = "- hosts: localhost\n  tasks:\n    - ping:\n"
ROOT = Path(__file__).resolve().parent.parent


def _envelope(server, host=HOST):
    envelope = {"message_type": "command", "message_id": "m-1",
                "data": {"command_type": "apply_config_profile",
                         "parameters": {"profile": {"playbook": PLAYBOOK}}}}  # fmt: skip
    now = int(time.time())
    envelope["signature"] = signed_command.sign(
        envelope, host, server["signing"], now, now + 3600
    )
    return json.loads(json.dumps(envelope))


def _request(server, host=HOST):
    return {"envelope": _envelope(server, host), "announcement": server["document"]}


@pytest.fixture
def env(helper, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    return helper, state, helper.load_crypto()


def _rules(**playbooks):
    return {"playbooks": {"signed": True, **playbooks}}


def _refused(helper, call, *args):
    with pytest.raises(helper.Refused) as caught:
        call(*args)
    return caught.value


# ------------------------------------------------------- signed commands


def test_a_command_signed_for_this_host_runs(env, server):
    helper, state, _crypto = env
    rules = _rules(server_identity_sha256=server["pin"], host_id=HOST)
    assert (
        helper.signed_playbook(rules, state, _request(server), int(time.time()))[0]
        == PLAYBOOK
    )
    # The same when the host id was recorded with the pin, in upper case or not.
    state.write(
        "trust.json", {"identity_sha256": server["pin"], "host_id": HOST.upper()}
    )
    rules = _rules()
    assert (
        helper.signed_playbook(rules, state, _request(server), int(time.time()))[0]
        == PLAYBOOK
    )


def test_a_command_signed_for_another_host_is_refused(env, server):
    """The 28.3 lab finding: Rocky's signed command run by Ubuntu's helper."""
    helper, state, _crypto = env
    rules = _rules(server_identity_sha256=server["pin"], host_id=HOST)
    error = _refused(helper, helper.signed_playbook, rules, state, _request(server, OTHER),
                     int(time.time()))  # fmt: skip
    assert error.code == "wrong_host"
    assert OTHER in error.detail and "reset-pin" in error.detail
    # Refused before its nonce was spent.
    assert state.read("nonces.json", {}) == {}


def test_every_part_checks_the_host(helper, server, tmp_path):
    """plan_step (-plan) goes through the same check as every other part."""
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": OTHER},
             "plan_steps": {"enabled": True, "max_timeout": 600}}  # fmt: skip
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    path.chmod(0o644)
    argv = ["sudo", "rsync", "-a", "/var/a/", "/var/b/"]
    envelope = _envelope(server)
    envelope["data"] = {"command_type": "apply_deployment_plan",
                        "parameters": {"plan": {"commands": [{"argv": argv}]}}}  # fmt: skip
    now = int(time.time())
    envelope["signature"] = signed_command.sign(
        envelope, HOST, server["signing"], now, now + 60
    )
    request = {"op": "plan_step", "argv": argv, "announcement": server["document"],
               "envelope": json.loads(json.dumps(envelope))}  # fmt: skip
    error = _refused(
        helper, helper.handle_request, request, str(path), str(tmp_path / "state")
    )
    assert error.code == "wrong_host"


def test_an_unbound_helper_refuses_and_says_what_root_runs(env, server):
    helper, state, _crypto = env
    rules = _rules(server_identity_sha256=server["pin"])
    error = _refused(helper, helper.signed_playbook, rules, state, _request(server),
                     int(time.time()))  # fmt: skip
    assert error.code == "host_unbound"
    assert "sysmanage-agent-helper bind-host" in error.detail
    state.write(
        "trust.json", {"identity_sha256": server["pin"], "host_id": "not-a-uuid"}
    )
    error = _refused(helper, helper.signed_playbook, _rules(), state, _request(server),
                     int(time.time()))  # fmt: skip
    assert error.code == "host_unbound"


# ---------------------------------------------------------- pin_identity


def _pin(crypto, rules, state, server, host, now):
    return crypto["op_pin_identity"](
        rules, state, {"announcement": server["document"], "host_id": host}, now
    )


def test_the_host_is_recorded_with_the_pin_at_enrollment(env, server):
    _helper_mod, state, crypto = env
    rules = _rules(pin_on_first_use=True)
    now = int(time.time())
    answer = _pin(crypto, rules, state, server, HOST.upper(), now)
    assert answer["pinned"] and answer["host_id"] == HOST
    trust = state.read("trust.json", {})
    assert (trust["identity_sha256"], trust["host_id"]) == (server["pin"], HOST)


def test_a_host_id_learned_after_the_pin_is_recorded_within_a_day(env, server):
    """The agent fetches the keys (and pins) before it registers."""
    _helper_mod, state, crypto = env
    rules = _rules(pin_on_first_use=True)
    now = int(time.time())
    assert _pin(crypto, rules, state, server, None, now)["host_id"] is None
    assert _pin(crypto, rules, state, server, "garbage", now)["host_id"] is None
    answer = _pin(crypto, rules, state, server, HOST, now + 3600)
    assert answer == {"ok": True, "identity_sha256": server["pin"], "pinned": False,
                      "host_id": HOST}  # fmt: skip
    assert state.read("trust.json", {})["host_bound_at"] == now + 3600


def test_an_old_pin_never_takes_a_host_id_from_the_agent(env, server):
    """An upgraded host: only root binds it (bind-host)."""
    _helper_mod, state, crypto = env
    rules = _rules(pin_on_first_use=True)
    old = int(time.time()) - 2 * 24 * 3600
    state.write("trust.json", {"identity_sha256": server["pin"], "pinned_at": old})
    assert _pin(crypto, rules, state, server, HOST, int(time.time()))["host_id"] is None
    assert "host_id" not in state.read("trust.json", {})
    # Pinned in the rules file: no enrollment pin, so no host id from the agent either.
    state.write("trust.json", {})
    rules = _rules(server_identity_sha256=server["pin"])
    assert _pin(crypto, rules, state, server, HOST, int(time.time()))["host_id"] is None


def test_the_agent_cannot_change_a_recorded_host(env, server):
    _helper_mod, state, crypto = env
    rules = _rules(pin_on_first_use=True)
    now = int(time.time())
    _pin(crypto, rules, state, server, HOST, now)
    before = state.read("trust.json", {})
    error = _refused(_helper_mod, _pin, crypto, rules, state, server, OTHER, now)
    assert error.code == "bound_other"
    assert state.read("trust.json", {}) == before
    # The same host again is a confirmation.
    assert _pin(crypto, rules, state, server, HOST, now)["host_id"] == HOST


def test_a_rules_file_host_wins(env, server):
    _helper_mod, state, crypto = env
    rules = _rules(pin_on_first_use=True, host_id=OTHER)
    error = _refused(
        _helper_mod, _pin, crypto, rules, state, server, HOST, int(time.time())
    )
    assert error.code == "bound_other"
    assert state.read("trust.json", None) is None


def test_the_part_dispatches_pin_identity_only(env, server):
    helper, state, crypto = env
    assert helper.PARTS["pin_identity"] == "crypto"
    assert (
        _refused(helper, crypto["handle"], {}, state, {"op": "plan_step"}).code
        == "unknown_op"
    )
    answer = crypto["handle"](_rules(pin_on_first_use=True), state,
                              {"op": "pin_identity", "announcement": server["document"],
                               "host_id": HOST})  # fmt: skip
    assert answer["host_id"] == HOST


# ------------------------------------------------ root: bind-host, reset-pin


@pytest.fixture
def root(helper, tmp_path, monkeypatch):
    """trust_main as root, with this test's rules file and state directory."""
    rules_path = tmp_path / "helper.json"
    rules_path.write_text(json.dumps({"playbooks": {"signed": True}}), encoding="utf-8")
    rules_path.chmod(0o644)
    state_dir = tmp_path / "state"
    monkeypatch.setattr(
        helper, "platform_paths", lambda: (str(rules_path), str(state_dir))
    )
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    state = helper.State(str(state_dir))

    def run(*argv):
        return helper.load_crypto()["trust_main"](list(argv))

    return run, state, rules_path


def _agent_db(path, *host_ids):
    db = sqlite3.connect(str(path))
    db.execute(
        "CREATE TABLE host_approval (id TEXT, host_id CHAR(36), created_at TEXT)"
    )
    for number, host_id in enumerate(host_ids):
        db.execute("INSERT INTO host_approval VALUES (?, ?, ?)",
                   (str(number), host_id, f"2026-12-1{number}"))  # fmt: skip
    db.commit()
    db.close()
    return str(path)


def test_bind_host_records_the_agents_stored_id(root, tmp_path, capsys):
    run, state, _rules_path = root
    database = _agent_db(tmp_path / "agent.db", None, OTHER, HOST)
    assert run("bind-host", "--db", database) == 0
    assert state.read("trust.json", {})["host_id"] == HOST
    assert "bound to host" in capsys.readouterr().out
    assert run("bind-host", "--db", database) == 0  # already bound: nothing changes


def test_bind_host_from_the_command_line_and_its_refusals(root, tmp_path, capsys):
    run, state, _rules_path = root
    state.write("trust.json", {"identity_sha256": "a" * 64})
    assert run("bind-host", HOST) == 0
    assert state.read("trust.json", {}) == {
        "identity_sha256": "a" * 64, "host_id": HOST,
        "host_bound_at": state.read("trust.json", {})["host_bound_at"]}  # fmt: skip
    # Another host needs reset-pin first.
    assert run("bind-host", OTHER) == 1
    assert "reset-pin" in capsys.readouterr().err
    assert state.read("trust.json", {})["host_id"] == HOST
    assert run("bind-host", "nonsense") == 1
    assert run("bind-host", "--db", str(tmp_path / "missing.db")) == 1
    assert run("bind-host", "-x", "y", "z") == 2
    assert run("bind-host", "--db", _agent_db(tmp_path / "empty.db")) == 1


def test_bind_host_reads_the_platforms_agent_database(helper, tmp_path, monkeypatch):
    crypto = helper.load_crypto()
    assert crypto["agent_db"]("linux") == "/var/lib/sysmanage-agent/agent.db"
    for system in ("freebsd15", "openbsd8", "netbsd10"):
        assert crypto["agent_db"](system) == "/var/db/sysmanage-agent/agent.db"
    database = _agent_db(tmp_path / "agent.db", HOST)
    monkeypatch.setitem(crypto, "agent_db", lambda system=None: database)
    assert crypto["_offered"]([]) == (HOST, database)


def test_bind_host_does_not_follow_a_symlink(helper, tmp_path):
    target = _agent_db(tmp_path / "real.db", HOST)
    link = tmp_path / "agent.db"
    link.symlink_to(target)
    assert helper.load_crypto()["agent_host_id"](str(link)) is None
    assert helper.load_crypto()["agent_host_id"](target) == HOST


def test_reset_pin_clears_the_identity_and_the_host(root, capsys):
    run, state, rules_path = root
    state.write("trust.json", {"identity_sha256": "a" * 64, "host_id": HOST})
    assert run("reset-pin") == 0
    assert state.read("trust.json", None) is None
    assert "removed" in capsys.readouterr().out
    assert run("reset-pin") == 0  # nothing left: still fine
    rules_path.write_text(
        json.dumps({"playbooks": {"host_id": HOST}}), encoding="utf-8"
    )
    assert run("reset-pin") == 0
    assert "playbooks.host_id" in capsys.readouterr().out
    assert run("reset-pin", "extra") == 2


def test_only_root_binds_or_resets(helper, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    state_dir = tmp_path / "state"
    monkeypatch.setattr(
        helper, "platform_paths", lambda: ("/nonexistent", str(state_dir))
    )
    assert helper.main(["bind-host", HOST]) == 1
    assert helper.main(["reset-pin"]) == 1
    assert "only as root" in capsys.readouterr().err
    assert not state_dir.exists()


def _helper_grants():
    files = [p for p in (ROOT / "installer").rglob("*") if p.is_file()
             and (p.name.endswith(("sudoers", ".doas")))]  # fmt: skip
    grants = []
    for path in files:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("#") or "sysmanage-agent-helper" not in line:
                continue
            if "NOPASSWD:" in line or line.startswith("permit"):
                grants.append(line)
    return grants


def test_the_agents_account_cannot_reach_bind_host_or_reset_pin():
    """sudoers and doas grant the helper only ``request``, ``run ...`` or no
    word at all, so the agent can never rewrite the record."""
    grants = _helper_grants()
    assert grants
    for line in grants:
        words = re.split(r"sysmanage-agent-helper", line, maxsplit=1)[1].split()
        assert words in ([], ["args"], ["args", "request"], ["request"]) or words[0] in (
            "run", "^run"), line  # fmt: skip
        assert "bind-host" not in line and "reset-pin" not in line
