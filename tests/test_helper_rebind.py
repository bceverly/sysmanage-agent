# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent rebinds its root helper when the host was deleted on the server
and registered again (src/sysmanage_agent/core/helper_rebind.py, Bryan's
decision 2026-12-27): ``bound_other`` -> the server's rebind statement ->
the helper's ``rebind_host`` -> pinned again, without a restart."""

# pylint: disable=redefined-outer-name,protected-access

import logging
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.sysmanage_agent.core import helper_pin, helper_rebind, root_helper

DOC = {"smcmd": "command_keys", "body": "{}", "sig": "x"}
NEW = "a374a53c-0b8e-4f0a-9d2c-6f5e4d3c2b1a"
OLD = "9d6cd2cf-1a2b-4c3d-8e4f-5a6b7c8d9e0f"
STATEMENT = {"message_type": "helper_rebind", "data": {"from_host_id": OLD}}


@pytest.fixture(autouse=True)
def fresh():
    helper_pin.forget()
    with patch.object(root_helper, "available", return_value=True):
        yield
    helper_pin.forget()


class _Helper:
    """The root helper: bound to OLD until a rebind_host succeeds."""

    def __init__(self, rebind_answer=None):
        self.bound = OLD
        self.asked = []
        self.rebind_answer = rebind_answer

    def __call__(self, payload, timeout):
        del timeout
        self.asked.append(payload)
        if payload["op"] == "rebind_host":
            answer = self.rebind_answer or {"ok": True, "host_id": NEW,
                                            "from_host_id": OLD}  # fmt: skip
            if answer.get("ok"):
                self.bound = NEW
            return answer
        if payload.get("host_id") != self.bound:
            return {"ok": False, "code": "bound_other", "bound_host_id": self.bound,
                    "detail": f"the helper is bound to host {self.bound}"}  # fmt: skip
        return {"ok": True, "pinned": False, "host_id": self.bound}


def test_bound_other_asks_the_server_rebinds_and_pins_again(caplog):
    helper, fetched = _Helper(), []

    def fetch(from_host_id):
        fetched.append(from_host_id)
        return STATEMENT

    with caplog.at_level(logging.INFO):
        answer = helper_pin.pin("a" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    assert answer == {"ok": True, "pinned": False, "host_id": NEW}
    assert fetched == [OLD]
    assert [p["op"] for p in helper.asked] == [
        "pin_identity",
        "rebind_host",
        "pin_identity",
    ]
    assert helper.asked[1] == {"op": "rebind_host", "envelope": STATEMENT,
                               "announcement": DOC}  # fmt: skip
    assert "rebound from deleted host" in caplog.text
    assert "reset-pin" not in caplog.text
    # Settled: not asked again in this process.
    helper_pin.pin("a" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    assert len(helper.asked) == 3


def test_a_server_refusal_is_logged_with_its_reason_and_not_asked_again(caplog):
    helper = _Helper()

    def fetch(_from_host_id):
        raise helper_rebind.RebindRefused(
            "HTTP 409, from_host_exists: still there", True
        )

    helper_pin.pin("b" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    helper_pin.pin("b" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    assert [p["op"] for p in helper.asked] == ["pin_identity"]
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "from_host_exists" in errors[0].getMessage()
    assert "reset-pin" in errors[0].getMessage()


def test_a_transient_failure_is_tried_again():
    helper = _Helper()

    def fetch(_from_host_id):
        raise helper_rebind.RebindRefused("timed out", False)

    helper_pin.pin("c" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    helper_pin.pin("c" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    assert [p["op"] for p in helper.asked] == ["pin_identity", "pin_identity"]


def test_a_helper_refusal_is_logged(caplog):
    helper = _Helper(
        {"ok": False, "code": "rules_host", "detail": "the rules file wins"}
    )
    helper_pin.pin("d" * 64, DOC, helper, host_id=NEW, rebind=lambda _old: STATEMENT)
    assert "rules_host" in caplog.text and "the rules file wins" in caplog.text
    assert helper.bound == OLD


def test_no_bound_id_or_no_rebind_keeps_the_old_message(caplog):
    asked = []  # an older helper: no structured field

    def request(payload, timeout):
        del timeout
        asked.append(payload)
        return {"ok": False, "code": "bound_other"}

    helper_pin.pin("e" * 64, DOC, request, host_id=NEW, rebind=lambda _old: STATEMENT)
    assert [p["op"] for p in asked] == ["pin_identity"]
    assert "reset-pin" in caplog.text


def test_a_pin_during_the_rebind_request_waits():
    """The REST call may fetch the command keys again, which hands them to
    the helper again: that nested pin does nothing."""
    helper, nested = _Helper(), []

    def fetch(_from_host_id):
        nested.append(helper_pin.pin("f" * 64, DOC, helper, host_id=NEW))
        return STATEMENT

    helper_pin.pin("f" * 64, DOC, helper, host_id=NEW, rebind=fetch)
    assert nested == [{}]
    assert helper.bound == NEW


class _Agent:
    config = SimpleNamespace()


def _post(status, body):
    async def post(_agent, _session, _endpoint, path, payload):
        assert path == helper_rebind.ROUTE
        assert payload == {"host_id": NEW, "from_host_id": OLD}
        return status, body

    return post


@pytest.mark.parametrize("status,body,final,reason", [
    (409, {"detail": {"code": "from_host_exists", "message": "still exists"}}, True,
     "HTTP 409, from_host_exists: still exists"),
    (403, {"detail": {"code": "host_not_approved", "message": "no"}}, True,
     "HTTP 403, host_not_approved: no"),
    (503, {"detail": "busy"}, False, "HTTP 503, busy"),
    (401, {"detail": "token"}, False, "HTTP 401, token"),
])  # fmt: skip
def test_the_server_call(status, body, final, reason):
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.communication import sealed_rest
    from src.sysmanage_agent.core import server_endpoint

    endpoint = SimpleNamespace(session_kwargs=dict)
    with patch.object(server_endpoint, "ServerEndpoint", return_value=endpoint):
        with patch.object(sealed_rest, "post", _post(200, {"statement": STATEMENT})):
            assert helper_rebind.fetcher(_Agent(), NEW)(OLD) == STATEMENT
        with patch.object(sealed_rest, "post", _post(status, body)):
            with pytest.raises(helper_rebind.RebindRefused) as caught:
                helper_rebind.fetcher(_Agent(), NEW)(OLD)
    assert (caught.value.final, caught.value.reason) == (final, reason)


def test_a_broken_connection_is_transient():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.communication import sealed_rest

    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import server_endpoint

    async def post(*_args):
        raise OSError("connection refused")

    endpoint = SimpleNamespace(session_kwargs=dict)
    with patch.object(sealed_rest, "post", post), patch.object(
        server_endpoint, "ServerEndpoint", return_value=endpoint
    ):
        with pytest.raises(helper_rebind.RebindRefused) as caught:
            helper_rebind.fetcher(_Agent(), NEW)(OLD)
    assert not caught.value.final and "connection refused" in caught.value.reason


def test_the_command_keys_hand_over_a_fetcher_for_this_host():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.communication import command_guard

    with patch.object(helper_pin, "pin") as pin:
        command_guard._pin_helper("a" * 64, DOC, NEW, _Agent())
        assert callable(pin.call_args.kwargs["rebind"])
        command_guard._pin_helper("a" * 64, DOC, None, _Agent())
        assert pin.call_args.kwargs["rebind"] is None
