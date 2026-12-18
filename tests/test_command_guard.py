# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's decision on signed server messages (command_guard, 28.4)."""

# pylint: disable=protected-access,redefined-outer-name

import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.security import pq_channel, signed_command
from src.sysmanage_agent.communication import command_guard
from src.sysmanage_agent.communication.message_handler import MessageHandler

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)

NOW = 1_800_000_000
HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"


class Server:
    """The server's half: identity key, one command key pair, a signer."""

    def __init__(self):
        mldsa = pq_channel.modules()[1].MLDSA87PrivateKey
        self.identity = mldsa.generate()
        self.pin = pq_channel.key_sha256(self.identity.public_key().public_bytes_raw())
        self.ed_key = Ed25519PrivateKey.generate()
        self.mldsa_key = mldsa.generate()
        ed_public = self.ed_key.public_key().public_bytes_raw()
        mldsa_public = self.mldsa_key.public_key().public_bytes_raw()
        self.public = signed_command.CommandKey(
            signed_command.key_id(ed_public, mldsa_public),
            ed_public,
            mldsa_public,
            NOW,
        )

    def announcement(self):
        return signed_command.announcement([self.public], self.identity, NOW)

    def command(self, host=HOST, message_type="command", issued=NOW):
        envelope = {
            "message_type": message_type,
            "message_id": "m1",
            "queue_message_id": "q1",
            "data": {"command_type": "reboot_system", "parameters": {}},
        }
        envelope["signature"] = signed_command.sign(
            envelope,
            host,
            (self.ed_key, self.mldsa_key, self.public.kid),
            issued,
            issued + 3600,
        )
        return json.loads(json.dumps(envelope))


@pytest.fixture
def server():
    return Server()


def _agent(tmp_path, server, config=None, host_id=HOST):
    settings = {"security.server_pq_key_sha256": server.pin, **(config or {})}
    return SimpleNamespace(
        config=SimpleNamespace(get=settings.get),
        cert_store=SimpleNamespace(config_dir=str(tmp_path), load_pins=lambda: {}),
        get_stored_host_id_sync=lambda: host_id,
    )


def _unsigned(envelope):
    return {k: v for k, v in envelope.items() if k != "signature"}


def test_before_any_keys_messages_are_obeyed_with_a_warning(tmp_path, server, caplog):
    command_guard._state["warned"] = 0.0
    agent = _agent(tmp_path, server)
    verdict = command_guard.screen(agent, _unsigned(server.command()), now=NOW)
    assert verdict.obey
    assert "require_signed_commands" in caplog.text


def test_the_setting_refuses_unsigned_messages_from_the_start(tmp_path, server):
    agent = _agent(tmp_path, server, {"security.require_signed_commands": True})
    verdict = command_guard.screen(agent, _unsigned(server.command()), now=NOW)
    assert not verdict.obey and verdict.code == "no_keys"


def test_once_keys_arrive_only_signed_messages_are_obeyed(tmp_path, server):
    agent = _agent(tmp_path, server)
    assert command_guard.accept_announcement(agent, server.announcement())
    assert oct(os.stat(command_guard.keys_path(agent)).st_mode & 0o777) == "0o600" or (
        sys.platform == "win32"
    )
    assert command_guard.required(agent)
    assert command_guard.screen(agent, server.command(), now=NOW).obey
    verdict = command_guard.screen(agent, _unsigned(server.command()), now=NOW)
    assert not verdict.obey and verdict.code == "unsigned"


def test_keys_from_another_identity_are_not_kept(tmp_path, server):
    agent = _agent(tmp_path, server)
    impostor = Server()
    assert not command_guard.accept_announcement(agent, impostor.announcement())
    assert command_guard.load_keys(agent) is None


def test_an_agent_without_a_pin_keeps_no_keys(tmp_path, server):
    agent = _agent(tmp_path, server)
    agent.config = SimpleNamespace(get={}.get)
    assert not command_guard.accept_announcement(agent, server.announcement())


def test_a_replay_is_refused_even_after_a_restart(tmp_path, server):
    agent = _agent(tmp_path, server)
    command_guard.accept_announcement(agent, server.announcement())
    command = server.command()
    verdict = command_guard.screen(agent, command, now=NOW)
    command_guard.remember(agent, verdict, now=NOW)
    again = command_guard.screen(agent, command, now=NOW + 5)
    assert not again.obey and again.code == "replayed"


def test_wrong_host_and_forgeries_are_refused(tmp_path, server):
    agent = _agent(tmp_path, server)
    command_guard.accept_announcement(agent, server.announcement())
    assert command_guard.screen(agent, server.command(host="other"), now=NOW).code == (
        "wrong_host"
    )
    forged = Server().command()
    verdict = command_guard.screen(agent, forged, now=NOW)
    assert verdict.code == "unknown_key"
    assert command_guard.take_refresh()


def test_host_approved_before_the_agent_has_an_id(tmp_path, server):
    agent = _agent(tmp_path, server, host_id=None)
    command_guard.accept_announcement(agent, server.announcement())
    approval = server.command(message_type="host_approved")
    approval["data"]["host_id"] = HOST
    approval["signature"] = signed_command.sign(
        approval,
        HOST,
        (server.ed_key, server.mldsa_key, server.public.kid),
        NOW,
        NOW + 60,
    )
    assert command_guard.screen(agent, approval, now=NOW).obey


def test_messages_the_agent_does_not_obey_are_not_checked(tmp_path, server):
    agent = _agent(tmp_path, server, {"security.require_signed_commands": True})
    assert command_guard.screen(agent, {"message_type": "ping"}, now=NOW).obey


def test_the_pin_reset_forgets_the_keys(tmp_path, server):
    from src.security.certificate_store import (  # pylint: disable=import-outside-toplevel
        CertificateStore,
    )

    agent = _agent(tmp_path, server)
    command_guard.accept_announcement(agent, server.announcement())
    assert CertificateStore(config_dir=str(tmp_path)).clear_pins()
    assert not command_guard.required(agent)


@pytest.mark.asyncio
async def test_a_refused_command_is_answered_as_failed_and_never_run(tmp_path, server):
    agent = MagicMock()
    agent.config = _agent(tmp_path, server).config
    agent.cert_store = SimpleNamespace(config_dir=str(tmp_path), load_pins=lambda: {})
    agent.get_stored_host_id_sync = lambda: HOST
    command_guard.accept_announcement(agent, server.announcement())
    handler = MessageHandler(agent)
    handler._handle_command_message = AsyncMock()
    handler._send_command_acknowledgment = AsyncMock(return_value=True)
    handler.send_message = AsyncMock(return_value=True)
    await handler._dispatch_received_message(_unsigned(server.command()))
    handler._handle_command_message.assert_not_awaited()
    handler._send_command_acknowledgment.assert_awaited_once_with("q1")
    result = handler.send_message.await_args.args[0]
    assert result["message_type"] == "command_result"
    assert result["data"]["success"] is False
    assert result["data"]["result"] == {"refused": "unsigned"}


@pytest.mark.asyncio
async def test_an_obeyed_command_is_remembered(tmp_path, server):
    agent = MagicMock()
    agent.config = _agent(tmp_path, server).config
    agent.cert_store = SimpleNamespace(config_dir=str(tmp_path), load_pins=lambda: {})
    agent.get_stored_host_id_sync = lambda: HOST
    command_guard.accept_announcement(agent, server.announcement())
    handler = MessageHandler(agent)
    handler._handle_command_message = AsyncMock()
    handler._send_command_acknowledgment = AsyncMock(return_value=True)
    command = server.command(issued=int(__import__("time").time()))
    await handler._dispatch_received_message(command)
    handler._handle_command_message.assert_awaited_once()
    await handler._dispatch_received_message(command)
    handler._handle_command_message.assert_awaited_once()  # the replay ran nothing
    handler._send_command_acknowledgment.assert_awaited_once_with("q1")


# -- registration_success may not repoint a held identity (ROADMAP 28.2) -----

NEW_HOST = "5d1e2f3a-4b5c-4d6e-8f70-112233445566"
TOKEN = "t" * 40


def _held(tmp_path, server, config=None, host_id=HOST, token=TOKEN):
    agent = _agent(tmp_path, server, config, host_id=host_id)
    agent.get_stored_host_token_sync = lambda: token
    return agent


def _welcome(server, host_id=NEW_HOST, token="n" * 40, signed_for=None, data=None):
    envelope = {
        "message_type": "registration_success",
        "approved": True,
        "host_id": host_id,
        "host_token": token,
    }
    if signed_for is None:
        return envelope
    envelope["data"] = (
        data if data is not None else {"host_id": host_id, "host_token": token}
    )
    envelope["signature"] = signed_command.sign(
        envelope,
        signed_for,
        (server.ed_key, server.mldsa_key, server.public.kid),
        NOW,
        NOW + 3600,
    )
    return json.loads(json.dumps(envelope))


def _enforcing(tmp_path, server, **held):
    agent = _held(tmp_path, server, **held)
    assert command_guard.accept_announcement(agent, server.announcement())
    return agent


def test_first_registration_needs_no_signature(tmp_path, server):
    agent = _enforcing(tmp_path, server, host_id=None, token=None)
    assert command_guard.screen(agent, _welcome(server), now=NOW).obey


def test_the_same_identity_needs_no_signature(tmp_path, server):
    agent = _enforcing(tmp_path, server)
    welcome = _welcome(server, host_id=HOST.upper(), token=TOKEN)
    assert command_guard.screen(agent, welcome, now=NOW).obey
    token_only = _welcome(server, host_id=None, token=None)
    assert command_guard.screen(agent, token_only, now=NOW).obey


def test_an_unsigned_new_host_id_is_refused_once_keys_are_held(tmp_path, server):
    agent = _enforcing(tmp_path, server)
    verdict = command_guard.screen(agent, _welcome(server, token=TOKEN), now=NOW)
    assert not verdict.obey and verdict.code == "identity_change"


def test_an_unsigned_new_token_is_refused_under_the_setting(tmp_path, server):
    agent = _held(tmp_path, server, {"security.require_signed_commands": True})
    welcome = _welcome(server, host_id=HOST, token="x" * 40)
    verdict = command_guard.screen(agent, welcome, now=NOW)
    assert not verdict.obey and verdict.code == "identity_change"


def test_before_enforcement_a_new_identity_is_obeyed(tmp_path, server):
    agent = _held(tmp_path, server)
    assert command_guard.screen(agent, _welcome(server), now=NOW).obey


def test_a_signed_new_identity_is_obeyed_once(tmp_path, server):
    agent = _enforcing(tmp_path, server)
    welcome = _welcome(server, signed_for=NEW_HOST)
    verdict = command_guard.screen(agent, welcome, now=NOW)
    assert verdict.obey and verdict.nonce
    command_guard.remember(agent, verdict, now=NOW)
    assert command_guard.screen(agent, welcome, now=NOW).code == "replayed"


def test_a_signature_must_cover_the_identity_carried(tmp_path, server):
    agent = _enforcing(tmp_path, server)
    other = _welcome(server, signed_for=NEW_HOST, data={"host_id": HOST})
    assert command_guard.screen(agent, other, now=NOW).code == "unbound"
    swapped = _welcome(server, signed_for=NEW_HOST)
    swapped["host_token"] = "z" * 40
    assert command_guard.screen(agent, swapped, now=NOW).code == "unbound"
    elsewhere = _welcome(server, signed_for=HOST)
    assert command_guard.screen(agent, elsewhere, now=NOW).code == "wrong_host"


def test_a_host_id_that_is_not_a_uuid_is_refused(tmp_path, server):
    agent = _held(tmp_path, server)
    for bad in ("not-a-uuid", 42):
        verdict = command_guard.screen(agent, _welcome(server, host_id=bad), now=NOW)
        assert not verdict.obey and verdict.code == "bad_identity"


def test_a_signed_host_approved_must_name_its_own_host(tmp_path, server):
    agent = _enforcing(tmp_path, server)
    approval = server.command(message_type="host_approved")
    approval["data"]["host_id"] = NEW_HOST
    approval["signature"] = signed_command.sign(
        approval,
        HOST,
        (server.ed_key, server.mldsa_key, server.public.kid),
        NOW,
        NOW + 60,
    )
    assert command_guard.screen(agent, approval, now=NOW).code == "unbound"


@pytest.mark.asyncio
async def test_a_refused_registration_success_changes_nothing(tmp_path, server):
    agent = MagicMock()
    agent.config = _agent(tmp_path, server).config
    agent.cert_store = SimpleNamespace(config_dir=str(tmp_path), load_pins=lambda: {})
    agent.get_stored_host_id_sync = lambda: HOST
    agent.get_stored_host_token_sync = lambda: TOKEN
    agent.handle_registration_success = AsyncMock()
    command_guard.accept_announcement(agent, server.announcement())
    handler = MessageHandler(agent)
    handler.send_message = AsyncMock(return_value=True)
    await handler._dispatch_received_message(_welcome(server))
    agent.handle_registration_success.assert_not_awaited()
    handler.send_message.assert_not_awaited()
