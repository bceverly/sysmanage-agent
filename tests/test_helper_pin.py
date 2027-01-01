# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's server identity is pinned at enrollment, from the
command keys the agent accepted under its own enrollment pin (ROADMAP 28.3,
Bryan's decision 2026-12-18)."""

# pylint: disable=redefined-outer-name

from unittest.mock import patch

import pytest

from src.sysmanage_agent.core import helper_pin, root_helper

DOC = {"smcmd": "command_keys", "body": "{}", "sig": "x"}


@pytest.fixture(autouse=True)
def fresh():
    helper_pin.forget()
    with patch.object(root_helper, "available", return_value=True):
        yield
    helper_pin.forget()


def _helper(*answers):
    asked = []

    def request(payload, timeout):
        asked.append((payload, timeout))
        return answers[min(len(asked), len(answers)) - 1]

    return request, asked


def test_the_agent_hands_the_document_to_pin_identity_once():
    request, asked = _helper({"ok": True, "pinned": True, "identity_sha256": "a" * 64})
    helper_pin.pin("a" * 64, DOC, request)
    helper_pin.pin("a" * 64, DOC, request)
    assert asked == [
        ({"op": "pin_identity", "announcement": DOC}, helper_pin.PIN_TIMEOUT)
    ]


def test_another_identity_is_reported_and_not_asked_again(caplog):
    request, asked = _helper({"ok": False, "code": "pinned_other"})
    helper_pin.pin("b" * 64, DOC, request)
    helper_pin.pin("b" * 64, DOC, request)
    assert len(asked) == 1
    assert "another server identity" in caplog.text


def test_a_failure_is_asked_again_and_an_old_helper_is_left_alone():
    request, asked = _helper({"ok": False, "code": "no_answer"},
                             {"ok": False, "code": "unknown_op"})  # fmt: skip
    helper_pin.pin("c" * 64, DOC, request)
    helper_pin.pin("c" * 64, DOC, request)
    helper_pin.pin("c" * 64, DOC, request)
    assert len(asked) == 2


def test_a_root_agent_or_no_helper_asks_nothing():
    request, asked = _helper({"ok": True})
    with patch.object(root_helper, "available", return_value=False):
        assert helper_pin.pin("d" * 64, DOC, request) == {}
    assert not asked


def test_accepting_the_command_keys_pins_the_helper(tmp_path):
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.communication import command_guard

    with patch.object(helper_pin, "pin") as pin, patch.object(
        command_guard.signed_command, "verify_announcement", return_value=("e" * 64, [])
    ), patch.object(
        command_guard, "keys_path", return_value=tmp_path / "command_keys.json"
    ), patch.object(
        command_guard, "_keep_document"
    ), patch.object(
        command_guard.pq_link, "pinned_key", return_value="e" * 64
    ):
        assert command_guard.accept_announcement(object(), DOC)
    pin.assert_called_once_with("e" * 64, DOC, host_id=None, rebind=None)


# ------------------------------------------------- host binding (28.3)

HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"


def test_the_host_id_travels_with_the_pin_and_a_new_one_asks_again():
    request, asked = _helper({"ok": True, "pinned": False, "host_id": HOST})
    helper_pin.pin("f" * 64, DOC, request)
    helper_pin.pin("f" * 64, DOC, request, host_id=HOST)
    helper_pin.pin("f" * 64, DOC, request, host_id=HOST)
    assert [payload.get("host_id") for payload, _timeout in asked] == [None, HOST]


def test_a_helper_bound_to_another_host_is_reported_once(caplog):
    request, asked = _helper({"ok": False, "code": "bound_other"})
    helper_pin.pin("1" * 64, DOC, request, host_id=HOST)
    helper_pin.pin("1" * 64, DOC, request, host_id=HOST)
    assert len(asked) == 1
    assert "reset-pin" in caplog.text


def test_an_unbound_helper_says_what_root_runs(caplog):
    request, _asked = _helper({"ok": True, "pinned": False, "host_id": None})
    helper_pin.pin("2" * 64, DOC, request, host_id=HOST)
    assert "bind-host" in caplog.text
    caplog.clear()
    # An older helper that says nothing about hosts is not warned about.
    request, _asked = _helper({"ok": True, "pinned": False})
    helper_pin.pin("3" * 64, DOC, request, host_id=HOST)
    assert "bind-host" not in caplog.text


class _Agent:
    def __init__(self, host_id):
        self.host_id = host_id

    def get_stored_host_id_sync(self):
        return self.host_id


def test_registration_hands_the_kept_document_over_with_the_host_id():
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.communication import command_guard

    with patch.object(command_guard, "signed_document", return_value=DOC), patch.object(
        command_guard.signed_command, "verify_announcement", return_value=("e" * 64, [])
    ), patch.object(
        command_guard.pq_link, "pinned_key", return_value="e" * 64
    ), patch.object(
        helper_pin, "pin"
    ) as pin:
        command_guard.pin_helper_for_host(_Agent(HOST))
        pin.assert_called_once()
        assert pin.call_args.args == ("e" * 64, DOC)
        assert pin.call_args.kwargs["host_id"] == HOST
        assert callable(pin.call_args.kwargs["rebind"])  # the server's rebind statement
        pin.reset_mock()
        command_guard.pin_helper_for_host(_Agent(None))
        pin.assert_not_called()
        command_guard.signed_command.verify_announcement.side_effect = (
            command_guard.signed_command.Refused("bad_signature", "no")
        )
        command_guard.pin_helper_for_host(_Agent(HOST))
        pin.assert_not_called()


def test_the_registration_manager_binds_the_helper_and_survives_a_failure():
    # pylint: disable=import-outside-toplevel
    import asyncio
    from unittest.mock import MagicMock

    from src.sysmanage_agent.communication import command_guard
    from src.sysmanage_agent.registration.registration_manager import (
        RegistrationManager,
    )

    manager = RegistrationManager.__new__(RegistrationManager)
    manager.agent = _Agent(HOST)
    manager.logger = MagicMock()
    with patch.object(command_guard, "pin_helper_for_host") as bind:
        asyncio.run(manager._bind_root_helper())  # pylint: disable=protected-access
        bind.assert_called_once_with(manager.agent)
        bind.side_effect = RuntimeError("helper gone")
        asyncio.run(manager._bind_root_helper())  # pylint: disable=protected-access
    manager.logger.warning.assert_called_once()
