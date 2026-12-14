# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent never asks a third party for its public IP (2026-12-14).

It used to ask api.ipify.org, ifconfig.co and icanhazip.com at start-up and
daily and report the answer in every heartbeat.  The server now records the
address it sees the connection come from, so the agent sends none.
"""

from pathlib import Path
from unittest.mock import MagicMock

from src.sysmanage_agent.communication.message_handler import MessageHandler

ECHO_SERVICES = ("ipify", "ifconfig.co", "icanhazip", "ifconfig.me", "ipinfo.io")


def test_the_heartbeat_carries_no_public_ip():
    agent = MagicMock()
    agent.tls_report = None
    agent.registration.get_system_info.return_value = {
        "hostname": "h",
        "ipv4": "192.168.1.5",
        "ipv6": None,
    }
    handler = MessageHandler.__new__(MessageHandler)
    handler.agent = agent
    handler.logger = MagicMock()
    handler.activity = lambda: {}
    handler.create_message = lambda kind, payload: payload
    assert "public_ip" not in handler.create_heartbeat_message()


def test_no_code_names_an_ip_echo_service():
    repo = Path(__file__).resolve().parent.parent
    offenders = []
    for path in list(repo.glob("src/**/*.py")) + [repo / "main.py"]:
        text = path.read_text(encoding="utf-8").lower()
        offenders += [f"{path.name}: {name}" for name in ECHO_SERVICES if name in text]
    assert not offenders, offenders
