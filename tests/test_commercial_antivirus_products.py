# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every commercial product on a host, the one protecting it first, in one
report an older server still reads (2026-12-02)."""

# pylint: disable=missing-function-docstring,protected-access

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from src.sysmanage_agent.collection import commercial_antivirus_collection as cav
from src.sysmanage_agent.collection import defender_windows
from src.sysmanage_agent.communication import send_on_change

FALCON = {"product_name": "CrowdStrike Falcon", "vendor": "crowdstrike",
          "antivirus_enabled": True, "mode": "normal"}  # fmt: skip
DEFENDER = {"product_name": "Microsoft Defender", "vendor": "defender",
            "antivirus_enabled": True, "mode": "passive"}  # fmt: skip


def test_the_product_protecting_the_host_comes_first():
    off = dict(FALCON, product_name="Off", antivirus_enabled=False, mode=None)
    assert [p["product_name"] for p in cav.protecting_first([DEFENDER, off, FALCON])] == [
        "CrowdStrike Falcon", "Off", "Microsoft Defender"]  # fmt: skip


def test_defender_and_the_other_vendors_together():
    collector = cav.CommercialAntivirusCollector()
    collector.system = "Windows"
    with patch.object(collector, "_detect_windows_commercial_antivirus",
                      return_value=DEFENDER), \
            patch.object(cav.vendors, "detect", return_value=[FALCON]):  # fmt: skip
        products = collector.collect_commercial_antivirus_products()
        assert [p["vendor"] for p in products] == ["crowdstrike", "defender"]
        assert (
            collector.collect_commercial_antivirus_status()["vendor"] == "crowdstrike"
        )


def test_mdatp_is_read_on_linux_too_and_a_vendor_failure_keeps_defender():
    collector = cav.CommercialAntivirusCollector()
    collector.system = "Linux"
    with patch.object(collector, "_detect_macos_commercial_antivirus",
                      return_value=DEFENDER), \
            patch.object(cav.vendors, "detect", side_effect=RuntimeError("x")):  # fmt: skip
        assert collector.collect_commercial_antivirus_products() == [DEFENDER]


def test_the_message_carries_every_product_and_the_first_one_flat():
    message = cav.status_message([FALCON, DEFENDER], "h1")
    assert message["product_name"] == "CrowdStrike Falcon"
    assert [p["vendor"] for p in message["products"]] == ["crowdstrike", "defender"]
    assert set(message["products"][0]) == set(cav.FIELDS)
    empty = cav.status_message([], "h1")
    assert empty["product_name"] is None and empty["products"] == []


def test_defender_running_modes():
    assert defender_windows.MODES["passive mode"] == "passive"
    assert defender_windows.MODES["edr block mode"] == "edr_block"


def test_it_is_a_snapshot_sent_when_it_changed():
    assert "commercial_antivirus_status_update" in send_on_change.SNAPSHOT_TYPES


def test_the_data_collector_sends_it_on_every_collection():
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.communication.data_collector_senders import (
        DataCollectorSendersMixin,
    )

    sender = DataCollectorSendersMixin()
    sender.logger = MagicMock()
    sender.agent = MagicMock()
    sender.agent.registration_manager.get_host_approval_from_db.return_value = (
        MagicMock(host_id="abc")
    )
    sender.agent.registration.get_system_info.return_value = {"hostname": "h1"}
    sender.agent.send_message = AsyncMock(return_value=True)
    sender.agent.create_message = lambda kind, data: {"type": kind, "data": data}
    with patch.object(cav.CommercialAntivirusCollector,
                      "collect_commercial_antivirus_products", return_value=[]):  # fmt: skip
        asyncio.run(sender._send_commercial_antivirus_status_update())
    sent = sender.agent.send_message.call_args[0][0]
    assert sent["type"] == "commercial_antivirus_status_update"
    assert sent["data"]["host_id"] == "abc" and sent["data"]["products"] == []
