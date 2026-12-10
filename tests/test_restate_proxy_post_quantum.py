# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate-proxy follows the server's "Refuse classical connections"
(restate 5.3.0.0: ``post_quantum_tls`` in /etc/restate/proxy.conf)."""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import sys

import pytest

from src.sysmanage_agent.backup import proxy_access as access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup.job_validation import PolicyError
from tests.backup_ops_support import STORAGE_TARGET, agent, ops  # noqa: F401
from tests.test_backup_proxy import _storage_proxy, remote  # noqa: F401
from tests.test_backup_proxy_service import storage  # noqa: F401

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")

RESTATE = {"version": "5.3.0.0", "grant_keys": ["repository"]}
PROXY_53 = {"grant_keys": ["repository"], "config_keys": ["post_quantum_tls"]}
PROXY_52 = {"grant_keys": ["repository"]}


def test_the_ability_needs_a_proxy_that_takes_the_key():
    found = contract.storage_abilities(contract.with_proxy(RESTATE, PROXY_53))
    assert contract.PROXY_POST_QUANTUM in found
    for proxy in (PROXY_52, None):
        found = contract.storage_abilities(contract.with_proxy(RESTATE, proxy))
        assert contract.PROXY_POST_QUANTUM not in found


def test_the_key_is_checked():
    assert access.check_storage_proxy(_storage_proxy())["post_quantum_tls"] is None
    for mode in access.POST_QUANTUM_MODES:
        checked = access.check_storage_proxy(_storage_proxy(post_quantum_tls=mode))
        assert checked["post_quantum_tls"] == mode
    for bad in ("off", "REQUIRE", "", 1, ["require"]):
        with pytest.raises(PolicyError):
            access.check_storage_proxy(_storage_proxy(post_quantum_tls=bad))


def test_the_file_is_one_setting_in_restate_proxys_format():
    text = access.render_proxy_conf("require")
    settings = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert settings == ["post_quantum_tls = require"]


def _policy(mode=None):
    proxy = {**_storage_proxy(), "cert": None}
    if mode is not None:
        proxy["post_quantum_tls"] = mode
    return {"policy_id": "6b000000-0000-4000-8000-0000000000a1", "role": "storage",
            "repository": "/srv/backups/restate/h-1", "service_account": "restate",
            "proxy": proxy}  # fmt: skip


@pytest.fixture
def conf(storage, monkeypatch, tmp_path):
    path = tmp_path / "proxy.conf"
    monkeypatch.setattr(access, "PROXY_CONF", str(path))
    return path


@pytest.mark.asyncio
async def test_the_setting_is_written_root_owned_and_only_when_it_changes(
    storage, conf
):
    await storage._apply_proxy_service(_policy("require"))
    assert storage.installed[str(conf)][1] == "644"
    assert "post_quantum_tls = require\n" in conf.read_text(encoding="ascii")
    storage.installed.clear()
    await storage._apply_proxy_service(_policy("require"))
    assert str(conf) not in storage.installed  # unchanged: not rewritten
    await storage._apply_proxy_service(_policy("prefer"))
    assert "post_quantum_tls = prefer\n" in conf.read_text(encoding="ascii")


@pytest.mark.asyncio
async def test_no_mode_from_the_server_leaves_the_file_alone(storage, conf):
    """An older server, or a proxy too old for the key: nothing written."""
    await storage._apply_proxy_service(_policy())
    assert not conf.exists()
