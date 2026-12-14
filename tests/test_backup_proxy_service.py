# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate-proxy as a service on a storage host (server ROADMAP 25.5):
Equip adds the package; the storage configure runs it as the repositories'
account, gets it a certificate from the SysManage CA for a key made here,
and enables and restarts it."""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import os
import platform
import stat
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.backup import proxy_access as access
from src.sysmanage_agent.backup import proxy_mixin
from src.sysmanage_agent.backup import proxy_service as service
from src.sysmanage_agent.backup.job_validation import PolicyError
from tests.backup_ops_support import STORAGE_TARGET, agent, ops  # noqa: F401
from tests.test_backup_proxy import HOST, TID, _storage_proxy, remote  # noqa: F401

# A storage host is never Windows (and Windows has no Unix file modes).
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")

NAME = "backup.example.lan"


@pytest.fixture
def storage(remote, monkeypatch, tmp_path):
    """A storage host with restate-proxy installed, under systemd, whose
    root-owned installs land on disk where the test can see them."""
    monkeypatch.setattr(access, "PROXY_CERT", str(tmp_path / "proxy.crt"))
    monkeypatch.setattr(access, "PROXY_KEY", str(tmp_path / "proxy.key"))
    monkeypatch.setattr(service, "DROP_IN", str(tmp_path / "sysmanage.conf"))
    monkeypatch.setattr(proxy_mixin, "proxy_binary", lambda: "/usr/sbin/restate-proxy")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(remote, "_proxy_systemd", lambda: True)
    monkeypatch.setattr(proxy_mixin, "_account_exists", lambda account: True)
    real = remote._install_root_file

    async def install(content, dest, mode="644"):
        await real(content, dest, mode)
        with open(dest, "w", encoding="ascii") as out:
            out.write(content)

    monkeypatch.setattr(remote, "_install_root_file", install)
    return remote


def _policy(cert, enabled=True):
    proxy = _storage_proxy()
    proxy = {**proxy, "enabled": enabled, "cert": cert}
    return {"policy_id": "6b000000-0000-4000-8000-0000000000a1", "role": "storage",
            "repository": "/srv/backups/restate/h-1", "service_account": "restate",
            "proxy": proxy}  # fmt: skip


def _sign(csr_pem):
    """What the server does: a certificate for the request's key."""
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    ca_key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SysManage CA")])
    from datetime import datetime, timedelta, timezone  # noqa: PLC0415

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(csr.public_key()).serial_number(7)
        .not_valid_before(now).not_valid_after(now + timedelta(days=365))
        .sign(ca_key, hashes.SHA256())
    )  # fmt: skip
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_the_certificate_block_is_checked():
    assert service.check_cert(None) is None
    assert (
        service.check_cert({"name": "BACKUP.example.lan", "pem": None, "renew": True})[
            "name"
        ]
        == "BACKUP.example.lan"
    )
    assert service.check_cert({"name": "192.168.4.10", "pem": None, "renew": True})
    for bad in ({"name": "x/y", "pem": None, "renew": True},
                {"name": NAME, "pem": "-----BEGIN PRIVATE KEY-----", "renew": True},
                {"name": NAME, "pem": None, "renew": "yes"},
                {"name": NAME, "pem": None}):  # fmt: skip
        with pytest.raises(PolicyError):
            service.check_cert(bad)


@pytest.mark.asyncio
async def test_a_key_is_made_here_and_only_a_request_leaves(storage):
    answer = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    csr = x509.load_pem_x509_csr(answer["proxy_csr"].encode())
    assert csr.is_signature_valid
    pending = service.pending_path(storage._backup_dir())
    assert stat.S_IMODE(os.stat(pending).st_mode) == 0o600
    assert "PRIVATE KEY" not in answer["proxy_csr"]
    assert "proxy_service" not in answer  # no certificate yet: not started
    # The proxy runs as the repositories' account, group-writable.
    with open(service.DROP_IN, encoding="ascii") as handle:
        text = handle.read()
    assert "User=restate" in text and "Group=restate" in text and "UMask=0007" in text
    assert storage.fake.ran("systemctl", "daemon-reload")


@pytest.mark.asyncio
async def test_the_signed_certificate_is_installed_and_the_proxy_started(storage):
    first = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    pem = _sign(first["proxy_csr"])
    answer = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": pem, "renew": False})
    )
    assert answer["proxy_service"] == "started" and "proxy_csr" not in answer
    assert storage.installed[access.PROXY_KEY][1] == "600"
    assert storage.fake.ran("chown", "restate:restate", access.PROXY_KEY)
    with open(access.PROXY_CERT, encoding="ascii") as handle:
        assert handle.read() == pem
    assert not os.path.exists(service.pending_path(storage._backup_dir()))
    assert storage.fake.ran("systemctl", "enable", service.UNIT)
    assert storage.fake.ran("systemctl", "restart", service.UNIT)  # read at start


@pytest.mark.asyncio
async def test_an_unchanged_certificate_does_not_restart_it(storage):
    first = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    pem = _sign(first["proxy_csr"])
    await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": pem, "renew": False})
    )
    storage.fake.calls.clear()
    answer = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": pem, "renew": False})
    )
    assert "proxy_csr" not in answer
    assert storage.fake.ran("systemctl", "start", service.UNIT)
    assert not storage.fake.ran("systemctl", "restart", service.UNIT)


@pytest.mark.asyncio
async def test_a_new_run_as_account_restarts_a_running_proxy(storage):
    """An operator's own CA (no certificate block): the package started the
    proxy as its own user, so the account the agent sets only takes effect
    on a restart -- ``start`` left it unable to read the repositories (lab,
    2026-11-20).  Once the drop-in is in place, a plain start."""
    for path in (access.PROXY_CERT, access.PROXY_KEY):
        with open(path, "w", encoding="ascii") as handle:
            handle.write("operator's own\n")
    answer = await storage._apply_proxy_service(_policy(None))
    assert answer["proxy_service"] == "started"
    assert storage.fake.ran("systemctl", "restart", service.UNIT)
    storage.fake.calls.clear()
    await storage._apply_proxy_service(_policy(None))
    assert storage.fake.ran("systemctl", "start", service.UNIT)
    assert not storage.fake.ran("systemctl", "restart", service.UNIT)


@pytest.mark.asyncio
async def test_a_certificate_for_a_key_this_host_lacks_asks_again(storage):
    # The server holds a certificate, but not for any key here: a request for
    # the key this host does hold (the server then issues it again).
    other = ec.generate_private_key(ec.SECP384R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)]))
        .sign(other, hashes.SHA256())
    )
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    foreign = _sign(csr.public_bytes(serialization.Encoding.PEM).decode())
    answer = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": foreign, "renew": False})
    )
    assert answer.get("proxy_csr")
    assert not os.path.exists(access.PROXY_CERT)


@pytest.mark.asyncio
async def test_not_installed_says_so(storage, monkeypatch):
    monkeypatch.setattr(proxy_mixin, "proxy_binary", lambda: None)
    answer = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    assert answer == {"proxy_service": "not_installed"}


@pytest.mark.asyncio
async def test_a_proxy_turned_off_is_refused_and_the_service_left_running(storage):
    # "Off" meant back on NFS, which is gone (28.10): the policy is refused
    # and the proxy the hosts reach their repositories through keeps running.
    params = {"policy_id": "6b000000-0000-4000-8000-0000000000a1", "role": "storage",
              "target": {**STORAGE_TARGET,
                         "proxy": {**_storage_proxy(), "enabled": False}},
              "jobs": {"check": {"read_all": False}}}  # fmt: skip
    answer = await storage.backup_configure(params)
    assert answer["success"] is False and answer["reason"] == "invalid_policy"
    assert not storage.fake.ran("systemctl", "stop", service.UNIT)
    assert not storage.fake.ran("systemctl", "disable", service.UNIT)
    assert not hasattr(storage, "_stop_proxy_service")


@pytest.mark.asyncio
async def test_on_freebsd_the_rc_script_is_set_with_sysrc(storage, monkeypatch):
    monkeypatch.setattr(storage, "_proxy_systemd", lambda: False)
    monkeypatch.setattr(platform, "system", lambda: "FreeBSD")
    first = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    assert storage.fake.ran(
        "sysrc", "restate_proxy_user=restate", "restate_proxy_umask=007"
    )
    await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": _sign(first["proxy_csr"]), "renew": False})
    )
    assert storage.fake.ran("sysrc", "restate_proxy_enable=YES")
    assert storage.fake.ran("service", "restate_proxy", "restart")


# --- Equip ---------------------------------------------------------------


def test_equip_adds_the_proxy_package_only_for_a_proxy_storage_host():
    assert equip.ubuntu_steps()[-1][-1] == "restate"  # no NFS client (28.10)
    assert equip.ubuntu_steps(proxy=True)[-1][-1] == "restate-proxy"
    assert equip.fedora_steps(proxy=True)[-1][-1] == "restate-proxy"
    listed = {"restate-3.2.0.3-freebsd-15.0-amd64.pkg": "a",
              "restate-proxy-3.2.0.3-freebsd-15.0-amd64.pkg": "b"}  # fmt: skip
    assert release.asset_names(release.FREEBSD, "3.2.0.3", "15.0", "amd64", listed) == [
        "restate-3.2.0.3-freebsd-15.0-amd64.pkg"
    ]
    names = release.asset_names(
        release.FREEBSD, "3.2.0.3", "15.0", "amd64", listed, proxy=True
    )
    assert names == list(listed)
    steps = release.install_steps(release.FREEBSD, ["/x/a.pkg", "/x/b.pkg"])
    assert steps == [["pkg", "add", "-f", "/x/a.pkg"], ["pkg", "add", "-f", "/x/b.pkg"]]


def test_a_release_without_the_proxy_package_is_no_release():
    listed = {"restate-3.2.0.3-freebsd-15.0-amd64.pkg": "a"}
    assert (
        release.asset_names(release.FREEBSD, "3.2.0.3", "15.0", "amd64", listed, True)
        is None
    )


@pytest.mark.asyncio
async def test_the_server_flag_reaches_equip(monkeypatch):
    from src.sysmanage_agent.core import agent_delegators  # noqa: PLC0415

    seen = {}

    async def fake_equip(state_dir, **kwargs):
        seen.update(kwargs)
        return {"success": True}

    monkeypatch.setattr(equip, "equip", fake_equip)
    delegator = agent_delegators.AgentDelegatorMixin.equip_backup
    flags = ("proxy", "local", "upgrade")

    await delegator(object(), {"proxy": True})
    assert {k: seen[k] for k in flags} == {
        "proxy": True,
        "local": False,
        "upgrade": False,
    }
    await delegator(object(), {"proxy": "yes", "local": "yes", "upgrade": "yes"})
    assert {k: seen[k] for k in flags} == {
        "proxy": False,
        "local": False,
        "upgrade": False,
    }
    await delegator(object(), {"local": True})  # an air-gapped site (25.9)
    assert {k: seen[k] for k in flags} == {
        "proxy": False,
        "local": True,
        "upgrade": False,
    }
    await delegator(object(), {"upgrade": True})  # Repair or upgrade restate
    assert {k: seen[k] for k in flags} == {
        "proxy": False,
        "local": False,
        "upgrade": True,
    }
    assert seen["detect"] is equip.detect_commercial


@pytest.mark.asyncio
async def test_every_audit_path_carries_the_proxy_findings(storage, monkeypatch):
    """Configure, each storage job's report and the daily re-audit all send
    the proxy part: the last two sent only the export audit, so the protect
    after each capture cleared "not installed" (drill-storage, 2026-11-13)."""
    monkeypatch.setattr(proxy_mixin, "proxy_binary", lambda: None)
    monkeypatch.setattr(
        storage, "_audit", lambda policy: [{"code": "service_account", "level": "ok"}]
    )
    policy = _policy({"name": NAME, "pem": None, "renew": True})
    missing = {
        "code": "proxy_running",
        "level": "error",
        "params": {"problem": "not_installed"},
    }

    assert await storage._storage_findings(policy) == [
        {"code": "service_account", "level": "ok"},
        missing,
    ]

    sent = []

    async def send(message_type, data, then=None):
        sent.append((message_type, data))

    monkeypatch.setattr(storage, "_send", send)
    monkeypatch.setattr(storage, "_policy", lambda policy_id: policy)
    await storage._report({"policy_id": policy["policy_id"], "run_id": "r"})
    assert missing in sent[-1][1]["storage_audit"]

    monkeypatch.setattr(storage, "_load", lambda name: {policy["policy_id"]: policy})
    monkeypatch.setattr(storage, "_features", lambda: {"version": "3.2.1.5"})
    assert await storage.reaudit_storage() == 1
    assert missing in sent[-1][1]["storage_audit"]

    monkeypatch.setattr(storage, "_audit", lambda policy: None)  # could not run
    assert await storage._storage_findings(policy) is None


@pytest.mark.asyncio
async def test_without_the_backup_account_nothing_is_set_up(storage, monkeypatch):
    """Air-gap lab, 2026-11-24: set up before the operator made the account,
    the unit crash-looped (``User=restate``: unknown user) and its key stayed
    root's, so even after the account appeared the proxy could not start."""
    monkeypatch.setattr(proxy_mixin, "_account_exists", lambda account: False)
    answer = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    assert answer == {"proxy_service": "no_account"}
    assert not os.path.exists(service.DROP_IN)
    assert not storage.fake.ran("systemctl", "enable", service.UNIT)


@pytest.mark.asyncio
async def test_every_configure_gives_the_key_back_to_the_account(storage):
    first = await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": None, "renew": True})
    )
    pem = _sign(first["proxy_csr"])
    await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": pem, "renew": False})
    )
    before = len(storage.fake.calls)
    await storage._apply_proxy_service(
        _policy({"name": NAME, "pem": pem, "renew": False})
    )
    later = [c for c in storage.fake.calls[before:] if "chown" in " ".join(map(str, c))]
    assert later, "an unchanged certificate still re-owns the key"


def test_a_freebsd_start_never_captures_the_daemons_output():
    # lab 2026-11-29: daemon(8) kept the agent's stdout and stderr pipes, so
    # the first restate-proxy start never returned and its configure hung.
    import inspect  # pylint: disable=import-outside-toplevel

    from src.sysmanage_agent.operations.backup_operations import BackupOperations

    source = inspect.getsource(BackupOperations._run_daemon_start)
    assert "DEVNULL" in source and "PIPE" not in source


@pytest.mark.asyncio
async def test_alpine_starts_the_proxy_through_openrc(storage, monkeypatch):
    # 28.16 D12: no systemd and restate's OpenRC script present.
    monkeypatch.setattr(storage, "_proxy_systemd", lambda: False)
    monkeypatch.setattr(storage, "_proxy_openrc", lambda: True)
    started = []

    async def daemon_start(argv):
        started.append(list(argv))
        return 0, "", ""

    monkeypatch.setattr(storage, "_run_daemon_start", daemon_start)
    await storage._start_proxy_service(restart=True)
    assert storage.fake.ran("rc-update", "add", proxy_mixin.OPENRC_SERVICE)
    assert started and started[0][-2:] == [proxy_mixin.OPENRC_SERVICE, "restart"]
    assert "rc-service" in started[0][-3]
