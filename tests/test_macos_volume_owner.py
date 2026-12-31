# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""macOS updates and upgrades with a volume owner's password (2026-12-20):
opened with this host's key, given to the installer on stdin (never argv),
redacted from output and never logged."""

# pylint: disable=redefined-outer-name,protected-access
# pylint: disable=missing-function-docstring

import base64
import logging
import os
import sys
from unittest.mock import AsyncMock, Mock, patch

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.security import volume_owner_crypto as crypto
from src.sysmanage_agent.collection.update_detection_macos import MacOSUpdateDetector
from src.sysmanage_agent.operations import macos_volume_owner as vo
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.operations import release_upgrade_probe as probe
from src.sysmanage_agent.operations import system_update
from src.sysmanage_agent.operations.system_control import SystemControl
from src.sysmanage_agent.operations.system_operations import SystemOperations

REAL_CREDENTIAL_FROM = vo.credential_from
PASSWORD = "Hunter2-volume-owner-pw"  # nosec B105  # a test value
USER = "admin"


@pytest.fixture
def host_key(tmp_path):
    key = ec.generate_private_key(ec.SECP384R1())
    path = tmp_path / "client.key"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return key, str(path)


def b64(raw):
    return base64.b64encode(raw).decode()


def _envelope(public, plaintext=None):
    """What the server sends (sysmanage backend/security/volume_owner_crypto)."""
    ephemeral = ec.generate_private_key(public.curve)
    key = HKDF(hashes.SHA256(), 32, None, crypto.CONTEXT).derive(
        ephemeral.exchange(ec.ECDH(), public)
    )
    nonce = os.urandom(12)
    data = plaintext if plaintext is not None else f"{USER}\x00{PASSWORD}".encode()
    return {
        "v": 1,
        "alg": crypto.ALGORITHM,
        "epk": b64(ephemeral.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
        "nonce": b64(nonce),
        "ciphertext": b64(AESGCM(key).encrypt(nonce, data, crypto.CONTEXT)),
    }  # fmt: skip


# --- opening the credential ---------------------------------------------------


def test_opens_with_this_hosts_key_and_wipes(host_key):
    key, path = host_key
    credential = crypto.open_credential(_envelope(key.public_key()), path)
    assert credential.username == USER
    assert bytes(credential.password) == PASSWORD.encode()
    assert PASSWORD not in repr(credential)
    held = credential.password
    credential.wipe()
    assert set(held) == {0} and credential.password == bytearray()


@pytest.mark.parametrize(
    "envelope, code",
    [
        ({"unavailable": "no_host_certificate"}, "no_host_certificate"),
        ({"v": 2}, "malformed"),
        ("not a dict", "malformed"),
    ],
    ids=["unavailable", "version", "type"],
)
def test_unusable_envelopes(host_key, envelope, code):
    with pytest.raises(crypto.CredentialError) as refused:
        crypto.open_credential(envelope, host_key[1])
    assert refused.value.code == code


def test_another_hosts_envelope_is_refused(host_key):
    other = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(crypto.CredentialError) as refused:
        crypto.open_credential(_envelope(other.public_key()), host_key[1])
    assert refused.value.code == "wrong_host_key"


def test_no_separator_is_malformed(host_key):
    key, path = host_key
    with pytest.raises(crypto.CredentialError) as refused:
        crypto.open_credential(_envelope(key.public_key(), b"no-separator"), path)
    assert refused.value.code == "malformed"


def test_credential_from_turns_codes_into_sentences(host_key):
    credential, problem = vo.credential_from(
        {vo.PARAMETER: {"unavailable": "no_host_certificate"}}
    )
    assert credential is None and "client certificate" in problem
    assert vo.credential_from({}) == (None, None)
    key, path = host_key
    credential, problem = vo.credential_from(
        {vo.PARAMETER: _envelope(key.public_key(), f"-rf\x00{PASSWORD}".encode())}, path
    )
    assert credential is None and problem


# --- stdin, never argv; output redacted ---------------------------------------


ECHO_SCRIPT = (
    "import sys; data = sys.stdin.readline(); print('got ' + data.strip()); "
    "print('Password: ' + data.strip(), file=sys.stderr); sys.exit(3)"
)
ECHO = [sys.executable, "-c", ECHO_SCRIPT]


def test_password_goes_to_stdin_and_is_redacted(host_key):
    key, path = host_key
    credential = crypto.open_credential(_envelope(key.public_key()), path)
    with patch.object(vo, "elevate", side_effect=lambda argv: argv), patch(
        "subprocess.Popen", wraps=__import__("subprocess").Popen
    ) as popen:
        code, out, err = vo.run_with_password(ECHO, credential, timeout=30)
    argv = popen.call_args[0][0]
    assert PASSWORD not in " ".join(argv)
    assert code == 3
    assert out.strip() == "got [redacted]"
    assert PASSWORD not in err and "[redacted]" in err


def test_softwareupdate_argv_names_the_user_and_stdinpass_only():
    credential = crypto.VolumeOwnerCredential(USER, bytearray(PASSWORD.encode()))
    argv = vo.softwareupdate_argv("macOS Sequoia 15.8.5-24J1", credential)
    assert argv[-3:] == ["--user", USER, "--stdinpass"]
    assert PASSWORD not in " ".join(argv)


def test_a_refused_password_says_so():
    credential = crypto.VolumeOwnerCredential(USER, bytearray(PASSWORD.encode()))
    with patch.object(vo, "owner_problem", return_value=None), patch.object(
        vo, "run_with_password", return_value=(1, "", "Authentication failed")
    ):
        assert vo.install_label("x", credential, 10) == (False, vo.refused_text())
    with patch.object(vo, "owner_problem", return_value=None), patch.object(
        vo, "run_with_password", return_value=(1, "", "No space left")
    ):
        assert vo.install_label("x", credential, 10) == (False, "No space left")


# --- is it a volume owner? ----------------------------------------------------

UID = "5A1B2C3D-0000-4000-8000-0123456789AB"
LISTING = f"""Cryptographic users for disk3s5 (2 found)
|
+-- {UID}
|   Type: Local Open Directory User
|   Volume Owner: Yes
|
+-- EBC6C064-0000-11AA-AA11-00306543ECAC
    Type: iCloud Recovery External Key
"""


def test_owner_flag():
    assert vo._owner_flag(LISTING, UID) is True
    assert vo._owner_flag(LISTING.replace("Owner: Yes", "Owner: No"), UID) is False
    assert vo._owner_flag(LISTING, "AAAAAAAA-0000-4000-8000-0123456789AB") is False
    assert vo._owner_flag("garbage", UID) is None


def test_is_volume_owner_reads_dscl_and_diskutil():
    answers = {"dscl": f"GeneratedUID: {UID}\n", "diskutil": LISTING}
    with patch.object(vo, "_read", side_effect=lambda argv: answers[argv[0]]):
        assert vo.is_volume_owner(USER) is True
    assert vo.is_volume_owner("-bad") is False
    with patch.object(vo, "_read", return_value=None):
        assert vo.is_volume_owner(USER) is None


# --- release upgrade ----------------------------------------------------------


def test_release_upgrade_runs_startosinstall_as_the_owner(host_key):
    key, path = host_key
    params = {vo.PARAMETER: _envelope(key.public_key())}
    with patch.object(vo, "credential_from", side_effect=lambda p: REAL_CREDENTIAL_FROM(p, path)), \
            patch.object(vo, "is_volume_owner", return_value=True), \
            patch.object(vo, "_fetch_installer", return_value=None), \
            patch.object(vo, "_newest_installer", return_value="/Applications/Install macOS Tahoe.app"), \
            patch.object(vo, "run_with_password", return_value=(0, "ok", "")) as run:  # fmt: skip
        result = vo.release_upgrade("26.1", params, 60)
    assert result["success"] is True
    argv, credential = run.call_args[0][0], run.call_args[0][1]
    assert argv[0].endswith("Contents/Resources/startosinstall")
    assert argv[-3:] == ["--user", USER, "--stdinpass"]
    assert PASSWORD not in " ".join(argv)
    assert credential.password == bytearray()  # wiped when done


def test_release_upgrade_refuses_a_non_owner(host_key):
    key, path = host_key
    params = {vo.PARAMETER: _envelope(key.public_key())}
    with patch.object(vo, "credential_from", side_effect=lambda p: REAL_CREDENTIAL_FROM(p, path)), \
            patch.object(vo, "is_volume_owner", return_value=False), \
            patch.object(vo, "_fetch_installer") as fetch:  # fmt: skip
        result = vo.release_upgrade(None, params, 60)
    assert result["reason"] == vo.REASON_NOT_OWNER and not fetch.called


def test_release_upgrade_reports_a_refused_password(host_key):
    key, path = host_key
    params = {vo.PARAMETER: _envelope(key.public_key())}
    with patch.object(vo, "credential_from", side_effect=lambda p: REAL_CREDENTIAL_FROM(p, path)), \
            patch.object(vo, "is_volume_owner", return_value=None), \
            patch.object(vo, "_fetch_installer", return_value=None), \
            patch.object(vo, "_newest_installer", return_value="/Applications/Install macOS.app"), \
            patch.object(vo, "run_with_password", return_value=(1, "", "Error: incorrect password")):  # fmt: skip
        result = vo.release_upgrade(None, params, 60)
    assert result == {
        "success": False,
        "error": vo.refused_text(),
        "reason": vo.REASON_REFUSED,
    }


@pytest.mark.asyncio
async def test_system_control_routes_a_macos_upgrade_with_a_credential():
    control = SystemControl(Mock())
    params = {"method": "macos-startosinstall", "to_version": "26.1", "job_id": "j1",
              vo.PARAMETER: {"unavailable": "no_host_certificate"}}  # fmt: skip
    with patch("src.sysmanage_agent.operations.release_upgrade.host_identity",
               return_value={"system": "Darwin"}), \
            patch("src.sysmanage_agent.backup.reboot_hold.wait_until_idle", new=AsyncMock()), \
            patch.object(vo, "release_upgrade", return_value={"success": False, "error": "e"}) as run:  # fmt: skip
        result = await control.release_upgrade(params)
    assert (
        run.called
        and result["job_id"] == "j1"
        and result["method"] == "macos-startosinstall"
    )


def test_probe_keeps_the_upgrade_routed_on_apple_silicon():
    with patch("platform.mac_ver", return_value=("15.8.4", ("", "", ""), "")):
        block = probe.report(system="Darwin", machine="arm64")
    assert block["reason"] == "needs_volume_owner" and block["accepts_volume_owner"]
    with patch.object(probe, "report", return_value=block):
        assert probe.unavailable_reason(lambda _name: None, "Darwin") is None


# --- apply_updates on the Mac -------------------------------------------------


MAC_UPDATE = {"package_name": "macOS Sequoia 15.8.5", "package_manager": "mac_app_store",
              "bundle_id": "macOS Sequoia 15.8.5-24J1"}  # fmt: skip


def test_apply_updates_installs_as_the_owner_and_wipes(host_key):
    key, path = host_key
    detector = MacOSUpdateDetector()
    detector.volume_owner = _envelope(key.public_key())
    seen = {}

    def fake_install(label, credential, timeout):
        seen["label"], seen["password"] = label, bytes(credential.password)
        seen["credential"] = credential
        return True, ""

    with patch.object(vo, "credential_from", side_effect=lambda p: REAL_CREDENTIAL_FROM(p, path)), \
            patch.object(vo, "install_label", side_effect=fake_install):  # fmt: skip
        results = detector.apply_updates([dict(MAC_UPDATE)])
    assert results["updated_packages"][0]["package_manager"] == "mac_app_store"
    assert (
        seen["label"] == MAC_UPDATE["bundle_id"]
        and seen["password"] == PASSWORD.encode()
    )
    assert seen["credential"].password == bytearray()
    assert detector.volume_owner is None and detector._volume_owner_credential is None


def test_apply_updates_refuses_up_front_when_the_server_could_not_send_it():
    detector = MacOSUpdateDetector()
    detector.volume_owner = {"unavailable": "no_host_certificate"}
    with patch.object(detector, "_apply_softwareupdate_updates") as run:
        results = detector.apply_updates([dict(MAC_UPDATE)])
    assert not run.called
    failed = results["failed_packages"][0]
    assert (
        failed["reason"] == vo.REASON_UNAVAILABLE
        and "client certificate" in failed["error"]
    )


def test_nothing_is_logged_with_the_password(host_key, caplog):
    key, path = host_key
    caplog.set_level(logging.DEBUG)
    credential = crypto.open_credential(_envelope(key.public_key()), path)
    with patch.object(vo, "elevate", side_effect=lambda argv: argv):
        vo.run_with_password(ECHO, credential, timeout=30)
    vo.credential_from({vo.PARAMETER: {"unavailable": "vault_unavailable"}})
    assert PASSWORD not in caplog.text


# --- update_system on the Mac -------------------------------------------------


def _scan(*updates):
    return Mock(return_value={"available_updates": list(updates)})


BREW_UPDATE = {"package_name": "vim", "package_manager": "homebrew"}


@pytest.mark.asyncio
async def test_update_system_hands_the_password_on_for_a_macos_update():
    envelope = {"v": 1, "ciphertext": "opaque"}
    agent = Mock(apply_updates=AsyncMock(return_value={"success": True}))
    result = await system_update.update_system(
        agent, _scan(dict(MAC_UPDATE), BREW_UPDATE), {vo.PARAMETER: envelope}
    )
    assert result["success"]
    sent = agent.apply_updates.await_args[0][0]
    # Still the ciphertext: apply_updates opens it, uses it, wipes it.
    assert sent[vo.PARAMETER] is envelope
    assert [p["package_manager"] for p in sent["packages"]] == [
        "mac_app_store",
        "homebrew",
    ]


@pytest.mark.asyncio
async def test_update_system_drops_the_password_without_a_macos_update():
    agent = Mock(apply_updates=AsyncMock(return_value={"success": True}))
    await system_update.update_system(
        agent, _scan(BREW_UPDATE), {vo.PARAMETER: {"v": 1, "ciphertext": "opaque"}}
    )
    assert vo.PARAMETER not in agent.apply_updates.await_args[0][0]


@pytest.mark.asyncio
async def test_update_system_without_a_password_sends_none():
    agent = Mock(apply_updates=AsyncMock(return_value={"success": True}))
    await system_update.update_system(agent, _scan(dict(MAC_UPDATE)))
    assert agent.apply_updates.await_args[0][0] == {"packages": [MAC_UPDATE]}


@pytest.mark.asyncio
async def test_the_update_system_command_passes_its_parameters_through():
    """From the command handler to apply_updates: the handler table, the
    delegators and SystemControl all carry the command's parameters."""
    envelope = {"unavailable": "no_host_certificate"}
    agent = Mock(apply_updates=AsyncMock(return_value={"success": True}))
    control = SystemControl(agent)
    agent.update_system = control.update_system
    handler = MessageProcessor(agent, Mock())._get_command_handlers()["update_system"]
    with patch(
        "src.sysmanage_agent.operations.system_control.UpdateDetector"
    ) as detector:
        detector.return_value.get_available_updates = _scan(dict(MAC_UPDATE))
        await handler({vo.PARAMETER: envelope})
    assert agent.apply_updates.await_args[0][0][vo.PARAMETER] is envelope


@pytest.mark.asyncio
async def test_the_delegators_carry_the_update_system_parameters():
    params = {vo.PARAMETER: {"unavailable": "vault_unavailable"}}
    ops = SystemOperations.__new__(SystemOperations)
    ops.system_control = Mock(update_system=AsyncMock(return_value={"success": True}))
    await ops.update_system(params)
    ops.system_control.update_system.assert_awaited_once_with(params)
