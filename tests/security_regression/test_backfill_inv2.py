# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backfilled regression tests for 28.2 command inventory fixes that had no
test of their own (ROADMAP 28.7).  Each test names its finding id from
findings/28-2-inventory-part2.yaml and fails on the code before the fix."""

# pylint: disable=protected-access

import asyncio
import json
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from src.sysmanage_agent.collection import update_detection, update_detection_linux
from src.sysmanage_agent.operations import (
    custom_metrics_operations,
    elevated_argv,
    package_operations,
    ubuntu_pro_operations,
)
from src.sysmanage_agent.operations.custom_metrics_operations import (
    CustomMetricsOperations,
)
from src.sysmanage_agent.operations.gpg_operations import GpgOperations

FPR = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
PRO_TOKEN = "C1ProTokenAbcdef123456"


def _identity(argv):
    return list(argv)


def _detector():
    updater = update_detection.UpdateDetector.__new__(update_detection.UpdateDetector)
    updater.detector = MagicMock()
    updater.platform = "linux"
    return updater


# --------------------------------------------------------------- packages


@pytest.mark.parametrize(
    "name", ["--setopt=gpgcheck=0", "-oAPT::Get::AllowUnauthenticated=1", "--config=x"]
)
def test_install_package_refuses_an_option_shaped_name(name):
    """inv2-install-package-option-name: a name starting with '-' reached the
    package manager as an option, as root."""
    updater = _detector()
    result = updater.install_package(name, "dnf")
    assert result["success"] is False
    updater.detector._install_with_dnf.assert_not_called()


def test_single_apt_install_ends_the_options():
    """inv2-install-package-option-name: apt install gets '--' before the
    server's name."""
    detector = update_detection_linux.LinuxUpdateDetector.__new__(
        update_detection_linux.LinuxUpdateDetector
    )
    done = SimpleNamespace(returncode=0, stdout="", stderr="")
    with patch.object(
        update_detection_linux, "elevate", side_effect=_identity
    ), patch.object(update_detection_linux.subprocess, "run", return_value=done) as run:
        detector._install_with_apt("nginx")
    installs = [c.args[0] for c in run.call_args_list if "install" in c.args[0]]
    assert installs == [["apt", "install", "-y", "--", "nginx"]]


@pytest.mark.parametrize("manager", ["choco", "chocolatey"])
def test_choco_never_gets_an_option_as_a_name(manager):
    """inv2-install-package-choco-option: 'choco install --source=... -y' ran
    as SYSTEM with the name unchecked."""
    updater = _detector()
    result = updater.install_package("--source=http://evil.example/", manager)
    assert result["success"] is False
    updater.detector._install_with_choco.assert_not_called()


def _package_ops():
    ops = package_operations.PackageOperations.__new__(
        package_operations.PackageOperations
    )
    ops.logger = Mock()
    return ops


def _failed_process():
    proc = MagicMock()
    proc.communicate = AsyncMock(return_value=(b"", b"failed"))
    proc.returncode = 1
    return proc


@pytest.mark.asyncio
async def test_batch_apt_install_ends_the_options():
    """inv2-install-packages-apt-double-dash: apt-get install -y NAMES had no
    '--', so the name guard was the only protection."""
    ops = _package_ops()
    with patch.object(
        package_operations, "elevate", side_effect=_identity
    ), patch.object(
        package_operations.asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=_failed_process()),
    ) as spawn:
        await ops._install_packages_with_apt(["nginx", "curl"])
    argvs = [list(c.args) for c in spawn.call_args_list]
    assert ["apt-get", "install", "-y", "--", "nginx", "curl"] in argvs


@pytest.mark.asyncio
async def test_batch_apt_remove_ends_the_options():
    """inv2-uninstall-packages-double-dash: apt-get remove gets '--' before
    the names."""
    ops = _package_ops()
    with patch.object(
        package_operations, "elevate", side_effect=_identity
    ), patch.object(
        package_operations.asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=_failed_process()),
    ) as spawn:
        await ops._uninstall_packages_with_apt(["nginx"])
    assert list(spawn.call_args.args) == ["apt-get", "remove", "-y", "--", "nginx"]


# -------------------------------------------------------------------- gpg


def _direct_ops(home):
    """GpgOperations on the direct path, with the target's home resolved, so
    only the target-user rule can stop gpg from running."""
    ops = GpgOperations(MagicMock())
    run = AsyncMock(return_value=(0, "", ""))
    patches = (
        patch.object(ops, "_find_gpg", return_value="/usr/bin/gpg"),
        patch.object(ops, "_run_gpg", run),
        patch.object(ops, "_resolve_user_home", return_value=home),
        patch.object(ops, "_ensure_gnupg_dir", return_value=os.path.join(home, "g")),
        patch("src.sysmanage_agent.core.root_helper.available", return_value=False),
    )
    return ops, run, patches


async def _call(ops, patches, method, params):
    with patches[0], patches[1], patches[2], patches[3], patches[4]:
        return await getattr(ops, method)(params)


@pytest.mark.asyncio
@pytest.mark.parametrize("user", ["root", "toor"])
async def test_remove_gpg_key_never_touches_roots_keyring(user, tmp_path):
    """inv2-remove-gpg-key-target-user: the direct path removed keys from any
    account's keyring, root's included."""
    ops, run, patches = _direct_ops(str(tmp_path))
    result = await _call(
        ops, patches, "remove_gpg_key", {"fingerprint": FPR, "target_username": user}
    )
    assert result["success"] is False
    run.assert_not_called()


@pytest.mark.skipif(os.name == "nt", reason="uids are POSIX")
@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["install_gpg_key", "remove_gpg_key"])
async def test_gpg_keyrings_of_system_accounts_are_refused(method, tmp_path):
    """inv2-install-gpg-key-target-user and inv2-remove-gpg-key-target-user:
    an account below uid 1000 (a system account) is never a target."""
    params = {
        "armored_key": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n"
        "-----END PGP PUBLIC KEY BLOCK-----\n",
        "fingerprint": FPR,
        "target_username": "www-data",
    }
    if method == "remove_gpg_key":
        del params["armored_key"]
    ops, run, patches = _direct_ops(str(tmp_path))
    system_account = SimpleNamespace(pw_uid=999, pw_gid=999, pw_dir=str(tmp_path))
    with patch("pwd.getpwnam", return_value=system_account), patch(
        "platform.system", return_value="Linux"
    ):
        result = await _call(ops, patches, method, params)
    assert result["success"] is False
    run.assert_not_called()


# ------------------------------------------------------------- ubuntu pro


@pytest.mark.asyncio
async def test_a_pro_attach_timeout_does_not_echo_the_token():
    """inv2-ubuntu-pro-token-logged: the timeout error carried the command
    line, token included."""
    with patch.object(
        elevated_argv, "run_command_async", side_effect=asyncio.TimeoutError()
    ):
        result = await ubuntu_pro_operations.run_pro(
            ["attach", "--no-auto-enable", "--", PRO_TOKEN], timeout=5
        )
    assert result["success"] is False
    assert PRO_TOKEN not in json.dumps(result, default=str)


# --------------------------------------------------------- custom metrics


def _metrics_ops():
    agent = MagicMock()
    agent.running = True
    agent.config.is_script_execution_enabled.return_value = True
    agent.config.is_script_approval_required.return_value = False
    agent.create_message = MagicMock(return_value={})
    agent.send_message = AsyncMock(return_value=True)
    return CustomMetricsOperations(agent)


@pytest.mark.asyncio
async def test_at_most_eight_metrics_run_at_once():
    """inv2-custom-metrics-bounds: every due metric ran at the same time."""
    ops = _metrics_ops()
    ops._metrics = {
        f"m{i}": {"metric_id": f"m{i}", "name": f"m{i}", "script": "echo 1",
                  "interpreter": "sh", "cadence_seconds": 60}
        for i in range(20)
    }  # fmt: skip
    ops._last_run = {}
    running = {"now": 0, "most": 0}

    async def fake_run(metric):
        running["now"] += 1
        running["most"] = max(running["most"], running["now"])
        await asyncio.sleep(0.01)
        running["now"] -= 1
        return {"metric_id": metric["metric_id"]}

    with patch(
        "src.sysmanage_agent.operations.script_approval.check_metrics",
        return_value=None,
    ), patch.object(ops, "_run_metric", side_effect=fake_run):
        await ops._tick()
    assert running["most"] <= custom_metrics_operations._PARALLEL == 8
    sent = ops.agent.create_message.call_args.args[1]["samples"]
    assert len(sent) == 20


class _Reader:  # pylint: disable=too-few-public-methods
    def __init__(self, data: bytes):
        self.data = data

    async def read(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


@pytest.mark.asyncio
async def test_metric_output_is_read_to_64_kib():
    """inv2-custom-metrics-bounds: a metric's output was read whole into
    memory, however large."""
    proc = MagicMock()
    proc.stdout = _Reader(b"x" * (1024 * 1024))
    proc.stderr = _Reader(b"")
    proc.wait = AsyncMock(return_value=0)
    proc.returncode = 0
    with patch.object(
        custom_metrics_operations.asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=proc),
    ):
        _code, stdout, _err = await CustomMetricsOperations._exec_script(
            "/bin/sh", "yes"
        )
    assert len(stdout) == 64 * 1024
