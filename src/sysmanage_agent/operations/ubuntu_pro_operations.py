# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Ubuntu Pro operations module for SysManage agent.
Handles Ubuntu Pro subscription management and service operations.

NEVER ON THE SERIAL QUEUE
-------------------------
The inbound queue runs one command at a time.  A tenant's automatic attach
that hung (clone lab, 2026-12-23) held it for the attach's whole 180 s
timeout, and every command behind it waited.  So a ``pro`` command from the
server is accepted at once (its first result says ``accepted``), runs as a
background task, and sends its outcome later as the same command's result:
a hang is reported as a failed attach with the reason ("timed out").  The
``pro`` commands wait for each other (``pro`` holds its own lock), never for
anything else, and a whole operation is cut off after
``OPERATION_LIMIT_SECONDS``.  Called without a command id (no way to answer
later) the operation runs inline, as before.
"""

import asyncio
import logging
import os
import re
import socket
import tempfile
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set
from src.i18n import _
from src.sysmanage_agent.operations.elevated_argv import run_elevated
from src.sysmanage_agent.collection import pro_status_cache

# ``pro attach`` alone; a hang is reported after this long.  180 s was too
# short on a freshly approved host (2026-12-28): the server queues the
# automatic attach seconds after approval, while the agent's first package
# and update scans hold apt, and ``pro attach`` refreshes apt -- nextcloud
# and ubiquiti both timed out and were never attached.  Well inside
# OPERATION_LIMIT_SECONDS, which also covers the default services.
ATTACH_TIMEOUT_SECONDS = 10 * 60
# A whole background operation: attach, the default services and the report.
OPERATION_LIMIT_SECONDS = 20 * 60
# A final result that could not be queued is tried again this often ...
RESEND_SECONDS = 60
# ... this many times.
RESEND_ATTEMPTS = 30

# Every service ``pro enable``/``pro disable`` knows (ubuntu-pro-client).
# The service name comes from the server; anything else is refused before
# ``pro`` runs as root.
PRO_SERVICES = frozenset(
    (
        "anbox-cloud",
        "cc-eal",
        "cis",
        "esm-apps",
        "esm-infra",
        "esm-infra-legacy",
        "fips",
        "fips-preview",
        "fips-updates",
        "landscape",
        "livepatch",
        "realtime-kernel",
        "ros",
        "ros-updates",
        "usg",
    )
)

# A Pro contract token is a single word of letters and digits (the test
# suite and older tooling also use ``-`` and ``_``).  Never an option: the
# first character is alphanumeric.
_TOKEN_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,255}\Z")


def valid_pro_token(token: Any) -> bool:
    """Is ``token`` a plausible Pro contract token (one word, no option)?"""
    return isinstance(token, str) and bool(_TOKEN_RE.match(token))


def valid_pro_service(service: Any) -> bool:
    """Is ``service`` a service ``pro`` knows?"""
    return isinstance(service, str) and service in PRO_SERVICES


# ``pro`` treats everything after a "--" as extra arguments of its own and
# drops it for attach, enable and disable (uaclient/cli/__init__.py), so no
# ``pro`` command here may use one.  Services come from PRO_SERVICES and a
# token never starts with "-", so neither can be read as an option.
#
# The attach token is staged on tmpfs (never a disk), 0600 and owned by the
# agent; root reads it through ``pro attach --attach-config``.
_ATTACH_CONFIG_DIR = (
    "/dev/shm"  # nosec B108 # NOSONAR - mkstemp: private 0600, unpredictable name
)


def _stage_attach_config(token: str) -> str:
    """A private (0600) YAML attach-config holding ``token``; its path."""
    where = _ATTACH_CONFIG_DIR if os.path.isdir(_ATTACH_CONFIG_DIR) else None
    handle, path = tempfile.mkstemp(dir=where, prefix=".sysmanage-pro-", suffix=".yaml")
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        out.write(f"token: {token}\n")
    return path


def _remove_quietly(path: str) -> None:
    try:
        os.unlink(path)
    except OSError as error:
        logging.getLogger(__name__).debug(
            "Could not remove the attach-config file %s: %s", path, error
        )


async def run_pro(
    args: List[str],
    timeout: Optional[float] = 300,  # NOSONAR S7497 - the run kills the child on expiry
) -> Dict[str, Any]:
    """``pro <args>`` as root, as an argv (never a shell)."""
    return await run_elevated(["pro", *args], timeout=timeout)


def _pro_streams(result: Dict[str, Any]) -> Dict[str, str]:
    inner = result.get("result") or {}
    return {
        "stdout": (inner.get("stdout") or "").strip(),
        "stderr": (inner.get("stderr") or "").strip(),
    }


def _pro_output(result: Dict[str, Any]) -> str:
    """What ``pro`` said: stderr if any, else stdout.

    ``pro`` reports most outcomes on STDOUT; logging only stderr produced
    "Failed to enable Ubuntu Pro service livepatch: " with nothing after it
    (beast, 2026-10-16)."""
    streams = _pro_streams(result)
    return streams["stderr"] or streams["stdout"] or str(result.get("error") or "")


# What ``pro attach`` turns on by itself: the agent attaches with
# ``--no-auto-enable`` (livepatch's snap install hangs in LXD containers) and
# so must turn them on afterwards -- it did not, and a host attached through
# SysManage got no ESM security updates at all (milsurpmonitor, 2026-11-19:
# "Expanded Security Maintenance for Applications is not enabled").
DEFAULT_SERVICES = ("esm-infra", "esm-apps")
# ... and livepatch, except in a container: the reason for --no-auto-enable.
CONTAINER_SKIPPED = ("livepatch",)


def _already_in_state(result: Dict[str, Any]) -> bool:
    """``pro enable``/``disable`` exits 1 with "... - nothing to do." when the
    service is already enabled/disabled; that is the requested outcome."""
    return "nothing to do" in _pro_streams(result)["stdout"].lower()


class UbuntuProOperations:
    """Handles Ubuntu Pro operations for the agent."""

    def __init__(self, agent_instance):
        """Initialize Ubuntu Pro operations with agent instance."""
        self.agent_instance = agent_instance
        self.logger = logging.getLogger(__name__)
        # ``pro`` commands run one after another, never beside each other.
        self._pro_lock = asyncio.Lock()
        # Background operations, kept so they are not garbage-collected.
        self._background: Set[asyncio.Task] = set()

    # ------------------------------------------------------------------
    # off the serial queue (28.20)
    # ------------------------------------------------------------------

    async def _serialized(self, work: Callable[[], Awaitable[Dict[str, Any]]]):
        async with self._pro_lock:
            return await work()

    async def _accept_or_run(
        self,
        parameters: Dict[str, Any],
        command_type: str,
        work: Callable[[], Awaitable[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        """Accept the command and run ``work`` in the background, its
        outcome sent later as this command's result; inline when there is
        no command id to answer to."""
        command_id = str(parameters.get("_message_id") or "")
        if not command_id:
            return await self._serialized(work)
        task = asyncio.ensure_future(
            self._run_and_report(command_id, command_type, work)
        )
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        self.logger.info("%s accepted; it runs in the background", command_type)
        return {"success": True, "accepted": True}

    async def _run_and_report(
        self,
        command_id: str,
        command_type: str,
        work: Callable[[], Awaitable[Dict[str, Any]]],
    ) -> None:
        try:
            result = await asyncio.wait_for(
                self._serialized(work), timeout=OPERATION_LIMIT_SECONDS
            )
        except asyncio.TimeoutError:
            error = _("Command timed out after %d seconds") % OPERATION_LIMIT_SECONDS
            result = {"success": False, "error": error}
        except Exception as error:  # pylint: disable=broad-except
            result = {"success": False, "error": str(error)}
        if not result.get("success"):
            self.logger.warning(
                "%s failed: %s", command_type, result.get("error") or "unknown"
            )
        await self._send_result(command_id, command_type, result)

    async def _send_result(
        self, command_id: str, command_type: str, result: Dict[str, Any]
    ) -> bool:
        """The outcome, in the shape ``handle_command`` sends, retried while
        it cannot be queued."""
        rest = {
            key: value
            for key, value in result.items()
            if key not in ("success", "error", "exit_code")
        }
        payload = {
            "command_id": command_id,
            "command_type": command_type,
            "success": bool(result.get("success")),
            "result": rest or None,
            "error": result.get("error"),
            "exit_code": result.get("exit_code"),
        }
        for attempt in range(RESEND_ATTEMPTS):
            if attempt:
                await asyncio.sleep(RESEND_SECONDS)
            try:
                message = self.agent_instance.create_message("command_result", payload)
                if await self.agent_instance.send_message(message):
                    return True
            except Exception as error:  # pylint: disable=broad-except
                self.logger.warning(
                    "Could not queue the %s result: %s", command_type, error
                )
        self.logger.error("Gave up sending the %s result", command_type)
        return False

    # ------------------------------------------------------------------
    # the commands
    # ------------------------------------------------------------------

    async def ubuntu_pro_attach(self, _parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Attach Ubuntu Pro subscription using provided token."""
        token = _parameters.get("token")

        if not token:
            return {"success": False, "error": _("Ubuntu Pro token is required")}
        if not valid_pro_token(token):
            self.logger.warning("Refused an Ubuntu Pro token that is not one word")
            return {"success": False, "error": _("Invalid Ubuntu Pro token format")}
        return await self._accept_or_run(
            _parameters, "ubuntu_pro_attach", lambda: self._attach(token)
        )

    async def _attach(self, token: str) -> Dict[str, Any]:
        try:
            self.logger.info("Attaching Ubuntu Pro subscription...")

            # --no-auto-enable: service enablement can hang (the livepatch
            # snap in an LXD container); the defaults are enabled after.
            # The token goes in a private attach-config file, never argv
            # (``ps`` shows argv to every local user), and never after a
            # "--": pro keeps what follows "--" for itself, so it attached
            # with no token, fell back to magic attach and polled until the
            # timeout (2026-12-28).
            config = _stage_attach_config(token)
            try:
                result = await run_pro(
                    ["attach", "--no-auto-enable", "--attach-config", config],
                    timeout=ATTACH_TIMEOUT_SECONDS,
                )
            finally:
                _remove_quietly(config)

            if result["success"]:
                self.logger.info("Ubuntu Pro attached successfully")
                services = await self._enable_default_services()

                # After successful attach, send updated OS info to server
                await self._send_os_update_after_pro_change()

                return {
                    "success": True,
                    "result": _("Ubuntu Pro subscription attached successfully"),
                    "output": result["result"]["stdout"],
                    # Each default service: True enabled, else what pro said.
                    "services": services,
                }

            self.logger.error(
                _("Failed to attach Ubuntu Pro: %s"), result["result"]["stderr"]
            )
            return {
                "success": False,
                "error": _("Failed to attach Ubuntu Pro: %s")
                % result["result"]["stderr"],
                "output": result["result"]["stderr"],
            }
        except Exception as error:
            self.logger.error(_("Error attaching Ubuntu Pro: %s"), error)
            return {"success": False, "error": str(error)}

    async def _in_container(self) -> bool:
        result = await self.agent_instance.system_ops.execute_shell_command(
            {"command": "systemd-detect-virt --container --quiet", "timeout": 30}
        )
        return bool(result.get("success"))

    async def _enable_default_services(self) -> Dict[str, Any]:
        """Turn on what a plain ``pro attach`` would: ESM Infra and ESM Apps,
        and Livepatch outside containers.  Never fails the attach; a service
        that would not enable is reported with ``pro``'s own words."""
        wanted = list(DEFAULT_SERVICES)
        if not await self._in_container():
            wanted += CONTAINER_SKIPPED
        outcome: Dict[str, Any] = {}
        for service in wanted:
            result = await run_pro(["enable", "--assume-yes", service])
            if result.get("success") or _already_in_state(result):
                outcome[service] = True
            else:
                outcome[service] = _pro_output(result)
                self.logger.warning(
                    "Ubuntu Pro attached, but %s did not enable: %s",
                    service,
                    outcome[service],
                )
        return outcome

    async def ubuntu_pro_detach(self, _parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Detach Ubuntu Pro subscription."""
        return await self._accept_or_run(_parameters, "ubuntu_pro_detach", self._detach)

    async def _detach(self) -> Dict[str, Any]:
        try:
            self.logger.info("Detaching Ubuntu Pro subscription...")

            # Run pro detach command
            result = await run_pro(["detach", "--assume-yes"])

            if result["success"]:
                self.logger.info("Ubuntu Pro detached successfully")

                # After successful detach, send updated OS info to server
                await self._send_os_update_after_pro_change()

                return {
                    "success": True,
                    "result": _("Ubuntu Pro subscription detached successfully"),
                    "output": result["result"]["stdout"],
                }

            self.logger.error(
                _("Failed to detach Ubuntu Pro: %s"), result["result"]["stderr"]
            )
            return {
                "success": False,
                "error": _("Failed to detach Ubuntu Pro: %s")
                % result["result"]["stderr"],
                "output": result["result"]["stderr"],
            }
        except Exception as error:
            self.logger.error(_("Error detaching Ubuntu Pro: %s"), error)
            return {"success": False, "error": str(error)}

    async def ubuntu_pro_enable_service(
        self, _parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Enable Ubuntu Pro service."""
        service_name = _parameters.get("service")

        if not service_name:
            return {"success": False, "error": _("Service name is required")}
        if not valid_pro_service(service_name):
            self.logger.warning("Refused an unknown Ubuntu Pro service name")
            return {"success": False, "error": _("Unknown Ubuntu Pro service")}
        return await self._accept_or_run(
            _parameters,
            "ubuntu_pro_enable_service",
            lambda: self._enable_service(service_name),
        )

    async def _enable_service(self, service_name: str) -> Dict[str, Any]:
        try:
            self.logger.info("Enabling Ubuntu Pro service: %s", service_name)

            # Run pro enable command
            result = await run_pro(["enable", "--assume-yes", service_name])

            if result["success"] or _already_in_state(result):
                self.logger.info(
                    "Ubuntu Pro service %s enabled successfully", service_name
                )

                # After successful enable, send updated OS info to server
                await self._send_os_update_after_pro_change()

                return {
                    "success": True,
                    "result": _("Ubuntu Pro service %s enabled successfully")
                    % service_name,
                    "output": result["result"]["stdout"],
                }

            detail = _pro_output(result)
            self.logger.error(
                _("Failed to enable Ubuntu Pro service %s: %s"),
                service_name,
                detail,
            )
            return {
                "success": False,
                "error": _("Failed to enable Ubuntu Pro service %s: %s")
                % (service_name, detail),
                "output": detail,
            }
        except Exception as error:
            self.logger.error(
                _("Error enabling Ubuntu Pro service %s: %s"), service_name, error
            )
            return {"success": False, "error": str(error)}

    async def ubuntu_pro_disable_service(
        self, _parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Disable Ubuntu Pro service."""
        service_name = _parameters.get("service")

        if not service_name:
            return {"success": False, "error": _("Service name is required")}
        if not valid_pro_service(service_name):
            self.logger.warning("Refused an unknown Ubuntu Pro service name")
            return {"success": False, "error": _("Unknown Ubuntu Pro service")}
        return await self._accept_or_run(
            _parameters,
            "ubuntu_pro_disable_service",
            lambda: self._disable_service(service_name),
        )

    async def _disable_service(self, service_name: str) -> Dict[str, Any]:
        try:
            self.logger.info("Disabling Ubuntu Pro service: %s", service_name)

            # Run pro disable command
            result = await run_pro(["disable", "--assume-yes", service_name])

            if result["success"] or _already_in_state(result):
                self.logger.info(
                    "Ubuntu Pro service %s disabled successfully", service_name
                )

                # After successful disable, send updated OS info to server
                await self._send_os_update_after_pro_change()

                return {
                    "success": True,
                    "result": _("Ubuntu Pro service %s disabled successfully")
                    % service_name,
                    "output": result["result"]["stdout"],
                }

            detail = _pro_output(result)
            self.logger.error(
                _("Failed to disable Ubuntu Pro service %s: %s"),
                service_name,
                detail,
            )
            return {
                "success": False,
                "error": _("Failed to disable Ubuntu Pro service %s: %s")
                % (service_name, detail),
                "output": detail,
            }
        except Exception as error:
            self.logger.error(
                _("Error disabling Ubuntu Pro service %s: %s"), service_name, error
            )
            return {"success": False, "error": str(error)}

    async def _send_os_update_after_pro_change(self):
        """Send updated OS information to server after Ubuntu Pro status change."""
        try:
            # Wait a moment for the pro command to fully complete
            await asyncio.sleep(2)
            # The cached `pro status` predates this change: ask again.
            pro_status_cache.invalidate()

            # Get updated OS info with new Ubuntu Pro status
            os_info = self.agent_instance.registration.get_os_version_info()

            # Add hostname for server processing
            system_info = self.agent_instance.registration.get_system_info()
            os_info["hostname"] = system_info.get("hostname") or socket.gethostname()

            # Create and send OS update message
            os_message = self.agent_instance.create_message(
                "os_version_update", os_info
            )
            await self.agent_instance.send_message(os_message)

            self.logger.info(
                "Updated OS information sent to server after Ubuntu Pro change"
            )

        except Exception as error:
            self.logger.error(
                _("Failed to send OS update after Ubuntu Pro change: %s"), error
            )
