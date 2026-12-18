# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The half of a FreeBSD release upgrade that runs after the reboot.

``freebsd-update -r <release> upgrade`` and the first ``install`` put the new
kernel in place; the host then reboots into it, and only a second
``freebsd-update install`` (after the reboot) installs the new userland.  A
major upgrade (14 -> 15) also needs the packages reinstalled for the new ABI
and a third ``install`` to remove the old libraries (the FreeBSD Handbook's
"Upgrading" steps).  The job that started the upgrade dies with the reboot,
so before it runs, ``SystemControl.release_upgrade`` writes a marker here,
and the next agent start (:func:`resume_pending`, called from ``main.run``
before registration) finishes the job and records the result.  The result
goes to the server in the capability report (``release_upgrade_probe``),
which closes the job it belongs to.

Every command runs with ``PAGER=cat EDITOR=true`` (sudo keeps only PAGER, by the
package's ``env_keep``) and the merge-free configuration, so nothing waits on
a terminal.
"""

import asyncio
import json
import logging
import os
import platform
import re
import subprocess  # nosec B404
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import run_privileged
from src.sysmanage_agent.operations import release_upgrade_platforms as platforms

logger = logging.getLogger(__name__)

MARKER_NAME = "release-upgrade-pending.json"
RESULT_NAME = "release-upgrade-result.json"
# A marker this old whose release never booted is given up on.
STALE_SECONDS = 3 * 24 * 3600
INSTALL_TIMEOUT = 3600
NOTHING_TO_INSTALL = "No updates are available to install"

SUCCEEDED = "succeeded"
FAILED = "failed"


def _state_dir() -> str:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import backup_operations

    return backup_operations.default_state_dir()


def _path(name: str, state_dir: Optional[str]) -> str:
    return os.path.join(state_dir or _state_dir(), name)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_json(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    os.replace(temporary, path)


def write_marker(
    to_version: str,
    job_id: Optional[str],
    from_version: Optional[str] = None,
    state_dir: Optional[str] = None,
) -> None:
    """Remember that a FreeBSD upgrade to ``to_version`` awaits its reboot."""
    _write_json(
        _path(MARKER_NAME, state_dir),
        {
            "method": "freebsd-update",
            "to_version": str(to_version),
            "from_version": from_version or platform.release(),
            "job_id": job_id,
            "written_at": _now(),
        },
    )


def clear_marker(state_dir: Optional[str] = None) -> None:
    """Forget the marker (the upgrade did not start)."""
    try:
        os.remove(_path(MARKER_NAME, state_dir))
    except OSError:
        pass


def last_result(state_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The recorded outcome of the last resumed upgrade, or None."""
    return _read_json(_path(RESULT_NAME, state_dir))


def _major(version: str) -> Optional[int]:
    match = re.match(r"^(\d+)", str(version or ""))
    return int(match.group(1)) if match else None


def _age_seconds(marker: Dict[str, Any]) -> float:
    try:
        written = datetime.fromisoformat(str(marker.get("written_at")))
    except ValueError:
        return 0.0
    return (datetime.now(timezone.utc) - written).total_seconds()


def _install(conf: str, run: Callable[..., Any]) -> Optional[str]:
    """One ``freebsd-update install``; an error text, or None."""
    env = dict(os.environ, PAGER="cat", EDITOR="true", VISUAL="true")
    result = run(
        ["freebsd-update", "-f", conf, "--not-running-from-cron", "install"],
        capture_output=True,
        text=True,
        timeout=INSTALL_TIMEOUT,
        env=env,
    )
    output = f"{result.stdout or ''}{result.stderr or ''}"
    if result.returncode == 0 or NOTHING_TO_INSTALL in output:
        return None
    return output.strip()[-2000:] or _("freebsd-update install failed")


def _finish(marker: Dict[str, Any], conf: str, run: Callable[..., Any]) -> Dict:
    """The post-reboot installs; the result record."""
    problem = _install(conf, run)
    major_change = _major(marker.get("from_version", "")) != _major(
        marker.get("to_version", "")
    )
    if problem is None and major_change:
        # New ABI: every package reinstalled before the old libraries go.
        packages = run(
            ["pkg", "upgrade", "-f", "-y"],
            capture_output=True,
            text=True,
            timeout=INSTALL_TIMEOUT,
        )
        if packages.returncode != 0:
            logger.warning("pkg upgrade -f after the release upgrade failed")
    if problem is None:
        problem = _install(conf, run)
    return {
        "method": marker.get("method", "freebsd-update"),
        "job_id": marker.get("job_id"),
        "to_version": marker.get("to_version"),
        "status": FAILED if problem else SUCCEEDED,
        "detail": problem or _("The new release's userland is installed"),
        "finished_at": _now(),
    }


def _for_log(value: Any) -> str:
    """``value`` on one log line: the marker file is read back from disk, so
    a CR or LF in it must not forge a second log record."""
    return str(value).replace("\r", "\\r").replace("\n", "\\n")


def resume_pending(
    state_dir: Optional[str] = None,
    system: Optional[str] = None,
    release: Optional[str] = None,
    run: Callable[..., Any] = run_privileged,
) -> Optional[Dict[str, Any]]:
    """Finish a FreeBSD upgrade the last boot started; the result, or None
    when there is nothing to finish (yet)."""
    if (system or platform.system()) != "FreeBSD":
        return None
    marker = _read_json(_path(MARKER_NAME, state_dir))
    if not marker:
        return None
    running = release or platform.release()
    if not running.startswith(str(marker.get("to_version", "")).split("-p")[0]):
        if _age_seconds(marker) < STALE_SECONDS:
            return None  # not rebooted into the new release yet
        record = {
            "method": "freebsd-update",
            "job_id": marker.get("job_id"),
            "to_version": marker.get("to_version"),
            "status": FAILED,
            "detail": _("The host never booted into %(target)s (running %(running)s)")
            % {"target": marker.get("to_version"), "running": running},
            "finished_at": _now(),
        }
    else:
        conf = os.path.join(state_dir or _state_dir(), platforms.FREEBSD_CONF_NAME)
        if not os.path.exists(conf):
            conf = "/etc/freebsd-update.conf"
        try:
            record = _finish(marker, conf, run)
        except (OSError, subprocess.SubprocessError) as error:
            record = {
                "method": "freebsd-update",
                "job_id": marker.get("job_id"),
                "to_version": marker.get("to_version"),
                "status": FAILED,
                "detail": str(error),
                "finished_at": _now(),
            }
    _write_json(_path(RESULT_NAME, state_dir), record)
    clear_marker(state_dir)
    logger.info(
        "Release upgrade to %s finished after the reboot: %s",
        _for_log(record.get("to_version")),
        _for_log(record.get("status")),
    )
    return record


async def resume_async(log: logging.Logger) -> None:
    """:func:`resume_pending` off the event loop, for ``main.run`` (before
    registration, so the capability report carries the result).  Never
    raises: the agent starts either way."""
    try:
        await asyncio.to_thread(resume_pending)
    except Exception as error:  # pylint: disable=broad-except
        log.exception("Release upgrade could not be finished: %s", error)
