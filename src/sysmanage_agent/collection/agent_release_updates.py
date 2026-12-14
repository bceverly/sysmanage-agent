# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A newer sysmanage-agent where no package manager reports one
(2026-12-10).

Ubuntu, Debian, Fedora, RHEL and openSUSE hosts install the agent from a
repository (PPA, COPR, OBS), so it shows on the patches screen with every
other update.  Everywhere else the agent came from a file and upgrades itself
from the agent repository (operations/agent_self_upgrade.py) -- Windows,
macOS, OpenBSD, NetBSD, Alpine, Arch (AUR) and FreeBSD -- and nothing said a
newer one was out (production, 2026-12-10: t480 on 3.15.0.42 and freebsd on
3.15.0.39 with 3.16.0.4 published, neither listed).

So on those hosts the update scan compares this agent's version with the
repository's ``latest.txt`` for its channel (the AUR's on Arch) and lists a
newer one as a ``sysmanage-agent-release`` update.  Applying it needs nothing
new: an update named ``sysmanage-agent`` is taken out of the batch and runs
"Update Agent" after it (update_operations._split_own_package), which on
these hosts is the repository self-upgrade.  The newest version is looked up
at most every ``LATEST_TTL``.
"""

import logging
import platform
import subprocess  # nosec B404  # fixed argv, no shell
import time
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

PACKAGE = "sysmanage-agent"
MANAGER = "sysmanage-agent-release"
LATEST_TTL = 6 * 3600

# The mirror from this host's own config (agent_upgrade.repository_url), read
# on first use (_mirror) unless configure() set it; None = the default.
_settings: Dict[str, Any] = {"repository_url": None, "read": False}
_latest: Dict[str, Any] = {"key": None, "version": None, "at": 0.0}


def configure(repository_url: Optional[str]) -> None:
    """Use this agent mirror for the version lookup (tests, or a caller
    that already holds the config)."""
    _settings.update(repository_url=repository_url or None, read=True)


def _mirror() -> Optional[str]:
    """The host's configured agent mirror -- the same config file the agent
    reads (core/config.py's search order)."""
    if not _settings["read"]:
        try:
            # pylint: disable-next=import-outside-toplevel
            from src.sysmanage_agent.core.config import ConfigManager

            configure(ConfigManager().get("agent_upgrade.repository_url"))
        except Exception as error:  # pylint: disable=broad-except
            logger.debug("agent mirror not read from the config: %s", error)
            configure(None)
    return _settings["repository_url"]


def _os_release(path: str = "/etc/os-release") -> Dict[str, str]:
    info: Dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                key, sep, value = line.strip().partition("=")
                if sep:
                    info[key] = value.strip().strip('"')
    except OSError:
        pass
    return info


def freebsd_from_repository(run: Callable = subprocess.run) -> bool:
    """FreeBSD: does a configured pkg repository carry the agent?  Then
    ``pkg upgrade`` handles it; otherwise it was installed from a file."""
    try:
        done = run(
            ["pkg", "rquery", "%v", PACKAGE],
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip  # nosec B603 B607  # fixed argv
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and bool(done.stdout.strip())


def self_upgrading_system(
    system: Optional[str] = None,
    os_release: Callable = _os_release,
    from_repository: Callable = freebsd_from_repository,
) -> Optional[str]:
    """This host's self-upgrade kind (agent_self_upgrade's system names, or
    "arch"), or None where a package manager reports the agent."""
    system = (system or platform.system()).lower()
    if system in ("windows", "darwin", "openbsd", "netbsd"):
        return system
    if system == "freebsd":
        return None if from_repository() else "freebsd"
    if system == "linux":
        info = os_release()
        if info.get("ID") == "alpine":
            return "alpine"
        if info.get("ID") == "arch" or "arch" in info.get("ID_LIKE", "").split():
            return "arch"
    return None


def _lookup(kind: str) -> str:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import agent_self_upgrade as upgrade

    if kind == "arch":
        return upgrade.aur_latest().split("-", 1)[0]
    release = upgrade.alpine_release() if kind == "alpine" else platform.release()
    chan, _template = upgrade.channel(kind, upgrade.host_machine(kind), release)
    base = upgrade.repository({"repository_url": _mirror()})
    return upgrade.latest_version(base, chan)


def latest_version(
    kind: str, lookup: Callable = _lookup, now: Callable = time.time
) -> Optional[str]:
    """The newest agent for this host's channel, cached; None when unknown."""
    key = (kind, _mirror())
    if (
        _latest["key"] == key
        and _latest["version"]
        and now() - _latest["at"] < LATEST_TTL
    ):
        return _latest["version"]
    try:
        found = lookup(kind)
    except Exception as error:  # pylint: disable=broad-except
        logger.debug("the newest agent was not looked up: %s", error)
        return _latest["version"] if _latest["key"] == key else None
    _latest.update(key=key, version=found, at=now())
    return found


def _current() -> str:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core.version import get_agent_version

    return get_agent_version()


def available(
    kind: Optional[str] = None,
    current: Callable = _current,
    latest: Callable = latest_version,
) -> List[Dict[str, Any]]:
    """The update entry for this agent (an empty list where none applies)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations.agent_self_upgrade import is_newer

    try:
        kind = kind or self_upgrading_system()
        if kind is None:
            return []
        have = current()
        # A source checkout (-dev) or an unknown version: nothing to compare.
        if not have or have == "unknown" or have.endswith("-dev"):
            return []
        newest = latest(kind)
        if not newest or not is_newer(newest, have):
            return []
        return [{
            "package_name": PACKAGE,
            "current_version": have,
            "available_version": newest,
            "package_manager": MANAGER,
            "source": "repo.sysmanage.org" if kind != "arch" else "aur.archlinux.org",
            "is_security_update": False,
            "is_system_update": False,
            "requires_reboot": False,
            "update_size": 0,
        }]  # fmt: skip
    except Exception as error:  # pylint: disable=broad-except
        logger.warning("agent release updates not checked: %s", error)
        return []
