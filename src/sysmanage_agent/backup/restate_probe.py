# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Can this host back up with restate?  (The "backup" capability probe.)

The answer has three outcomes, each a reason code the server understands:

* OpenBSD or NetBSD, with a restate that cannot capture through
  restate-proxy                 -> ``no_nfsv4_client`` (their NFS clients
  speak v2 and v3 only; a host's repository is an NFSv4 export).  With one
  that can (restate 3.2.0.0), they back up through the proxy, and the
  server keeps them off a target on NFS
* any other unknown platform    -> ``wrong_platform`` (Linux runs jobs
  through a systemd unit, or detach.py without systemd; FreeBSD under
  daemon(8); macOS through detach.py -- see ``job_runner``)
* no ``restate`` executable     -> ``missing_tool`` (install it)
* restate present but too old   -> ``tool_outdated`` (upgrade it): on Linux
  the ``restate-job@.service`` unit is missing; or ``restate features
  --json`` fails, or it reports a major version below 2 or no job keys
* Linux with no NFS client      -> ``missing_nfs_client`` (Equip installs
  it): the host could never mount its backup storage -- unless its restate
  captures through restate-proxy, when it backs up through a proxy target
  alone, as OpenBSD and NetBSD do, and says so (``proxy_only``)

ONE DELIBERATE EXCEPTION to the capability probes' "no subprocess" rule: the
version can only be learned by asking restate.  The answer is cached per
binary (path, size, mtime), so restate is asked once per installed version,
not on every registration -- an upgrade changes the mtime and is asked again.
"""

import os
import platform
import shutil
import subprocess  # nosec B404  # fixed argv, no shell
import threading
from typing import Any, Callable, Dict, Optional, Tuple

from src.sysmanage_agent.backup import host_mount
from src.sysmanage_agent.backup import job_runner
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import windows_backup

REASON_MISSING_TOOL = "missing_tool"
REASON_WRONG_PLATFORM = "wrong_platform"
REASON_TOOL_OUTDATED = "tool_outdated"
REASON_MISSING_NFS_CLIENT = "missing_nfs_client"
# OpenBSD and NetBSD (25.8): NFSv2 and v3 clients only, and a host's
# repository is an NFSv4 export -- nothing on the host can fix it.
REASON_NO_NFSV4_CLIENT = "no_nfsv4_client"

PROBE_TIMEOUT_SECONDS = 10

_lock = threading.Lock()
_cache: Dict[Tuple[str, int, int], Optional[Dict[str, Any]]] = {}


def _ask(executable: str) -> Optional[Dict[str, Any]]:
    try:
        completed = subprocess.run(  # nosec B603  # fixed argv
            [executable, "features", "--json"],
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return contract.parse_features(completed.stdout)


def features(executable: str, ask: Callable = _ask) -> Optional[Dict[str, Any]]:
    """restate's feature object, cached per installed binary."""
    try:
        stat = os.stat(executable)
    except OSError:
        return None
    key = (os.path.realpath(executable), stat.st_size, int(stat.st_mtime))
    with _lock:
        if key in _cache:
            return _cache[key]
    found = ask(executable)
    with _lock:
        _cache[key] = found
    return found


def forget() -> None:
    """Drop the cache (tests; and after this agent installs restate)."""
    with _lock:
        _cache.clear()


# Where restate installs when it is not on the service PATH: FreeBSD's rc
# PATH is /sbin:/bin:/usr/sbin:/usr/bin, and a port or ``gmake install``
# puts restate in /usr/local/sbin.
# Then Homebrew's formula on Apple silicon and on Intel Macs (the macOS
# agent's PATH does not include Homebrew's sbin), and pkgsrc's on NetBSD.
FALLBACK_PATHS = ("/usr/sbin/restate", "/usr/local/sbin/restate",
                  "/opt/homebrew/sbin/restate", "/usr/pkg/sbin/restate")  # fmt: skip


def locate(
    lookup: Callable = shutil.which,
    exists: Callable = os.path.exists,
    system: Optional[str] = None,
) -> Optional[str]:
    """restate's path: on the service PATH (systemd's default includes
    /usr/sbin, where the package installs it), else a fixed install
    location, else None.  Windows: where its installer says (the registry),
    then Program Files, then the PATH."""
    if (system or platform.system()) == "Windows":
        return windows_backup.locate_restate(lookup, exists)
    found = lookup("restate")
    if found:
        return found
    return next((path for path in FALLBACK_PATHS if exists(path)), None)


def unavailable_reason(
    lookup: Callable = shutil.which,
    system: Optional[str] = None,
    ask: Callable = _ask,
    unit_exists: Callable = os.path.exists,
    exists: Callable = os.path.exists,
    nfs_exists: Callable = os.path.exists,
    systemd: Optional[bool] = None,
) -> Optional[str]:
    """Why this host cannot run backups, or None when it can.  ``systemd``:
    whether systemd is PID 1 on Linux (looked up when not given)."""
    runner = job_runner.runner_for(system, systemd)
    if runner is None:
        return REASON_WRONG_PLATFORM
    executable = locate(lookup, exists, system)
    if system == "Windows" and not executable:
        # Not there yet: Equip for backup installs its MSI.
        return REASON_MISSING_TOOL
    if system in job_runner.NO_NFSV4 and not (
        executable and contract.captures_remote(features(executable, ask))
    ):
        return REASON_NO_NFSV4_CLIENT
    if not executable:
        return REASON_MISSING_TOOL
    if runner == job_runner.SYSTEMD and not contract.unit_installed(unit_exists):
        return REASON_TOOL_OUTDATED
    if not contract.features_usable(features(executable, ask)):
        return REASON_TOOL_OUTDATED
    if system == "Linux" and host_mount.nfs_client_missing("Linux", nfs_exists):
        if not contract.captures_remote(features(executable, ask)):
            return REASON_MISSING_NFS_CLIENT
    return None


# Reported among the capabilities by a host that backs up through
# restate-proxy alone: the server keeps it off a target on NFS.
PROXY_ONLY_CAPABILITY = "backup_proxy_only"


def proxy_only(
    system: Optional[str],
    lookup: Callable = shutil.which,
    ask: Callable = _ask,
    exists: Callable = os.path.exists,
    nfs_exists: Callable = os.path.exists,
) -> bool:
    """A Linux host with no NFS client whose restate captures through
    restate-proxy (Alpine, a minimal install): it can back up, through a
    proxy target and no other."""
    if system != "Linux" or not host_mount.nfs_client_missing("Linux", nfs_exists):
        return False
    executable = locate(lookup, exists)
    return bool(executable) and contract.captures_remote(features(executable, ask))


# restate-proxy reads the grants, so ITS release decides which grant keys a
# storage host may write (restate 3.5.0.3: ``restate-proxy --features``, JSON
# schema 1 -- ``version``, ``protocol``, ``grant_keys``, ``restore_grant``).
# ``restate features`` describes restate's own release, which can differ from
# the proxy beside it (a FreeBSD lab host had restate 3.5.0.2 over a 3.2.1.9
# proxy, 2026-11-29).  An older proxy has no ``--features``.
PROXY_FALLBACK_PATHS = ("/usr/sbin/restate-proxy", "/usr/local/sbin/restate-proxy",
                        "/opt/homebrew/sbin/restate-proxy",
                        "/usr/pkg/sbin/restate-proxy")  # fmt: skip


def locate_proxy(
    lookup: Callable = shutil.which, exists: Callable = os.path.exists
) -> Optional[str]:
    """restate-proxy's path, as ``locate`` finds restate's; None when absent."""
    found = lookup("restate-proxy")
    if found:
        return found
    return next((path for path in PROXY_FALLBACK_PATHS if exists(path)), None)


def _ask_proxy(executable: str) -> Optional[Dict[str, Any]]:
    try:
        completed = subprocess.run(  # nosec B603  # fixed argv
            [executable, "--features"],
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    found = contract.parse_features(completed.stdout)
    if not found or not isinstance(found.get("grant_keys"), list):
        return None
    return found


def proxy_features(
    lookup: Callable = shutil.which,
    exists: Callable = os.path.exists,
    ask: Callable = _ask_proxy,
) -> Optional[Dict[str, Any]]:
    """The proxy's own feature object (cached per binary), or None: no
    proxy, or one too old to say."""
    executable = locate_proxy(lookup, exists)
    return features(executable, ask) if executable else None


def tool_versions(
    restate: Callable = None, proxy: Callable = None
) -> Dict[str, Optional[str]]:
    """``{"restate": version, "restate_proxy": version}`` -- None where not
    installed (or too old to say).  Sent on every heartbeat and on Request
    Host Data, so the server's Backups pages follow an upgrade without the
    host being reconfigured (2026-12-04).  Both answers are cached per
    installed binary: restate is asked once per version, not per heartbeat."""

    def _version(found: Optional[Dict[str, Any]]) -> Optional[str]:
        version = (found or {}).get("version")
        return str(version) if version else None

    def _restate() -> Optional[Dict[str, Any]]:
        executable = locate()
        return features(executable) if executable else None

    return {
        "restate": _version((restate or _restate)()),
        "restate_proxy": _version((proxy or proxy_features)()),
    }
