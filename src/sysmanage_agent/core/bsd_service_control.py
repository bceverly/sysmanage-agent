# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Service control on FreeBSD, OpenBSD and NetBSD.

Before 2026-09-30 the agent's service control knew systemd, OpenRC, launchd
and Windows only, so every ``enable``/``start`` a deployment plan sent to a
BSD host failed with "no service manager" -- ClamAV installed, its updater
never ran.  Each BSD does it differently:

* FreeBSD: ``sysrc <svc>_enable=YES`` to enable, ``service <svc> <action>``.
* OpenBSD: ``rcctl <action> <svc>`` covers all five actions.
* NetBSD: ``<svc>=YES`` in /etc/rc.conf (no sysrc in base), and a pkgsrc
  package's rc.d script is only an EXAMPLE under
  /usr/pkg/share/examples/rc.d until it is copied to /etc/rc.d.

The packaged FreeBSD and NetBSD agents run unprivileged, so the commands go
through the privileged runner (``sudo -n``).  NetBSD's two file edits go
through the agent's root helper (``rc_script_install``, ``rc_conf_set``;
sudoers grants no install since 28.24); a root agent writes them itself.
"""

import os
import platform
import posixpath
import re
import shutil
import subprocess  # nosec B404 # fixed argv through the privileged runner
import tempfile
from typing import List, Optional, Tuple

from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import is_root, run_privileged

BSD_SYSTEMS = ("FreeBSD", "OpenBSD", "NetBSD")
RC_CONF = "/etc/rc.conf"
NETBSD_RC_D = "/etc/rc.d"
NETBSD_PKG_RC_EXAMPLES = "/usr/pkg/share/examples/rc.d"

# A service name becomes an rc.conf variable and a path under /etc/rc.d, so
# it is held to what rc.d names actually look like.
# \Z, not $: "$" also matches before a final newline, so "sshd\n" passed
# and reached sysrc and rc.conf (28.2 fuzz).
_SERVICE_NAME = re.compile(r"\A\w[\w.-]{0,63}\Z", re.ASCII)


def bsd_system() -> Optional[str]:
    """``FreeBSD``/``OpenBSD``/``NetBSD`` on a BSD host, else None."""
    system = platform.system()
    return system if system in BSD_SYSTEMS else None


def valid_service(service: str) -> bool:
    """Whether ``service`` is an rc.d service name (never raises)."""
    return (
        isinstance(service, str)
        and bool(_SERVICE_NAME.match(service))
        and ".." not in service
    )


def _tool(name: str) -> str:
    """Absolute path: a non-login NetBSD PATH omits /usr/sbin."""
    found = shutil.which(name)
    if found:
        return found
    for directory in ("/usr/sbin", "/sbin", "/usr/bin"):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate):
            return candidate
    return name


def tool(name: str) -> str:
    """``name``'s absolute path where it can be found (see ``_tool``)."""
    return _tool(name)


def build_command(system: str, action: str, service: str) -> Optional[List[str]]:
    """argv for ``action`` on ``service``; None when the action is done in
    process instead (NetBSD enable/disable edits /etc/rc.conf)."""
    if system == "OpenBSD":
        return [_tool("rcctl"), action, service]
    if system == "FreeBSD":
        if action in ("enable", "disable"):
            value = "YES" if action == "enable" else "NO"
            return [_tool("sysrc"), f"{service}_enable={value}"]
        return [_tool("service"), service, action]
    if action in ("enable", "disable"):
        return None
    # BSD paths are POSIX paths whatever the platform this code is built on.
    return [posixpath.join(NETBSD_RC_D, service), action]


# rc.subr's own words (FreeBSD and NetBSD) when the service is already where
# the action would put it -- "clamd already running? (pid=123)." / "clamd not
# running? (check /var/run/clamd.pid)." -- and it exits non-zero.  A plan that
# is re-sent to a host that already runs everything must not fail on that.
_ALREADY = {"start": "already running", "stop": "not running"}


def already_in_state(action: str, output: str) -> bool:
    """Whether a failed ``action`` failed only because it was already done."""
    marker = _ALREADY.get(action)
    return bool(marker) and marker in (output or "")


def _install_netbsd_rc_script(
    service: str, rc_d: str, examples: str
) -> Tuple[bool, str]:
    target = os.path.join(rc_d, service)
    if os.path.isfile(target):
        return True, ""
    if root_helper.available():
        return _helper_answer({"op": "rc_script_install", "service": service})
    example = os.path.join(examples, service)
    if not os.path.isfile(example):
        return False, f"no rc.d script for {service} in {rc_d} or {examples}"
    if not _can_write(target):
        return _install_as_root(example, target, "0700")
    shutil.copyfile(example, target)
    # Root runs rc.d scripts; nobody else needs to read or run this one.
    # 0o700 is owner-only -- the restrictive end of what the rule looks for.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(target, 0o700)
    return True, ""


def _can_write(path: str) -> bool:
    """Root, or a file (or, for a new file, a directory) the agent may write:
    only a path it cannot write goes through ``install`` as root."""
    if is_root():
        return True
    if os.path.exists(path):
        return os.access(path, os.W_OK)
    return os.access(os.path.dirname(path) or ".", os.W_OK)


def _install_as_root(source: str, target: str, mode: str) -> Tuple[bool, str]:
    """``install -m MODE -o root -g wheel SOURCE TARGET`` through sudo."""
    argv = ["install", "-m", mode, "-o", "root", "-g", "wheel", source, target]
    try:
        result = run_privileged(argv, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        return False, str(error)
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "").strip()
    return True, ""


def _helper_answer(payload) -> Tuple[bool, str]:
    """The root helper's change (sudoers grants no install since 28.24: it
    copies the pkgsrc example and sets the rc.conf variable itself)."""
    answer = root_helper.request_sync(payload)
    return bool(answer.get("ok")), (
        "" if answer.get("ok") else root_helper.reason(answer)
    )


def _set_rc_conf_var(name: str, value: str, rc_conf: str) -> None:
    """Set ``name=value`` in rc.conf, replacing any existing assignment."""
    if root_helper.available():
        ok, error = _helper_answer(
            {"op": "rc_conf_set", "service": name, "enabled": value == "YES"}
        )
        if not ok:
            raise OSError(error)
        return
    try:
        with open(rc_conf, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        lines = []
    pattern = re.compile(rf"^\s*{re.escape(name)}=")
    kept = [line for line in lines if not pattern.match(line)]
    kept.append(f"{name}={value}")
    text = "\n".join(kept) + "\n"
    if _can_write(rc_conf):
        with open(rc_conf, "w", encoding="utf-8") as handle:
            handle.write(text)
        return
    # Unprivileged: write a copy the agent owns, then install it as root.
    fd, staged = tempfile.mkstemp(prefix="rc.conf.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        ok, error = _install_as_root(staged, rc_conf, "0644")
        if not ok:
            raise OSError(error)
    finally:
        os.unlink(staged)


def netbsd_set_enabled(
    service: str,
    enabled: bool,
    rc_conf: str = RC_CONF,
    rc_d: str = NETBSD_RC_D,
    examples: str = NETBSD_PKG_RC_EXAMPLES,
) -> Tuple[bool, str]:
    """Enable or disable a NetBSD service; ``(ok, error)``."""
    try:
        if enabled:
            ok, error = _install_netbsd_rc_script(service, rc_d, examples)
            if not ok:
                return False, error
        _set_rc_conf_var(service, "YES" if enabled else "NO", rc_conf)
        return True, ""
    except OSError as error:
        return False, str(error)
