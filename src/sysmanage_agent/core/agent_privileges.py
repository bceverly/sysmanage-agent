# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Privilege / sudoers detection helpers for the SysManage agent, and the one
privileged-command runner (``elevate`` and friends, ROADMAP 28.16).

Extracted from ``agent_utils`` to keep that module small.  The names here
are re-exported from ``agent_utils`` for backwards compatibility, so
existing imports (and test patch targets such as
``agent_utils.is_running_privileged``) continue to resolve.
"""

import os
import platform
import re
import shlex
import shutil
import subprocess  # nosec B404 # Required for sync shell execution
import sys
from typing import Any, Dict, FrozenSet, List, Optional, Sequence

from src.sysmanage_agent.core.sudo_allowlist import (
    GRANT_MARKERS,
    GRANT_TOOLS,
    HELPER_RUN_GRANTS,
    HELPER_RUN_SUBCOMMANDS,
    doas_command,
    tool_name,
    tools_for,
)

# Cache the privilege check.  ``is_running_privileged`` is called from
# every heartbeat / basic-info / data-collection cycle (see
# message_handler.create_basic_info_message), and the sudoers path
# inside the function spawns ``sudo -n systemctl is-active
# sysmanage-agent`` as a fallback whenever the sudoers file isn't
# directly readable -- which is the default state (mode 0440, root-
# owned) when the agent runs as the unprivileged ``sysmanage-agent``
# user.  Without this cache we burn one fork+exec+pam-session per
# heartbeat (observed: multiple per second on a healthy agent), which
# floods auth.log + journalctl and steals CPU.  Privilege state
# genuinely cannot change while the process is running, so caching the
# first answer for the lifetime of the process is correct.  Use
# ``_reset_priv_cache_for_tests`` from unit tests that toggle
# os.geteuid / sudoers state mid-run.
_PRIVILEGED_CACHE: Optional[bool] = None


def _reset_priv_cache_for_tests() -> None:
    """Test-only hook to clear ``is_running_privileged``'s cached result."""
    global _PRIVILEGED_CACHE, _MODE_CACHE  # pylint: disable=global-statement
    _PRIVILEGED_CACHE = None
    _MODE_CACHE = None


# How the agent reaches root.  ``root``: it runs as root (or as LocalSystem /
# an administrator on Windows) and calls tools directly.  ``sudo``: it runs
# unprivileged and its sudoers allowlist grants service control and a
# package manager (``doas`` on OpenBSD counts as the same path).  ``none``:
# unprivileged with no working path -- no sudo installed (a NetBSD host
# without pkgsrc sudo), no grant, or a sandbox (Flatpak, Homebrew user).
PRIV_ROOT = "root"
PRIV_SUDO = "sudo"
PRIV_NONE = "none"
_MODE_CACHE: Optional[str] = None


def privilege_mode() -> str:
    """``root``, ``sudo`` or ``none`` -- see the constants above.  Cached for
    the process lifetime, like ``is_running_privileged``."""
    global _MODE_CACHE  # pylint: disable=global-statement
    if _MODE_CACHE is None:
        _MODE_CACHE = _compute_privilege_mode()
    return _MODE_CACHE


def privilege_report() -> Dict[str, Any]:
    """The privilege section of the capability report.

    Additive: the server keeps reading the ``is_privileged`` boolean (which is
    ``mode != "none"``) and drops capability keys it does not know.  ``mode``
    says HOW, so an operator can tell a root agent from one that elevates
    through its sudoers allowlist from one that cannot elevate at all."""
    mode = privilege_mode()
    return {
        "mode": mode,
        "root": mode == PRIV_ROOT,
        "escalation": _escalator()[0] if mode == PRIV_SUDO else None,
    }


def is_running_privileged() -> bool:
    """
    Detect if the agent has the privileges needed for system management.

    True when the agent runs as root (``privilege_mode() == "root"``) or runs
    unprivileged with a working sudoers allowlist (``"sudo"``); False when it
    has no path to root (``"none"``) -- for example NetBSD without sudo
    installed, where the old check said True from the file alone.

    NOTE: ``True`` does NOT mean the process is running as root.  Code that
    shells out to root-only commands goes through ``elevate()`` (below),
    which adds ``sudo -n`` exactly when it is needed -- do NOT use this flag
    as a "skip sudo when True" signal.  The flag exists for the server's
    benefit (the heartbeat reports it so the server knows whether the agent
    can fulfill privileged operations); it is not a euid check.

    Result is cached for the lifetime of the process -- privileges
    cannot change without a restart and the sudoers-file probe is too
    expensive to repeat on every heartbeat.
    """
    global _PRIVILEGED_CACHE  # pylint: disable=global-statement
    if _PRIVILEGED_CACHE is not None:
        return _PRIVILEGED_CACHE
    _PRIVILEGED_CACHE = _compute_running_privileged()
    return _PRIVILEGED_CACHE


def _compute_running_privileged() -> bool:
    """Uncached worker for ``is_running_privileged``."""
    return privilege_mode() != PRIV_NONE


def _compute_privilege_mode() -> str:
    """Uncached worker for ``privilege_mode``."""
    try:
        if sys.platform == "win32":
            # Windows - check if running as administrator
            import ctypes  # pylint: disable=import-outside-toplevel

            return (
                PRIV_ROOT if ctypes.windll.shell32.IsUserAnAdmin() != 0 else PRIV_NONE
            )

        # Unix-like systems - check if running as root (UID 0)
        if os.geteuid() == 0:
            return PRIV_ROOT

        # No sudo (doas on OpenBSD) installed: nothing could elevate, whatever
        # a sudoers file on disk says.
        if shutil.which(_escalator()[0]) is None:
            return PRIV_NONE
        if _escalator() == _DOAS:
            # OpenBSD's _sysmanage: doas grants the root helper (with no
            # arguments) and the helper the rest (ROADMAP 28.3).
            return PRIV_SUDO if _doas_helper_answers() else PRIV_NONE

        # Check if running as sysmanage-agent user with sudoers privileges
        try:
            import pwd  # pylint: disable=import-outside-toplevel,import-error

            current_user = pwd.getpwuid(os.geteuid()).pw_name

            # If running as sysmanage-agent, check sudoers file
            if current_user == "sysmanage-agent" and _check_sudoers_privileges(
                current_user
            ):
                return PRIV_SUDO

        except (
            Exception
        ):  # nosec B110 # Intentionally ignore - fall through to return none
            pass

        # Not root and no sudoers privileges
        return PRIV_NONE

    except Exception:
        # If we can't determine privilege level, assume non-privileged for security
        return PRIV_NONE


def _doas_helper_answers(run=subprocess.run) -> bool:
    """Does ``doas -n sysmanage-agent-helper`` reach the helper?  A request
    for no op is refused by the helper itself (JSON, ``unknown_op``) when doas
    let it run, and by doas (no JSON) when doas.conf does not grant it."""
    # pylint: disable-next=import-outside-toplevel,cyclic-import
    from src.sysmanage_agent.core import root_helper

    helper = root_helper.find_helper()
    if helper is None:
        return False
    try:
        done = run(  # nosec B603 # fixed argv, a request for no op
            [*_DOAS, helper], input=b'{"op": "probe"}', capture_output=True,
            timeout=15, check=False,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return False
    answer = root_helper.parse_answer(done.stdout, done.returncode)
    return answer.get("code") == "unknown_op"


def _check_sudoers_privileges(username: str) -> bool:
    """
    Check if user has sufficient sudo privileges by parsing sudoers file.

    Args:
        username: Username to check

    Returns:
        bool: True if user has necessary sudo privileges, False otherwise
    """
    sudoers_path = f"/etc/sudoers.d/{username}"

    try:
        # Try to read sudoers file
        # Note: os.path.exists() may return False due to directory permissions
        # even if the file exists, so we always try to read and fall back to testing
        content = _read_sudoers_file(sudoers_path)
        if content is None:
            # The normal case for a packaged agent: sudo requires
            # /etc/sudoers.d to be root-only, so the agent can never read its
            # own fragment.  Ask sudo instead -- ``sudo -n -l`` lists the
            # caller's own grants without a password.  (Falling straight
            # through to ``sudo -n true`` reported every packaged agent as
            # unprivileged: ``true`` is not on the allowlist, so it is refused,
            # and the UI then disabled reboot, roles, accounts... 2026-10-15.)
            listing = _sudo_listing()
            if listing is None:
                return _test_sudo_access()
            return _grants_suffice(_parse_sudo_listing(listing))

        # Parse sudoers content for NOPASSWD privileges
        return _grants_suffice(_parse_sudoers_content(content, username))

    except Exception:
        # If we can't parse sudoers, assume no privileges
        return False


def _read_sudoers_file(sudoers_path: str) -> Optional[str]:
    """
    Read sudoers file content.

    Args:
        sudoers_path: Path to sudoers file

    Returns:
        File content as str, or None if unable to read
    """
    try:
        with open(sudoers_path, "r", encoding="utf-8") as sudoers_file:
            return sudoers_file.read()
    except OSError:
        # Unreadable (root-only, the usual case) or not there at all:
        # pkgsrc's sudo reads /usr/pkg/etc/sudoers.d, so NetBSD has no
        # /etc/sudoers.d -- FileNotFoundError reported the host unprivileged
        # without ever asking sudo (2026-11-30).  Either way, ask sudo.
        return None


def _parse_sudoers_content(content: str, username: str) -> set:
    """
    Parse sudoers content to extract granted commands.

    Args:
        content: Sudoers file content
        username: Username to check for

    Returns:
        set: Set of granted command names
    """
    required_commands = list(_REQUIRED_COMMANDS)

    granted_commands = set()
    for line in content.split("\n"):
        line_commands = _parse_sudoers_line(line.strip(), username, required_commands)
        granted_commands.update(line_commands)

    return granted_commands


# The sudoers tag that marks a password-free grant.
_NOPASSWD = "NOPASSWD:"


def _parse_sudoers_line(line: str, username: str, required_commands: list) -> set:
    """Parse a single sudoers line for NOPASSWD grants matching the given username.

    Args:
        line: A single stripped line from the sudoers file
        username: Username to match against
        required_commands: List of command names to look for

    Returns:
        Set of matched command names found in this line
    """
    if not line or line.startswith("#"):
        return set()

    if _NOPASSWD not in line or username not in line:
        return set()

    parts = line.split(_NOPASSWD)
    if len(parts) <= 1:
        return set()

    found = {_grant_name(spec) for spec in parts[1].split(",")}
    return {name for name in found if name in required_commands or name == _FULL_SUDO}


# Service management plus ANY package manager, on every platform a packaged
# agent runs unprivileged on.  The old lists named only Linux's tools
# (systemctl; apt, yum, dnf, zypper), so a NetBSD agent whose sudoers grants
# pkgin, pkg_add and /etc/rc.d/* reported itself unprivileged (production,
# 2026-11-30), and FreeBSD's (service, pkg) and Alpine's (rc-service, apk)
# allowlists would have too.
_SERVICE_TOOLS = ("systemctl", "service", "rcctl", "rc-service")
# A grant on the rc.d scripts themselves (NetBSD: ``/etc/rc.d/* start``).
_RC_SCRIPTS = "rc.d"
_PACKAGE_MANAGERS = ("apt", "apt-get", "yum", "dnf", "zypper", "pacman", "apk", "pkg",
                     "pkgin", "pkg_add")  # fmt: skip
# The root helper's ``run`` verb (Linux, ROADMAP 28.3): package managers and
# systemctl in the agent's own forms, so both halves at once.
_HELPER_RUN = "sysmanage-agent-helper run"
_REQUIRED_COMMANDS = _SERVICE_TOOLS + (_RC_SCRIPTS, _HELPER_RUN) + _PACKAGE_MANAGERS
_FULL_SUDO = "ALL"


def _grant_name(spec: str) -> str:
    """The tool one sudoers command spec grants: ``ALL``, ``rc.d`` for an
    ``/etc/rc.d/...`` script, else the program's own name."""
    words = spec.strip().split()
    command = words[0] if words else ""
    if command == _FULL_SUDO:
        return _FULL_SUDO
    if command.startswith("/etc/rc.d/"):
        return _RC_SCRIPTS
    name = command.rsplit("/", 1)[-1]
    # A regex rule (FreeBSD, NetBSD: ``helper ^run -- pkg ...$``) grants
    # ``run`` too; read as ``^run`` it left a FreeBSD agent, whose ``pkg``
    # goes only through the helper, reporting itself unprivileged (28.3 lab
    # proof, 2026-12-18).
    if " ".join([name, *(word.lstrip("^") for word in words[1:2])]) == _HELPER_RUN:
        return _HELPER_RUN
    return name


def _grants_suffice(granted_commands: set) -> bool:
    """Privileged = service control and a package manager (or full sudo)."""
    if _FULL_SUDO in granted_commands or _HELPER_RUN in granted_commands:
        return True
    controls = any(tool in granted_commands for tool in _SERVICE_TOOLS + (_RC_SCRIPTS,))
    return controls and any(cmd in granted_commands for cmd in _PACKAGE_MANAGERS)


def _sudo_listing() -> Optional[str]:
    """``sudo -n -l``: the caller's own NOPASSWD grants, or None."""
    try:
        result = subprocess.run(  # nosec B603 B607
            ["sudo", "-n", "-l"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:  # pylint: disable=broad-except
        return None
    return result.stdout if result.returncode == 0 else None


def _parse_sudo_listing(listing: str) -> set:
    """The command names granted NOPASSWD in a ``sudo -l`` listing, e.g.
    ``    (ALL) NOPASSWD: /usr/bin/apt, /usr/bin/systemctl restart *``."""
    granted: set = set()
    for line in listing.splitlines():
        if _NOPASSWD not in line:
            continue
        for spec in line.split(_NOPASSWD, 1)[1].split(","):
            name = _grant_name(spec)
            if name == _FULL_SUDO or name in _REQUIRED_COMMANDS:
                granted.add(name)
    return granted


def _test_sudo_access() -> bool:
    """
    Test whether this user actually has non-interactive sudo.

    Returns:
        bool: True only when sudo demonstrably worked.

    WHY ``true`` AND NOT A REAL COMMAND
    -----------------------------------
    This used to run ``sudo -n systemctl is-active sysmanage-agent`` and accept
    ANY exit code except 255.  That conflates two unrelated outcomes:

      * sudo was DENIED -- ``sudo -n`` exits 1 with "a password is required";
      * sudo worked and the COMMAND returned non-zero -- ``systemctl is-active``
        exits 3 for an inactive unit, 4 for an unknown one.

    Both land in "not 255", so a host where sudo is refused reported itself as
    privileged.  That flag drives whether the server believes a host can patch,
    restart services or reboot for a re-provision, so a false positive is worse
    than a false negative: work gets dispatched that cannot possibly succeed.

    ``true`` cannot fail on its own.  Its exit status is therefore purely a
    statement about sudo, which is the only thing being asked.
    """
    try:
        result = subprocess.run(  # nosec B603 B607
            ["sudo", "-n", "true"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return result.returncode == 0

    except Exception:
        return False


# ---------------------------------------------------------------------------
# The one privileged-command runner (ROADMAP 28.16).
#
# Every root-only call goes through ``elevate``: as root (Alpine, OpenBSD,
# macOS .pkg) or on Windows (LocalSystem) the argv runs as it is -- those
# builds have no sudo, and a ``sudo`` prefix there failed with "sudo: not
# found" although the agent could do the work itself.  Unprivileged, it gets
# ``sudo -n`` (``doas -n`` on OpenBSD) only when its program is on the one
# allowlist (core/sudo_allowlist.py), which every package's sudoers file is
# tested against.  ``-n`` so a missing rule fails at once instead of waiting
# for a password nobody will type.
# ---------------------------------------------------------------------------
_SUDO = ("sudo", "-n")
_DOAS = ("doas", "-n")
# re.ASCII: without it \w also matches non-ASCII letters and digits; with it
# \w is exactly [A-Za-z0-9_].
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*=", re.ASCII)


def is_root() -> bool:
    """Root, or a platform with no euid at all (Windows: LocalSystem)."""
    geteuid = getattr(os, "geteuid", None)
    return geteuid is None or geteuid() == 0


def _host_system() -> str:
    """The OS whose allowlist and escalator apply (the test suite pins it)."""
    return platform.system()


def _escalator(system: Optional[str] = None) -> tuple:
    """``doas -n`` on OpenBSD (it has no sudo), ``sudo -n`` elsewhere."""
    return _DOAS if (system or _host_system()) == "OpenBSD" else _SUDO


def command_tool(argv: Sequence[str]) -> str:
    """The program an argv runs, by the name the allowlist uses (leading
    ``VAR=value`` words skipped, directories dropped)."""
    for word in argv:
        if not _ENV_ASSIGNMENT.match(str(word)):
            return tool_name(str(word))
    return ""


def needs_elevation(argv: Sequence[str], system: Optional[str] = None) -> bool:
    """Would ``elevate`` add a prefix to this argv?"""
    if not argv or is_root():
        return False
    system = system or _host_system()
    tool = command_tool(argv)
    return tool in tools_for(system) or granted(tool, system)


def granted(tool: str, system: Optional[str] = None) -> bool:
    """A role's tool (virsh, qemu-img, ...) this host's sudo grants now: its
    drop-in is in place, as the root helper's marker says (28.3: only while
    the host has the role).  Without
    it the call runs as the agent's own account, rather than asking a sudo
    that would refuse it (and log the refusal) on every listing."""
    if (system or _host_system()) != "Linux":
        return False
    return any(
        tool in names and os.path.exists(GRANT_MARKERS[grant])
        for grant, names in GRANT_TOOLS.items()
    )


# Programs sudo cannot hold to the agent's own argument forms: sudo-rs
# (Ubuntu 26.04) allows a wildcard only as a whole trailing word, and "any
# arguments" to a package manager, systemctl, groupadd or hostname is a way
# to become root (apt-get -o APT::Update::Pre-Invoke::=sh, dnf --setopt,
# zypper --root, pacman --hookdir, systemctl enable /tmp/x.service, groupadd
# -o -g <disk>, hostname -F /etc/shadow).  sudoers grants the root helper's
# ``run`` verb instead, and the helper runs only the shapes the agent builds
# (installer/common/agent-helper-run RUN_SHAPES, ROADMAP 28.3); the names
# per OS are core.sudo_allowlist.HELPER_RUN_GRANTS.
# ``nsenter --mount=/proc/1/ns/mnt -- <package manager> ...`` (Equip).
HOST_NAMESPACE_PREFIX = ("nsenter", "--mount=/proc/1/ns/mnt", "--")
HELPER_HOST_NAMESPACE_TOOLS = frozenset(
    {"apt-get", "apt", "dnf", "yum", "zypper", "pacman"}
)
# ... and Prepare's / iCloud's ``zfs create`` (28.3: the helper's HOST_NS_FORMS).
HELPER_HOST_NAMESPACE_FORMS: Dict[str, FrozenSet[str]] = {"zfs": frozenset({"create"})}


def _helper_run_words(
    words: List[str],
    tools: FrozenSet[str],
    subcommands: Optional[Dict[str, FrozenSet[str]]] = None,
) -> Optional[List[str]]:
    """The argv the helper's ``run`` is given, or None when this argv is not
    one of its programs (nor one with leading ``VAR=value`` words: the helper
    sets its own environment).  ``subcommands``: programs of which only these
    subcommands go to the helper (zfs send / receive)."""
    if not words or _ENV_ASSIGNMENT.match(words[0]):
        return None
    tool = tool_name(words[0])
    if subcommands and tool in subcommands:
        return words if words[1:2] and words[1] in subcommands[tool] else None
    if tool == "nsenter":
        return words if _host_namespace_form(words) else None
    return words if tool in tools else None


def _host_namespace_form(words: List[str]) -> bool:
    """``nsenter --mount=/proc/1/ns/mnt -- <package manager | zfs create> ...``."""
    inner = words[len(HOST_NAMESPACE_PREFIX) :]
    if (tool_name(words[0]), *words[1:3]) != HOST_NAMESPACE_PREFIX or not inner:
        return False
    name = tool_name(inner[0])
    forms = HELPER_HOST_NAMESPACE_FORMS.get(name, frozenset())
    return name in HELPER_HOST_NAMESPACE_TOOLS or (len(inner) > 1 and inner[1] in forms)


# OpenBSD's doas holds a command to exact words only: its ``run`` goes to the
# helper on standard input through this relay (core/helper_relay.py).
HELPER_RELAY = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "helper_relay.py"
)


def helper_run(
    argv: Sequence[str], system: Optional[str] = None
) -> Optional[List[str]]:
    """``[helper, "run", "--", *argv]`` for an argv that goes through
    the root helper's ``run`` (on OpenBSD the relay that hands it to the
    helper on standard input, ``[python, -I, relay, "--", *argv]``); None
    when it does not (another OS or program, or no helper installed: the
    argv then goes to sudo / doas as it is)."""
    system = system or _host_system()
    tools = HELPER_RUN_GRANTS.get(system)
    if not tools:
        return None
    words = _helper_run_words(
        [str(w) for w in argv], tools, HELPER_RUN_SUBCOMMANDS.get(system)
    )
    if words is None:
        return None
    # pylint: disable-next=import-outside-toplevel,cyclic-import
    from src.sysmanage_agent.core import root_helper  # it imports this module

    helper = root_helper.find_helper()
    if helper is None:
        return None
    if system == "OpenBSD":
        return [sys.executable, "-I", HELPER_RELAY, "--", *words]
    return [helper, "run", "--", *words]


def elevate(argv: Sequence[str], system: Optional[str] = None) -> List[str]:
    """``argv`` as it must be run to have root.

    Unchanged as root, on Windows, for a program not on this OS's allowlist,
    or when sudo (doas) is not installed -- the call then fails the way it
    always would, with the tool's own error rather than "sudo: not found".
    ``system`` overrides ``platform.system()`` (callers that take one for
    their tests pass it through).
    """
    argv = [str(word) for word in argv]
    if not needs_elevation(argv, system):
        return argv
    prefix = _escalator(system)
    # doas is in OpenBSD's base system; sudo is a package that may be absent.
    if prefix == _SUDO and not _sudo_installed():
        return argv
    through_helper = helper_run(argv, system)
    if prefix == _DOAS:
        if through_helper is not None:
            return through_helper  # the relay calls doas itself
        return [*prefix, doas_command(argv[0]), *argv[1:]]
    return [*prefix, *(through_helper or argv)]


def _sudo_installed() -> bool:
    return shutil.which("sudo") is not None


def elevate_shell(command: str) -> str:
    """``elevate`` for a shell command string: the prefix goes in front of
    the FIRST command only, so a pipeline or ``&&`` chain elevates each part
    with its own call."""
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    elevated = elevate(words)
    if len(elevated) == len(words):
        return command
    head = elevated[: len(elevated) - len(words)]
    # doas wants the program by the path its rule names (doas_command).
    first, stripped = elevated[len(head)], command.lstrip()
    if first != words[0] and stripped.startswith(words[0]):
        command = first + stripped[len(words[0]) :]
    return " ".join(head) + " " + command


def run_privileged(
    argv: Sequence[str], system: Optional[str] = None, **kwargs
) -> subprocess.CompletedProcess:
    """``subprocess.run`` of ``elevate(argv, system)``; other keyword
    arguments pass through."""
    check = kwargs.pop("check", False)
    return subprocess.run(  # nosec B603 # fixed argv
        elevate(argv, system), check=check, **kwargs
    )


async def run_privileged_async(
    argv: Sequence[str], system: Optional[str] = None, **kwargs
):
    """``run_command_async`` of ``elevate(argv, system)`` (never a shell)."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.core.async_utils import run_command_async

    return await run_command_async(elevate(argv, system), **kwargs)


def escalate_service_cmd(cmd: list) -> list:
    """A service-manager argv as it must be run (``elevate``).

    A packaged agent runs unprivileged; ``systemctl enable/start`` then asked
    polkit for interactive authentication and every antivirus plan's service
    step failed (beast, 2026-10-16).  Kept as a name for its callers; the
    rules live in ``elevate`` -- as root (Alpine's OpenRC unit) and on Windows
    (sc.exe) nothing is added.
    """
    return elevate(cmd)
