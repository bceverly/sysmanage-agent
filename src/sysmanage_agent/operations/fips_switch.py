# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The command that switches FIPS mode on this host (ROADMAP 28.16 G-19/G-20).

The server's compliance engine sends a method per OS family -- ``ubuntu-pro``,
``rhel`` (every RHEL-like system, Fedora and SUSE included) or ``windows`` --
and the agent picks the way that release actually works:

* **fips-mode-setup** wherever it is installed (EL9, Amazon Linux 2023,
  Fedora up to 41, SUSE Linux Enterprise 16).
* **Fedora 42 and later** (fips-mode-setup was dropped): Fedora's documented
  replacement, ``update-crypto-policies --set FIPS`` and ``grubby
  --update-kernel=ALL --args=fips=1``; ``--set DEFAULT`` and
  ``--remove-args=fips=1`` switch it off.  As fips-mode-setup did, a separate
  /boot adds ``boot=UUID=<its UUID>`` so the boot-time integrity check finds
  the kernel.
* **SUSE Linux Enterprise 15** (SUSE's documented method): the ``fips``
  pattern, ``fips=1`` in ``GRUB_CMDLINE_LINUX_DEFAULT`` of /etc/default/grub
  (plus ``boot=`` for a separate /boot), and ``grub2-mkconfig``.  Switching
  off removes those options again; the pattern stays (it changes nothing
  while the kernel option is gone).
* **RHEL 10 and its rebuilds** cannot switch: Red Hat removed fips-mode-setup
  and supports FIPS mode only when it is chosen at installation.  openSUSE
  has no FIPS-validated modules.  Both are refused with that reason.

Every step goes through the privileged runner; the sudoers rules (for grubby,
the root helper's ``run``) name these commands with exactly these arguments.
A reboot finishes the change.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess  # nosec B404  # fixed argvs, no shell
import tempfile
from typing import Callable, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.collection import distro_family
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import elevate_shell

RHEL_METHODS = ("rhel", "rhel-fips", "fips-mode-setup", "sles")
GRUB_DEFAULTS = "/etc/default/grub"
GRUB_CONFIG = "/boot/grub2/grub.cfg"
# The kernel option that turns FIPS mode on.
FIPS_OPTION = "fips=1"
_CMDLINE = re.compile(r'^(GRUB_CMDLINE_LINUX_DEFAULT=)(["\']?)(.*?)\2\s*\Z')
_SLES_IDS = ("sles", "sled", "sle_hpc", "sles_sap", "sle-micro")
_UUID = re.compile(r"^[0-9A-Fa-f-]+\Z")

Plan = Tuple[Optional[str], Optional[str]]


def _boot_uuid(run: Optional[Callable] = None) -> Optional[str]:
    """The UUID of a separate /boot filesystem, or None when /boot is part of
    / (``findmnt`` prints nothing then)."""
    run = run or subprocess.run
    try:
        done = run(  # nosec B603 B607
            ["findmnt", "--first-only", "--noheadings", "--output", "UUID",
             "--mountpoint", "/boot"],
            capture_output=True, text=True, timeout=10, check=False,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    uuid = (done.stdout or "").strip()
    return uuid if done.returncode == 0 and _UUID.match(uuid) else None


def _fips_options(boot_uuid: Optional[str]) -> str:
    return f"{FIPS_OPTION} boot=UUID={boot_uuid}" if boot_uuid else FIPS_OPTION


def _grubby_args(boot_uuid: Optional[str]) -> List[List[str]]:
    """One ``grubby --args=`` per option: the root helper runs grubby only
    with ``fips=1`` or ``boot=UUID=<uuid>`` (sudoers allowed any options
    after ``fips=1``, ``init=/bin/sh`` included; ROADMAP 28.3 lab, 2026-12-18)."""
    options = [FIPS_OPTION] + ([f"boot=UUID={boot_uuid}"] if boot_uuid else [])
    return [["grubby", "--update-kernel=ALL", f"--args={option}"] for option in options]


def _chain(*argvs: List[str]) -> str:
    """One shell line: every argv elevated on its own, joined with ``&&``."""
    return " && ".join(elevate_shell(shlex.join(argv)) for argv in argvs)


def fedora_command(enable: bool, boot_uuid: Optional[str]) -> str:
    if enable:
        return _chain(
            ["update-crypto-policies", "--set", "FIPS"],
            *_grubby_args(boot_uuid),
        )
    return _chain(
        ["update-crypto-policies", "--set", "DEFAULT"],
        ["grubby", "--update-kernel=ALL", "--remove-args=fips=1"],
    )


def grub_defaults_with(text: str, enable: bool, boot_uuid: Optional[str]) -> str:
    """/etc/default/grub with ``fips=1`` (and ``boot=``) added to, or removed
    from, GRUB_CMDLINE_LINUX_DEFAULT; a missing line is added."""
    lines, found = [], False
    for line in text.splitlines():
        match = _CMDLINE.match(line)
        if not match:
            lines.append(line)
            continue
        found = True
        words = [w for w in match.group(3).split()
                 if w != FIPS_OPTION and not w.startswith("boot=")]  # fmt: skip
        if enable:
            words += _fips_options(boot_uuid).split()
        lines.append(f'{match.group(1)}"{" ".join(words)}"')
    if not found and enable:
        lines.append(f'GRUB_CMDLINE_LINUX_DEFAULT="{_fips_options(boot_uuid)}"')
    return "\n".join(lines) + "\n"


def _stage(text: str) -> str:
    """Write ``text`` to a private temporary file; its path."""
    handle, path = tempfile.mkstemp(prefix=".sysmanage-grub-")
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        out.write(text)
    # /etc/default/grub is world-readable (0644) on every distribution; the
    # file only holds kernel command line options, nothing secret.
    # codeql[py/overly-permissive-file] the new /etc/default/grub, which is 0644 on every distribution and holds no secret
    os.chmod(path, 0o644)  # nosec B103  # NOSONAR - /etc/default/grub is 0644
    return path


def sles_command(
    enable: bool, boot_uuid: Optional[str], read: Optional[Callable] = None
) -> Plan:
    """SUSE's documented method; (command, refusal).  Where the agent
    elevates through sudo its root helper edits /etc/default/grub itself
    (``grub_fips``; sudoers grants no install since 28.24)."""
    helper_step = (
        root_helper.shell_request({"op": "grub_fips", "enable": enable})
        if root_helper.available()
        else None
    )
    if helper_step:  # the helper finds a separate /boot itself
        pattern = ["zypper", "--non-interactive", "install", "-t", "pattern", "fips"]
        chain = [_chain(pattern)] if enable else []
        chain += [helper_step, _chain(["grub2-mkconfig", "-o", GRUB_CONFIG])]
        return " && ".join(chain), None
    try:
        current = read() if read else _read(GRUB_DEFAULTS)
    except OSError as error:
        return None, _("Could not read %s: %s") % (GRUB_DEFAULTS, error)
    staged = _stage(grub_defaults_with(current, enable, boot_uuid))
    steps = []
    if enable:
        steps.append(
            ["zypper", "--non-interactive", "install", "-t", "pattern", "fips"]
        )
    steps += [
        ["install", "-m", "644", "-o", "0", "-g", "0", staged, GRUB_DEFAULTS],
        ["grub2-mkconfig", "-o", GRUB_CONFIG],
    ]
    # The staged copy goes whatever happens; the status is the chain's.
    cleanup = f"status=$?; rm -f {shlex.quote(staged)}; exit $status"
    return f"{_chain(*steps)}; {cleanup}", None


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def rhel_family_command(
    enable: bool,
    which: Optional[Callable] = None,
    info: Optional[Dict[str, str]] = None,
    boot_uuid: Optional[Callable] = None,
) -> Plan:
    """(command, refusal) for a ``rhel`` method on this host."""
    action = "enable" if enable else "disable"
    if (which or shutil.which)("fips-mode-setup"):
        return elevate_shell(f"fips-mode-setup --{action}"), None
    distro_id, id_like = distro_family.ids(info)
    uuid = (boot_uuid or _boot_uuid)()
    if distro_id == "fedora":
        return fedora_command(enable, uuid), None
    if distro_id in _SLES_IDS:
        return sles_command(enable, uuid)
    if distro_id.startswith("opensuse"):
        return None, _(
            "openSUSE ships no FIPS-validated modules; FIPS mode is a SUSE "
            "Linux Enterprise feature."
        )
    if "rhel" in id_like.split() or distro_id == "rhel":
        return None, _(
            "This release turns FIPS mode on only at installation (Red Hat "
            "removed fips-mode-setup in RHEL 10); it cannot be switched afterwards."
        )
    return None, _("No way to switch FIPS mode is known for this Linux (%s).") % (
        distro_id or "?"
    )


def switchable_vendor(
    which: Optional[Callable] = None, info: Optional[Dict[str, str]] = None
) -> Optional[str]:
    """The vendor tag under which a host without fips-mode-setup can still
    switch FIPS mode here (Fedora 42+: ``rhel``, SLES 15: ``sles``), so its
    posture says "available"; None elsewhere (fips-mode-setup reports itself)."""
    which = which or shutil.which
    if which("fips-mode-setup"):
        return None
    distro_id, _like = distro_family.ids(info)
    if distro_id == "fedora" and which("update-crypto-policies"):
        return "rhel"
    return "sles" if distro_id in _SLES_IDS else None


def command_for(method: Optional[str], enable: bool, **probe) -> Plan:
    """(shell command, refusal) for the server's method on this host."""
    action = "enable" if enable else "disable"
    if method in ("ubuntu-pro", "ubuntu_pro"):
        return elevate_shell(f"pro {action} fips --assume-yes"), None
    if method in RHEL_METHODS:
        return rhel_family_command(enable, **probe)
    if method == "windows":
        value = "1" if enable else "0"
        return (
            r'reg add "HKLM\System\CurrentControlSet\Control\Lsa'
            r'\FipsAlgorithmPolicy" /v Enabled /t REG_DWORD /d '
            f"{value} /f"
        ), None
    return None, _("Unsupported FIPS method: %s") % method
