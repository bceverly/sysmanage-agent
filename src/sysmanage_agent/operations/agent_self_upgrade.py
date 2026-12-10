# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent upgrades itself where no package manager does it.

Linux agents (and FreeBSD ones from a pkg repository) upgrade through their
package manager.  Windows, macOS, OpenBSD and NetBSD refused ("Unsupported platform: netbsd", 2026-12-01)
although every release publishes their packages to the agent repository, and
Alpine ran ``apk upgrade sysmanage-agent``, which cannot work: no apk
repository carries the agent (2026-12-09)::

    <base>/<channel>/latest.txt                     -> 3.15.0.28
    <base>/<channel>/packages/<v>/<asset>(.sha256)

So here: read ``latest.txt``, download the package and its checksum, refuse
it unless they match, and hand the install to something that outlives the
agent -- every installer stops the agent it replaces:

* Windows: nssm kills the service's whole process tree, so ``msiexec`` runs
  from a one-shot SYSTEM scheduled task (as the MSI's own bootstrap does).
* FreeBSD from a file (no pkg repository carries the agent; 2026-12-10:
  ``pkg upgrade sysmanage-agent`` found nothing to upgrade):
  ``agent_upgrade_runner`` too.
* macOS, OpenBSD, NetBSD, Alpine: ``agent_upgrade_runner`` in a session of
  its own (the .pkg's preinstall unloads the launchd job; rc.d and OpenRC
  stop the daemon).
* Arch: the AUR is the package's only home, so the agent builds it the way
  the AUR expects -- ``makepkg`` as its own unprivileged account (makepkg
  refuses root), ``pacman -U``, then a restart; the unit's KillMode=process
  lets the runner outlive the agent it restarts.

Privilege: only the tools the packages already grant (``pkg_add``, ``rcctl``,
``/etc/rc.d/* restart``) through ``sudo -n`` / ``doas -n``; never a shell.
"""

import hashlib
import json
import os
import platform
import re
import subprocess  # nosec B404  # fixed argv lists, no shell
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.sysmanage_agent.operations.agent_upgrade_runner import WORKDIR_PREFIX

DEFAULT_REPOSITORY = "https://repo.sysmanage.org/agent"
MAX_PACKAGE_BYTES = 512 * 1024 * 1024
TASK_NAME = "SysManageAgentUpgrade"
USER_AGENT = "sysmanage-agent-upgrade/1"
_VERSION = re.compile(r"\d+(\.\d+){1,4}")
_LEADING_VERSION = re.compile(r"\d+(?:\.\d+)*")
# A mirror URL ends up in argv and a task command line: no quoting games.
_URL = re.compile(r"https?://[A-Za-z0-9.\-]+(:\d+)?(/[A-Za-z0-9._~\-/]*)?")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


class UpgradeError(Exception):
    """Why this upgrade cannot go ahead (shown to the operator)."""


def repository(params: Optional[Dict[str, Any]]) -> str:
    """The repository to upgrade from: the mirror in this host's own config
    (``agent_upgrade.repository_url``), or ours.  Never one the server
    names -- see system_control._update_agent_from_repository."""
    url = (params or {}).get("repository_url") or DEFAULT_REPOSITORY
    if not isinstance(url, str) or not _URL.fullmatch(url):
        raise UpgradeError("unusable repository URL")
    return url.rstrip("/")


def channel(system: str, machine: str, release: str) -> Tuple[str, str]:
    """``(channel, asset-name template)`` for this platform; ``{v}`` is the
    version.  The names are the ones the release job publishes."""
    system = system.lower()
    if system == "windows":
        arch = "arm64" if machine.lower() in ("arm64", "aarch64") else "x64"
        return "windows", "sysmanage-agent-{v}-windows-" + arch + ".msi"
    if system == "darwin":
        return "mac", "sysmanage-agent-{v}-macos.pkg"
    if system == "openbsd":
        digits = "".join(release.split(".")[:2])
        if not digits.isdigit():
            raise UpgradeError(f"unrecognized OpenBSD release {release!r}")
        return "openbsd", "sysmanage-agent-{v}-openbsd" + digits + ".tgz"
    if system == "netbsd":
        return "netbsd", "sysmanage-agent-{v}.tgz"
    if system == "freebsd":
        # Installed from a file where no pkg repository carries the agent
        # (agent_release_updates.freebsd_from_repository).
        return "freebsd", "sysmanage-agent-{v}.pkg"
    if system == "alpine":
        # One file per Alpine release and processor: x86_64 keeps the plain
        # name, every other processor adds its own (...-alpine320-aarch64).
        digits = "".join(release.split(".")[:2])
        if not digits.isdigit():
            raise UpgradeError(f"unrecognized Alpine release {release!r}")
        arch = machine.lower()
        suffix = "" if arch in ("x86_64", "amd64") else "-" + arch
        return "alpine", "sysmanage-agent-{v}-alpine" + digits + suffix + ".apk"
    raise UpgradeError(f"no agent package is published for {system}")


def alpine_release(path: str = "/etc/alpine-release") -> str:
    """Alpine's own release (3.20.3), not the kernel's."""
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            return handle.read(64).strip()
    except OSError as error:
        raise UpgradeError(f"cannot read {path}: {error}") from error


def _numbers(version: str) -> Tuple[int, ...]:
    found = _LEADING_VERSION.match(version or "")
    return tuple(int(n) for n in found.group(0).split(".")) if found else ()


def is_newer(candidate: str, current: Optional[str]) -> bool:
    """Is ``candidate`` later than what runs?  Unknown -> yes."""
    have = _numbers(current or "")
    return not have or _numbers(candidate) > have


def _fetch(url: str, limit: int) -> bytes:
    # The repository's CDN answers Python's default User-Agent with 403
    # (proven on t480 and netbsd, 2026-12-01).
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        # The URL is https:// or a host-config mirror checked by _URL; never file://.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
            data = response.read(limit + 1)
    except urllib.error.URLError as error:
        raise UpgradeError(f"{url}: {getattr(error, 'reason', error)}") from error
    if len(data) > limit:
        raise UpgradeError(f"{url} is larger than expected")
    return data


def latest_version(base: str, chan: str, fetch=_fetch) -> str:
    """The version the repository says is current for this channel."""
    text = fetch(f"{base}/{chan}/latest.txt", 64).decode("ascii", "replace").strip()
    if not _VERSION.fullmatch(text):
        raise UpgradeError(f"the repository's latest.txt is unreadable: {text!r}")
    return text


def download(base: str, chan: str, asset: str, version: str, into: str,
             fetch=_fetch) -> str:  # fmt: skip
    """The package, verified against its published SHA-256; its path."""
    url = f"{base}/{chan}/packages/{version}/{asset}"
    expected = fetch(url + ".sha256", 4096).decode("ascii", "replace").split()
    if not expected or not _HEX64.fullmatch(expected[0]):
        raise UpgradeError(f"no checksum published for {asset}")
    data = fetch(url, MAX_PACKAGE_BYTES)
    if hashlib.sha256(data).hexdigest() != expected[0].lower():
        raise UpgradeError(f"{asset} does not match its published checksum")
    path = os.path.join(into, asset)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def as_declared(package: str) -> str:
    """Rename a BSD package file to the ``@name`` its ``+CONTENTS`` declares.

    OpenBSD's pkg_add refuses a file whose name is not the package's own
    ("Package name is not consistent"), and the release publishes
    ``sysmanage-agent-<v>-openbsd80.tgz`` for ``sysmanage-agent-<v>p0`` --
    renamed, t480's dry run went 3.15.0.23p0->3.15.0.28p0 (2026-12-01)."""
    with tarfile.open(package, "r:gz") as tar:
        first = tar.next()
        handle = tar.extractfile(first) if first and first.name == "+CONTENTS" else None
        text = handle.read(1 << 20).decode("utf-8", "replace") if handle else ""
    names = [
        line[6:].strip() for line in text.splitlines() if line.startswith("@name ")
    ]
    if not names or not re.fullmatch(
        r"sysmanage-agent-\d[A-Za-z0-9.]*", names[0], re.ASCII
    ):
        raise UpgradeError(
            f"{os.path.basename(package)} is not a sysmanage-agent package"
        )
    target = os.path.join(os.path.dirname(package), names[0] + ".tgz")
    if target != package:
        os.replace(package, target)
    return target


def _elevated(argv: List[str], system: str) -> List[str]:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() == 0:
        return argv
    return (["doas", "-n"] if system == "openbsd" else ["sudo", "-n"]) + argv


def install_steps(system: str, package: str) -> List[List[str]]:
    """What installs ``package`` and brings the new agent up (POSIX)."""
    system = system.lower()
    if system == "darwin":
        # The .pkg's preinstall unloads the job and its postinstall loads it.
        return [["/usr/sbin/installer", "-pkg", package, "-target", "/"]]
    if system == "openbsd":
        # CI-built packages are unsigned; -r replaces the installed version.
        return [
            _elevated(["/usr/sbin/pkg_add", "-D", "unsigned", "-r", package], system),
            _elevated(["/usr/sbin/rcctl", "restart", "sysmanage_agent"], system),
        ]
    if system == "freebsd":
        # ``pkg install FILE`` replaces the installed version (freebsd lab,
        # 2026-12-10: smtest-pq 1.0 -> 2.0 in place) and is what the agent's
        # sudoers already grants (``pkg install *``) -- the first upgrade runs
        # under the OLD package's rules, so it can use no new one.
        return [
            _elevated(["/usr/local/sbin/pkg", "install", "-y", package], system),
            _elevated(["/usr/sbin/service", "sysmanage_agent", "restart"], system),
        ]
    if system == "netbsd":
        return [
            _elevated(["/usr/sbin/pkg_add", "-u", package], system),
            _elevated(["/etc/rc.d/sysmanage_agent", "restart"], system),
        ]
    if system == "alpine":
        # CI-built packages are signed with a throwaway key; the sha256 above
        # is what was checked.  ``apk add`` of a file replaces the installed
        # version.
        return [
            _elevated(["/sbin/apk", "add", "--allow-untrusted", package], system),
            _elevated(["/sbin/rc-service", "sysmanage-agent", "restart"], system),
        ]
    raise UpgradeError(f"no installer for {system}")


def _agent_root() -> str:
    """The directory holding ``src`` -- what ``python -m`` runs from."""
    return str(Path(__file__).resolve().parents[3])


def start_runner(workdir: str, steps: List[List[str]], popen=subprocess.Popen,
                 cwd: Optional[str] = None):  # fmt: skip
    """Run ``steps`` from a process in a session of its own: it outlives the
    agent the install stops.  Its log stays in ``workdir``; the steps run in
    ``cwd`` (default ``workdir``)."""
    plan = os.path.join(workdir, "plan.json")
    with open(plan, "w", encoding="utf-8") as handle:
        json.dump({"steps": steps, "cwd": cwd or workdir}, handle)
    with open(os.path.join(workdir, "upgrade.log"), "ab") as log:
        # The child keeps its own copy of the descriptor.
        popen(
            [sys.executable, "-m", "src.sysmanage_agent.operations.agent_upgrade_runner",
             plan],
            cwd=_agent_root(), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            start_new_session=True, close_fds=True,
        )  # fmt: skip  # nosec B603  # our own interpreter and module


def windows_task(workdir: str, package: str, run=subprocess.run) -> None:
    """msiexec from a SYSTEM task: outside the service's process tree, which
    nssm kills when the MSI stops the service."""
    script = os.path.join(workdir, "upgrade.cmd")
    log = os.path.join(workdir, "msiexec.log")
    with open(script, "w", encoding="ascii") as handle:
        handle.write(
            "@echo off\r\n"
            f'msiexec /i "{package}" /qn /norestart /l*v "{log}"\r\n'
            "sc start SysManageAgent >nul 2>&1\r\n"
            f"schtasks /Delete /TN {TASK_NAME} /F >nul 2>&1\r\n"
        )
    for argv in (
        ["schtasks", "/Create", "/TN", TASK_NAME, "/SC", "ONCE", "/ST", "00:00",
         "/RU", "SYSTEM", "/RL", "HIGHEST", "/F", "/TR", f'"{script}"'],
        ["schtasks", "/Run", "/TN", TASK_NAME],
    ):  # fmt: skip
        done = run(argv, capture_output=True, text=True, timeout=60, check=False)
        if done.returncode != 0:
            raise UpgradeError(
                (done.stderr or done.stdout or "schtasks failed").strip()
            )


def _workdir(system: str) -> str:
    """A private directory for the download, the plan and the logs."""
    if system == "windows":
        base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                            "SysManage", "upgrade")  # fmt: skip
        os.makedirs(base, exist_ok=True)
        return tempfile.mkdtemp(prefix="u", dir=base)
    return tempfile.mkdtemp(prefix=WORKDIR_PREFIX)


AUR_INFO = "https://aur.archlinux.org/rpc/v5/info?arg[]=sysmanage-agent"
AUR_SNAPSHOT = "https://aur.archlinux.org/cgit/aur.git/snapshot/sysmanage-agent.tar.gz"
_AUR_VERSION = re.compile(r"\d+(\.\d+){1,4}-\d+")


def aur_latest(fetch=_fetch) -> str:
    """The AUR's current ``pkgver-pkgrel`` for sysmanage-agent."""
    try:
        answer = json.loads(fetch(AUR_INFO, 1 << 20))
        version = answer["results"][0]["Version"]
    except (ValueError, KeyError, IndexError, TypeError) as error:
        raise UpgradeError(f"the AUR's answer is unreadable: {error}") from error
    if not isinstance(version, str) or not _AUR_VERSION.fullmatch(version):
        raise UpgradeError(f"the AUR's version is unreadable: {version!r}")
    return version


def _member_target(root: str, member: tarfile.TarInfo) -> str:
    """Where ``member`` lands under ``root``.  UpgradeError for anything that
    could reach outside it: an absolute name, a ``..``, a NUL, a symlink, a
    hardlink or a device -- only plain files and directories are wanted."""
    name = member.name.replace("\\", "/")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if (
        not (member.isfile() or member.isdir())
        or name.startswith("/")
        or os.path.isabs(member.name)
        or os.path.splitdrive(member.name)[0]
        or ".." in parts
        or "\0" in name
    ):
        raise UpgradeError(f"unexpected entry in the AUR snapshot: {member.name}")
    target = os.path.realpath(os.path.join(root, *parts))
    if target != root and not target.startswith(root + os.sep):
        raise UpgradeError(f"unexpected entry in the AUR snapshot: {member.name}")
    return target


def _extract_by_hand(tar: tarfile.TarFile, checked) -> None:
    """Pythons without tarfile's ``data`` filter (before 3.10.12 / 3.11.4):
    each checked member written by hand, never ``extractall``."""
    for member, target in checked:
        if member.isdir():
            os.makedirs(target, mode=0o755, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
        source = tar.extractfile(member)
        with source, open(target, "wb") as handle:
            handle.write(source.read())
        os.chmod(target, 0o755 if member.mode & 0o111 else 0o644)


def _unpack(archive: str, into: str) -> str:
    """The snapshot's PKGBUILD directory; nothing may land outside ``into``.

    Every member is checked first (``_member_target``); then tarfile's
    ``data`` filter extracts them where this Python has it, which checks
    each again, and they are written by hand where it does not."""
    root = os.path.realpath(into)
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        checked = [(member, _member_target(root, member)) for member in members]
        if hasattr(tarfile, "data_filter"):
            tar.extractall(root, members=members, filter="data")
        else:
            _extract_by_hand(tar, checked)
    folder = os.path.join(root, "sysmanage-agent")
    if not os.path.isfile(os.path.join(folder, "PKGBUILD")):
        raise UpgradeError("the AUR snapshot has no PKGBUILD")
    return folder


def arch_steps(folder: str) -> List[List[str]]:
    """Build as this account, install and restart through sudo."""
    built = "glob:" + os.path.join(folder, "sysmanage-agent-*.pkg.tar.*")
    return [
        ["makepkg", "--syncdeps", "--noconfirm", "--force", "--cleanbuild"],
        _elevated(["/usr/bin/pacman", "-U", "--noconfirm", built], "linux"),
        _elevated(["/usr/bin/systemctl", "restart", "sysmanage-agent"], "linux"),
    ]


def upgrade_from_aur(current: Optional[str], fetch=_fetch,
                     popen=subprocess.Popen) -> Dict[str, Any]:  # fmt: skip
    """Arch: build the AUR's newest sysmanage-agent and install it."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        raise UpgradeError(
            "makepkg will not run as root; run the agent as its own user"
        )
    version = aur_latest(fetch)
    # pkgrel counts too: 3.15.0.28-2 replaces 3.15.0.28-1.
    have = [int(n) for n in re.findall(r"\d+", current or "")]
    if have and [int(n) for n in re.findall(r"\d+", version)] <= have:
        return {"started": False, "version": version}
    workdir = _workdir("linux")
    archive = os.path.join(workdir, "sysmanage-agent.tar.gz")
    with open(archive, "wb") as handle:
        handle.write(fetch(AUR_SNAPSHOT, 16 * 1024 * 1024))
    folder = _unpack(archive, workdir)
    start_runner(workdir, arch_steps(folder), popen, cwd=folder)
    return {"started": True, "version": version, "log": workdir}


def upgrade(params: Optional[Dict[str, Any]], current: Optional[str],
            fetch=_fetch, run=subprocess.run, popen=subprocess.Popen,
            system: Optional[str] = None) -> Dict[str, Any]:  # fmt: skip
    """Start upgrading this agent; the new one reports in when it is up.

    Raises ``UpgradeError`` with the reason it cannot."""
    system = (system or platform.system()).lower()
    release = alpine_release() if system == "alpine" else platform.release()
    chan, template = channel(system, platform.machine(), release)
    base = repository(params)
    version = latest_version(base, chan, fetch)
    if not is_newer(version, current):
        return {"started": False, "version": version}
    workdir = _workdir(system)
    package = download(base, chan, template.format(v=version), version, workdir, fetch)
    if system == "windows":
        windows_task(workdir, package, run)
    else:
        if system in ("openbsd", "netbsd"):
            package = as_declared(package)
        start_runner(workdir, install_steps(system, package), popen)
    return {"started": True, "version": version, "log": workdir}
