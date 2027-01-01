# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent upgrades itself where no package manager does it.

Linux agents (and FreeBSD ones from a pkg repository) upgrade through their
package manager.  Windows, macOS, OpenBSD and NetBSD refused ("Unsupported platform: netbsd", 2026-12-01)
although every release publishes their packages to the agent repository, and
Alpine ran ``apk upgrade sysmanage-agent``, which cannot work: no apk
repository carries the agent (2026-12-09)::

    <base>/<channel>/latest.txt                     -> 3.15.0.28
    <base>/<channel>/packages/<v>/<asset>(.sha512, .sha256)
    <base>/openbsd/packages/<v>/<release>/sysmanage-agent-<v>p0.tgz(.sha512, .sha256)

So here: read ``latest.txt``, download the package and its checksum, refuse
it unless they match, and hand the install to something that outlives the
agent -- every installer stops the agent it replaces:

* Windows: nssm kills the service's whole process tree, so ``msiexec`` runs
  from a one-shot SYSTEM scheduled task (as the MSI's own bootstrap does).
* FreeBSD installed from a file (no pkg repository configured for the agent;
  2026-12-10: ``pkg upgrade sysmanage-agent`` found nothing to upgrade): the
  project's signed pkg repository is configured with its pinned key and
  ``pkg upgrade`` runs from ``agent_upgrade_runner`` -- never a package file
  (agent_self_upgrade_freebsd, 28.6, 2026-12-27).
* macOS, OpenBSD, NetBSD, Alpine: ``agent_upgrade_runner`` in a session of
  its own (the .pkg's preinstall unloads the launchd job; rc.d and OpenRC
  stop the daemon).
* Arch: the AUR is the package's only home, so the agent builds it the way
  the AUR expects -- ``makepkg`` as its own unprivileged account (makepkg
  refuses root), ``pacman -U``, then a restart; the unit's KillMode=process
  lets the runner outlive the agent it restarts.  The AUR snapshot's files
  must match the SHA-256s the release publishes in the agent repository
  (``aur/<pkgver>/SHA256SUMS``), so the AUR alone cannot change them.

Privilege: never a shell.  The restart goes through what the packages grant
(``sudo -n`` / ``doas -n``, OpenBSD's rcctl through the root helper).  An
agent that is not root installs the package itself only through the root
helper's ``package_install`` with the server's signed SHA-256 for it (OpenBSD,
NetBSD, Alpine; ROADMAP 28.3, decision 2026-12-18): the runner hands
the saved request to the helper on standard input (a ``stdin:`` step).
"""

import contextlib
import hashlib
import io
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

from src.sysmanage_agent.core import https_fetch
from src.sysmanage_agent.core.agent_privileges import elevate

from src.sysmanage_agent.operations.agent_upgrade_runner import WORKDIR_PREFIX

DEFAULT_REPOSITORY = "https://repo.sysmanage.org/agent"
MAX_PACKAGE_BYTES = 512 * 1024 * 1024
TASK_NAME = "SysManageAgentUpgrade"
USER_AGENT = "sysmanage-agent-upgrade/1"
_VERSION = re.compile(r"\d+(\.\d+){1,4}", re.ASCII)
_LEADING_VERSION = re.compile(r"\d+(?:\.\d+)*", re.ASCII)
# A mirror URL ends up in argv and a task command line: no quoting games.
# HTTPS only (28.6, 2026-12-20): the package and its .sha256 come from the
# same place, so over plain http anyone on the path could replace both.
_URL = re.compile(r"https://[A-Za-z0-9.\-]+(:\d+)?(/[A-Za-z0-9._~\-/]*)?", re.ASCII)
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")  # NOSONAR - ASCII only on purpose
_HEX128 = re.compile(r"[0-9a-fA-F]{128}")  # NOSONAR - ASCII only on purpose
# The OpenBSD package's own name: the release job builds with REVISION = 0.
OPENBSD_NAME = "sysmanage-agent-{v}p0.tgz"
# Each BSD's own name for a processor, as its packages carry it (FreeBSD's
# pkg ABI, OpenBSD's package directories, pkgsrc's MACHINE_ARCH), from
# either uname -m or uname -p.  amd64 keeps the plain names (28.25).
_AMD64 = ("amd64", "x86_64")
_BSD_ARCHS = {
    "freebsd": {
        "aarch64": "aarch64",
        "arm64": "aarch64",
        "riscv64": "riscv64",
        "powerpc64le": "powerpc64le",
    },
    "openbsd": {
        "aarch64": "arm64",
        "arm64": "arm64",
        "riscv64": "riscv64",
        "powerpc64": "powerpc64",
    },
    "netbsd": {"aarch64": "aarch64", "riscv64": "riscv64"},
}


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


def bsd_arch(system: str, machine: str) -> str:
    """``""`` on amd64, else the processor as this BSD's packages name it.

    A processor no package is published for is refused: installing the amd64
    package on an arm64 host would leave an agent that cannot start."""
    name = machine.lower()
    if name in _AMD64:
        return ""
    arch = _BSD_ARCHS.get(system, {}).get(name)
    if arch is None:
        raise UpgradeError(f"no {system} agent package is published for {machine}")
    return arch


def host_machine(system: str) -> str:
    """What ``channel`` should be given as ``machine`` on this host: on the
    BSDs the processor (``uname -p``), since NetBSD's ``uname -m`` is the
    board (evbarm) and FreeBSD's ``riscv`` / ``powerpc`` name no processor."""
    if system.lower() in _BSD_ARCHS:
        return platform.processor() or platform.machine()
    return platform.machine()


def _openbsd_asset(machine: str, release: str) -> str:
    """One build per OpenBSD release, each in its own directory under the
    name its +CONTENTS declares (pkg_add refuses any other name).  The flat
    ``-openbsd80.tgz`` copy is the legacy fallback.  Other processors are in
    a directory of their own (8.0/arm64/...)."""
    digits = "".join(release.split(".")[:2])
    if not digits.isdigit():
        raise UpgradeError(f"unrecognized OpenBSD release {release!r}")
    arch = bsd_arch("openbsd", machine)
    folder = ".".join(release.split(".")[:2]) + (f"/{arch}" if arch else "")
    return folder + "/" + OPENBSD_NAME


def _major(name: str, release: str) -> str:
    major = release.split(".")[0]
    if not major.isdigit():
        raise UpgradeError(f"unrecognized {name} release {release!r}")
    return major


def _netbsd_asset(machine: str, release: str) -> str:
    """NetBSD 10 keeps the plain name; NetBSD 11 has its own build
    (``-netbsd11``, bundled Python), which a 10 package cannot replace.
    Other processors name release and processor (-netbsd10-aarch64)."""
    major = _major("NetBSD", release)
    arch = bsd_arch("netbsd", machine)
    if arch:
        suffix = f"-netbsd{major}-{arch}"
    else:
        suffix = "" if int(major) <= 10 else f"-netbsd{major}"
    return "sysmanage-agent-{v}" + suffix + ".tgz"


def _freebsd_asset(machine: str, release: str) -> str:
    """Installed from a file where no pkg repository carries the agent
    (agent_release_updates.freebsd_from_repository).  One build per major
    release: the plain ``-<v>.pkg`` is only the legacy copy of the FreeBSD
    14 build, which put 15 hosts on 14's package (E-21).  Other processors
    add their own name (-freebsd14-aarch64)."""
    major = _major("FreeBSD", release)
    arch = bsd_arch("freebsd", machine)
    suffix = f"-{arch}" if arch else ""
    return "sysmanage-agent-{v}-freebsd" + major + suffix + ".pkg"


def _alpine_asset(machine: str, release: str) -> str:
    """One file per Alpine release and processor: x86_64 keeps the plain
    name, every other processor adds its own (...-alpine320-aarch64)."""
    digits = "".join(release.split(".")[:2])
    if not digits.isdigit():
        raise UpgradeError(f"unrecognized Alpine release {release!r}")
    arch = machine.lower()
    suffix = "" if arch in ("x86_64", "amd64") else "-" + arch
    return "sysmanage-agent-{v}-alpine" + digits + suffix + ".apk"


_ASSETS = {
    "openbsd": _openbsd_asset,
    "netbsd": _netbsd_asset,
    "freebsd": _freebsd_asset,
    "alpine": _alpine_asset,
}


def channel(system: str, machine: str, release: str) -> Tuple[str, str]:
    """``(channel, asset-name template)`` for this platform; ``{v}`` is the
    version.  The names are the ones the release job publishes.  On the BSDs
    ``machine`` is best the processor (``uname -p``): NetBSD's ``uname -m``
    is the board (evbarm)."""
    system = system.lower()
    if system == "windows":
        arch = "arm64" if machine.lower() in ("arm64", "aarch64") else "x64"
        return "windows", "sysmanage-agent-{v}-windows-" + arch + ".msi"
    if system == "darwin":
        return "mac", "sysmanage-agent-{v}-macos.pkg"
    if system in _ASSETS:
        return system, _ASSETS[system](machine, release)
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
        # https:// only, redirects included (core/https_fetch, 28.6).
        with https_fetch.urlopen(request, timeout=60) as response:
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


def _published_digests(url: str, fetch) -> dict:
    """{algorithm: hex} for each checksum file published beside ``url``.

    SHA-512 since 28.28 (2026-12-22), SHA-256 kept for the transition
    releases: every one published must match, so a file that answers is
    never skipped; one that does not answer (404, or an older release
    without it) is."""
    found = {}
    for algorithm, shape in (("sha512", _HEX128), ("sha256", _HEX64)):
        try:
            text = fetch(f"{url}.{algorithm}", 4096)
        except UpgradeError:
            continue
        words = text.decode("ascii", "replace").split()
        if not words or not shape.fullmatch(words[0]):
            raise UpgradeError(f"{url}.{algorithm} is not a {algorithm} checksum")
        found[algorithm] = words[0].lower()
    return found


def download(base: str, chan: str, asset: str, version: str, into: str,
             fetch=_fetch) -> str:  # fmt: skip
    """The package, verified against every published checksum; its path."""
    url = f"{base}/{chan}/packages/{version}/{asset}"
    expected = _published_digests(url, fetch)
    if not expected:
        raise UpgradeError(f"no checksum published for {asset}")
    data = fetch(url, MAX_PACKAGE_BYTES)
    for algorithm, digest in expected.items():
        if hashlib.new(algorithm, data).hexdigest() != digest:
            raise UpgradeError(f"{asset} does not match its published checksum")
    path = os.path.join(into, os.path.basename(asset))
    with open(path, "wb") as handle:
        handle.write(data)
    return path


# The one per-major asset that also exists under the plain legacy name.
_FREEBSD_LEGACY = ("-freebsd14.pkg", ".pkg")
_OPENBSD_DIR = re.compile(
    r"(\d+)\.(\d+)/(?:([a-z0-9]+)/)?sysmanage-agent-(.+)p0\.tgz", re.ASCII
)


def legacy_asset(asset: str) -> Optional[str]:
    """The name an asset was published under before its current one, or
    None.  FreeBSD 14's build also went by the plain ``-<v>.pkg`` (and only
    14's: that copy IS the 14 build, so it must never land on 15); an
    OpenBSD build went by the flat ``-<v>-openbsd80.tgz`` before the
    per-release directories (ROADMAP 28.16), which ``as_declared`` renames."""
    if asset.endswith(_FREEBSD_LEGACY[0]):
        return asset[: -len(_FREEBSD_LEGACY[0])] + _FREEBSD_LEGACY[1]
    found = _OPENBSD_DIR.fullmatch(asset)
    if found:
        major, minor, arch, version = found.groups()
        suffix = f"-{arch}" if arch else ""
        return f"sysmanage-agent-{version}-openbsd{major}{minor}{suffix}.tgz"
    return None


def _download_with_legacy(base: str, chan: str, asset: str, version: str,
                          into: str, fetch=_fetch) -> str:  # fmt: skip
    """``download``, then the asset's legacy name (``legacy_asset``) for a
    repository that does not carry the current one."""
    try:
        return download(base, chan, asset, version, into, fetch)
    except UpgradeError:
        legacy = legacy_asset(asset)
        if legacy is None:
            raise
        return download(base, chan, legacy, version, into, fetch)


def _asset_used(asset: str, package: str) -> str:
    """The asset ``_download_with_legacy`` saved as ``package``: ``asset``,
    or its legacy name when the repository carried only that."""
    if os.path.basename(package) == asset.rsplit("/", 1)[-1]:
        return asset
    return legacy_asset(asset) or asset


def _inner_package(package: str):
    """The package's gzip tar: a signed NetBSD package (pkg_install's X.509
    format, ROADMAP 28.6) is a BSD ar archive whose last member is it."""
    with open(package, "rb") as handle:
        data = handle.read()
    pos, last = 8, data
    if data.startswith(b"!<arch>\n"):
        while pos + 60 <= len(data):
            field, size = data[pos : pos + 16].rstrip(), int(data[pos + 48 : pos + 58])
            last = data[pos + 60 : pos + 60 + size]
            if field.startswith(b"#1/"):
                last = last[int(field[3:]) :]
            pos += 60 + size + size % 2
    return io.BytesIO(last)


def as_declared(package: str) -> str:
    """Rename a BSD package file to the ``@name`` its ``+CONTENTS`` declares.

    OpenBSD's pkg_add refuses a file whose name is not the package's own
    ("Package name is not consistent"), and releases before the per-release
    directories published only ``sysmanage-agent-<v>-openbsd80.tgz`` for
    ``sysmanage-agent-<v>p0`` -- renamed, t480's dry run went
    3.15.0.23p0->3.15.0.28p0 (2026-12-01).  A file already under its own
    name is left as it is."""
    with tarfile.open(fileobj=_inner_package(package), mode="r:gz") as tar:
        first = tar.next()
        handle = tar.extractfile(first) if first and first.name == "+CONTENTS" else None
        text = handle.read(1 << 20).decode("utf-8", "replace") if handle else ""
    names = [
        line[6:].strip() for line in text.splitlines() if line.startswith("@name ")
    ]
    if not names or not re.fullmatch(
        r"sysmanage-agent-\d[A-Za-z0-9.]*", names[0], re.ASCII  # NOSONAR - ASCII only
    ):
        raise UpgradeError(
            f"{os.path.basename(package)} is not a sysmanage-agent package"
        )
    target = os.path.join(os.path.dirname(package), names[0] + ".tgz")
    if target != package:
        os.replace(package, target)
    return target


_SYSTEM_NAMES = {"openbsd": "OpenBSD", "freebsd": "FreeBSD", "netbsd": "NetBSD"}

# The project's own package keys (ROADMAP 28.6), put there by the host's owner
# following the install docs, never by the agent.  Where one is present the
# package tool checks the release's signature instead of being told to skip it.
APK_KEY = "/etc/apk/keys/sysmanage-release.rsa.pub"
SIGNIFY_KEY = "/etc/signify/sysmanage-pkg.pub"
NETBSD_PKG_CERT = "/etc/sysmanage-pkg.crt"
_PKG_INSTALL_CONF = "/etc/pkg_install.conf"
# What netbsd_verify_conf sets; the host's own lines for them are dropped
# (pkg_install joins repeated variables into one value).
_NETBSD_VERIFY = ("VERIFIED_INSTALLATION=", "CERTIFICATE_ANCHOR_PKGS=")


def netbsd_verify_conf(workdir: str, host_conf: Optional[str] = None) -> str:
    """A pkg_install.conf for ``pkg_add -C``: the host's own settings plus
    a required signature checked against NETBSD_PKG_CERT, for this one
    install (the host's other packages stay as its owner set them)."""
    lines: List[str] = []
    host_conf = host_conf or _PKG_INSTALL_CONF
    if os.path.isfile(host_conf):
        with open(host_conf, encoding="utf-8", errors="replace") as handle:
            lines = [
                ln
                for ln in handle.read().splitlines()
                if not ln.startswith(_NETBSD_VERIFY)
            ]
    lines += [
        "VERIFIED_INSTALLATION=always",
        f"CERTIFICATE_ANCHOR_PKGS={NETBSD_PKG_CERT}",
    ]
    path = os.path.join(workdir, "pkg_install.conf")
    with open(path, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    return path


def _elevated(argv: List[str], system: str) -> List[str]:
    """The privileged runner, for this module's lowercase system names."""
    return elevate(argv, _SYSTEM_NAMES.get(system, "Linux"))


def install_steps(system: str, package: str) -> List[List[str]]:
    """What installs ``package`` and brings the new agent up (POSIX)."""
    system = system.lower()
    if system == "darwin":
        # The .pkg's preinstall unloads the job and its postinstall loads it.
        return [["/usr/sbin/installer", "-pkg", package, "-target", "/"]]
    if system == "openbsd":
        # Releases sign with signify; a host that trusts the key has pkg_add
        # check it.  -r replaces the installed version.
        unsigned = [] if os.path.isfile(SIGNIFY_KEY) else ["-D", "unsigned"]
        return [
            _elevated(["/usr/sbin/pkg_add", *unsigned, "-r", package], system),
            _elevated(["/usr/sbin/rcctl", "restart", "sysmanage_agent"], system),
        ]
    # FreeBSD installs no package file: agent_self_upgrade_freebsd upgrades
    # from the signed pkg repository (28.6, 2026-12-27).
    if system == "netbsd":
        # Releases sign with X.509; a host that trusts the certificate has
        # pkg_add require that signature on this package.
        verify = []
        if os.path.isfile(NETBSD_PKG_CERT):
            verify = ["-C", netbsd_verify_conf(os.path.dirname(package))]
        return [
            _elevated(["/usr/sbin/pkg_add", *verify, "-u", package], system),
            _elevated(["/etc/rc.d/sysmanage_agent", "restart"], system),
        ]
    if system == "alpine":
        # Releases sign with the project's key; a host without it installed
        # relies on the sha256 above.  ``apk add`` of a file replaces the
        # installed version.
        untrusted = [] if os.path.isfile(APK_KEY) else ["--allow-untrusted"]
        return [
            _elevated(["/sbin/apk", "add", *untrusted, package], system),
            _elevated(["/sbin/rc-service", "sysmanage-agent", "restart"], system),
        ]
    raise UpgradeError(f"no installer for {system}")


# Through the root helper (an agent that is not root, ROADMAP 28.3): the
# package goes to package_install with the server's signed checksum, never to
# the package tool directly.  system -> (the helper's tool, its option).
HELPER_INSTALL = {
    "openbsd": ("pkg_add", "-r"),
    "netbsd": ("pkg_add-netbsd", "-u"),
    "alpine": ("apk", None),
}


def helper_steps(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    system: str, package: str, name: str, chan: str, workdir: str, vouch
) -> List[List[str]]:
    """``install_steps`` through the root helper: the request (the server's
    signed checksum for ``name``, the published file) saved in ``workdir``
    for the runner's ``stdin:`` step, then the restart as before."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import package_vouch, root_helper

    tool, option = HELPER_INSTALL[system]
    # ``name``: the asset under its channel (OpenBSD's ``8.0/arm64/...``), as
    # the server finds its checksum; the helper knows the file's own name.
    envelope, announcement = vouch(package_vouch.KIND_AGENT, [name], chan)
    published = name.rsplit("/", 1)[-1]
    request = package_vouch.payload(tool, [(package, published)], envelope, announcement,
                                    option)  # fmt: skip
    stdin = package_vouch.write_request(workdir, request)
    helper = root_helper.find_helper()
    steps = install_steps(system, package)
    install = ["stdin:" + stdin, *_elevated([str(helper), root_helper.VERB], system)]
    return [install, *steps[1:]]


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


# x13s, 2026-12-13 and 2026-12-14: with the agent still running, the MSI's
# Restart Manager spent 30 s failing to close the agent's python.exe, the
# Windows Installer service died (1601), and the script's one ``sc start``
# ran while nssm was still killing the old service, so the host stayed down
# ("Lost during agent upgrade").  Now the script stops the agent itself and
# waits for STOPPED, installs with Restart Manager off, retries a failed
# install after (re)starting the installer service, and keeps starting the
# agent -- the new one, or the old one if every install failed -- until it
# runs.  ``ping`` waits because ``timeout`` needs a console a task lacks.
WINDOWS_SERVICE = "SysManageAgent"
MSI_ATTEMPTS = 3


def windows_script(package: str, log: str, result: str) -> str:
    """The upgrade.cmd the SYSTEM task runs (CRLF, ASCII)."""
    svc = WINDOWS_SERVICE
    lines = [
        "@echo off",
        "setlocal",
        "rem Let the agent send its reply before it is stopped.",
        "ping -n 11 127.0.0.1 >nul",
        f"sc stop {svc} >nul 2>&1",
        "set /a n=0",
        ":waitstop",
        f'sc query {svc} | find "STOPPED" >nul && goto install',
        "set /a n+=1",
        "if %n% geq 60 goto install",
        "ping -n 3 127.0.0.1 >nul",
        "goto waitstop",
        ":install",
        "set /a try=0",
        ":again",
        "set /a try+=1",
        f'start "" /wait msiexec /i "{package}" /qn /norestart '
        f'MSIRESTARTMANAGERCONTROL=Disable /l*v+ "{log}"',
        "set rc=%errorlevel%",
        f'echo attempt %try% exit %rc%>>"{result}"',
        "if %rc%==0 goto start",
        "if %rc%==3010 goto start",
        f"if %try% geq {MSI_ATTEMPTS} goto start",
        "net start msiserver >nul 2>&1",
        "ping -n 31 127.0.0.1 >nul",
        "goto again",
        ":start",
        "set /a n=0",
        ":startloop",
        f"sc start {svc} >nul 2>&1",
        "ping -n 6 127.0.0.1 >nul",
        f'sc query {svc} | find "RUNNING" >nul && goto done',
        "set /a n+=1",
        "if %n% lss 60 goto startloop",
        ":done",
        f"schtasks /Delete /TN {TASK_NAME} /F >nul 2>&1",
    ]
    return "\r\n".join(lines) + "\r\n"


def windows_task(workdir: str, package: str, run=subprocess.run) -> None:
    """msiexec from a SYSTEM task: outside the service's process tree, which
    nssm kills when the service stops."""
    script = os.path.join(workdir, "upgrade.cmd")
    log = os.path.join(workdir, "msiexec.log")
    result = os.path.join(workdir, "result.txt")
    with open(script, "w", encoding="ascii", newline="") as handle:
        handle.write(windows_script(package, log, result))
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
_AUR_VERSION = re.compile(r"\d+(\.\d+){1,4}-\d+", re.ASCII)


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


# Caps for the AUR snapshot (a few kilobytes of PKGBUILD and scripts): far
# above any real one, low enough that a hostile archive cannot fill the disk.
_UNPACK_MAX_MEMBERS = 1000
_UNPACK_MAX_BYTES = 64 * 1024 * 1024


def _refuse(member: tarfile.TarInfo) -> UpgradeError:
    return UpgradeError(f"unexpected entry in the AUR snapshot: {member.name}")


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
        raise _refuse(member)
    if hasattr(tarfile, "data_filter"):
        # Python's own check as well (3.11.4+): it refuses the same entries.
        try:
            tarfile.data_filter(member, root)
        except tarfile.FilterError as error:
            raise _refuse(member) from error
    target = os.path.realpath(os.path.join(root, *parts))
    if target != root and not target.startswith(root + os.sep):
        raise _refuse(member)
    return target


def _write_member(tar: tarfile.TarFile, member: tarfile.TarInfo, root: str) -> None:
    """One checked member written under ``root`` by hand (never
    ``extract``/``extractall``): a directory made, a file's bytes copied,
    mode 0755 or 0644 -- no owner, link or device is ever taken from the
    archive."""
    target = os.path.realpath(_member_target(root, member))
    if not target.startswith(root + os.sep):
        raise _refuse(member)
    if member.isdir():
        # codeql[py/overly-permissive-file] directories of the signed agent package, 0755 as the package installs them
        os.makedirs(target, mode=0o755, exist_ok=True)
        return
    # codeql[py/overly-permissive-file] directories of the signed agent package, 0755 as the package installs them
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    source = tar.extractfile(member)
    if source is None:
        raise _refuse(member)
    with source, open(target, "wb") as handle:
        handle.write(source.read(member.size))
    # codeql[py/overly-permissive-file] files of the signed agent package: programs 0755, the rest 0644, as the package installs them
    os.chmod(target, 0o755 if member.mode & 0o111 else 0o644)


def _unpack(archive: str, into: str) -> str:
    """The snapshot's PKGBUILD directory; nothing may land outside ``into``.

    Every member is checked before anything is written (``_member_target``,
    with tarfile's ``data`` filter where this Python has it), the archive's
    size and count are capped, and each is checked again as it is written
    by hand."""
    root = os.path.realpath(into)
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        if len(members) > _UNPACK_MAX_MEMBERS:
            raise UpgradeError("the AUR snapshot has too many entries")
        for member in members:
            _member_target(root, member)
        if (
            sum(member.size for member in members if member.isfile())
            > _UNPACK_MAX_BYTES
        ):
            raise UpgradeError("the AUR snapshot is too large")
        for member in members:
            _write_member(tar, member, root)
    folder = os.path.join(root, "sysmanage-agent")
    if not os.path.isfile(os.path.join(folder, "PKGBUILD")):
        raise UpgradeError("the AUR snapshot has no PKGBUILD")
    return folder


# The AUR files the release published SHA-256s for: the snapshot must hold
# exactly these (plus .SRCINFO, which makepkg does not read), each matching
# (28.6, 2026-12-20).  The list comes from the host's own repository, not
# the AUR, so a change made on the AUR alone is refused.
_AUR_SUM_LINE = re.compile(r"([0-9a-fA-F]{64}) [ *]([A-Za-z0-9._-]+)", re.ASCII)
_AUR_UNCHECKED = frozenset({".SRCINFO"})


def aur_checksums(base: str, version: str, fetch=_fetch) -> Dict[str, str]:
    """{file name: SHA-256} the release published for AUR ``version``
    (``pkgver-pkgrel``) at ``<base>/aur/<pkgver>/SHA256SUMS``."""
    pkgver = version.rsplit("-", 1)[0]
    text = fetch(f"{base}/aur/{pkgver}/SHA256SUMS", 4096).decode("ascii", "replace")
    sums: Dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        found = _AUR_SUM_LINE.fullmatch(line.strip())
        if not found or found.group(2) in sums or found.group(2) in _AUR_UNCHECKED:
            raise UpgradeError(f"the AUR checksums for {pkgver} are unreadable")
        sums[found.group(2)] = found.group(1).lower()
    if "PKGBUILD" not in sums:
        raise UpgradeError(f"the AUR checksums for {pkgver} do not list PKGBUILD")
    return sums


def check_aur_files(folder: str, sums: Dict[str, str]) -> None:
    """UpgradeError unless ``folder`` holds exactly the files ``sums``
    lists, each with its SHA-256 (``.SRCINFO`` aside)."""
    present = set(os.listdir(folder)) - _AUR_UNCHECKED
    if present != set(sums):
        extra = sorted(present - set(sums))
        missing = sorted(set(sums) - present)
        raise UpgradeError(
            "the AUR snapshot is not the release's files"
            f" (unexpected: {extra}, missing: {missing})"
        )
    for name, digest in sums.items():
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            raise UpgradeError(f"the AUR snapshot's {name} is not a file")
        with open(path, "rb") as handle:
            got = hashlib.sha256(handle.read()).hexdigest()
        if got != digest:
            raise UpgradeError(
                f"the AUR snapshot's {name} does not match the release's checksum"
            )


def arch_steps(folder: str) -> List[List[str]]:
    """Build as this account, install and restart through sudo."""
    built = "glob:" + os.path.join(folder, "sysmanage-agent-*.pkg.tar.*")
    return [
        ["makepkg", "--syncdeps", "--noconfirm", "--force", "--cleanbuild"],
        _elevated(["/usr/bin/pacman", "-U", "--noconfirm", built], "linux"),
        _elevated(["/usr/bin/systemctl", "restart", "sysmanage-agent"], "linux"),
    ]


def upgrade_from_aur(current: Optional[str], params: Optional[Dict[str, Any]] = None,
                     fetch=_fetch, popen=subprocess.Popen) -> Dict[str, Any]:  # fmt: skip
    """Arch: build the AUR's newest sysmanage-agent and install it, once
    its files match the SHA-256s published in this host's repository
    (``params``: the host's own ``repository_url``, as for ``upgrade``)."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        raise UpgradeError(
            "makepkg will not run as root; run the agent as its own user"
        )
    version = aur_latest(fetch)
    # pkgrel counts too: 3.15.0.28-2 replaces 3.15.0.28-1.
    have = [int(n) for n in re.findall(r"\d+", current or "", re.ASCII)]
    if have and [int(n) for n in re.findall(r"\d+", version, re.ASCII)] <= have:
        return {"started": False, "version": version}
    sums = aur_checksums(repository(params), version, fetch)
    workdir = _workdir("linux")
    archive = os.path.join(workdir, "sysmanage-agent.tar.gz")
    with open(archive, "wb") as handle:
        handle.write(fetch(AUR_SNAPSHOT, 16 * 1024 * 1024))
    folder = _unpack(archive, workdir)
    check_aur_files(folder, sums)
    start_runner(workdir, arch_steps(folder), popen, cwd=folder)
    return {"started": True, "version": version, "log": workdir}


def upgrade(params: Optional[Dict[str, Any]], current: Optional[str],
            fetch=_fetch, run=subprocess.run, popen=subprocess.Popen,
            system: Optional[str] = None, vouch=None) -> Dict[str, Any]:  # fmt: skip
    """Start upgrading this agent; the new one reports in when it is up.
    ``vouch(kind, names, channel)``: ``(the server's signed checksum, its
    command keys)`` (blocking), used when the install goes through the root
    helper (not root).

    Raises ``UpgradeError`` with the reason it cannot."""
    system = (system or platform.system()).lower()
    release = alpine_release() if system == "alpine" else platform.release()
    chan, template = channel(system, host_machine(system), release)
    base = repository(params)
    version = latest_version(base, chan, fetch)
    if not is_newer(version, current):
        return {"started": False, "version": version}
    if system == "freebsd":
        return _upgrade_freebsd(base, version, fetch, run, popen)
    workdir = _workdir(system)
    package = _download_with_legacy(base, chan, template.format(v=version),
                                    version, workdir, fetch)  # fmt: skip
    if system == "darwin":
        check_macos_package(package, run)
    if system == "windows":
        check_windows_package(package, run)
        windows_task(workdir, package, run)
    else:
        name = _asset_used(template.format(v=version), package)
        if system in ("openbsd", "netbsd"):
            package = as_declared(package)
        start_runner(
            workdir, _steps(system, package, name, chan, workdir, vouch), popen
        )
    return {"started": True, "version": version, "log": workdir}


def _upgrade_freebsd(base: str, version: str, fetch, run, popen) -> Dict[str, Any]:
    """FreeBSD: from the signed pkg repository, never a package file
    (agent_self_upgrade_freebsd, ROADMAP 28.6)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import agent_self_upgrade_freebsd as signed

    steps = signed.prepare(base, fetch, run)
    workdir = _workdir("freebsd")
    start_runner(workdir, steps, popen)
    return {"started": True, "version": version, "log": workdir}


def _captured(run):
    """``run`` (subprocess.run) as ``argv -> (exit code, output)``."""

    def call(argv: List[str]) -> Tuple[int, str]:
        try:
            done = run(argv, capture_output=True, text=True, timeout=120,
                       check=False)  # fmt: skip  # nosec B603  # fixed argv
        except subprocess.SubprocessError as error:
            raise OSError(str(error)) from error
        return done.returncode, (done.stdout or "") + (done.stderr or "")

    return call


def check_macos_package(package: str, run=subprocess.run) -> None:
    """Refuse (and delete) a macOS .pkg that SysManage's Developer ID did not
    sign (ROADMAP 28.17): besides its published checksums, ``pkgutil
    --check-signature`` must name a Developer ID Installer certificate of
    Team ID M2M9W5M6KG, and Apple must have notarized it (pkgutil's
    Notarization line, else ``spctl --assess --type install``).  No exception for an unsigned package: every release
    since the signing secrets were set is signed, and one built without them
    says so in its release notes."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import apple_signature

    problem = apple_signature.pkg_problem(package, _captured(run))
    if problem is None:
        return
    # The refusal below is what matters; a package left behind is removed
    # with its work directory.
    with contextlib.suppress(OSError):
        os.unlink(package)
    raise UpgradeError(f"{os.path.basename(package)} was refused: {problem}")


def check_windows_package(package: str, run=subprocess.run) -> None:
    """Refuse (and delete) an MSI whose Authenticode signature is not Valid
    or not the expected publisher's (core/windows_signature, ROADMAP 28.6).
    Only while ``windows_signature.REQUIRE_AUTHENTICODE`` is on: off until
    SignPath-signed releases exist."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import windows_signature

    if not windows_signature.REQUIRE_AUTHENTICODE:
        return
    problem = windows_signature.problem(package, run)
    if problem is None:
        return
    with contextlib.suppress(OSError):
        os.unlink(package)
    raise UpgradeError(f"{os.path.basename(package)} was refused: {problem}")


def _steps(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    system: str, package: str, name: str, chan: str, workdir: str, vouch
) -> List[List[str]]:
    """The runner's steps: through the root helper where the agent is not
    root (refused without the server's checksum), else as before."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import package_vouch

    if system not in HELPER_INSTALL or not package_vouch.needed():
        return install_steps(system, package)
    if vouch is None:
        raise UpgradeError("the server's checksum for the package was not asked for")
    try:
        return helper_steps(system, package, name, chan, workdir, vouch)
    except package_vouch.VouchError as error:
        raise UpgradeError(str(error)) from error
