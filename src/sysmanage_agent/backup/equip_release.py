# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Equip from restate's own GitHub release (``backup/equip.py`` decides when).

Each restate release carries a package for every system it is built for --
FreeBSD, OpenBSD and NetBSD (amd64), Alpine 3.21 to 3.24, RHEL 9 and 10 and
their rebuilds, openSUSE Leap 16 and Tumbleweed, Debian 12 and 13 (x86_64 and
aarch64) -- and a ``SHA256SUMS`` listing them all.  The agent:

1. follows ``/releases/latest`` to learn the newest version;
2. reads that release's ``SHA256SUMS`` (bounded);
3. names this host's package(s) from the version, its release and its
   processor -- never from anything the server sent -- and stops with
   ``no_release`` (listing what the release has for this system) when it is
   not there;
4. downloads each (bounded) and installs nothing unless every checksum
   matches;
5. writes them into its own state directory's ``equip/`` folder, installs
   them with the system's own tool, and removes them.

OpenBSD's ``pkg_add`` refuses a file whose name is not the package's own, so
the OpenBSD package is saved as ``restate-VERSION.tgz``.  These packages are
signed by no key the systems know (hence ``-D unsigned``, ``--allow-untrusted``
and ``--allow-unsigned-rpm``; apt installs a local .deb unsigned anyway): the
release's checksums vouch for them.

An agent that is not root (it reaches root through sudo / doas) does not
install the file with the package tool itself: no sudoers / doas rule lets it
install a file, since code running as its account could put a package of its
own making there.  The root helper's ``package_install`` installs it, with the
server's signed SHA-256 for the published file (``core/package_vouch``;
ROADMAP 28.3, decision 2026-12-18).

Windows: the release's unsigned MSI for this processor
(``restate-VERSION-windows-x86_64.msi`` or ``-aarch64.msi``), installed with
``msiexec /i FILE /qn /norestart``; 3010 and 1641 (a restart asked for) are
successes too.  A newer MSI upgrades an older one in place.

macOS, where restate came from the release's package rather than Homebrew
(its receipt says so, ``PKG_RECEIPT``): ``restate-VERSION-macos-universal.pkg``
(restate and restate-proxy), installed with ``installer -pkg FILE -target /``,
which upgrades in place (macbookair, 2026-12-12: 4.1.0.7 installed this way,
Homebrew present but with no restate, so no update was ever listed).  Before
it installs, the package must be signed with the Developer ID Installer
certificate of SysManage's team, and the restate (and restate-proxy) inside it
must meet ``identifier "restate" and anchor apple generic and certificate
leaf[subject.OU] = "M2M9W5M6KG"`` (``macos_signature_failure``, ROADMAP
28.17): otherwise ``signature_refused`` and nothing is installed.

Until restate's first signed release, a package with no signature at all is
still installed when its checksum matched the release's ``SHA256SUMS``
(``ACCEPT_UNSIGNED_RESTATE_PKG``, decision 2026-12-24), with a warning in the
log; a package signed by anyone else, a broken signature, or a signed package
whose programs fail their requirement are refused as before.  Set it to False
once restate publishes signed packages.
"""

import asyncio
import hashlib
import logging
import ntpath
import os
import posixpath
import re
import shutil
import tempfile
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.core import https_fetch

logger = logging.getLogger(__name__)

RELEASES_URL = "https://github.com/bceverly/restate/releases"
EQUIP_DIR = "equip"
MAX_PACKAGE_BYTES = 64 * 1024 * 1024
MAX_SUMS_BYTES = 64 * 1024
DOWNLOAD_SECONDS = 120

# The kinds installed from the release (equip.py's ``Target.kind``).
FREEBSD, OPENBSD, NETBSD = "freebsd", "openbsd", "netbsd"
ALPINE, EL, LEAP, TUMBLEWEED = "alpine", "el", "leap", "tumbleweed"
DEBIAN = "debian"
WINDOWS = "windows"
MACOS_PKG = "macos-pkg"
KINDS = (FREEBSD, OPENBSD, NETBSD, ALPINE, EL, LEAP, TUMBLEWEED, DEBIAN, WINDOWS,
         MACOS_PKG)  # fmt: skip
# The receipt macOS keeps for restate's release package.
PKG_RECEIPT = "/var/db/receipts/com.github.bceverly.restate.plist"
# msiexec: done, and done with a restart asked for (now, or later).
MSI_SUCCESS = (0, 3010, 1641)
# Debian's packages are named for dpkg's architectures.
DEB_ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
# The release-package systems a storage host can be, so restate-proxy too:
# restate's release publishes restate-proxy for each (D11).
PROXY_KINDS = (FREEBSD, DEBIAN, EL, LEAP, TUMBLEWEED, ALPINE)

_VERSION = r"\d+(?:\.\d+){3}"
_TAG = re.compile(r"/releases/tag/v(" + _VERSION + r")\Z")
_RELEASE = re.compile(r"^(\d+\.\d+)")


def _write_packages(paths: List[str], bodies: List[bytes]) -> None:
    """Each checked package to its path, readable by its owner only: the
    install runs as root, which needs nothing more (off the event loop)."""
    for path, body in zip(paths, bodies):
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "wb") as out:
            out.write(body)
        os.chmod(path, 0o600)  # an existing file keeps its mode on O_CREAT


def release_of(text: str) -> Optional[str]:
    """``14.4`` from ``14.4-RELEASE-p8``, ``3.24`` from ``3.24.1``."""
    match = _RELEASE.match(text or "")
    return match.group(1) if match else None


def parse_sums(text: str) -> Dict[str, str]:
    """``{file name: sha256}`` from a release's ``SHA256SUMS``."""
    found = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            found[posixpath.basename(fields[1])] = fields[0]
    return found


def version_from_url(url: str) -> Optional[str]:
    """The release version from the URL ``/releases/latest`` redirected to."""
    match = _TAG.search(url or "")
    return match.group(1) if match else None


def asset_names(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    kind: str,
    version: str,
    release: str,
    arch: str,
    listed: Dict[str, str],
    proxy: bool = False,
) -> Optional[List[str]]:
    """This host's package file(s) in the release, or None when the release
    has none for it.  ``proxy``: restate-proxy's too, on the release-package
    systems a storage host can be (PROXY_KINDS)."""
    deb_arch = DEB_ARCHES.get(arch, "")
    names = {
        FREEBSD: [f"restate-{version}-freebsd-{release}-{arch}.pkg"],
        OPENBSD: [f"restate-{version}-openbsd-{release}-{arch}.tgz"],
        NETBSD: [f"restate-{version}-netbsd-{release}-{arch}.tgz"],
        ALPINE: [f"restate-{version}-r0-alpine{release}-{arch}.apk",
                 f"restate-doc-{version}-r0-alpine{release}-{arch}.apk"],  # fmt: skip
        EL: [f"restate-{version}-1.el{release}.{arch}.rpm"],
        LEAP: [f"restate-{version}-1.opensuseleap{release}.{arch}.rpm"],
        DEBIAN: [f"restate-{version}-debian{release}-{deb_arch}.deb"],
        WINDOWS: [f"restate-{version}-windows-{arch}.msi"],
        MACOS_PKG: [f"restate-{version}-macos-universal.pkg"],
    }.get(kind)
    if names and proxy and kind in PROXY_KINDS:
        names = names + [names[0].replace("restate-", "restate-proxy-", 1)]
    if kind == TUMBLEWEED:
        # Named for the snapshot it was built on: the newest one.
        pattern = re.compile(
            rf"restate-{re.escape(version)}-1\.opensusetumbleweed[0-9]+\.{re.escape(arch)}\.rpm"
        )
        found = sorted(name for name in listed if pattern.fullmatch(name))
        names = found[-1:]
        if names and proxy:
            names = names + [names[0].replace("restate-", "restate-proxy-", 1)]
    if not names or any(name not in listed for name in names):
        return None
    return names


def offered(kind: str, listed: Dict[str, str]) -> str:
    """What the release has for this kind of system (the no_release detail)."""
    marks = {
        FREEBSD: "-freebsd-", OPENBSD: "-openbsd-", NETBSD: "-netbsd-",
        ALPINE: "-alpine", EL: ".el", LEAP: ".opensuseleap",
        TUMBLEWEED: ".opensusetumbleweed", DEBIAN: "-debian",
        WINDOWS: "-windows-", MACOS_PKG: "-macos-",
    }  # fmt: skip
    return ", ".join(sorted(n for n in listed if marks.get(kind, "\0") in n))


def local_name(kind: str, version: str, name: str) -> str:
    """The file name the package is saved under (OpenBSD's own name)."""
    return f"restate-{version}.tgz" if kind == OPENBSD else name


def install_steps(
    kind: str, paths: List[str], upgrade: bool = False
) -> List[List[str]]:
    """The commands that install the saved package(s).
    ``upgrade``: NetBSD's pkg_add refuses a package whose older version is
    installed unless told to update (``-U``).  OpenBSD's must NOT be told:
    ``pkg_add -u FILE`` looks the file up as a package name, prints "Problem
    finding FILE" and exits 0 having changed nothing, while ``pkg_add FILE``
    updates an older installed version itself (t480, 2026-12-06: every
    "upgrade" left restate 3.5.0.3 and reported success).  Every other
    installer here installs the newer package over the old."""
    if kind == FREEBSD:
        return [["pkg", "add", "-f", path] for path in paths]
    if kind == OPENBSD:
        # doas matches the command as typed: the absolute path its rule names.
        return [["/usr/sbin/pkg_add", "-D", "unsigned", paths[0]]]
    if kind == NETBSD:
        return [["/usr/sbin/pkg_add", *(["-U"] if upgrade else []), paths[0]]]
    if kind == WINDOWS:
        return [["msiexec", "/i", ntpath.normpath(paths[0]), "/qn", "/norestart"]]
    if kind == MACOS_PKG:
        return [["/usr/sbin/installer", "-pkg", paths[0], "-target", "/"]]
    if kind == ALPINE:
        return [["apk", "add", "--allow-untrusted", *paths]]
    if kind == EL:
        return [["dnf", "install", "-y", *paths]]
    if kind == DEBIAN:
        # The package lists first: the .deb's dependencies come from them.
        return [["apt-get", "update"], ["apt-get", "install", "-y", *paths]]
    return [["zypper", "--non-interactive", "install", "--allow-unsigned-rpm",
             *paths]]  # fmt: skip


# An agent that reaches root through sudo (doas) installs a release package
# only through the root helper, with the server's signed checksum
# (core/package_vouch.py, ROADMAP 28.3): kind -> the helper's package tool.
HELPER_TOOLS = {
    FREEBSD: "pkg-add",
    OPENBSD: "pkg_add",
    NETBSD: "pkg_add-netbsd",
    ALPINE: "apk",
    EL: "dnf",
    DEBIAN: "apt-get",
    LEAP: "zypper",
    TUMBLEWEED: "zypper",
}


async def _install_vouched(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    kind: str,
    files: List[Tuple[str, str]],
    upgrade: bool,
    run: Callable,
    privileged: Callable[[List[str]], List[str]],
    vouched: Callable,
) -> Optional[Dict[str, object]]:
    """Install ``files`` (``(local path, published name)``) through the
    helper; None when done, else the failure."""
    if kind == DEBIAN:
        # The package lists first: the .deb's dependencies come from them.
        code, out = await run(privileged(["apt-get", "update"]))
        if code:
            return failed("install_failed", out)
    # pkg_add -U replaces an installed package (NetBSD only).
    option = "-U" if upgrade and kind == NETBSD else None
    code, out = await vouched(HELPER_TOOLS[kind], files, option)
    return failed("install_failed", out) if code else None


async def _install_directly(
    kind: str, paths: List[str], upgrade: bool, run: Callable,
    privileged: Callable[[List[str]], List[str]],
) -> Optional[Dict[str, object]]:  # fmt: skip
    """Install with the system's own tool (root, Windows, macOS, an agent
    with no helper); None when done, else the failure."""
    for argv in install_steps(kind, paths, upgrade):
        code, out = await run(privileged(argv))
        if code and not (kind == WINDOWS and code in MSI_SUCCESS):
            return failed("install_failed", out)
    return None


def _vouched_by_server(tool: str, files: List[Tuple[str, str]], option):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import package_vouch, root_helper

    return package_vouch.install(
        root_helper.current_agent(), package_vouch.KIND_RESTATE, tool, files,
        option=option,
    )  # fmt: skip


def _through_helper() -> bool:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import package_vouch

    return package_vouch.needed()


# The programs restate's macOS package carries, each signed under its own
# name as the identifier (ROADMAP 28.17).
MACOS_PROGRAMS = ("restate", "restate-proxy")

# Transitional (decision 2026-12-24, ROADMAP 28.17): restate does not sign its
# macOS package yet, so a wholly unsigned package whose checksum matched the
# release is accepted.  Turn off once restate ships signed.  Checked
# 2026-12-27: restate's v6.0.0.12 GitHub release carried no macOS package yet
# (source archives only) and the latest one, 6.0.0.7, is unsigned, so this
# stays on until a published restate .pkg shows "Developer ID Installer: BCE
# Associates, Inc. (M2M9W5M6KG)" (rcodesign print-signature-info or pkgutil
# --check-signature).  The programs' exact designated requirements go in
# apple_signature.DESIGNATED_REQUIREMENTS when the restate session gives them.
ACCEPT_UNSIGNED_RESTATE_PKG = True


def macos_programs(root: str) -> List[str]:
    """restate / restate-proxy files inside an expanded package's payloads
    (regular files only: a link is never what codesign should judge)."""
    found = []
    for folder, _dirs, files in os.walk(root):
        if "/Payload" not in folder.replace(os.sep, "/") + "/":
            continue
        for name in files:
            path = os.path.join(folder, name)
            if (
                name in MACOS_PROGRAMS
                and os.path.isfile(path)
                and not os.path.islink(path)
            ):
                found.append(path)
    return sorted(found)


async def _macos_programs_failure(
    run: Callable, root: str
) -> Optional[Dict[str, object]]:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import apple_signature as apple

    programs = macos_programs(root)
    if not any(posixpath.basename(p) == "restate" for p in programs):
        return failed("signature_refused", "the package carries no restate program")
    for program in programs:
        identifier = posixpath.basename(program)
        code, out = await run(apple.code_argv(program, identifier))
        shown = "/" + program.split("/Payload/", 1)[-1]
        problem = apple.code_verdict(code, out, shown, identifier)
        if problem:
            return failed("signature_refused", problem)
    return None


async def macos_signature_failure(
    package: str, run: Callable, folder: str
) -> Optional[Dict[str, object]]:
    """None when restate's macOS package is signed with the Developer ID
    Installer certificate of SysManage's team and the restate (and
    restate-proxy) inside meet their code requirement (identifier plus Team
    ID), else the ``signature_refused`` failure: Equip installs nothing else
    on a Mac (ROADMAP 28.17).  Checked before installing, on the expanded
    package, so an unsigned restate never reaches /usr/local/sbin."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import apple_signature as apple

    code, out = await run(apple.pkg_argv(package))
    problem = apple.pkg_verdict(code, out)
    if problem and ACCEPT_UNSIGNED_RESTATE_PKG and apple.pkg_unsigned(out):
        # The release's checksum already matched (_download); restate has
        # not signed its macOS package yet.
        logger.warning(
            "restate package %s is not signed; installing it on the strength "
            "of the release checksum until restate ships signed packages",
            posixpath.basename(package),
        )
        return None
    if problem:
        return failed("signature_refused", problem)
    scratch = tempfile.mkdtemp(prefix="restate-pkg-", dir=folder)
    try:
        expanded = posixpath.join(scratch, "expanded")
        code, out = await run([apple.PKGUTIL, "--expand-full", package, expanded])
        if code:
            return failed(
                "signature_refused", f"the package could not be expanded: {out}"
            )
        return await _macos_programs_failure(run, expanded)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def fetch(url: str, limit: int) -> Tuple[str, bytes]:
    """``(final URL, body)``; raises OSError past ``limit`` bytes."""
    # Only ever restate's own https release URLs, built in this module.
    if not url.startswith(RELEASES_URL + "/"):
        raise OSError(f"{url} is not one of restate's release URLs")
    request = urllib.request.Request(url, headers={"User-Agent": "sysmanage-agent"})
    # No redirect may leave https either (core/https_fetch, 28.6).
    opened = https_fetch.urlopen(request, timeout=DOWNLOAD_SECONDS)
    with opened as answer:
        body = answer.read(limit + 1)
        if len(body) > limit:
            raise OSError(f"{url} is larger than {limit} bytes")
        return answer.geturl(), body


def failed(reason: str, detail: str = "") -> Dict[str, object]:
    return {"success": False, "reason": reason, "detail": detail[-800:]}


async def _download(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    get: Callable, kind: str, release: str, arch: str, proxy: bool = False
) -> Tuple[Optional[str], Dict[str, bytes], Optional[Dict[str, object]]]:
    """``(version, {name: package}, None)``, or a failure as the third item."""
    loop = asyncio.get_running_loop()
    final, _ = await loop.run_in_executor(None, get, RELEASES_URL + "/latest", 1 << 20)
    version = version_from_url(final)
    if not version:
        return None, {}, failed("download_failed", f"no release version in {final}")
    base = f"{RELEASES_URL}/download/v{version}/"
    _, sums = await loop.run_in_executor(None, get, base + "SHA256SUMS", MAX_SUMS_BYTES)
    listed = parse_sums(sums.decode("utf-8", "replace"))
    names = asset_names(kind, version, release, arch, listed, proxy)
    if not names:
        return None, {}, failed("no_release", offered(kind, listed))
    packages = {}
    for name in names:
        _, package = await loop.run_in_executor(
            None, get, base + name, MAX_PACKAGE_BYTES
        )
        if hashlib.sha256(package).hexdigest() != listed[name]:
            return None, {}, failed("checksum_mismatch", name)
        packages[name] = package
    return version, packages, None


async def install(  # pylint: disable=too-many-arguments
    kind: str,
    release: str,
    arch: str,
    state_dir: str,
    run: Callable,
    get: Callable,
    privileged: Callable[[List[str]], List[str]],
    proxy: bool = False,
    upgrade: bool = False,
    vouched: Optional[Callable] = None,
) -> Dict[str, object]:
    """Download, check and install this host's release package(s)
    (``upgrade``: over an older installed restate).  ``vouched``: install
    through the root helper with the server's signed checksum (default:
    when the agent is not root and the helper is installed)."""
    try:
        version, packages, failure = await _download(get, kind, release, arch, proxy)
    except OSError as error:
        return failed("download_failed", str(error))
    if failure:
        return failure
    folder = posixpath.join(state_dir, EQUIP_DIR)
    os.makedirs(folder, mode=0o755, exist_ok=True)
    paths = [posixpath.join(folder, local_name(kind, version or "", name))
             for name in packages]  # fmt: skip
    try:
        await asyncio.get_running_loop().run_in_executor(
            None, _write_packages, paths, list(packages.values())
        )
        if kind == MACOS_PKG:
            failure = await macos_signature_failure(paths[0], run, folder)
            if failure:
                return failure
        if vouched is None and kind in HELPER_TOOLS and _through_helper():
            vouched = _vouched_by_server
        if vouched is not None:
            failure = await _install_vouched(
                kind, list(zip(paths, packages)), upgrade, run, privileged, vouched
            )
        else:
            failure = await _install_directly(kind, paths, upgrade, run, privileged)
        if failure:
            return failure
    finally:
        for path in paths:
            try:
                os.unlink(path)
            except OSError:
                pass
    return {"success": True, "installed": version}
