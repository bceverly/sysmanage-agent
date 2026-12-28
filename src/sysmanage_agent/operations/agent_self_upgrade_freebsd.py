# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""FreeBSD self-upgrade from the project's signed pkg repository (ROADMAP 28.6).

Until 2026-12-27 a FreeBSD agent installed from a file upgraded by
downloading the next ``.pkg`` and running ``pkg install FILE``: the only
check was a checksum published beside the file on the same server.  Every
release since the signing key was set also publishes a pkg repository per
ABI whose catalog is signed (``signature_type: "pubkey"``)::

    <base>/freebsd/sysmanage-freebsd.pub           the public key
    <base>/freebsd/repo/<ABI>/meta.conf, packagesite.pkg, data.pkg, All/...

So here, with no package file at all:

1. ``pkg config ABI`` names this host's repository (FreeBSD:14:amd64), and
   the repository at the host's own mirror must carry it (``meta.conf``),
   or nothing changes: an unsigned package file is never installed instead.
2. The project's public key -- pinned here, never downloaded -- is put at
   ``/usr/local/etc/ssl/sysmanage-freebsd.pub`` (a different key already
   there is refused, not replaced) and the repository configuration
   ``/usr/local/etc/pkg/repos/sysmanage-agent.conf`` is written, exactly as
   the install docs write them by hand.  A root agent writes both itself; one
   that is not root asks its root helper (op ``agent_pkg_repo``, which holds
   the same key and builds the file itself).
3. The runner (agent_upgrade_runner) runs ``pkg update``, ``pkg upgrade -y
   sysmanage-agent`` and restarts the service.  pkg refuses a catalog the key
   did not sign and a package whose checksum is not the catalog's.

The host is then "from a repository" (agent_release_updates
.freebsd_from_repository), so later releases come through pkg itself.  A new
signing key needs a new agent release: the key is part of this file and of
the root helper.
"""

import os
import re
import subprocess  # nosec B404  # fixed argv lists, no shell
import tempfile
from typing import Callable, List, Optional

from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.operations.agent_self_upgrade import UpgradeError

REPO_NAME = "sysmanage-agent"
PUBKEY_PATH = "/usr/local/etc/ssl/sysmanage-freebsd.pub"
REPO_CONF = "/usr/local/etc/pkg/repos/sysmanage-agent.conf"
PKG = "/usr/local/sbin/pkg"
SERVICE = "/usr/sbin/service"

# The release's FreeBSD package-signing key (FREEBSD_PKG_SIGNING_KEY, public
# half as published at repo.sysmanage.org/agent/freebsd/sysmanage-freebsd.pub).
# The root helper's agent-helper-ops holds the same text (FREEBSD_PKG_PUBKEY);
# tests/test_agent_self_upgrade_freebsd.py keeps the two equal.
PUBKEY_PEM = """-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAv2+Lozh86L8/8WeU1K77
W+s7g31u1talBRQ1IuHqoFB6RrZrK6HRmXMPfhQ2oF5Ut67S+AP9pILracNijfU0
NaSdIHZ0xYysqtP0IlSoA6qfl/f9s3yTPsfQp1DEO6WXLTZMbc2CJ/p4M/nMDBS4
MgQPR99dpuhy3eo2kYpQRJJhNOp6eaPWm8yI2kWqLUGXg3oCEvEkViDre6gNmnEU
N+aO9pC7FF8ppWkh7xSQI91+OI6ei+h/NcHj7bE1gAcGjZBTi/HefcceIK865dkb
YDxIpx9QdO9qG4hQZcehJ/D1Q3waQpzgewW0tTxOYZXDaT6mMg9MGvV5pisPbtQb
DVXEcySuuRqgWAbGBVa9JJzIL4tuV3CxKZx1G9qx92Ap6Pxbc/JPwoaz2nG6KZ2f
WEbSDBK3H99KCDCQtQWabdhI8XGe593sYwk1zAuUNrKDYrcJ2tQL/gfdaGWlXq4U
CcKMT/wXnw3ddXTC/D9+F7JMcyCK9tXM5QKfGOByFLnWQ5VzAF3Ssc15Hk97Bs9k
VUkNBPekFIIDQbG849RmjIzzy8ic6JPhAk++/iPFYwTj9b9MMUTrqI987DiH++PF
CttELhfhHDlbp/6QAfVFuKpnoE7a7fHn0piihvW0S+maad4P6SVh2s/EWL1y0iCA
goxRem9ZQOU9xPvfheNvnoUCAwEAAQ==
-----END PUBLIC KEY-----
"""

_ABI = re.compile(r"FreeBSD:[0-9]{1,3}:[a-z0-9_]{1,16}", re.ASCII)


def repo_config(base: str) -> str:
    """The pkg repository configuration for the host's agent repository
    ``base`` (already checked by agent_self_upgrade.repository: https, no
    quote or brace).  pkg expands ``${ABI}`` itself."""
    return (
        f"{REPO_NAME}: {{\n"
        f'  url: "{base}/freebsd/repo/${{ABI}}",\n'
        '  signature_type: "pubkey",\n'
        f'  pubkey: "{PUBKEY_PATH}",\n'
        "  enabled: yes\n"
        "}\n"
    )


def pkg_abi(run: Callable = subprocess.run) -> str:
    """This host's pkg ABI (``FreeBSD:14:amd64``), as pkg itself says."""
    try:
        done = run([PKG, "config", "ABI"], capture_output=True, text=True,
                   timeout=60, check=False)  # fmt: skip  # nosec B603
    except (OSError, subprocess.SubprocessError) as error:
        raise UpgradeError(f"cannot ask pkg for this host's ABI: {error}") from error
    abi = (done.stdout or "").strip()
    if done.returncode != 0 or not _ABI.fullmatch(abi):
        raise UpgradeError(f"pkg reports no usable ABI: {abi!r}")
    return abi


def check_published(base: str, abi: str, fetch: Callable) -> None:
    """UpgradeError unless ``base`` carries the signed repository for
    ``abi``: no package file is ever installed in its place."""
    try:
        fetch(f"{base}/freebsd/repo/{abi}/meta.conf", 64 * 1024)
    except UpgradeError as error:
        raise UpgradeError(
            f"{base} has no signed FreeBSD package repository for {abi} ({error}); "
            "the agent upgrades only from a signed repository"
        ) from error


def _same_key(path: str) -> Optional[bool]:
    """None when ``path`` is absent, else whether it holds the pinned key."""
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            text = handle.read(16 * 1024)
    except FileNotFoundError:
        return None
    return "".join(text.split()) == "".join(PUBKEY_PEM.split())


def _replace(path: str, content: str) -> None:
    """``path`` replaced atomically with ``content``, mode 0644."""
    directory = os.path.dirname(path)
    # codeql[py/overly-permissive-file] pkg's configuration directories, 0755 as pkg makes them
    os.makedirs(directory, mode=0o755, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".sysmanage-", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="ascii") as out:
            out.write(content)
        # A public key and a repository file: pkg and every user read them.
        # codeql[py/overly-permissive-file] a public key and a pkg repository file, world-readable by design
        os.chmod(temporary, 0o644)  # NOSONAR - public key / repository file
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def trust_as_root(base: str, key_path: Optional[str] = None,
                  conf_path: Optional[str] = None) -> None:  # fmt: skip
    """Root: the pinned key and the repository configuration, written here."""
    key_path = key_path or PUBKEY_PATH
    conf_path = conf_path or REPO_CONF
    same = _same_key(key_path)
    if same is False:
        raise UpgradeError(
            f"{key_path} holds a different key than this agent's release key; "
            "remove it or put the release key there"
        )
    if same is None:
        _replace(key_path, PUBKEY_PEM)
    _replace(conf_path, repo_config(base))


def trust_through_helper(base: str, request: Optional[Callable] = None) -> None:
    """Not root: the root helper writes the same two files (op
    ``agent_pkg_repo``) from its own copy of the key."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import root_helper

    ask = request or root_helper.request_sync
    answer = ask({"op": "agent_pkg_repo", "url": base})
    if not answer.get("ok"):
        raise UpgradeError(
            "the root helper did not set up the signed repository: "
            + root_helper.reason(answer)
        )


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


def runner_steps() -> List[List[str]]:
    """What the runner does once the repository is trusted: by package name
    only (the root helper's ``run`` forms for an agent that is not root)."""
    return [
        elevate([PKG, "update"], "FreeBSD"),
        elevate([PKG, "upgrade", "-y", REPO_NAME], "FreeBSD"),
        elevate([SERVICE, "sysmanage_agent", "restart"], "FreeBSD"),
    ]


def prepare(base: str, fetch: Callable, run: Callable = subprocess.run,
            helper: Optional[Callable] = None) -> List[List[str]]:  # fmt: skip
    """Check the signed repository is published, trust it, and return the
    runner's steps.  ``helper(payload) -> answer`` stands in for the root
    helper (tests)."""
    abi = pkg_abi(run)
    check_published(base, abi, fetch)
    if _is_root():
        try:
            trust_as_root(base)
        except OSError as error:
            raise UpgradeError(
                f"cannot write the signed repository's configuration: {error}"
            ) from error
    else:
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.core import root_helper

        if helper is None and not root_helper.available():
            raise UpgradeError(
                "an agent that is not root needs its root helper to trust the "
                "signed repository"
            )
        trust_through_helper(base, helper)
    return runner_steps()
