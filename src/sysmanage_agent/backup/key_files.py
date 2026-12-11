# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Decryption keys for ONE restate job (Pro+ backup_engine, 24.6 S4).

A restore, listing or what-changed of an encrypted repository arrives with
``needs_key: true`` and no key: commands travel through the server's
database-backed queue, so the key never goes there.  The agent fetches the
run's keys over HTTPS with its own credentials (``POST /api/agent/backup-key``,
the poll's connection token and host token; the server hands them out once
per run), and restate reads them with ``decrypt_with``:

* each key is written to a private file on tmpfs (``/dev/shm``), installed
  root-owned 0600 under ``KEY_DIR`` (``/run``, tmpfs) and the staged copy
  removed at once -- the key never touches a disk;
* restate's checks pass: a regular file, root's, readable by no one else, in
  a root-owned directory writable by no one else;
* the files are removed when the run ends -- and at agent start, any a crash
  left behind (``stale``).

Nothing here logs a key; messages name the run at most.
"""

import os
import platform
import posixpath
import re
import tempfile
from typing import Any, Dict, Iterable, List, Optional

from src.i18n import _

KEY_DIR = "/run/sysmanage-agent/backup-keys"
# The BSDs have no /run and no tmpfs mounted by default (FreeBSD's /var/run
# is on ZFS): the agent mounts a small RAM filesystem of its own here, so a
# key still never reaches a disk (lab, freebsd as the storage host signing,
# 2026-11-03 -- "No tmpfs to stage the key on").
BSD_KEY_DIR = "/var/run/sysmanage-agent/backup-keys"
SYSTEM = platform.system()
# tmpfs, so the key never reaches a disk: stage() makes a 0600 file there
# with mkstemp (O_EXCL, random name), so no other user can plant the path.
_DEV_SHM = "/dev/shm"  # NOSONAR  # nosec B108  # tmpfs; the file is made with mkstemp
_STAGE_DIRS = (_DEV_SHM, "/run/shm")
_KEY_NAME = re.compile(r"^[0-9a-f-]{36}-\d{1,2}\.key$")
# The armor header's marker, without the dashes that make a secret scanner
# take this check for a key.
_ARMORED = "BEGIN PGP PRIVATE KEY BLOCK"
_PQ_SECRET = "restate-secret-key 1\n"
MAX_KEYS = 16


class KeyFetchError(Exception):
    """The run's keys could not be had; the message says why (never a key)."""


def key_dir() -> str:
    return KEY_DIR if SYSTEM == "Linux" else BSD_KEY_DIR


def key_path(run_id: str, index: int) -> str:
    return posixpath.join(key_dir(), f"{run_id}-{index}.key")


def _secret_key(key: Any) -> bool:
    """An armored OpenPGP secret key, or restate's post-quantum one (its
    first line names it: restate keygen, 5.1)."""
    if not isinstance(key, str):
        return False
    return _ARMORED in key or key.lstrip().startswith(_PQ_SECRET)


def check_keys(answer: Any) -> List[str]:
    """The server's ``{"keys": [...]}``: secret keys of either kind only."""
    keys = answer.get("keys") if isinstance(answer, dict) else None
    if not isinstance(keys, list) or not keys or len(keys) > MAX_KEYS:
        raise KeyFetchError(_("The server sent no usable keys"))
    if not all(_secret_key(k) for k in keys):
        raise KeyFetchError(_("The server sent something that is not a secret key"))
    return keys


def stage(content: str, dirs: Iterable[str] = _STAGE_DIRS) -> str:
    """A private (0600) file on tmpfs holding ``content``; its path."""
    where = next((d for d in dirs if os.path.isdir(d)), None)
    if where is None:
        raise KeyFetchError(_("No tmpfs to stage the key on"))
    handle, path = tempfile.mkstemp(dir=where, prefix=".sysmanage-key-")
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        out.write(content)
    return path


def install_argv(staged: str, dest: str) -> List[str]:
    """Root-owned 0600; ``-D`` makes the directory root's 0755 if missing."""
    return ["install", "-D", "-m", "600", "-o", "0", "-g", "0", "--", staged, dest]


def remove_argv(paths: List[str]) -> List[str]:
    return ["rm", "-f", "--"] + list(paths)


def stale(names: Iterable[str], keep: Iterable[str]) -> List[str]:
    """Key files in KEY_DIR that no running job owns (a crash left them)."""
    kept = set(keep)
    return [
        key_path_of(name)
        for name in names
        if _KEY_NAME.match(name) and key_path_of(name) not in kept
    ]


def key_path_of(name: str) -> str:
    return posixpath.join(key_dir(), name)


async def fetch(agent: Any, run_id: str, session_factory=None) -> List[str]:
    """The run's keys from the server, over HTTPS (never the queue)."""
    # pylint: disable=import-outside-toplevel
    import aiohttp

    from src.sysmanage_agent.communication import sealed_rest
    from src.sysmanage_agent.core.server_endpoint import ServerEndpoint

    endpoint = ServerEndpoint(agent.config)
    approval = agent.registration_manager.get_host_approval_from_db()
    host_id = str(getattr(approval, "host_id", "") or "")
    if not host_id:
        raise KeyFetchError(_("This host is not approved yet"))
    factory = session_factory or (
        lambda: aiohttp.ClientSession(**endpoint.session_kwargs())
    )
    async with factory() as session:
        # Sealed to the server's pinned post-quantum key where it can be:
        # the answer is the run's decryption keys.
        status, body = await sealed_rest.post(
            agent,
            session,
            endpoint,
            "/api/agent/backup-key",
            {"host_id": host_id, "run_id": run_id},
        )
    if status != 200:
        raise KeyFetchError(
            _("The server did not release the backup key: HTTP %(status)s, %(detail)s")
            % {"status": status, "detail": _detail(body)}
        )
    return check_keys(body)


def _detail(body: Optional[Dict[str, Any]]) -> str:
    detail = body.get("detail") if isinstance(body, dict) else None
    return str(detail)[:200] if detail else _("no reason given")


def ramfs_mount_argvs(system: str = "") -> List[List[str]]:
    """The commands that make ``BSD_KEY_DIR`` a root-owned RAM filesystem."""
    system = system or SYSTEM
    target = BSD_KEY_DIR
    make = ["mkdir", "-p", "-m", "0755", target]
    if system == "FreeBSD":
        return [
            make,
            ["mount", "-t", "tmpfs", "-o", "mode=0755,size=8m", "tmpfs", target],
        ]
    if system == "NetBSD":
        return [make, ["mount_tmpfs", "-m", "0755", "-s", "8M", "tmpfs", target]]
    if system == "OpenBSD":  # no tmpfs since 6.0: a memory file system
        return [make, ["mount_mfs", "-s", "16384", "swap", target],
                ["chmod", "0755", target]]  # fmt: skip
    raise KeyFetchError(
        _("This operating system has no RAM file system for backup keys")
    )


def ramfs_mounted(mount_output: str) -> bool:
    """Is ``BSD_KEY_DIR`` a tmpfs / mfs mount, per ``mount`` (no arguments)?"""
    for line in mount_output.splitlines():
        if f" on {BSD_KEY_DIR} " in line + " " and ("tmpfs" in line or "mfs" in line):
            return True
    return False


async def _ensure_ramfs(run, privileged) -> None:
    code, out, _err = await run(["mount"])
    if code == 0 and ramfs_mounted(out):
        return
    for argv in ramfs_mount_argvs():
        code, _out, err = await run(privileged(argv))
        if code != 0:
            raise KeyFetchError(
                _("Could not prepare a RAM file system for the backup key: %s")
                % (err or code)
            )


async def _install_bsd(keys: List[str], run_id: str, run, privileged) -> List[str]:
    """Each key piped (stdin, never argv) into a root 0600 file on the RAM
    filesystem: no tmpfs to stage on, and the agent may not write there."""
    await _ensure_ramfs(run, privileged)
    paths: List[str] = []
    try:
        for index, key in enumerate(keys):
            dest = key_path(run_id, index)
            code, _out, err = await run(privileged(["tee", dest]), input_data=key)
            if code == 0:
                paths.append(dest)
                code, _out, err = await run(privileged(["chmod", "600", dest]))
            if code != 0:
                raise KeyFetchError(
                    _("Could not install the backup key: %s") % (err or code)
                )
    except BaseException:
        await remove(paths, run, privileged)
        raise
    return paths


async def install(keys: List[str], run_id: str, run, privileged) -> List[str]:
    """Install ``keys`` for ``run_id``; their paths.  ``run`` / ``privileged``
    are the agent's own subprocess helpers.  A failure removes what was
    installed and raises KeyFetchError."""
    if SYSTEM != "Linux":
        return await _install_bsd(keys, run_id, run, privileged)
    paths: List[str] = []
    try:
        for index, key in enumerate(keys):
            staged = stage(key)
            try:
                dest = key_path(run_id, index)
                code, _out, err = await run(privileged(install_argv(staged, dest)))
            finally:
                os.unlink(staged)
            if code != 0:
                raise KeyFetchError(
                    _("Could not install the backup key: %s") % (err or code)
                )
            paths.append(dest)
    except BaseException:
        await remove(paths, run, privileged)
        raise
    return paths


async def remove(paths: List[str], run, privileged) -> None:
    """Remove key files; never raises (a stale one is swept at start)."""
    if not paths:
        return
    try:
        await run(privileged(remove_argv(paths)))
    except Exception:  # pylint: disable=broad-except
        pass


async def sweep(inflight: Dict[str, Any], run, privileged, listdir=os.listdir) -> None:
    """At agent start: remove key files no running job owns."""
    try:
        names = listdir(key_dir())
    except OSError:
        return
    owned = [p for record in inflight.values() if isinstance(record, dict)
             for p in record.get("key_files") or []]  # fmt: skip
    await remove(stale(names, owned), run, privileged)


async def for_run(
    agent, features, run_id: str, params: Dict[str, Any], run, privileged,
    need: str = "decrypt_with",
):  # fmt: skip
    """The key files a run needs (``needs_key``: an encrypted repository to
    read, or -- ``need="sign_with"`` -- a snapshot to sign), fetched for this
    run only; [] when it needs none."""
    # pylint: disable=import-outside-toplevel,too-many-arguments,too-many-positional-arguments
    from src.sysmanage_agent.backup import restate_contract as contract
    from src.sysmanage_agent.backup.job_validation import PolicyError

    if not params.get("needs_key"):
        return []
    if not contract.supports(features, need):
        raise PolicyError(
            _("This restate cannot sign a snapshot; upgrade restate.")
            if need == "sign_with"
            else _(
                "This restate cannot decrypt an encrypted repository; upgrade restate."
            )
        )
    return await install(await fetch(agent, run_id), run_id, run, privileged)


def refusal_code(error: Exception) -> str:
    """The agent's refusal reason for a job that could not be set up."""
    if isinstance(error, KeyFetchError):
        return "key_unavailable"
    if isinstance(error, OSError):
        return "install_failed"
    reason = getattr(error, "reason", None)
    # A refusal that names its own code (backup.offsite.OffsiteRefused).
    return reason if isinstance(reason, str) else "invalid_request"
