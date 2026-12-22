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

Off Linux (ROADMAP 28.16 D1/D2): the BSDs mount a small RAM filesystem of
the agent's own; macOS attaches a RAM disk (``hdiutil attach -nomount
ram://``) and mounts an HFS+ filesystem made on it there, so a key never
reaches a disk there either; Windows has no RAM filesystem, so each key is
written by the agent (SYSTEM) into ``backup-keys`` under its Windows state
directory (``windows_backup.state_dir``) with the ACL restate checks (SYSTEM and Administrators alone,
``windows_backup.write_file``) and removed when the run ends.

Nothing here logs a key; messages name the run at most.
"""

import asyncio
import ntpath
import os
import platform
import posixpath
import re
import tempfile
from typing import Any, Dict, Iterable, List, Optional

from src.i18n import _
from src.sysmanage_agent.backup import windows_backup
from src.sysmanage_agent.core import root_backup, root_files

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
_KEY_NAME = re.compile(r"^[0-9a-f-]{36}-\d{1,2}\.key\Z")
# The armor header's marker, without the dashes that make a secret scanner
# take this check for a key.
_ARMORED = "BEGIN PGP PRIVATE KEY BLOCK"
_PQ_SECRET = "restate-secret-key 1\n"
# restate's post-quantum SIGNING secret key (keygen --signing, 5.2): a
# snapshot signer's, for a sign or rekey run.
_PQ_SIGNING_SECRET = "restate-signing-secret-key 1\n"
MAX_KEYS = 16


class KeyFetchError(Exception):
    """The run's keys could not be had; the message says why (never a key)."""


def _ramfs_failed(detail: Any) -> KeyFetchError:
    return KeyFetchError(
        _("Could not prepare a RAM file system for the backup key: %s") % detail
    )


def _install_failed(detail: Any) -> KeyFetchError:
    return KeyFetchError(_("Could not install the backup key: %s") % detail)


# macOS: an 8 MB RAM disk (512-byte sectors) with an HFS+ filesystem on it.
DARWIN_RAMDISK = "ram://16384"


def key_dir() -> str:
    if SYSTEM == "Linux":
        return KEY_DIR
    if SYSTEM == "Windows":
        return ntpath.join(windows_backup.state_dir(), "backup-keys")
    return BSD_KEY_DIR


def _join(directory: str, name: str) -> str:
    return (ntpath if SYSTEM == "Windows" else posixpath).join(directory, name)


def key_path(run_id: str, index: int) -> str:
    return _join(key_dir(), f"{run_id}-{index}.key")


def _secret_key(key: Any) -> bool:
    """An armored OpenPGP secret key, or restate's post-quantum one (its
    first line names it: restate keygen, 5.1)."""
    if not isinstance(key, str):
        return False
    start = key.lstrip()
    return (
        _ARMORED in key
        or start.startswith(_PQ_SECRET)
        or start.startswith(_PQ_SIGNING_SECRET)
    )


def check_keys(answer: Any, member: str = "keys", empty: bool = False) -> List[str]:
    """The server's ``{"keys": [...]}``: secret keys of either kind only.
    ``member="sign_keys"`` reads a rekey's signing keys (none at all, with
    ``empty``, for a repository whose snapshots are not signed)."""
    keys = answer.get(member) if isinstance(answer, dict) else None
    if empty and keys in (None, []):
        return []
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
    return _join(key_dir(), name)


async def fetch(agent: Any, run_id: str, session_factory=None) -> List[str]:
    """The run's keys from the server, over HTTPS (never the queue)."""
    return check_keys(await fetch_answer(agent, run_id, session_factory))


async def fetch_answer(agent: Any, run_id: str, session_factory=None) -> Dict[str, Any]:
    """The server's whole answer for the run's keys (``keys``, and for a
    rekey ``sign_keys``), over HTTPS (never the queue)."""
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
    return body if isinstance(body, dict) else {}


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
    """Is ``BSD_KEY_DIR`` a tmpfs / mfs mount (macOS: the HFS+ RAM disk the
    agent mounted there, under /private), per ``mount`` (no arguments)?"""
    for line in mount_output.splitlines():
        padded = line + " "
        if f" on {BSD_KEY_DIR} " in padded and ("tmpfs" in line or "mfs" in line):
            return True
        darwin = (
            f" on /private{BSD_KEY_DIR} (" in line or f" on {BSD_KEY_DIR} (" in line
        )
        if darwin and "(hfs," in line:
            return True
    return False


def darwin_ramdisk_argvs(device: str) -> List[List[str]]:
    """After ``hdiutil attach -nomount ram://N`` answered ``device``: an
    HFS+ filesystem whose root is root's 0755, mounted on ``BSD_KEY_DIR``."""
    target = BSD_KEY_DIR
    return [
        ["newfs_hfs", "-U", "0", "-G", "0", "-M", "755", "-v", "sysmanage-keys",
         device],
        ["mkdir", "-p", "-m", "0755", target],
        ["mount", "-t", "hfs", "-o", "nobrowse,nodev,nosuid", device, target],
        ["chmod", "0755", target],
    ]  # fmt: skip


def parse_hdiutil_device(output: str) -> Optional[str]:
    """``/dev/diskN`` from ``hdiutil attach -nomount``'s answer."""
    match = re.search(r"(/dev/disk\d+)\b", output or "")
    return match.group(1) if match else None


async def _ramfs_step(argv: List[str], run, privileged):
    """One step making the key directory; its mkdir and chmod (of exactly
    ``BSD_KEY_DIR``) through the root helper where there is one (no mkdir or
    chmod through sudo since 28.24).  ``(code, out, err)``."""
    if argv[0] in ("mkdir", "chmod") and root_backup.use_helper():
        error = await root_backup.key_dir()
        return (1, "", error) if error else (0, "", "")
    return await run(privileged(argv))


async def _ensure_darwin_ramdisk(run, privileged) -> None:
    code, out, err = await run(
        privileged(["hdiutil", "attach", "-nomount", DARWIN_RAMDISK])
    )
    device = parse_hdiutil_device(out) if code == 0 else None
    if device is None:
        raise _ramfs_failed(err or out.strip() or code)
    for argv in darwin_ramdisk_argvs(device):
        code, _out, err = await _ramfs_step(argv, run, privileged)
        if code != 0:
            await run(privileged(["hdiutil", "detach", device]))
            raise _ramfs_failed(err or code)


async def _ensure_ramfs(run, privileged) -> None:
    code, out, _err = await run(["mount"])
    if code == 0 and ramfs_mounted(out):
        return
    if SYSTEM == "Darwin":
        await _ensure_darwin_ramdisk(run, privileged)
        return
    for argv in ramfs_mount_argvs():
        code, _out, err = await _ramfs_step(argv, run, privileged)
        if code != 0:
            raise _ramfs_failed(err or code)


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
                raise _install_failed(err or code)
    except BaseException:
        await remove(paths, run, privileged)
        raise
    return paths


async def _install_by_helper(
    keys: List[str], run_id: str, run, privileged
) -> List[str]:
    """Each key in a request to the root helper (never argv, never a staged
    file), which writes it root's 0600 into the key directory (no install,
    tee or chmod through sudo since 28.24)."""
    if SYSTEM != "Linux":
        await _ensure_ramfs(run, privileged)
    paths: List[str] = []
    try:
        for index, key in enumerate(keys):
            dest = key_path(run_id, index)
            error = await root_backup.put_file(dest, key)
            if error:
                raise _install_failed(error)
            paths.append(dest)
    except BaseException:
        await remove(paths, run, privileged)
        raise
    return paths


async def install(keys: List[str], run_id: str, run, privileged) -> List[str]:
    """Install ``keys`` for ``run_id``; their paths.  ``run`` / ``privileged``
    are the agent's own subprocess helpers.  A failure removes what was
    installed and raises KeyFetchError."""
    if SYSTEM == "Windows":
        return await _install_windows(keys, run_id)
    if root_backup.use_helper():
        return await _install_by_helper(keys, run_id, run, privileged)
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
                raise _install_failed(err or code)
            paths.append(dest)
    except BaseException:
        await remove(paths, run, privileged)
        raise
    return paths


async def _install_windows(keys: List[str], run_id: str) -> List[str]:
    """Each key written by the agent (SYSTEM) with the protected ACL."""
    loop = asyncio.get_running_loop()
    paths: List[str] = []
    try:
        for index, key in enumerate(keys):
            dest = key_path(run_id, index)
            try:
                await loop.run_in_executor(None, windows_backup.write_file, key, dest)
            except OSError as error:
                raise _install_failed(error) from error
            paths.append(dest)
    except BaseException:
        _remove_windows(paths)
        raise
    return paths


def _remove_windows(paths: List[str]) -> None:
    for path in paths:
        try:
            windows_backup.remove_file(path)
        except OSError:
            pass  # a stale one is swept at start


async def remove(paths: List[str], run, privileged) -> None:
    """Remove key files; never raises (a stale one is swept at start)."""
    if not paths:
        return
    if SYSTEM == "Windows":
        _remove_windows(paths)
        return
    try:
        if root_files.use_helper():
            # No rm through sudo (28.24): the helper removes key files only.
            await root_files.remove_files(paths)
            return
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
