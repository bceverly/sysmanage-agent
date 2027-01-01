# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""iCloud Notes from a managed Mac (server ROADMAP 27.5).

iCloud has no API for Notes: every open-source exporter reads the Notes
database (``NoteStore.sqlite``) of a Mac that syncs the account.  So the
agent on a Mac signed into the Apple ID exports them -- one Markdown file per
note, attachments beside it -- into its own directory, ``EXPORT_ROOT``,
which that Mac's own backups carry.

* **check** -- the Apple ID is signed into iCloud for a user on this Mac
  with Notes turned on, and the agent can read that user's Notes (macOS
  protects them: the agent needs Full Disk Access, asked for once with a
  plain reason);
* **export** -- the same, then the pinned apple-notes-parser (installed the
  first time) reads a COPY of the database, never the live one.

Refused, with the reason, on a Mac that does not sync the account.  Locked
notes are counted and left out until they are unlocked in Notes.
"""

import json
import os
import plistlib
import posixpath
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.i18n import N_, _
from src.sysmanage_agent.cloud_backup import layout
from src.sysmanage_agent.cloud_backup import prompt_runner as pr
from src.sysmanage_agent.core import full_disk_access as access

USERS = "/Users"
EXPORT_ROOT = "/Library/Application Support/SysManage/Notes"
ACCOUNTS_PLIST = "Library/Preferences/MobileMeAccounts.plist"
CONTAINER = "Library/Group Containers/group.com.apple.notes"
DATABASE = "NoteStore.sqlite"
HELPER = posixpath.join(posixpath.dirname(__file__), "notes_export_helper.py")
# The venv's interpreter; the steps name the real file behind it (the signed
# /opt/sysmanage-agent/python/bin/python3.12 since 3.16.1.71), which is what
# System Settings lists and what TCC grants (core/full_disk_access.program).
AGENT_PYTHON = "/opt/sysmanage-agent/venv/bin/python3"
EXPORT_SECONDS = 3600

# %s is the real interpreter behind AGENT_PYTHON; translated where it is
# raised (full_disk_access()).
FULL_DISK_ACCESS = N_(
    "macOS keeps Notes private, so the SysManage agent needs Full Disk Access "
    "to export them. On this Mac, open System Settings, Privacy & Security, "
    "Full Disk Access; press +, press Command-Shift-G, type "
    "%s and add it; then restart the agent "
    "(sudo launchctl kickstart -k system/com.sysmanage.agent) and press Run now."
)


def full_disk_access() -> str:
    """The Full Disk Access instructions, in the agent's language."""
    return _(FULL_DISK_ACCESS) % access.program(AGENT_PYTHON)


NO_DATABASE = N_("This user has no Notes database on this Mac yet: open Notes once.")


class NotesRefused(Exception):
    """Why this Mac cannot export this Apple ID's notes."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def notes_job(parameters: Dict[str, Any]) -> Dict[str, Any]:
    """A Notes job's parameters, every one checked."""
    action = parameters.get("action")
    if action not in ("check", "export"):
        raise layout.LayoutError("unknown cloud backup action")
    if parameters.get("kind") != "notes":
        raise layout.LayoutError("kind is not one this command runs")
    name = layout.dir_name(parameters.get("dir_name"))
    return {
        "run_id": layout.run_id(parameters),
        "action": action,
        "kind": "notes",
        "apple_id": layout.apple_id(parameters.get("apple_id")),
        "dir_name": name,
        "directory": posixpath.join(EXPORT_ROOT, name),
    }


def _services_on(account: Dict[str, Any]) -> List[str]:
    names = []
    for service in account.get("Services") or []:
        if isinstance(service, dict) and service.get("Enabled", True):
            names.append(str(service.get("Name", "")).upper())
    return names


def signed_in(plist: Dict[str, Any], apple_id: str) -> Optional[List[str]]:
    """The services the Apple ID has on, when it is this user's iCloud."""
    for account in plist.get("Accounts") or []:
        if not isinstance(account, dict):
            continue
        if str(account.get("AccountID", "")).lower() == apple_id.lower():
            return _services_on(account)
    return None


def find_user(
    apple_id: str,
    users: str = USERS,
    load: Callable[[str], Optional[Dict[str, Any]]] = None,
) -> Tuple[str, str]:
    """``(user name, home)`` of the Mac user whose iCloud is this Apple ID
    with Notes on; NotesRefused otherwise."""
    load = load or _load_plist
    notes_off = None
    for name in sorted(os.listdir(users)) if os.path.isdir(users) else []:
        home = posixpath.join(users, name)
        if name.startswith(".") or name == "Shared" or not os.path.isdir(home):
            continue
        services = signed_in(load(posixpath.join(home, ACCOUNTS_PLIST)) or {}, apple_id)
        if services is None:
            continue
        if "NOTES" in services:
            return name, home
        notes_off = name
    if notes_off:
        raise NotesRefused(
            "notes_not_synced",
            _(
                "%(apple_id)s is signed into iCloud for %(user)s on this Mac, but "
                "Notes is turned off there (System Settings, Apple Account, iCloud, "
                "Notes)."
            )
            % {"apple_id": apple_id, "user": notes_off},
        )
    raise NotesRefused(
        "not_signed_in",
        _(
            "No user on this Mac is signed into iCloud as %s, so its notes "
            "are not here. Choose a Mac signed into that Apple ID."
        )
        % apple_id,
    )


def _load_plist(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "rb") as handle:
            value = plistlib.load(handle)
    except (OSError, ValueError):  # plistlib.InvalidFileException is a ValueError
        return None
    return value if isinstance(value, dict) else None


def container_of(home: str) -> str:
    """The user's Notes container, readable: NotesRefused when macOS keeps
    the agent out (Full Disk Access) or there is no database."""
    container = posixpath.join(home, CONTAINER)
    try:
        names = os.listdir(container)
    except PermissionError as error:
        raise NotesRefused("full_disk_access", full_disk_access()) from error
    except OSError as error:
        raise NotesRefused("no_notes_database", _(NO_DATABASE)) from error
    if DATABASE not in names:
        raise NotesRefused("no_notes_database", _(NO_DATABASE))
    return container


def copy_database(container: str, into: str) -> str:
    """A private copy of the database and its journal; its path."""
    for suffix in ("", "-wal", "-shm"):
        source = posixpath.join(container, DATABASE + suffix)
        if os.path.exists(source):
            shutil.copy2(source, posixpath.join(into, DATABASE + suffix))
    return posixpath.join(into, DATABASE)


def export_argv(python: str, database: str, container: str, output: str) -> List[str]:
    return [python, "-I", HELPER, "--database", database,
            "--container", container, "--output", output]  # fmt: skip


def summary_of(output: str) -> Dict[str, Any]:
    """The helper's last line: its JSON summary."""
    for line in reversed((output or "").strip().splitlines()):
        try:
            found = json.loads(line)
        except ValueError:
            continue
        if isinstance(found, dict):
            return found
    return {}


def prepare_output(directory: str) -> None:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    # 0o700: owner only, the strictest a directory can usefully have.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(directory, 0o700)


def export_with(
    python: str,
    job: Dict[str, Any],
    container: str,
    run: Callable[[List[str], int], Tuple[int, str]],
    scratch_root: str,
) -> Dict[str, Any]:
    """Copy the database and export it (blocking); the result for the server."""
    prepare_output(job["directory"])
    outcome = pr.Outcome()
    # mkdtemp makes the directory 0700 (its owner only) already.
    with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
        database = copy_database(container, scratch)
        code, output = run(
            export_argv(python, database, container, job["directory"]), EXPORT_SECONDS
        )
    outcome.exit_code = code
    for line in (output or "").splitlines()[-pr.TAIL_LINES :]:
        pr.keep(outcome, line)
    summary = summary_of(output)
    if code != 0 or not summary:
        outcome.stop(
            pr.FAILED, "tool_failed", _("the Notes export exited with status %s") % code
        )
        return outcome.as_dict()
    outcome.downloaded = int(summary.get("written") or 0)
    outcome.present = max(0, int(summary.get("notes") or 0) - outcome.downloaded)
    outcome.failed = int(summary.get("attachments_missing") or 0)
    outcome.details = {k: summary.get(k) for k in
                       ("notes", "locked", "attachments", "attachments_missing",
                        "folders") if isinstance(summary.get(k), int)}  # fmt: skip
    message = None
    if outcome.details.get("locked"):
        message = (_("%d locked note(s) were left out: unlock them in Notes to "
                     "include them.") % outcome.details["locked"])  # fmt: skip
    outcome.stop(pr.OK, "some_locked" if message else None, message)
    result = outcome.as_dict()
    result.update(items_local=outcome.details.get("notes"))
    return result
