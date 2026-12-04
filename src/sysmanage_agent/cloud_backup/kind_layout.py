# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Where Drive, Contacts and Calendars go, and the command lines that bring
them (server ROADMAP 27.5).  Every name the server sent is checked here
again.

* Each kind has its own directory inside the account's ``icloud-<8 hex>``
  under the cloud root: ``drive``, ``contacts``, ``calendars``, ``notes``.  A
  Drive file or a note that changed in iCloud replaces the local one, which
  is kept first under ``drive-earlier`` / ``notes-earlier/<UTC time of the
  run>``: nothing downloaded is deleted.
* Each kind's own state -- rclone's ENCRYPTED configuration (which holds the
  sign-in) and cache, vdirsyncer's configuration and status -- is in the
  account's private session directory (24.12), never on the backup storage,
  and goes with the account.
* One way, always: the agent refuses any rclone command line that could
  delete (``sync``, ``move``, ``--delete-*`` and the rest), and vdirsyncer
  sees iCloud read-only and the local side as never deleting.
"""

import json
import posixpath
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from src.sysmanage_agent.cloud_backup import layout

DRIVE, CONTACTS, CALENDARS, NOTES = "drive", "contacts", "calendars", "notes"
STORAGE_KINDS = (DRIVE, CONTACTS, CALENDARS, NOTES)
DAV_KINDS = (CONTACTS, CALENDARS)
ACTIONS = {DRIVE: ("connect", "download"), CONTACTS: ("check", "download"),
           CALENDARS: ("check", "download"), NOTES: ("check", "download")}  # fmt: skip
# The kinds' directories inside an account's: Photos' own counting skips them.
KIND_DIRS = ("drive", "drive-earlier", "contacts", "calendars", "notes",
             "notes-earlier")  # fmt: skip
EARLIER = "drive-earlier"
NOTES_EARLIER = "notes-earlier"
REMOTE = "icloud"

# rclone subcommands and options that delete or move anything, anywhere: never
# on a cloud backup command line, whatever built it.
DELETING_COMMANDS = frozenset({
    "sync", "bisync", "move", "moveto", "delete", "deletefile", "purge",
    "rmdir", "rmdirs", "cleanup", "dedupe",
})  # fmt: skip
DELETING_PREFIXES = ("--delete", "--max-delete", "--remove", "--track-renames")

DAV_URLS = {
    CONTACTS: ("carddav", "https://contacts.icloud.com/", ".vcf"),
    CALENDARS: ("caldav", "https://caldav.icloud.com/", ".ics"),
}
DAV_PROMPT = "iCloud app-specific password"


def kind(value: Any, allowed=STORAGE_KINDS) -> str:
    if value not in allowed:
        raise layout.LayoutError("kind is not one this command runs")
    return value


def kind_job(
    parameters: Dict[str, Any],
    state_dir: str,
    read_text: Callable[[str], Optional[str]],
    allowed=STORAGE_KINDS,
) -> Dict[str, Any]:
    """A storage-host kind job's parameters, every one checked."""
    which = kind(parameters.get("kind"), allowed)
    action = parameters.get("action")
    if action not in ACTIONS[which]:
        raise layout.LayoutError("unknown cloud backup action")
    storage = layout.storage_path(parameters.get("storage_path"), state_dir, read_text)
    name = layout.dir_name(parameters.get("dir_name"))
    account = layout.account_dir(storage, name)
    session = posixpath.join(layout.session_dir(state_dir, name), which)
    return {
        "run_id": layout.run_id(parameters),
        "action": action,
        "kind": which,
        "apple_id": layout.apple_id(parameters.get("apple_id")),
        "dir_name": name,
        "storage_path": storage,
        "account_dir": account,
        "directory": posixpath.join(account, which),
        "earlier": posixpath.join(
            account, NOTES_EARLIER if which == NOTES else EARLIER
        ),
        "session_dir": session,
    }


# --- rclone ---------------------------------------------------------------------


def refuse_deleting(argv: List[str]) -> List[str]:
    """``argv`` unchanged, or LayoutError when anything in it could delete."""
    for token in argv[1:]:
        if token in DELETING_COMMANDS or token.startswith(DELETING_PREFIXES):
            raise layout.LayoutError(
                f"an rclone command line that could delete was refused: {token}"
            )
    return argv


def rclone_base(executable: str, job: Dict[str, Any]) -> List[str]:
    """The options every rclone run here starts with: its own encrypted
    configuration and cache in the session directory, and the configuration
    password asked for on stdin (never the environment)."""
    session = job["session_dir"]
    return [
        executable,
        "--config", posixpath.join(session, "rclone.conf"),
        "--cache-dir", posixpath.join(session, "cache"),
        "--ask-password",  # a bool flag: on, so the config key is read from stdin
    ]  # fmt: skip


def rclone_connect_steps(executable: str, job: Dict[str, Any]) -> List[List[str]]:
    """A sign-in: a new empty configuration, encrypted with the run's key,
    then the remote made in it -- rclone asks for the Apple ID password and
    the two-factor code, and both are answered on its stdin."""
    base = rclone_base(executable, job)
    return [
        refuse_deleting(base + ["config", "touch"]),
        refuse_deleting(base + ["config", "encryption", "set"]),
        refuse_deleting(base + [
            "config", "create", REMOTE, "iclouddrive",
            "service=drive", f"apple_id={job['apple_id']}", "--all",
        ]),
    ]  # fmt: skip


def stamp(now: Optional[datetime] = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H%M%SZ")


def rclone_copy(
    executable: str, job: Dict[str, Any], now: Optional[datetime] = None
) -> List[str]:
    """``rclone copy`` from iCloud Drive into the kind's directory: present
    files are skipped, nothing is ever deleted, and a file that changed in
    iCloud keeps its earlier local copy under ``drive-earlier``."""
    return refuse_deleting(rclone_base(executable, job) + [
        "copy", f"{REMOTE}:", job["directory"],
        "--backup-dir", posixpath.join(job["earlier"], stamp(now)),
        "--use-json-log", "--log-level", "INFO",
        "--stats", "30s", "--stats-log-level", "NOTICE",
        "--retries", "3", "--low-level-retries", "10",
        # iCloud lists a Keynote, Pages or Numbers document (and other
        # packages, such as a Contacts .abbu archive) at one size and serves
        # it zipped at another, so rclone threw each away as "corrupted on
        # transfer: sizes differ" and the run failed (production, 2026-12-03:
        # 455 of 458 files copied).  iCloud Drive gives rclone no checksum
        # either, so a file is matched by its modification time alone.
        "--ignore-size",
    ])  # fmt: skip


# --- vdirsyncer -------------------------------------------------------------------


def _quote(value: str) -> str:
    return json.dumps(value)


def dav_names(which: str) -> Dict[str, str]:
    return {
        "pair": f"icloud_{which}",
        "remote": f"icloud_{which}_remote",
        "local": f"icloud_{which}_local",
    }


def vdirsyncer_config(job: Dict[str, Any], urls=None) -> str:
    """vdirsyncer's configuration for one kind.  No secret in it: the
    app-specific password is asked for on stdin (``prompt``).  iCloud is
    read-only to it; the local side never deletes; a conflict always goes
    iCloud's way; every address book or calendar the account has is taken,
    new ones included."""
    which = job["kind"]
    storage_type, url, extension = (urls or DAV_URLS)[which]
    names = dav_names(which)
    session = job["session_dir"]
    return "\n".join([
        "[general]",
        f"status_path = {_quote(posixpath.join(session, 'status') + '/')}",
        "",
        f"[pair {names['pair']}]",
        f"a = {_quote(names['remote'])}",
        f"b = {_quote(names['local'])}",
        'collections = ["from a"]',
        'conflict_resolution = "a wins"',
        'partial_sync = "ignore"',
        'implicit = "create"',
        "",
        f"[storage {names['remote']}]",
        f"type = {_quote(storage_type)}",
        f"url = {_quote(url)}",
        f"username = {_quote(job['apple_id'])}",
        f"password.fetch = [\"prompt\", {_quote(DAV_PROMPT)}]",
        "read_only = true",
        "",
        f"[storage {names['local']}]",
        'type = "filesystem"',
        f"path = {_quote(job['directory'] + '/')}",
        f"fileext = {_quote(extension)}",
        "no_delete = true",
        "",
    ])  # fmt: skip


def vdirsyncer_steps(executable: str, job: Dict[str, Any]) -> List[List[str]]:
    """``discover`` (the account's address books or calendars, new ones made
    locally), then -- for a download -- ``sync`` of that pair alone."""
    config = posixpath.join(job["session_dir"], "vdirsyncer.conf")
    pair = dav_names(job["kind"])["pair"]
    base = [executable, "--verbosity", "INFO", "--config", config]
    steps = [base + ["discover", pair]]
    if job["action"] == "download":
        steps.append(base + ["sync", pair])
    return steps
