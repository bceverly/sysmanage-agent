# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Export a COPY of a Mac's Notes database as Markdown (server ROADMAP 27.5).

Run by the agent with the Python of the pinned apple-notes-parser venv, in
isolated mode (``-I``): it imports nothing of the agent's.  It reads only the
copy the agent made of ``NoteStore.sqlite`` (never the live database) and the
Notes container's media for attachments, and writes into ``--output``:

    <folder path>/<title> (<note id>).md      one per note
    <folder path>/<title> (<note id>) files/  its attachments

A note already exported is written again only when it changed; nothing is
ever deleted from the output.  Locked notes cannot be read until unlocked in
Notes: they are counted, never worked around.  The last line printed is a
JSON summary for the agent.
"""

import argparse
import json
import os
import re
import sys

_UNSAFE = re.compile(r"[^\w .,()&'+-]+", re.UNICODE)
ICLOUD = "iCloud"


def safe(name, fallback="Untitled", limit=80):
    """A file or folder name: no separators (``/``, ``\\``), no NUL, no dots
    in front (so never ``.`` or ``..``), bounded."""
    text = _UNSAFE.sub("_", ("" if name is None else str(name)).strip()).strip(" .")
    return (text or fallback)[:limit]


def inside(root, *parts):
    """``root`` joined with ``parts`` and resolved; ValueError unless that
    is below ``root`` -- what every written path goes through."""
    base = os.path.realpath(root)
    path = os.path.realpath(os.path.join(base, *parts))
    if path != base and not path.startswith(base + os.sep):
        raise ValueError(f"{os.path.join(*parts)!r} is outside {base}")
    return path


def markdown(note):
    """One note as Markdown: a heading, its dates and folder, its text."""
    lines = [f"# {note.title or 'Untitled'}", ""]
    for label, value in (
        ("Created", note.creation_date),
        ("Modified", note.modification_date),
        ("Folder", note.folder.get_path() if note.folder else None),
        ("Tags", ", ".join(note.tags) if note.tags else None),
    ):
        if value:
            lines.append(f"- {label}: {value}")
    lines += ["", note.content or "", ""]
    return "\n".join(lines)


def _write_if_changed(folder, name, text):
    """``text`` written to ``name`` in ``folder`` unless it already holds
    exactly that; True when it was written."""
    path = inside(folder, name)
    try:
        with open(path, encoding="utf-8") as handle:
            if handle.read() == text:
                return False
    except OSError:
        pass
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return True


def _attachments(note, folder, stem, container, summary):
    if not note.attachments:
        return
    where = inside(folder, f"{stem} files")
    os.makedirs(where, mode=0o700, exist_ok=True)
    for attachment in note.attachments:
        name = safe(attachment.get_suggested_filename(), f"attachment-{attachment.id}")
        target = inside(where, name)
        if os.path.exists(target):
            summary["attachments"] += 1
            continue
        try:
            saved = attachment.save_attachment(target, notes_container_path=container)
        except Exception:  # pylint: disable=broad-except
            saved = False
        summary["attachments" if saved else "attachments_missing"] += 1


def export(parser, output, container):
    """Every iCloud note into ``output``; the summary."""
    summary = {"notes": 0, "written": 0, "locked": 0, "attachments": 0,
               "attachments_missing": 0, "folders": 0}  # fmt: skip
    folders = set()
    root = os.path.realpath(output)
    for note in parser.notes:
        if note.account is None or note.account.name != ICLOUD:
            continue  # "On My Mac" and other accounts are not this Apple ID's
        if note.is_password_protected:
            summary["locked"] += 1
            continue
        path = note.folder.get_path() if note.folder else "Notes"
        folder = inside(root, *[safe(p) for p in path.split("/") if p])
        os.makedirs(folder, mode=0o700, exist_ok=True)
        folders.add(folder)
        stem = f"{safe(note.title)} ({safe(note.note_id, 'note')})"
        if _write_if_changed(folder, f"{stem}.md", markdown(note)):
            summary["written"] += 1
        summary["notes"] += 1
        _attachments(note, folder, stem, container, summary)
    summary["folders"] = len(folders)
    return summary


def _plain_absolute(path):
    """True for an absolute path with no ``..`` part: the agent always
    hands over the account's own notes folder, never a relative one."""
    return os.path.isabs(path) and ".." not in path.replace("\\", "/").split("/")


def main(argv=None):
    options = argparse.ArgumentParser()
    options.add_argument("--database", required=True)
    options.add_argument("--container", required=True)
    options.add_argument("--output", required=True)
    args = options.parse_args(argv)
    if not _plain_absolute(args.output):
        print("--output must be an absolute path with no '..'", file=sys.stderr)
        return 2
    # pylint: disable=import-outside-toplevel
    from apple_notes_parser import AppleNotesParser  # the pinned venv's

    parser = AppleNotesParser(args.database)
    parser.load_data()
    summary = export(parser, args.output, args.container)
    print(json.dumps(summary), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
