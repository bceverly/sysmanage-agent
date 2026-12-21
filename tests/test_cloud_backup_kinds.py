# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The rest of iCloud (server ROADMAP 27.5), driven against FAKE rclone and
vdirsyncer that prompt the way the real ones do (rclone 1.76.0 prints no
prompt before reading a line when its stdout is no terminal): every secret
goes in on stdin only when asked -- never argv, the environment, a file or
the kept output; Drive's configuration is encrypted with the run's key; no
command line that could delete is ever run; an expired sign-in or a refused
password is "needs sign-in"; Notes are exported from a copy, locked notes
counted and left out."""

# pylint: disable=redefined-outer-name

import asyncio
import hashlib
import io
import json
import os
import stat
import sys
import textwrap
import uuid
import zipfile
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.cloud_backup import (
    dav,
    drive,
    kind_layout,
    kind_tools,
    layout,
    notes,
    notes_export_helper,
    operations,
)
from src.sysmanage_agent.cloud_backup import prompt_runner as pr

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")

PASSWORD = "correct-horse-battery-staple"  # nosec B105  # a test value
APP_PASSWORD = "abcd-efgh-ijkl-mnop"  # nosec B105  # a test value
KEY = "f" * 64
CODE = "123456"

FAKE_RCLONE = textwrap.dedent(r'''
    #!PYTHON
    """A stand-in for rclone 1.76.0's iclouddrive prompts and JSON log."""
    import json, os, sys

    args = sys.argv[1:]
    conf = args[args.index("--config") + 1]
    session = os.path.dirname(conf)
    with open(os.path.join(session, "scenario.json")) as handle:
        scenario = json.load(handle)
    seen = os.path.join(session, "seen.json")
    calls = json.load(open(seen)) if os.path.exists(seen) else []
    calls.append({"argv": sys.argv, "env": dict(os.environ)})
    json.dump(calls, open(seen, "w"))

    def ask_password(prompt):
        sys.stderr.write(prompt + "\n")
        sys.stderr.write("password:")
        sys.stderr.flush()
        return sys.stdin.readline().rstrip("\n")

    def ask(lines):
        print("\n".join(lines), flush=True)
        return sys.stdin.readline().rstrip("\n")

    def unlock():
        with open(conf) as handle:
            stored = handle.read()
        if stored.startswith("ENC:"):
            if "ENC:" + ask_password("Enter configuration password:") != stored.split("\n")[0]:
                print("Couldn't decrypt configuration, most likely wrong password.")
                sys.exit(1)

    if args[-2:] == ["config", "touch"]:
        open(conf, "w").close()
        sys.exit(0)
    if args[-3:] == ["config", "encryption", "set"]:
        first = ask_password("Enter NEW configuration password:")
        again = ask_password("Confirm NEW configuration password:")
        assert first == again
        open(conf, "w").write("ENC:" + first + "\n")
        sys.exit(0)
    if "create" in args:
        unlock()
        for question in scenario.get("questions", []):
            if ask(["Option %s." % question, "Enter a value."]) != "":
                pass
        assert ask(["Option service.", "iCloud service to use.",
                    "Enter a value of type string. Press Enter for the default (drive)."]) == "drive"
        assert ask(["Option apple_id.", "Apple ID.", "Enter a value."]) == scenario["apple_id"]
        assert ask(["Option password.", "Password.", "Choose an alternative below.",
                    "y) Yes, type in my own password", "g) Generate random password"]) == "y"
        given = ask_password("Enter the password:")
        if ask_password("Confirm the password:") != given:
            sys.exit(1)
        if given != scenario["password"]:
            print("Error: authStart: Invalid email/password combination.", flush=True)
            sys.exit(1)
        assert ask(["Edit advanced config?", "y) Yes", "n) No (default)"]) == "n"
        code = ask(["Option config_2fa.", "Two-factor authentication: enter your 2FA code "
                    "or type 'sms' for a text message", "Enter a value."])
        if code != scenario["code"]:
            print("Error: Incorrect verification code", flush=True)
            sys.exit(1)
        with open(conf, "a") as handle:
            handle.write("trust_token = present\n")
        assert ask(['Keep this "icloud" remote?', "y) Yes this is OK (default)",
                    "e) Edit this remote", "d) Delete this remote"]) == "y"
        sys.exit(0)
    if "copy" in args:
        unlock()
        if scenario.get("expired"):
            print(json.dumps({"level": "error", "msg": "Failed to create file system: "
                              "trust token expired, please reauth"}), flush=True)
            sys.exit(1)
        dest = args[args.index("copy") + 2]
        for index in range(scenario.get("new", 0)):
            os.makedirs(os.path.join(dest, "Documents"), exist_ok=True)
            with open(os.path.join(dest, "Documents", f"file{index}.txt"), "w") as out:
                out.write("x" * 10)
            print(json.dumps({"level": "info", "msg": "Copied (new)",
                              "object": f"Documents/file{index}.txt"}), flush=True)
        print(json.dumps({"level": "debug", "msg": "a debug line"}), flush=True)
        for index in range(scenario.get("errors", 0)):
            print(json.dumps({"level": "error", "msg": "corrupted on transfer: sizes "
                              "differ src() 325793 vs dst() 306618",
                              "object": f"Keynote/deck{index}.key"}), flush=True)
        print(json.dumps({"level": "notice", "msg": "stats", "stats": {
            "transfers": scenario.get("new", 0), "checks": scenario.get("present", 0),
            "errors": scenario.get("errors", 0)}}), flush=True)
        sys.exit(1 if scenario.get("errors") else 0)
    sys.exit(2)
    ''').lstrip()

FAKE_VDIRSYNCER = textwrap.dedent(r'''
    #!PYTHON
    """A stand-in for vdirsyncer 0.21.0: its password prompt and its log."""
    import json, os, re, sys

    args = sys.argv[1:]
    conf = args[args.index("--config") + 1]
    session = os.path.dirname(conf)
    scenario = json.load(open(os.path.join(session, "scenario.json")))
    text = open(conf).read()
    seen = os.path.join(session, "seen.json")
    calls = json.load(open(seen)) if os.path.exists(seen) else []
    calls.append({"argv": sys.argv, "env": dict(os.environ), "config": text})
    json.dump(calls, open(seen, "w"))
    sys.stderr.write("Warning: Password input may be echoed.\n")
    sys.stderr.write("iCloud app-specific password: ")
    sys.stderr.flush()
    given = sys.stdin.readline().rstrip("\n")
    if given != scenario["password"]:
        print("error: Unknown error occurred: 401, message='Unauthorized'", flush=True)
        sys.exit(1)
    command, pair = args[-2], args[-1]
    local = re.search(r'^path = "([^"]+)"', text, re.M).group(1)
    ext = re.search(r'fileext = "([^"]+)"', text).group(1)
    if command == "discover":
        print("Discovering collections for pair " + pair, flush=True)
        print(pair + "_remote:", flush=True)
        for ident, name in scenario.get("collections", []):
            print('  - "%s" ("%s")' % (ident, name), flush=True)
            os.makedirs(os.path.join(local, ident), exist_ok=True)
        sys.exit(0)
    for ident, _name in scenario.get("collections", []):
        for index in range(scenario.get("items", 0)):
            with open(os.path.join(local, ident, f"item{index}{ext}"), "w") as out:
                out.write("BEGIN:VCARD\nEND:VCARD\n")
            print(f"Copying (uploading) item item{index} to {pair}_local/{ident}", flush=True)
    sys.exit(0)
    ''').lstrip()


def _script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(body.replace("PYTHON", sys.executable))
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(pr, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(drive, "CODE_POLL_SECONDS", 0.05)


def _job(tmp_path, kind, action):
    account = tmp_path / "storage" / "cloud-photos" / "icloud-0000abcd"
    session = tmp_path / "state" / "sessions" / "icloud-0000abcd" / kind
    session.mkdir(parents=True)
    (account / kind).mkdir(parents=True)
    return {
        "run_id": str(uuid.uuid4()), "action": action, "kind": kind,
        "apple_id": "me@example.com", "dir_name": "icloud-0000abcd",
        "storage_path": str(tmp_path / "storage"), "account_dir": str(account),
        "directory": str(account / kind), "earlier": str(account / "drive-earlier"),
        "session_dir": str(session),
    }  # fmt: skip


def _scenario(job, **values):
    values.setdefault("password", PASSWORD)
    values.setdefault("apple_id", job["apple_id"])
    values.setdefault("code", CODE)
    with open(
        os.path.join(job["session_dir"], "scenario.json"), "w", encoding="utf-8"
    ) as handle:
        json.dump(values, handle)


def _seen(job):
    with open(os.path.join(job["session_dir"], "seen.json"), encoding="utf-8") as h:
        return json.load(h)


class _Server:
    def __init__(self, codes=(CODE,)):
        self.asked = []
        self.codes = list(codes)
        self.code_asks = 0
        self.progress = []

    async def secret(self, which):
        self.asked.append(which)
        return {"password": PASSWORD, "drive_key": KEY,
                "app_password": APP_PASSWORD}[which]  # fmt: skip

    async def code(self):
        self.code_asks += 1
        return (
            None if self.code_asks < 2 else (self.codes.pop(0) if self.codes else None)
        )

    async def report(self, data):
        self.progress.append(data)


def _drive(executable, job, server):
    return asyncio.run(drive.run(executable, job, secret=server.secret,
                                 code=server.code, progress=server.report))  # fmt: skip


def _no_secret_anywhere(job, outcome, server):
    blob = json.dumps(_seen(job)) + json.dumps(outcome) + json.dumps(server.progress)
    for secret in (PASSWORD, KEY, APP_PASSWORD):
        assert secret not in blob


# --- Drive ------------------------------------------------------------------------


def test_drive_sign_in_answers_every_question_on_stdin(tmp_path):
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "connect")
    _scenario(job)
    server = _Server()
    outcome = _drive(rclone, job, server)
    assert outcome["status"] == "ok", outcome
    assert sorted(set(server.asked)) == ["drive_key", "password"]
    assert server.asked.count("drive_key") == 1  # fetched once, held for the job
    assert server.code_asks >= 2 and any(
        p["phase"] == "waiting_code" for p in server.progress
    )
    _no_secret_anywhere(job, outcome, server)
    with open(os.path.join(job["session_dir"], "rclone.conf"), encoding="utf-8") as h:
        assert h.read().startswith("ENC:")  # encrypted with the run's key
    for call in _seen(job):
        assert "--ask-password" in call["argv"]
        assert not any(t in kind_layout.DELETING_COMMANDS for t in call["argv"])


def test_drive_download_needs_only_the_key_and_never_deletes(tmp_path):
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "download")
    with open(
        os.path.join(job["session_dir"], "rclone.conf"), "w", encoding="utf-8"
    ) as handle:
        handle.write("ENC:" + KEY + "\n")
    _scenario(job, new=3, present=7)
    server = _Server()
    outcome = _drive(rclone, job, server)
    assert outcome["status"] == "ok", outcome
    assert server.asked == ["drive_key"]
    assert (outcome["downloaded"], outcome["present"], outcome["failed"]) == (3, 7, 0)
    argv = _seen(job)[0]["argv"]
    assert argv[argv.index("copy") + 1] == "icloud:"
    assert (
        "--backup-dir" in argv
        and "drive-earlier" in argv[argv.index("--backup-dir") + 1]
    )
    assert "a debug line" not in outcome["detail"]
    _no_secret_anywhere(job, outcome, server)


def test_a_running_drive_copy_tells_the_server_it_is_alive(tmp_path, monkeypatch):
    """rclone's stats lines become progress: before, a Drive copy sent none,
    so one longer than the server's silence limit was failed as stuck."""
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "download")
    with open(
        os.path.join(job["session_dir"], "rclone.conf"), "w", encoding="utf-8"
    ) as handle:
        handle.write("ENC:" + KEY + "\n")
    _scenario(job, new=3, present=7)
    server = _Server()
    assert _drive(rclone, job, server)["status"] == "ok"
    alive = [p for p in server.progress if p["phase"] == "downloading"]
    assert alive and alive[-1]["present"] == 7
    _no_secret_anywhere(job, {}, server)


def test_a_drive_download_that_failed_some_files_is_a_good_run(tmp_path):
    """rclone exits 1 when any file fails: production's first Drive run
    copied 455 of 458 files and read "Failed" (2026-12-03)."""
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "download")
    with open(
        os.path.join(job["session_dir"], "rclone.conf"), "w", encoding="utf-8"
    ) as handle:
        handle.write("ENC:" + KEY + "\n")
    _scenario(job, new=455, present=0, errors=3)
    outcome = _drive(rclone, job, _Server())
    assert outcome["status"] == "ok" and outcome["reason"] == "some_failed", outcome
    assert (outcome["downloaded"], outcome["failed"]) == (455, 3)
    assert outcome["exit_code"] == 1
    # iCloud serves packages (Keynote, Pages, .abbu) zipped at another size.
    assert "--ignore-size" in _seen(job)[0]["argv"]


def test_an_expired_drive_sign_in_is_needs_sign_in(tmp_path):
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "download")
    with open(
        os.path.join(job["session_dir"], "rclone.conf"), "w", encoding="utf-8"
    ) as handle:
        handle.write("ENC:" + KEY + "\n")
    _scenario(job, expired=True)
    outcome = _drive(rclone, job, _Server())
    assert outcome["status"] == "needs_sign_in" and outcome["reason"] == "auth_failed"


def test_a_wrong_code_or_password_is_needs_sign_in(tmp_path):
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "connect")
    _scenario(job, code="654321")
    assert _drive(rclone, job, _Server())["reason"] == "code_rejected"
    job = _job(tmp_path / "b", "drive", "connect")
    _scenario(job, password="other")
    outcome = _drive(rclone, job, _Server())
    assert outcome["status"] == "needs_sign_in" and outcome["reason"] == "auth_failed"


def test_an_unknown_question_stops_the_run(tmp_path):
    rclone = _script(tmp_path, "rclone", FAKE_RCLONE)
    job = _job(tmp_path, "drive", "connect")
    _scenario(job, questions=["something_new"])
    outcome = _drive(rclone, job, _Server())
    assert outcome["status"] == "failed" and outcome["reason"] == "unexpected_prompt"


@pytest.mark.parametrize(
    "token",
    [
        "sync",
        "move",
        "--delete-after",
        "--delete-excluded",
        "purge",
        "--max-delete=1",
        "bisync",
    ],
)
def test_any_command_line_that_could_delete_is_refused(token):
    with pytest.raises(layout.LayoutError):
        kind_layout.refuse_deleting(["rclone", "copy", "icloud:", "/x", token])


# --- Contacts and Calendars --------------------------------------------------------


def _dav(executable, job, server):
    return asyncio.run(dav.run(executable, job, secret=server.secret,
                               progress=server.report))  # fmt: skip


def test_contacts_come_one_way_with_the_app_password_on_stdin(tmp_path):
    vdirsyncer = _script(tmp_path, "vdirsyncer", FAKE_VDIRSYNCER)
    job = _job(tmp_path, "contacts", "download")
    _scenario(job, password=APP_PASSWORD, collections=[["card", "Contacts"]], items=4)
    server = _Server()
    outcome = _dav(vdirsyncer, job, server)
    assert outcome["status"] == "ok", outcome
    assert server.asked == ["app_password"]  # once per job, two processes
    assert outcome["downloaded"] == 4 and outcome["items_local"] == 4
    assert outcome["details"]["collections"] == ["Contacts"]
    calls = _seen(job)
    assert [c["argv"][-2] for c in calls] == ["discover", "sync"]
    config = calls[0]["config"]
    for line in (
        "read_only = true",
        "no_delete = true",
        'conflict_resolution = "a wins"',
        'collections = ["from a"]',
        "https://contacts.icloud.com/",
    ):
        assert line in config
    _no_secret_anywhere(job, outcome, server)


def test_a_check_only_discovers(tmp_path):
    vdirsyncer = _script(tmp_path, "vdirsyncer", FAKE_VDIRSYNCER)
    job = _job(tmp_path, "calendars", "check")
    _scenario(
        job, password=APP_PASSWORD, collections=[["home", "Home"], ["work", "Work"]]
    )
    outcome = _dav(vdirsyncer, job, _Server())
    assert outcome["status"] == "ok"
    assert [c["argv"][-2] for c in _seen(job)] == ["discover"]
    assert outcome["details"]["collections"] == ["Home", "Work"]
    # codeql[py/incomplete-url-substring-sanitization] a test assertion on text the code produced, not a URL check
    assert "caldav.icloud.com" in _seen(job)[0]["config"]


def test_a_refused_app_password_is_needs_sign_in(tmp_path):
    vdirsyncer = _script(tmp_path, "vdirsyncer", FAKE_VDIRSYNCER)
    job = _job(tmp_path, "contacts", "download")
    _scenario(job, password="something-else")
    outcome = _dav(vdirsyncer, job, _Server())
    assert outcome["status"] == "needs_sign_in"
    assert outcome["reason"] == "app_password_rejected"


def test_the_job_checks_what_the_server_sent(tmp_path):
    state = tmp_path / "state"
    (state / "backup").mkdir(parents=True)
    (state / "backup" / "policies.json").write_text(
        json.dumps({"p": {"role": "storage", "mount_point": str(tmp_path / "storage")}})
    )
    base = {"run_id": str(uuid.uuid4()), "kind": "contacts", "action": "download",
            "apple_id": "me@example.com", "dir_name": "icloud-0000abcd",
            "storage_path": str(tmp_path / "storage")}  # fmt: skip

    def read(path):
        try:
            with open(path, encoding="utf-8") as handle:
                return handle.read()
        except OSError:
            return None

    job = kind_layout.kind_job(base, str(state), read, kind_layout.DAV_KINDS)
    assert job["directory"].endswith("cloud-photos/icloud-0000abcd/contacts")
    assert job["session_dir"].endswith("sessions/icloud-0000abcd/contacts")
    for bad in ({"kind": "drive"}, {"action": "sync"}, {"dir_name": "../x"},
                {"storage_path": "/elsewhere"}):  # fmt: skip
        with pytest.raises(layout.LayoutError):
            kind_layout.kind_job(
                {**base, **bad}, str(state), read, kind_layout.DAV_KINDS
            )


# --- Notes --------------------------------------------------------------------------


def _plist(home, apple_id, services):
    import plistlib  # noqa: PLC0415

    path = home / notes.ACCOUNTS_PLIST
    path.parent.mkdir(parents=True)
    accounts = [{"AccountID": apple_id,
                 "Services": [{"Name": n, "Enabled": on} for n, on in services]}]  # fmt: skip
    path.write_bytes(plistlib.dumps({"Accounts": accounts}))


def test_notes_need_a_user_signed_in_with_notes_on(tmp_path):
    users = tmp_path / "Users"
    _plist(users / "judy", "judy@example.com", [("NOTES", False), ("MAIL", True)])
    _plist(users / "bryan", "me@example.com", [("NOTES", True)])
    assert notes.find_user("ME@example.com", str(users))[0] == "bryan"
    with pytest.raises(notes.NotesRefused) as off:
        notes.find_user("judy@example.com", str(users))
    assert off.value.reason == "notes_not_synced"
    with pytest.raises(notes.NotesRefused) as nobody:
        notes.find_user("someone@example.com", str(users))
    assert nobody.value.reason == "not_signed_in"


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads all"
)
def test_notes_kept_from_the_agent_ask_for_full_disk_access(tmp_path):
    home = tmp_path / "bryan"
    container = home / notes.CONTAINER
    container.mkdir(parents=True)
    container.chmod(0)
    try:
        with pytest.raises(notes.NotesRefused) as refused:
            notes.container_of(str(home))
        assert refused.value.reason == "full_disk_access"
        assert "Full Disk Access" in str(refused.value)
    finally:
        container.chmod(0o700)


def _note(note_id, title, account="iCloud", locked=False, folder="Notes/Family"):
    return SimpleNamespace(
        note_id=note_id, title=title, content=f"text of {title}",
        creation_date="2026-11-01", modification_date="2026-11-02",
        tags=["home"], attachments=[], is_password_protected=locked,
        account=SimpleNamespace(name=account),
        folder=SimpleNamespace(get_path=lambda: folder),
    )  # fmt: skip


def test_the_helper_exports_icloud_notes_and_leaves_locked_ones_out(tmp_path):
    parser = SimpleNamespace(notes=[
        _note(1, "Groceries"), _note(2, "Secret", locked=True),
        _note(3, "Local only", account="On My Mac"), _note(4, "a/b: c"),
    ])  # fmt: skip
    out = tmp_path / "out"
    summary = notes_export_helper.export(parser, str(out), str(tmp_path))
    assert (summary["notes"], summary["locked"], summary["written"]) == (2, 1, 2)
    page = out / "Notes" / "Family" / "Groceries (1).md"
    assert "text of Groceries" in page.read_text()
    assert not any("Local only" in p.name for p in (out / "Notes" / "Family").iterdir())
    again = notes_export_helper.export(parser, str(out), str(tmp_path))
    assert again["written"] == 0  # unchanged notes are not written again


class _Attachment:
    def __init__(self, name):
        self.id, self.name, self.saved = 7, name, []

    def get_suggested_filename(self):
        return self.name

    def save_attachment(self, target, notes_container_path=None):
        assert notes_container_path
        self.saved.append(target)
        with open(target, "wb") as handle:
            handle.write(b"x")
        return True


@pytest.mark.parametrize(
    "title, folder, attachment",
    [
        ("../../../escaped", "Notes", "a.txt"),
        ("..", "../../..", ".."),
        ("evil\x00name/../../x", "Notes/../../../etc", "../../x\x00y"),
        ("/etc/passwd", "/etc", "/etc/shadow"),
        ("..\\..\\x", "..\\..", "..\\x"),
    ],
)
def test_the_export_writes_nothing_outside_its_root(
    tmp_path, title, folder, attachment
):
    out = tmp_path / "a" / "b" / "out"
    note = _note("../../9", title, folder=folder)
    note.attachments = [_Attachment(attachment)]
    summary = notes_export_helper.export(
        SimpleNamespace(notes=[note]), str(out), str(tmp_path)
    )
    assert summary["written"] == 1 and summary["attachments"] == 1
    root = os.path.realpath(out)
    written = [os.path.join(base, n) for base, _d, names in os.walk(tmp_path)
               for n in names]  # fmt: skip
    assert written and all(path.startswith(root + os.sep) for path in written)
    assert all(saved.startswith(root + os.sep) for saved in note.attachments[0].saved)


def test_the_export_refuses_a_path_through_a_link_out(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "Notes").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        notes_export_helper.export(
            SimpleNamespace(notes=[_note(1, "x", folder="Notes")]), str(out), "c"
        )
    assert not list(tmp_path.glob("x*"))


@pytest.mark.parametrize("output", ["relative/out", "/x/../etc", "../out"])
def test_the_export_helper_refuses_an_output_that_is_not_plain_absolute(output, capsys):
    argv = ["--database", "d", "--container", "c", "--output", output]
    assert notes_export_helper.main(argv) == 2
    assert "--output" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["..", ".", "a/b", "a\x00b", "/abs", "", None])
def test_a_safe_name_is_one_plain_component(name):
    text = notes_export_helper.safe(name)
    assert text not in ("", ".", "..")
    assert "/" not in text and "\x00" not in text and "\\" not in text


def test_an_export_reads_a_copy_and_reports_locked_notes(tmp_path):
    container = tmp_path / "container"
    container.mkdir()
    (container / notes.DATABASE).write_bytes(b"sqlite")
    job = {"directory": str(tmp_path / "export" / "icloud-0000abcd")}
    seen = {}

    def run(argv, _timeout):
        seen["argv"] = argv
        database = argv[argv.index("--database") + 1]
        seen["copy"] = os.path.exists(database) and database.startswith(
            str(tmp_path / "scratch")
        )
        return 0, json.dumps({"notes": 5, "written": 2, "locked": 1, "attachments": 3,
                              "attachments_missing": 0, "folders": 2})  # fmt: skip

    (tmp_path / "scratch").mkdir()
    result = notes.export_with("/venv/bin/python", job, str(container), run,
                               str(tmp_path / "scratch"))  # fmt: skip
    assert seen["copy"] and seen["argv"][1] == "-I"
    assert result["status"] == "ok" and result["reason"] == "some_locked"
    assert (result["downloaded"], result["present"], result["items_local"]) == (2, 3, 5)
    assert os.stat(job["directory"]).st_mode & 0o777 == 0o700


# --- the tools --------------------------------------------------------------------------


def _fake_zip(name):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            name[: -len(".zip")] + "/rclone", "#!/bin/sh\necho rclone v1.76.0\n"
        )
    return buffer.getvalue()


def test_rclone_is_checksum_checked_and_marked(tmp_path, monkeypatch):
    name = "rclone-v1.76.0-linux-amd64.zip"
    body = _fake_zip(name)
    monkeypatch.setitem(kind_tools.RCLONE_ZIPS, ("Linux", "x86_64"),
                        (name, hashlib.sha256(body).hexdigest()))  # fmt: skip
    found = kind_tools.install_rclone(
        str(tmp_path),
        lambda argv, _t: (0, "rclone v1.76.0\n- os/version: x"),
        get=lambda url, _limit: body,
        system="Linux",
        machine="x86_64",
    )
    assert found["version"] == "1.76.0" and os.access(found["path"], os.X_OK)

    def read(path):
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    assert kind_tools.installed(str(tmp_path), "rclone", read)["path"] == found["path"]
    assert kind_tools.drive_unavailable_reason(str(tmp_path), read, "Linux") is None
    with pytest.raises(kind_tools.tool.ToolError) as bad:
        kind_tools.install_rclone(str(tmp_path), lambda a, t: (0, ""),
                                  get=lambda url, _l: body + b"x", system="Linux",
                                  machine="x86_64")  # fmt: skip
    assert bad.value.reason == "checksum_mismatch"


def test_each_tool_fails_on_its_own(tmp_path):
    def get(url, _limit):
        raise kind_tools.tool.ToolError("download_failed", f"no network for {url}")

    tools = kind_tools.install_storage_tools(str(tmp_path), lambda a, t: (0, ""), get)
    assert tools["rclone"]["reason"] in ("download_failed", "wrong_platform")
    assert tools["vdirsyncer"]["reason"] in ("download_failed", "no_python")


def test_where_each_kind_can_run():
    def read(_path):
        return None

    assert kind_tools.drive_unavailable_reason("/x", read, "Darwin") == "wrong_platform"
    assert kind_tools.drive_unavailable_reason("/x", read, "Linux") == "missing_tool"
    assert kind_tools.dav_unavailable_reason("/x", read, "Windows") == "wrong_platform"
    assert kind_tools.notes_unavailable_reason(None, "Linux") == "wrong_platform"
    assert kind_tools.notes_unavailable_reason(None, "Darwin") is None


def test_photos_counting_skips_the_other_kinds(tmp_path):
    account = tmp_path / "icloud-0000abcd"
    (account / "2026" / "11").mkdir(parents=True)
    (account / "2026" / "11" / "IMG_1.HEIC").write_bytes(b"x" * 10)
    for kind in kind_layout.KIND_DIRS:
        (account / kind).mkdir()
        (account / kind / "f.txt").write_bytes(b"y" * 100)
    assert operations.library_size(str(account)) == (1, 10)


def test_a_drive_run_without_rclone_is_refused(tmp_path):
    state = tmp_path / "state"
    (state / "backup").mkdir(parents=True)
    (state / "backup" / "policies.json").write_text(
        json.dumps({"p": {"role": "storage", "mount_point": str(tmp_path / "storage")}})
    )
    ops = operations.CloudBackupOperations(SimpleNamespace(), str(state))
    answer = asyncio.run(ops.kinds.cloud_drive_run({
        "run_id": str(uuid.uuid4()), "kind": "drive", "action": "download",
        "apple_id": "me@example.com", "dir_name": "icloud-0000abcd",
        "storage_path": str(tmp_path / "storage"),
    }))  # fmt: skip
    assert answer == {
        "success": False,
        "reason": "missing_tool",
        "error": "rclone is not installed: press Enable iCloud backup again",
    }
