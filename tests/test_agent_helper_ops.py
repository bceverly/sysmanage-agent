# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper (installer/common/agent-helper) as a security boundary:
its rules file, its command line, and each refusal of the playbook, OpenPGP
key and quarantine requests.  Run as an ordinary user: the helper is told to
trust this user's files as it trusts root's, and gpg is a recording stub."""

# pylint: disable=unused-import  # _helper is a pytest fixture

import io
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from tests.agent_helper_support import _helper  # noqa: F401

# POSIX only; imported this way so Windows can still collect the file and
# apply the skip below (a bare `import pwd` failed collection there).
try:
    import pwd
except ImportError:  # Windows
    pwd = None  # pylint: disable=invalid-name

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")

PLAYBOOK = "- hosts: localhost\n  tasks:\n    - ping:\n"
FPR = "A" * 40


def _write(path, text, mode=0o644):
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


# ------------------------------------------------------------ the rules file


def test_missing_rules_refuse_everything(helper, tmp_path):
    with pytest.raises(helper.Refused) as caught:
        helper.handle_request({"op": "gpg_import"}, str(tmp_path / "none.json"))
    assert caught.value.code == "no_rules"


def test_rules_anyone_else_can_write_are_not_read(helper, tmp_path):
    rules = _write(tmp_path / "rules.json", "{}", 0o666)
    with pytest.raises(helper.Refused) as caught:
        helper.load_rules(str(rules))
    assert caught.value.code == "no_rules"


def test_rules_owned_by_someone_else_are_not_read(helper, tmp_path, monkeypatch):
    rules = _write(tmp_path / "rules.json", "{}")
    monkeypatch.setattr(helper, "TRUSTED_UID", os.getuid() + 1)
    if os.getuid() == 0:
        pytest.skip("root owns everything here")
    with pytest.raises(helper.Refused) as caught:
        helper.load_rules(str(rules))
    assert caught.value.code == "no_rules"


@pytest.mark.parametrize("text", ["not json", "[1, 2]"])
def test_unreadable_rules_are_refused(helper, tmp_path, text):
    rules = _write(tmp_path / "rules.json", text)
    with pytest.raises(helper.Refused) as caught:
        helper.load_rules(str(rules))
    assert caught.value.code == "bad_rules"


def test_an_unknown_op_is_refused(helper, tmp_path):
    rules = _write(tmp_path / "rules.json", "{}")
    with pytest.raises(helper.Refused) as caught:
        helper.handle_request({"op": "shell"}, str(rules))
    assert caught.value.code == "unknown_op"


def test_the_shipped_rules_parse_and_enable_each_op():
    path = os.path.join(os.path.dirname(__file__), "..", "installer", "common")
    with open(os.path.join(path, "agent-helper.json"), encoding="utf-8") as handle:
        rules = json.load(handle)
    assert rules["playbooks"]["signed"] and rules["gpg"]["named_users"]
    assert rules["quarantine"]["enabled"] and "root" in rules["gpg"]["deny_users"]
    assert rules["repositories"]["enabled"] and rules["repositories"]["roots"] == []


# ------------------------------------------------------------ command line


def _main(helper, argv, stdin=b"{}", monkeypatch=None):
    out = io.StringIO()
    monkeypatch.setattr(helper.sys, "stdout", out)
    monkeypatch.setattr(helper.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(stdin)))
    monkeypatch.setattr(helper, "log", lambda *a, **k: None)
    code = helper.main(argv)
    return code, json.loads(out.getvalue())


@pytest.mark.parametrize("argv", [["run"], ["request", "x", "y"], ["other"]])
def test_only_the_one_word_is_accepted(helper, monkeypatch, argv):
    code, answer = _main(helper, argv, monkeypatch=monkeypatch)
    assert code == 64 and answer["code"] == "bad_request"


def test_no_word_is_a_request_on_standard_input(helper, monkeypatch):
    """OpenBSD's doas grants the helper with no arguments (ROADMAP 28.3):
    no word reads the request like ``request`` does (here: not root)."""
    monkeypatch.setattr(helper.os, "geteuid", lambda: 1000)
    code, answer = _main(helper, [], monkeypatch=monkeypatch)
    assert code == 64 and answer["code"] == "not_root"


def test_it_refuses_to_run_unless_root(helper, monkeypatch):
    monkeypatch.setattr(helper.os, "geteuid", lambda: 1000)
    code, answer = _main(helper, ["request"], monkeypatch=monkeypatch)
    assert code == 64 and answer["code"] == "not_root"


@pytest.mark.parametrize("stdin", [b"not json", b"[]", b"x" * 10])
def test_a_request_must_be_a_json_object(helper, monkeypatch, stdin):
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "host_namespace", lambda argv, data=b"": None)
    code, answer = _main(helper, ["request"], stdin, monkeypatch)
    assert code == 64 and answer["code"] == "bad_request"


def test_an_oversized_request_is_refused(helper, monkeypatch):
    monkeypatch.setattr(helper, "MAX_REQUEST", 10)
    with pytest.raises(helper.Refused) as caught:
        helper.read_request(io.BytesIO(b"{" + b" " * 20 + b"}"))
    assert caught.value.code == "bad_request"


def test_every_decision_is_logged_without_secrets(helper, monkeypatch):
    lines = []
    monkeypatch.setattr(helper, "log", lambda *a, **k: lines.append((a, k)))
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "host_namespace", lambda argv, data=b"": None)
    out = io.StringIO()
    monkeypatch.setattr(helper.sys, "stdout", out)
    request = json.dumps({"op": "gpg_import", "armored_key": "SECRET-MATERIAL"})
    monkeypatch.setattr(
        helper.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(request.encode()))
    )
    helper.main(["request"])
    assert lines and lines[-1][0][1] == "refused"
    assert "SECRET-MATERIAL" not in repr(lines)


# ---------------------------------------------------------------- playbooks


def test_playbook_checks(helper):
    with pytest.raises(helper.Refused) as caught:
        helper.check_playbook("  ", 100)
    assert caught.value.code == "empty_playbook"
    with pytest.raises(helper.Refused) as caught:
        helper.check_playbook("x" * 200, 100)
    assert caught.value.code == "too_large"
    for text in ("- delegate_to: db1.example.com", "vars:\n  ansible_connection: ssh",
                 "  ansible_host: 10.0.0.9"):  # fmt: skip
        with pytest.raises(helper.Refused) as caught:
            helper.check_playbook(text, 1000)
        assert caught.value.code == "remote_target"
    assert helper.check_playbook("- delegate_to: localhost\n", 1000)
    assert helper.check_playbook("ansible_connection: local\n", 1000)


def test_a_directory_playbook_must_be_under_a_listed_root_owned_dir(helper, tmp_path):
    books = tmp_path / "books"
    books.mkdir(mode=0o755)
    book = _write(books / "site.yml", PLAYBOOK)
    rules = {"playbooks": {"directories": [str(books)]}}
    assert helper.directory_playbook(rules, {"path": str(book)})[0] == PLAYBOOK
    with pytest.raises(helper.Refused) as caught:
        helper.directory_playbook({"playbooks": {}}, {"path": str(book)})
    assert caught.value.code == "not_allowed_path"
    for path in ("relative.yml", f"{books}/../books/site.yml", 7):
        with pytest.raises(helper.Refused) as caught:
            helper.directory_playbook(rules, {"path": path})
        assert caught.value.code == "bad_path"
    book.chmod(0o666)
    with pytest.raises(helper.Refused) as caught:
        helper.directory_playbook(rules, {"path": str(book)})
    assert caught.value.code == "untrusted_path"


def test_a_symlink_out_of_the_directory_is_refused(helper, tmp_path):
    books = tmp_path / "books"
    books.mkdir(mode=0o755)
    elsewhere = _write(tmp_path / "elsewhere.yml", PLAYBOOK)
    (books / "link.yml").symlink_to(elsewhere)
    rules = {"playbooks": {"directories": [str(books)]}}
    with pytest.raises(helper.Refused) as caught:
        helper.directory_playbook(rules, {"path": str(books / "link.yml")})
    assert caught.value.code == "not_allowed_path"


def _fake_ansible(tmp_path, body):
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o755)
    _write(bindir / "ansible-playbook", "#!/bin/sh\n" + body, 0o755)
    return str(bindir)


def test_the_playbook_runs_pinned_to_this_host_in_a_clean_environment(
    helper, tmp_path, monkeypatch
):
    record = tmp_path / "record"
    bindir = _fake_ansible(tmp_path, (
        f'echo "$@" > {record}\nenv >> {record}\n'
        "cat \"$ANSIBLE_CALLBACK_PLUGINS/sysmanage_json.py\" >/dev/null || exit 9\n"
        'echo \'{"type": "recap", "ok": 1, "changed": 0, "failed": 0, "skipped": 0, "unreachable": 0}\'\n'
    ))  # fmt: skip
    monkeypatch.setattr(helper, "SAFE_PATH", bindir + ":/usr/bin:/bin")
    monkeypatch.setenv("ANSIBLE_BECOME_PASSWORD_FILE", "/tmp/x")
    state = helper.State(str(tmp_path / "state"))
    result = helper.run_playbook({"playbooks": {}}, state, PLAYBOOK, True, 30)
    assert result["exit_code"] == 0 and '"recap"' in result["stdout"]
    text = record.read_text(encoding="utf-8")
    assert "-i localhost, -c local" in text and "--check" in text
    assert "ANSIBLE_BECOME_PASSWORD_FILE" not in text and "ANSIBLE_CONFIG=" in text
    assert not [p for p in os.listdir(state.directory) if p.startswith("run-")]


def test_a_playbook_that_runs_too_long_is_killed(helper, tmp_path, monkeypatch):
    bindir = _fake_ansible(tmp_path, "exec /bin/sleep 30\n")
    monkeypatch.setattr(helper, "SAFE_PATH", bindir)
    state = helper.State(str(tmp_path / "state"))
    with pytest.raises(helper.Refused) as caught:
        helper.run_playbook(
            {"playbooks": {"max_timeout": 1}}, state, PLAYBOOK, False, 99
        )
    assert caught.value.code == "timeout"


def test_no_trusted_ansible_is_refused(helper, tmp_path, monkeypatch):
    bindir = _fake_ansible(tmp_path, "exit 0\n")
    # nosemgrep: insecure-file-permissions -- deliberately world-writable fake binary: the test proves the helper refuses it; codeql[py/overly-permissive-file] a world-writable fake binary on purpose: the test proves the helper refuses it
    os.chmod(os.path.join(bindir, "ansible-playbook"), 0o777)
    monkeypatch.setattr(helper, "SAFE_PATH", bindir)
    state = helper.State(str(tmp_path / "state"))
    with pytest.raises(helper.Refused) as caught:
        helper.run_playbook({}, state, PLAYBOOK, False, 5)
    assert caught.value.code == "no_ansible"


def test_an_untrusted_interpreter_is_not_trusted(helper, tmp_path):
    loose = _write(tmp_path / "python", "", 0o777)
    script = _write(tmp_path / "tool", f"#!{loose}\n", 0o755)
    assert not helper._trusted_interpreter(
        str(script)
    )  # pylint: disable=protected-access
    assert helper._trusted_interpreter("/bin/sh")  # pylint: disable=protected-access


def test_the_embedded_callback_is_the_agents_callback(helper):
    """Same code as operations/ansible_callbacks/sysmanage_json.py (comments
    and docstrings aside): the agent parses what it prints."""
    import ast  # pylint: disable=import-outside-toplevel

    def shape(text):
        tree = ast.parse(text)
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if (
                isinstance(body, list)
                and body
                and isinstance(body[0], ast.Expr)
                and isinstance(getattr(body[0], "value", None), ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                node.body = body[1:] or [ast.Pass()]
        return ast.dump(tree)

    path = os.path.join(os.path.dirname(__file__), "..", "src", "sysmanage_agent",
                        "operations", "ansible_callbacks", "sysmanage_json.py")  # fmt: skip
    with open(path, encoding="utf-8") as handle:
        assert shape(handle.read()) == shape(helper.CALLBACK_SOURCE)


# -------------------------------------------------------------- OpenPGP keys

ME = pwd.getpwuid(os.getuid()) if pwd else None
KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n"


def _gpg_rules(**extra):
    return {"gpg": {"named_users": True, "host_keyring": True, "min_uid": 0,
                    "deny_users": [], **extra}}  # fmt: skip


class Gpg:
    """Records gpg calls; answers a show-only import with ``records``."""

    def __init__(self, records=None, present=True):
        self.calls, self.records, self.present = [], records, present

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        out = b""
        if "show-only" in argv:
            out = (
                self.records or f"pub:-:255:22:X:::::::\nfpr:::::::::{FPR}:\n"
            ).encode()
        code = 0 if "--list-keys" not in argv or self.present else 2
        return subprocess.CompletedProcess(argv, code, out, b"")


@pytest.fixture(name="gpg_tool")
def _gpg_tool(helper, monkeypatch):
    monkeypatch.setattr(helper, "find_tool", lambda names, path=None: "/usr/bin/gpg")


def test_a_public_key_is_imported_into_the_named_users_keyring_as_that_user(
    helper, gpg_tool, monkeypatch
):
    gpg = Gpg()
    monkeypatch.setattr(helper, "log", lambda *a, **k: None)
    answer = helper.op_gpg_import(_gpg_rules(), {"user": ME.pw_name, "armored_key": KEY,
                                                "fingerprint": FPR}, gpg)  # fmt: skip
    assert answer["ok"] and answer["present"]
    argv, kwargs = gpg.calls[1]
    assert argv[-1] == "--import" and kwargs["input"] == KEY.encode()
    assert kwargs["env"]["HOME"] == ME.pw_dir and kwargs["cwd"] == "/"


def test_root_drops_to_the_user_before_gpg_runs(helper, gpg_tool, monkeypatch):
    gpg = Gpg()
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    helper.gpg_as(ME, ["--list-keys"], None, gpg)
    kwargs = gpg.calls[0][1]
    if ME.pw_uid == 0:
        assert "user" not in kwargs
    else:
        assert kwargs["user"] == ME.pw_uid and kwargs["group"] == ME.pw_gid
        assert ME.pw_gid in kwargs["extra_groups"]


@pytest.mark.parametrize(
    "key, records, code",
    [
        # nosemgrep: detected-pgp-private-key-block -- a truncated armor header as test input (no key material), proving it is refused
        ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n", None, "not_public_key"),
        ("no armor at all", None, "not_public_key"),
        (KEY, f"sec:-:255:22:X:::::::\nfpr:::::::::{FPR}:\n", "not_public_key"),
        (
            KEY,
            "pub:-:255:22:X:::::::\nfpr:::::::::" + "B" * 40 + ":\n",
            "fingerprint_mismatch",
        ),
    ],
)
def test_only_the_named_public_key_is_imported(helper, gpg_tool, key, records, code):
    gpg = Gpg(records)
    with pytest.raises(helper.Refused) as caught:
        helper.op_gpg_import(_gpg_rules(), {"user": ME.pw_name, "armored_key": key,
                                           "fingerprint": FPR}, gpg)  # fmt: skip
    assert caught.value.code == code
    assert not [
        c for c in gpg.calls if c[0][-1] == "--import" and "show-only" not in c[0]
    ]


def test_an_oversized_key_is_refused(helper, gpg_tool):
    with pytest.raises(helper.Refused) as caught:
        helper.op_gpg_import(_gpg_rules(max_key_bytes=10), {"user": ME.pw_name,
                             "armored_key": KEY, "fingerprint": FPR}, Gpg())  # fmt: skip
    assert caught.value.code == "not_public_key"


@pytest.mark.parametrize("fpr", [None, "abc", "Z" * 40, "A" * 41, "A" * 40 + "\n"])
def test_a_full_fingerprint_is_required(helper, gpg_tool, fpr):
    with pytest.raises(helper.Refused) as caught:
        helper.op_gpg_remove(
            _gpg_rules(), {"user": ME.pw_name, "fingerprint": fpr}, Gpg()
        )
    assert caught.value.code == "bad_fingerprint"


@pytest.mark.parametrize(
    "rules, user, code",
    [
        ({}, "someone", "op_disabled"),
        ({"gpg": {"host_keyring": True}}, "someone", "op_disabled"),
        ({"gpg": {"named_users": True}}, None, "op_disabled"),
        (None, "-rf", "bad_user"),
        (None, "../etc", "bad_user"),
        (None, "no-such-user-sysmanage", "no_such_user"),
    ],
)
def test_keyring_owner_refusals(helper, rules, user, code):
    with pytest.raises(helper.Refused) as caught:
        helper.key_owner(_gpg_rules() if rules is None else rules, user)
    assert caught.value.code == code


def test_denied_and_system_users_are_refused(helper):
    with pytest.raises(helper.Refused) as caught:
        helper.key_owner(_gpg_rules(deny_users=[ME.pw_name]), ME.pw_name)
    assert caught.value.code == "user_denied"
    with pytest.raises(helper.Refused) as caught:
        helper.key_owner(_gpg_rules(min_uid=ME.pw_uid + 1), ME.pw_name)
    assert caught.value.code == "user_denied"


def test_a_home_the_user_does_not_own_is_refused(helper, monkeypatch, tmp_path):
    entry = SimpleNamespace(pw_name=ME.pw_name, pw_uid=ME.pw_uid + 1, pw_gid=ME.pw_gid,
                            pw_dir=str(tmp_path))  # fmt: skip
    monkeypatch.setattr(helper.pwd, "getpwnam", lambda name: entry)
    with pytest.raises(helper.Refused) as caught:
        helper.key_owner(_gpg_rules(), ME.pw_name)
    assert caught.value.code == "home_not_owned"
    entry.pw_dir = str(tmp_path / "missing")
    with pytest.raises(helper.Refused) as caught:
        helper.key_owner(_gpg_rules(), ME.pw_name)
    assert caught.value.code == "home_not_owned"


def test_the_host_keyring_is_roots(helper):
    assert helper.key_owner(_gpg_rules(), None).pw_uid == 0


def test_a_key_is_removed_and_checked_gone(helper, gpg_tool, monkeypatch):
    monkeypatch.setattr(helper, "log", lambda *a, **k: None)
    gpg = Gpg(present=False)
    answer = helper.op_gpg_remove(_gpg_rules(), {"user": ME.pw_name, "fingerprint": FPR,
                                                "has_private": True}, gpg)  # fmt: skip
    assert answer["ok"] and "--delete-secret-keys" in gpg.calls[0][0]
    still = helper.op_gpg_remove(
        _gpg_rules(), {"user": ME.pw_name, "fingerprint": FPR}, Gpg()
    )
    assert not still["ok"] and still["code"] == "remove_failed"


def test_no_trusted_gpg_is_refused(helper, monkeypatch):
    monkeypatch.setattr(helper, "find_tool", lambda names, path=None: None)
    with pytest.raises(helper.Refused) as caught:
        helper.gpg_as(ME, ["--list-keys"])
    assert caught.value.code == "no_gpg"
