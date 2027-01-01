# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""New root helper rules sections reach an existing rules file on upgrade
(installer/common/agent-helper-crypto, ``upgrade-rules``; 2026-12-26).

No package manager brings a new section into a rules file that exists
(pkgsrc CONF_FILES, FreeBSD and OpenBSD @sample never; dpkg, rpm noreplace,
pacman not once it was edited), so a NetBSD host refused Equip's restate
upgrade for a "package_installs" section it never had.  The helper now adds
a section the file has never had -- newer than the file's own "version" --
with the package's default, keeping every other byte, the old file beside
it; it never touches a section that is there, never brings back one the
admin removed, and leaves a file without a version alone."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import io
import json
import os
from pathlib import Path

import pytest

from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "installer" / "common" / "agent-helper.json"

# A NetBSD host's file as it was on 2026-12-26: version 1, edited, without
# the two sections added since (package_installs, malware_scan).
OLD = """{
  "comment": "rules",
  "version": 1,
  "playbooks": {"signed": true, "pin_on_first_use": true},
  "plan_steps": {"enabled": false, "deny_prefixes": ["/srv/secret"], "max_timeout": 60},
  "agent_files": {"enabled": true}
}
"""


@pytest.fixture
def crypto(helper):
    return helper.load_crypto()


@pytest.fixture
def rules_file(helper, tmp_path):
    folder = tmp_path / "etc"
    folder.mkdir(mode=0o755)
    path = folder / "sysmanage-agent-helper.json"
    path.write_text(OLD, encoding="utf-8")
    path.chmod(0o644)
    helper.RULES["path"] = str(path)
    return path


def _backups(path):
    return sorted(p for p in path.parent.iterdir() if ".bak-" in p.name)


def test_the_shipped_example_is_the_current_version_with_every_new_section(crypto):
    example = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    assert example["version"] == crypto["RULES_VERSION"]
    assert (
        max(since for since, _ in crypto["NEW_SECTIONS"].values()) == example["version"]
    )
    for name, (_since, default) in crypto["NEW_SECTIONS"].items():
        assert example[name] == default, name


def test_the_parts_refusal_examples_match_the_defaults_added(helper):
    for part, name in (("plan", "package_installs"), ("files", "malware_scan")):
        sections = helper.load_part(part)["SECTIONS"]
        default = helper.load_crypto()["NEW_SECTIONS"][name][1]
        assert {k: v for k, v in default.items() if k != "comment"} == sections[name]


def test_an_old_file_gets_the_new_sections_and_keeps_every_byte(crypto, rules_file):
    rules, added, backup = crypto["upgrade_rules"](str(rules_file), now=1798243200)
    assert added == ["malware_scan", "package_installs"]
    text = rules_file.read_text(encoding="utf-8")
    assert backup == f"{rules_file}.bak-20261226T000000Z"
    assert Path(backup).read_text(encoding="utf-8") == OLD
    # Every line the admin wrote is still there, as written (the version aside).
    for line in OLD.splitlines()[:-1]:
        if '"version"' not in line:
            assert line.rstrip(",") in text, line
    assert rules["version"] == 2 and rules["package_installs"]["enabled"] is True
    assert rules["package_installs"]["max_bytes"] == 1073741824
    assert rules["plan_steps"] == {"enabled": False, "deny_prefixes": ["/srv/secret"],
                                   "max_timeout": 60}  # fmt: skip
    assert json.loads(text) == rules
    assert oct(rules_file.stat().st_mode & 0o777) == "0o644"
    assert not [p for p in rules_file.parent.iterdir() if ".new-" in p.name]


def test_a_second_run_changes_nothing(crypto, rules_file):
    crypto["upgrade_rules"](str(rules_file))
    after = rules_file.read_bytes()
    _rules, added, backup = crypto["upgrade_rules"](str(rules_file))
    assert added == [] and backup is None and rules_file.read_bytes() == after
    assert len(_backups(rules_file)) == 1


def test_a_section_the_admin_removed_stays_removed(crypto, rules_file):
    crypto["upgrade_rules"](str(rules_file))
    rules = json.loads(rules_file.read_text(encoding="utf-8"))
    del rules["package_installs"]
    rules_file.write_text(json.dumps(rules, indent=2), encoding="utf-8")
    _rules, added, _backup = crypto["upgrade_rules"](str(rules_file))
    assert added == [] and "package_installs" not in json.loads(rules_file.read_text())


def test_a_section_that_is_off_stays_off(crypto, rules_file):
    rules_file.write_text(OLD.replace('"agent_files"', '"package_installs": {"enabled": false},'
                                      '\n  "agent_files"'), encoding="utf-8")  # fmt: skip
    rules, added, _backup = crypto["upgrade_rules"](str(rules_file))
    assert added == ["malware_scan"] and rules["package_installs"] == {"enabled": False}


@pytest.mark.parametrize("version", [None, "1", True, 1.0])
def test_a_file_without_an_integer_version_is_left_alone(crypto, rules_file, version):
    rules = json.loads(OLD)
    if version is None:
        del rules["version"]
    else:
        rules["version"] = version
    rules_file.write_text(json.dumps(rules), encoding="utf-8")
    before = rules_file.read_bytes()
    assert crypto["upgrade_rules"](str(rules_file))[1] == []
    assert rules_file.read_bytes() == before and not _backups(rules_file)


def test_a_nested_version_key_is_never_rewritten(crypto, rules_file):
    rules_file.write_text(OLD.replace('"signed": true', '"signed": true, "version": 1'),
                          encoding="utf-8")  # fmt: skip
    before = rules_file.read_bytes()
    with pytest.raises(ValueError):
        crypto["upgrade_rules"](str(rules_file))
    assert rules_file.read_bytes() == before


def test_an_untrusted_rules_file_is_never_changed(crypto, helper, rules_file):
    rules_file.chmod(0o666)
    before = rules_file.read_bytes()
    with pytest.raises(helper.Refused):
        crypto["upgrade_rules"](str(rules_file))
    assert crypto["upgrade_quietly"](str(rules_file)) == {}
    assert rules_file.read_bytes() == before and not _backups(rules_file)


def test_with_sections_on_an_empty_object(crypto):
    text = '{"version": 1}\n'
    new = crypto["with_sections"](text, {"version": 1}, {"swap": {"enabled": True}})
    assert json.loads(new) == {"version": 2, "swap": {"enabled": True}}
    assert new.endswith("}\n")


def test_with_sections_refuses_a_file_that_is_not_one_object(crypto):
    with pytest.raises(ValueError):
        crypto["with_sections"]('{"version": 1} // x', {"version": 1}, {"a": {}})


# ---------------------------------------------------- the request that needs it


def test_a_request_needing_a_new_section_adds_it_and_goes_on(helper, rules_file):
    rules = json.loads(OLD)
    value = helper.require_section(rules, "package_installs", {"enabled": True})
    assert value["enabled"] is True and value["max_timeout"] == 3600
    assert rules["version"] == 2 and "malware_scan" in rules
    assert "package_installs" in json.loads(rules_file.read_text(encoding="utf-8"))


def test_a_request_for_a_removed_section_is_still_refused(helper, rules_file):
    rules = json.loads(OLD)
    with pytest.raises(helper.Refused) as caught:
        helper.require_section(rules, "swap", {"enabled": True})
    assert caught.value.code == "rules_section_missing"


def test_a_request_with_hand_written_rules_never_touches_the_file(helper, rules_file):
    before = rules_file.read_bytes()
    with pytest.raises(helper.Refused) as caught:
        helper.require_section({"playbooks": {}}, "package_installs", {"enabled": True})
    assert caught.value.code == "rules_section_missing"
    assert rules_file.read_bytes() == before


def test_the_request_still_refuses_when_the_file_cannot_be_changed(helper, rules_file):
    rules_file.chmod(0o666)
    with pytest.raises(helper.Refused) as caught:
        helper.require_section(json.loads(OLD), "package_installs", {"enabled": True})
    assert caught.value.code == "rules_section_missing"


# ----------------------------------------------- ``upgrade-rules`` from a package


def test_upgrade_rules_command(helper, rules_file, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "platform_paths",
                        lambda system=None: (str(rules_file), str(tmp_path / "state")))  # fmt: skip
    assert helper.main(["upgrade-rules"]) == 0
    out = capsys.readouterr().out
    assert "added malware_scan, package_installs" in out and ".bak-" in out
    assert helper.main(["upgrade-rules"]) == 0
    assert "has every section" in capsys.readouterr().out


def test_upgrade_rules_needs_root(helper, monkeypatch, capsys):
    monkeypatch.setattr(helper.os, "geteuid", lambda: 1000)
    assert helper.main(["upgrade-rules"]) == 1
    assert "only as root" in capsys.readouterr().err


def test_upgrade_rules_reports_a_file_it_cannot_extend(helper, rules_file, tmp_path,
                                                       monkeypatch, capsys):  # fmt: skip
    rules_file.write_text(OLD.replace('"signed": true', '"signed": true, "version": 1'),
                          encoding="utf-8")  # fmt: skip
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "platform_paths",
                        lambda system=None: (str(rules_file), str(tmp_path / "state")))  # fmt: skip
    assert helper.main(["upgrade-rules"]) == 1
    assert "could not be extended" in capsys.readouterr().err


@pytest.mark.parametrize("script", [
    "installer/netbsd/+INSTALL",
    "installer/freebsd/post-install.sh",
    "installer/ubuntu/debian/postinst",
    "installer/centos/sysmanage-agent.spec",
    "installer/opensuse/sysmanage-agent.spec",
    "installer/alpine/sysmanage-agent.post-upgrade",
    "packaging/aur/sysmanage-agent.install",
])  # fmt: skip
def test_every_package_upgrade_runs_it(script):
    assert "sysmanage-agent-helper upgrade-rules" in (REPO / script).read_text(
        encoding="utf-8"
    )


def test_the_main_dispatch_never_takes_it_from_sudo(helper, monkeypatch, capsys):
    """sudoers allows only ``request``: ``upgrade-rules`` checks root itself."""
    monkeypatch.setattr(helper.sys, "stdin", io.StringIO(""))
    monkeypatch.setattr(helper.os, "geteuid", lambda: 1000)
    assert helper.main(["upgrade-rules"]) != 0
    capsys.readouterr()
