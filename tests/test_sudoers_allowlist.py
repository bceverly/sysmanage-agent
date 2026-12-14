# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every package's sudoers file against the one allowlist (ROADMAP 28.16).

``core/sudo_allowlist.py`` names every path the agent may run through
``sudo -n`` on each unprivileged build; ``elevate`` prefixes sudo only for a
program on it.  These tests fail when a sudoers file lacks a rule the list
needs (the call would be refused on that build) or grants one the list does
not name (a rule nothing uses), when a path is in the wrong place for its OS,
when a grant's program is named by no call site, and when a file does not
parse -- with visudo itself where it is installed, and with the sudo-rs
restriction on wildcards inside a word."""

import re
import shutil
import subprocess  # nosec B404
from pathlib import Path

import pytest

from src.sysmanage_agent.core.sudo_allowlist import (
    DOAS_FILE,
    DOAS_GRANTS,
    ENGINE_TOOLS,
    SUDO_TOOLS,
    SUDOERS_FILES,
    SUDOERS_GRANTS,
    tool_name,
)

ROOT = Path(__file__).resolve().parent.parent
FAMILIES = sorted(SUDOERS_FILES)
LINUX = ("arch", "debian", "rhel", "suse")

# Where a granted program may live, per OS.
_LINUX_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/sbin/",
               "/snap/bin/", "/opt/")  # fmt: skip
_ALLOWED_DIRS = {
    **{family: _LINUX_DIRS for family in LINUX},
    "freebsd": ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/",
                "/usr/local/sbin/"),  # fmt: skip
    "netbsd": ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/pkg/bin/",
               "/usr/pkg/sbin/", "/usr/local/sbin/", "/etc/rc.d/"),  # fmt: skip
}

# Base-system programs whose BSD location is fixed (a rule at the Linux path
# would never match there).
_BSD_BASE = {
    "freebsd": {"hostname": "/bin/hostname", "kill": "/bin/kill", "pw": "/usr/sbin/pw",
                "ntpdate": "/usr/sbin/ntpdate", "service": "/usr/sbin/service",
                "sysrc": "/usr/sbin/sysrc", "pfctl": "/sbin/pfctl", "ipfw": "/sbin/ipfw"},
    "netbsd": {"hostname": "/bin/hostname", "kill": "/bin/kill", "userdel": "/usr/sbin/userdel",
               "groupadd": "/usr/sbin/groupadd", "tee": "/usr/bin/tee",
               "ntpdate": "/usr/sbin/ntpdate", "npfctl": "/usr/sbin/npfctl"},
}  # fmt: skip

_TAGS = re.compile(r"^(?:[A-Z_]+:\s*)+")
# A comma separates two commands only when the next one starts with a path or
# an alias name; commas inside a regular expression ({1,2}) do not.
_SPEC_SPLIT = re.compile(r"(?<!\\),(?=\s*(?:/|[A-Z][A-Z0-9_]*\b|$))")
_RULE = re.compile(r"^\S+\s+\S+\s*=\s*(?:\([^)]*\)\s*)?(.*)$")


def _logical_lines(text):
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def _specs(body):
    return [spec.strip() for spec in _SPEC_SPLIT.split(body) if spec.strip()]


def _command_specs(family):
    """Every command spec the file grants, aliases expanded."""
    text = (ROOT / SUDOERS_FILES[family]).read_text(encoding="utf-8")
    aliases, specs = {}, []
    for line in _logical_lines(text):
        if line.startswith("Defaults"):
            continue
        if line.startswith("Cmnd_Alias"):
            name, _sep, rest = line[len("Cmnd_Alias") :].partition("=")
            aliases[name.strip()] = _specs(rest)
            continue
        match = _RULE.match(line)
        assert match, (family, line)
        specs.extend(_specs(_TAGS.sub("", match.group(1).strip())))
    expanded = []
    for spec in specs:
        expanded.extend(aliases.get(spec.split()[0], [spec]))
    return expanded


def _granted_paths(family):
    return {spec.split()[0] for spec in _command_specs(family)}


@pytest.mark.parametrize("family", FAMILIES)
def test_the_file_grants_every_path_the_allowlist_needs(family):
    missing = SUDOERS_GRANTS[family] - _granted_paths(family)
    assert not missing, (
        f"{SUDOERS_FILES[family]} lacks a rule for {sorted(missing)}: add one "
        "(or drop the path from core/sudo_allowlist.py if nothing calls it)"
    )


@pytest.mark.parametrize("family", FAMILIES)
def test_the_file_grants_nothing_the_allowlist_does_not_name(family):
    extra = _granted_paths(family) - SUDOERS_GRANTS[family]
    assert not extra, (
        f"{SUDOERS_FILES[family]} grants {sorted(extra)}, which "
        "core/sudo_allowlist.py does not list: add it there or remove the rule"
    )


@pytest.mark.parametrize("family", FAMILIES)
def test_every_granted_path_is_where_that_os_keeps_programs(family):
    wrong = [
        p for p in SUDOERS_GRANTS[family] if not p.startswith(_ALLOWED_DIRS[family])
    ]
    assert not wrong, (family, wrong)


@pytest.mark.parametrize("family", sorted(_BSD_BASE))
def test_bsd_base_programs_are_granted_at_their_bsd_path(family):
    granted = SUDOERS_GRANTS[family]
    for tool, path in _BSD_BASE[family].items():
        assert path in granted, (family, tool, path)


def test_every_granted_program_is_named_by_a_call_site_or_the_engines():
    src = ROOT / "src"
    text = "\n".join(
        p.read_text(encoding="utf-8")
        for p in src.rglob("*.py")
        if p.name != "sudo_allowlist.py"
    )
    unused = [
        tool
        for tool in sorted(SUDO_TOOLS - ENGINE_TOOLS - {"rc.d"})
        if not re.search(r"([\"']|/)" + re.escape(tool) + r"([\"']|\s)", text)
    ]
    assert not unused, f"granted but never called: {unused}"
    assert ENGINE_TOOLS <= SUDO_TOOLS


def test_the_openbsd_doas_file_permits_exactly_the_doas_list():
    text = (ROOT / DOAS_FILE).read_text(encoding="utf-8")
    permitted = set(re.findall(r"^permit\s.*?\bcmd\s+(\S+)", text, re.M))
    assert permitted == set(DOAS_GRANTS), (
        sorted(permitted - DOAS_GRANTS),
        sorted(DOAS_GRANTS - permitted),
    )


def test_tool_names_match_how_the_runner_sees_an_argv():
    assert tool_name("/usr/sbin/useradd") == "useradd"
    assert tool_name("/etc/rc.d/sshd") == "rc.d"
    assert tool_name("hostnamectl") == "hostnamectl"
    assert "/etc/rc.d/*" in SUDOERS_GRANTS["netbsd"]


@pytest.mark.parametrize("family", LINUX)
def test_linux_files_use_no_wildcard_inside_a_word(family):
    """sudo-rs (Ubuntu's default sudo) rejects a ``*`` that is not a whole
    argument, and one bad line invalidates the WHOLE file."""
    for spec in _command_specs(family):
        for word in spec.split()[1:]:
            assert "*" not in word or word == "*", (family, spec)


@pytest.mark.parametrize("family", LINUX)
def test_linux_files_use_no_regular_expressions(family):
    """sudo-rs has no ``^...$`` regular-expression arguments (BSD sudo does)."""
    for spec in _command_specs(family):
        assert not re.search(r"\s\^", spec), (family, spec)


def _visudo(binary, family):
    path = ROOT / SUDOERS_FILES[family]
    return subprocess.run(  # nosec B603
        [binary, "-c", "-f", str(path)], capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize("family", FAMILIES)
def test_classic_visudo_accepts_the_file(family):
    binary = shutil.which("visudo.ws") or shutil.which("visudo")
    if binary is None:
        pytest.skip("visudo is not installed here")
    result = _visudo(binary, family)
    if "visudo-rs" in (result.stdout + result.stderr) or "rs" in Path(binary).name:
        pytest.skip("only sudo-rs's visudo here")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("family", LINUX)
def test_sudo_rs_visudo_accepts_the_linux_files(family):
    binary = shutil.which("visudo")
    if binary is None:
        pytest.skip("visudo is not installed here")
    version = subprocess.run(  # nosec B603
        [binary, "--version"], capture_output=True, text=True, check=False
    )
    if "visudo-rs" not in version.stdout + version.stderr:
        pytest.skip("visudo here is not sudo-rs")
    result = _visudo(binary, family)
    assert result.returncode == 0, result.stdout + result.stderr
