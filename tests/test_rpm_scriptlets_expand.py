# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The RPM scriptlets must not depend on macros the build host may lack.

The published RPMs (el8, el9, azl3, openSUSE/SLES) are built on Ubuntu
with ``rpmbuild --nodeps``.  Ubuntu has no systemd-rpm-macros, so every
``%systemd_*`` line in a scriptlet shipped as a literal command.  In
``%preun`` that was the scriptlet's only command, so it failed with 127:
upgrading or erasing any of those packages failed and left the old version
in the RPM database (lab, 2026-12-22: 3.16.1.24 -> the working tree on
Rocky 9).  These tests read each spec as an Ubuntu builder does (no
``suse_version``, no ``openeuler_version``).
"""

import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
SPECS = [
    "installer/centos/sysmanage-agent.spec",
    "installer/opensuse/sysmanage-agent.spec",
]
SCRIPTLETS = ("%pre", "%post", "%preun", "%postun", "%pretrans", "%posttrans")
SECTION = re.compile(
    r"^%(prep|build|install|check|files|changelog|description|package)\b"
)
# Defined on an Ubuntu builder: the spec's own and rpm's basic macros.
CONDITION = re.compile(r"^%if\s+(!\s*)?0%\{\?(\w+)\}\s*$")


def _scriptlets_as_built_on_ubuntu(text: str) -> dict:
    """{scriptlet: [lines]} with %if 0%{?x} taken as false for every x."""
    out, current, stack = {}, None, []
    for raw in text.splitlines():
        line = raw.strip()
        head = line.split()[0] if line else ""
        if head in SCRIPTLETS:
            current = head
            out.setdefault(current, [])
            continue
        if SECTION.match(line):
            current = None
            continue
        match = CONDITION.match(line)
        if match:
            stack.append(bool(match.group(1)))  # "! 0%{?x}" is true here
            continue
        if line.startswith("%if"):
            stack.append(True)
            continue
        if line == "%else":
            stack[-1] = not stack[-1]
            continue
        if line == "%endif":
            stack.pop()
            continue
        if current and all(stack):
            out[current].append(line)
    return out


@pytest.mark.parametrize("spec", SPECS)
def test_no_scriptlet_runs_a_systemd_or_suse_macro_on_an_ubuntu_build(spec):
    text = (REPO / spec).read_text(encoding="utf-8")
    scriptlets = _scriptlets_as_built_on_ubuntu(text)
    assert {"%post", "%preun", "%postun"} <= set(scriptlets)
    literal = [
        (name, line)
        for name, lines in scriptlets.items()
        for line in lines
        if re.match(r"^%(systemd_|service_)", line)
    ]
    assert not literal, f"{spec}: macro lines shipped literally: {literal}"


@pytest.mark.parametrize("spec", SPECS)
def test_erase_stops_the_agent_and_upgrade_restarts_it(spec):
    scriptlets = _scriptlets_as_built_on_ubuntu(
        (REPO / spec).read_text(encoding="utf-8")
    )
    preun = "\n".join(scriptlets["%preun"])
    postun = "\n".join(scriptlets["%postun"])
    assert 'if [ "$1" -eq 0 ]; then' in preun
    assert "disable --now sysmanage-agent.service" in preun
    assert 'if [ "$1" -ge 1 ]; then' in postun
    assert "try-restart sysmanage-agent.service" in postun


def test_the_condition_reader_sees_the_suse_branch_as_not_taken():
    text = (
        "%preun\n%if 0%{?suse_version}\nsuse-only\n%else\nplain\n%endif\n"
        "%if ! 0%{?openeuler_version}\nnot-euler\n%endif\n%files\nx\n"
    )
    assert _scriptlets_as_built_on_ubuntu(text) == {"%preun": ["plain", "not-euler"]}
