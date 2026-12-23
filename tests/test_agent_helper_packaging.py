# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every package installs the narrow root helper (owned by root, 0755) with
its signature checks, its repository ops and its root-owned rules, and every sudoers / doas file
lets the agent run it with the one word ``request`` and nothing else."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
# The parts added for server ROADMAP 28.24: a signed plan's steps and files,
# narrow host changes, and backup files and storage; the agent's own argv forms (run,
# split out of the plan part for 28.3).
NEW_PARTS = ("plan", "run", "ops", "backup")


def _text(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


@pytest.mark.parametrize("relative", [
    "installer/ubuntu/debian/rules",
    "installer/centos/sysmanage-agent.spec",
    "installer/opensuse/sysmanage-agent.spec",
    "packaging/aur/PKGBUILD",
    "installer/alpine/APKBUILD",
    "installer/openbsd/Makefile",
])  # fmt: skip
def test_each_package_installs_the_helper_and_its_rules(relative):
    text = _text(relative)
    assert (
        "installer/common/agent-helper " in text
        or "installer/common/agent-helper \\" in text
    )
    assert "installer/common/agent-helper-crypto" in text
    assert "installer/common/agent-helper-repos" in text
    assert "installer/common/agent-helper-files" in text
    for part in NEW_PARTS:
        assert f"installer/common/agent-helper-{part}" in text, part
    assert "installer/common/agent-helper.json" in text


@pytest.mark.parametrize("spec", ["installer/centos/sysmanage-agent.spec",
                                  "installer/opensuse/sysmanage-agent.spec"])  # fmt: skip
def test_rpm_files_are_roots(spec):
    text = _text(spec)
    assert "%attr(0755,root,root) /usr/sbin/sysmanage-agent-helper\n" in text
    assert "%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-crypto" in text
    assert "%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-repos" in text
    assert "%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-files" in text
    for part in NEW_PARTS:
        assert f"%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-{part}" in text
    assert (
        "%config(noreplace) %attr(0644,root,root) /etc/sysmanage-agent-helper.json"
        in text
    )


def test_the_bsd_and_macos_builds_install_it():
    makefile = _text("Makefile")
    assert "sysmanage-agent-helper-crypto" in makefile  # FreeBSD and macOS
    assert makefile.count("sysmanage-agent-helper-repos") >= 2
    assert makefile.count("sysmanage-agent-helper-files") >= 2
    for part in NEW_PARTS:
        assert makefile.count(f"sysmanage-agent-helper-{part}") >= 2, part
    assert "/usr/local/sbin/sysmanage-agent-helper" in makefile
    assert "HELPER_RULES.sample" in _text("installer/freebsd/post-install.sh")
    workflow = _text(".github/workflows/build-and-release.yml")
    assert "usr/local/sbin/sysmanage-agent-helper-crypto" in workflow
    assert "usr/local/sbin/sysmanage-agent-helper-repos" in workflow
    assert "usr/local/sbin/sysmanage-agent-helper-files" in workflow
    for part in NEW_PARTS:
        assert f"usr/local/sbin/sysmanage-agent-helper-{part}" in workflow, part
    netbsd = _text("installer/netbsd/make_package.py")
    assert "sysmanage-agent-helper-{part}" in netbsd and "netbsd_helper()" in netbsd
    assert '("crypto", "repos", "files", "plan", "run", "ops", "backup")' in netbsd
    assert "sysmanage-agent-helper.json" in _text("installer/netbsd/+INSTALL")
    plist = _text("installer/openbsd/pkg/PLIST")
    assert "sbin/sysmanage-agent-helper\n" in plist
    assert "sbin/sysmanage-agent-helper-crypto\n" in plist
    assert "sbin/sysmanage-agent-helper-repos\n" in plist
    assert "sbin/sysmanage-agent-helper-files\n" in plist
    for part in NEW_PARTS:
        assert f"sbin/sysmanage-agent-helper-{part}\n" in plist, part
    generated = _text("installer/openbsd/generate-plist.py")
    for part in NEW_PARTS:
        assert f"sbin/sysmanage-agent-helper-{part}" in generated, part
    assert "@sample ${SYSCONFDIR}/sysmanage-agent-helper.json" in plist


def test_the_netbsd_helper_starts_on_a_root_owned_python():
    import importlib.util  # pylint: disable=import-outside-toplevel

    spec = importlib.util.spec_from_file_location(
        "make_package_under_test", ROOT / "installer" / "netbsd" / "make_package.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    text = module.netbsd_helper()
    assert text.startswith("#!/bin/sh\n") and "/usr/pkg/bin/python3.12" in text
    assert "/usr/pkg/lib/sysmanage-agent/python" not in text.split("'''", 2)[1]
    compile(text, "sysmanage-agent-helper", "exec")


@pytest.mark.parametrize("relative, path", [
    ("installer/ubuntu/sysmanage-agent.sudoers", "/usr/sbin/sysmanage-agent-helper"),
    ("installer/centos/sysmanage-agent.sudoers", "/usr/sbin/sysmanage-agent-helper"),
    ("installer/opensuse/sysmanage-agent.sudoers", "/usr/sbin/sysmanage-agent-helper"),
    ("installer/arch/sysmanage-agent.sudoers", "/usr/sbin/sysmanage-agent-helper"),
    ("installer/alpine/sysmanage-agent.sudoers", "/usr/sbin/sysmanage-agent-helper"),
    ("installer/freebsd/sysmanage-agent.sudoers", "/usr/local/sbin/sysmanage-agent-helper"),
    ("installer/netbsd/sysmanage_agent.sudoers", "/usr/pkg/sbin/sysmanage-agent-helper"),
])  # fmt: skip
def test_sudoers_allows_exactly_the_one_word(relative, path):
    """``request`` everywhere; ROADMAP 28.3 adds the ``run`` verb (which
    checks its own argv) where package managers and systemctl go through
    it, and on FreeBSD only for freebsd-update."""
    rules = [line for line in _text(relative).splitlines()
             if "sysmanage-agent-helper" in line and not line.startswith("#")]  # fmt: skip
    run = {
        "/usr/sbin/sysmanage-agent-helper": [f"{path} run *"],
        "/usr/local/sbin/sysmanage-agent-helper": [
            f"{path} ^run -- (/usr/sbin/)?freebsd-update [A-Za-z0-9 ./_-]+$",
            f"{path} ^run -- (/usr(/local)?/sbin/)?pkg [A-Za-z0-9 ._@,+~-]+$",
            # pw through the helper, never a system account (28.3, 2026-12-20).
            f"{path} ^run -- (/usr/sbin/)?pw (userdel [A-Za-z_][A-Za-z0-9_.-]{{0,31}}"
            "( -r)?|groupadd [A-Za-z_][A-Za-z0-9_.-]{0,31}( -g [0-9]{1,10})?"
            "|groupdel [A-Za-z_][A-Za-z0-9_.-]{0,31})$",
            # zfs snapshot / create through the helper (28.3, 2026-12-20);
            # diff for the malware scan's change detection (2026-12-22).
            f"{path} ^run -- (/sbin/)?zfs (snapshot|create|diff) [A-Za-z0-9 ._:/@=-]+$",
            f"{path} ^run -- (/usr/local/sbin/)?restate init [A-Za-z0-9 ._/-]+$",
        ],
        # NetBSD: pkg_add / pkg_delete by name (ROADMAP 28.3, 2026-12-18);
        # userdel / groupdel too, never a system account (2026-12-20).
        "/usr/pkg/sbin/sysmanage-agent-helper": [
            f"{path} ^run -- (/usr/sbin/)?(pkg_add|pkg_delete|userdel|groupdel)"
            " [A-Za-z0-9 ._+,~@-]+$",
            # The malware scan's zfs list / snapshot / diff (2026-12-22).
            f"{path} ^run -- (/sbin/)?zfs (list|snapshot|diff) [A-Za-z0-9 ._:/@=,-]+$",
        ],
    }.get(path, [])
    assert sorted(rules) == sorted(
        f"sysmanage-agent ALL=(ALL) NOPASSWD: {spec}"
        for spec in [*run, f"{path} request"]
    )


def test_doas_allows_the_helper_with_no_word_or_the_one_word():
    """``args`` alone is no arguments at all (doas.conf(5)): the request,
    ``run`` included, comes on standard input (ROADMAP 28.3)."""
    rules = re.findall(r"^permit .*sysmanage-agent-helper.*$",
                       _text("installer/openbsd/files/sysmanage_agent.doas"), re.M)  # fmt: skip
    assert sorted(rules) == sorted([
        "permit nopass _sysmanage as root cmd /usr/local/sbin/sysmanage-agent-helper args",
        "permit nopass _sysmanage as root cmd /usr/local/sbin/sysmanage-agent-helper args request",
    ])  # fmt: skip


@pytest.mark.parametrize("relative", [
    "Makefile",
    ".github/workflows/build-and-release.yml",
    "scripts/stage-deb-source.sh",
    "scripts/stage-rpm-source.sh",
    "installer/alpine/docker-build.sh",
])  # fmt: skip
def test_every_copy_of_the_crypto_part_brings_the_repos_part(relative):
    for line in _text(relative).splitlines():
        if "installer/common/agent-helper-crypto" in line and "install -m" not in line:
            assert "installer/common/agent-helper-repos" in line, line
            assert "installer/common/agent-helper-files" in line, line
            for part in NEW_PARTS:
                assert f"installer/common/agent-helper-{part}" in line, (part, line)
