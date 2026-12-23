# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every published RPM carries a signature rpm 4 can read.

The x86_64 RPMs are built and signed on Ubuntu 26.04, whose rpm 6 makes v6
packages and signs them only in its new OpenPGP header.  rpm 4 (EL8, EL9,
Azure Linux, SUSE) reads only the v4 header signature, so dnf's gpgcheck=1
refused the signed 3.16.1.x x86_64 RPMs as unsigned while the aarch64 ones
(v4, from rpm 4.18 on Ubuntu 24.04) passed.  Proven 2026-12-23 with a
throwaway key: rpm 6 --addsign on a v6 package left RSAHEADER "(none)";
--resign --rpmv4 gave a signature Rocky 9's dnf accepted.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _signing_step():
    workflow = (ROOT / ".github/workflows/build-and-release.yml").read_text(
        encoding="utf-8"
    )
    start = workflow.index("# Sign every RPM before the metadata is regenerated.")
    return workflow[start : workflow.index("RPM-GPG-KEY-sysmanage", start)]


def test_the_release_adds_the_v4_header_signature():
    step = _signing_step()
    assert (
        "if rpmsign --help 2>&1 | grep -q -- '--rpmv4'; then RPMV4=\"--rpmv4\"; fi"
        in step
    )
    assert "rpmsign --resign $RPMV4 \\" in step
    assert "rpmsign --addsign" not in step


def test_the_release_leaves_an_rpm4_signed_package_alone_and_checks_the_rest():
    step = _signing_step()
    check = "rpm -qp --qf '%{RSAHEADER:pgpsig}' \"$r\" 2>/dev/null"
    # Once to skip what already carries it (bytes unchanged, nothing
    # re-uploaded), once to fail the release if rpmsign did not add it.
    assert step.count(check) == 2
    assert '!= "(none)" ]; then\n                  continue' in step
    assert "has no v4 header signature after rpmsign" in step


def test_local_rpm_signing_adds_it_too():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    plain = 'rpmsign --addsign --define "_gpg_name E033E691377F0AE3"'
    assert plain not in makefile
    assert (
        makefile.count(
            "rpmsign --addsign $$(rpmsign --help 2>&1 | grep -q -- --rpmv4 && echo --rpmv4)"
        )
        == 4
    )


def _rpmbuild_calls(text):
    """Every line that runs rpmbuild (not `command -v rpmbuild`, not prose)."""
    return [
        line
        for line in text.splitlines()
        if re.search(r"\brpmbuild\s+(-b|--define)", line)
        and not line.lstrip().startswith("#")
    ]


def test_every_release_rpmbuild_builds_the_v4_package_format():
    # rpm 6 (the x86_64 runners' Ubuntu 26.04) builds the v6 package format
    # unless told otherwise; rpm 4 (EL8, EL9, azl3, SUSE) was never proven to
    # install it.  Decided 2026-12-23: build v4, as rpm 4.18 does on aarch64.
    workflow = (ROOT / ".github/workflows/build-and-release.yml").read_text(
        encoding="utf-8"
    )
    calls = _rpmbuild_calls(workflow)
    # el8, azl3 and el9 binary builds, openSUSE, and the Copr SRPM.
    assert len(calls) == 5
    for line in calls:
        assert '--define "_rpmformat 4"' in line, line


def test_the_release_refuses_a_binary_rpm_not_in_the_v4_format():
    workflow = (ROOT / ".github/workflows/build-and-release.yml").read_text(
        encoding="utf-8"
    )
    # The lead's major version byte (3 = v4); rpm 4.18 has no RPMFORMAT tag.
    assert (
        workflow.count(
            """if [ "$(od -An -tu1 -j4 -N1 "$RPM_FILE" | tr -d ' ')" != 3 ]; then"""
        )
        == 2
    )
    assert workflow.count("is not in the v4 package format") == 2


def test_every_local_rpmbuild_builds_the_v4_package_format():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    calls = _rpmbuild_calls(makefile)
    # installer-rpm-suse, installer-rpm and the Copr SRPM target.
    assert len(calls) == 3
    for line in calls:
        assert '--define "_rpmformat 4"' in line, line
