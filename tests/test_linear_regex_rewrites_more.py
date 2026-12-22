# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The second round of linear rewrites of patterns SonarCloud flagged as
super-linear (S5852, 2026-12-19) find exactly what the originals did.

As in test_linear_regex_rewrites.py, each original pattern is kept here as
the oracle and the new code is checked against it on real tool output and on
a seeded random corpus of the characters that pattern cares about.
"""

import random
import re
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from src.sysmanage_agent.collection import boot_unlock as bu
from src.sysmanage_agent.collection import compliance_evidence_macos as cem
from src.sysmanage_agent.collection import release_targets as rt
from src.sysmanage_agent.collection import update_detection_macos_apply as uma
from src.sysmanage_agent.core import service_manager as sm
from src.sysmanage_agent.operations import package_cleanup as pc
from src.sysmanage_agent.utils import log_redaction as lr

# pylint: disable=protected-access

RNG_SEED = 20261219
CASES = 2000


def _corpus(alphabet, real, length=24):
    rng = random.Random(RNG_SEED)
    out = list(real)
    for _ in range(CASES):
        out.append("".join(rng.choice(alphabet) for _ in range(rng.randint(0, length))))
    return out


# -- boot_unlock -------------------------------------------------------------


def test_bitlocker_protector_kinds():
    old = re.compile(r"^ {4}(\S[^:\n]*):\s*$", re.M)
    for text in _corpus(
        [" ", "    ", "\n", "\r", ":", "TPM", "Password", "\t", "x"],
        [
            (
                "Volume C: [OS]\nAll Key Protectors\n\n    TPM And PIN:\n"
                "      ID: {1}\n\n    Numerical Password:\n      ID: {2}\n"
            ),
            "    TPM:\r\n    Password:  \n   \n    Recovery: x\n",
        ],
        length=40,
    ):
        expected = [m.group(1) for m in old.finditer(text)]
        assert [m.group(1) for m in re.finditer(
            r"^ {4}(\S[^:\n]*+):[^\S\n]*+$", text, re.M)] == expected  # fmt: skip
        kinds = [k.strip().lower() for k in expected]
        asks = any(kind in bu._ASKING_PROTECTORS for kind in kinds)
        assert bu.windows(run=lambda _argv, t=text: t)["required"] == asks


def test_loader_yes():
    old = re.compile(r"\b(\w+)\s*=\s*\"?YES", re.I)
    for text in _corpus(
        ["geli", "_", "a", "1", " ", "\t", "\n", "=", '"', "YES", "yes", "NO", "é"],
        ['geli_ada0p4_keyfile0_load="YES"', "zfs_load = yes", 'x="NO"'],
    ):
        assert [m.group(1) for m in bu._LOADER_YES.finditer(text)] == [
            m.group(1) for m in old.finditer(text)
        ]


def test_netbsd_cgd_switch():
    old = re.compile(r"^\s*cgd\s*=\s*[\"']?YES", re.M | re.I)
    for text in _corpus(
        ["cgd", "CGD", " ", "\t", "\n", "\r", "=", '"', "'", "YES", "no", "#", "x"],
        ["cgd=YES\n", "  cgd = 'yes'\n", '\n\n   \n cgd="YES"', "#cgd=YES", "xcgd=YES"],
    ):
        conf = "cgd0 wd0e adiantum /etc/cgd/wd0e\n"
        files = {"/etc/rc.conf": text, "/etc/cgd/cgd.conf": conf}
        found = bu.netbsd(read=files.get)
        assert found["required"] == bool(old.search(text)), text


# -- compliance evidence (macOS) ----------------------------------------------


def _old_pmset(text):
    found = {}
    for name in ("powernap", "womp"):
        values = [int(v) for v in re.findall(rf"^\s*{name}\s+(\d+)", text, re.M)]
        if values:
            found["pmset_" + name] = max(values)
    return found


def test_pmset():
    for text in _corpus(
        ["powernap", "womp", " ", "\t", "\n", "1", "0", "7", "x", "AC Power:"],
        ["Battery Power:\n powernap             1\n womp 0\nAC Power:\n powernap 0\n"],
        length=30,
    ):
        assert cem.parse_pmset(text) == _old_pmset(text)


def _old_sudo(text):
    found = {}
    m = re.search(r"Authentication timestamp timeout:\s*(-?[\d.]+)\s*minutes", text)
    if m:
        try:
            found["sudo_timestamp_timeout_minutes"] = float(m.group(1))
        except ValueError:
            return "error"
    m = re.search(r"Type of authentication timestamp record:\s*(\S+)", text)
    if m:
        found["sudo_timestamp_type"] = m.group(1).lower()
    return found


def test_sudo_defaults():
    timeout = "Authentication timestamp timeout: "
    record = "Type of authentication timestamp record: "
    for text in _corpus(
        [timeout, record, " ", "\n", "-", "5", ".", "0", "minutes", "tty", "x"],
        [timeout + "5.0 minutes\n" + record + "tty\n", timeout + "-1.0 minutes"],
        length=12,
    ):
        try:
            new = cem.parse_sudo_defaults(text)
        except ValueError:
            new = "error"
        assert new == _old_sudo(text), text


# -- softwareupdate --list (macOS) ---------------------------------------------


def _old_labels(out):
    labels, label = {}, None
    for line in out.splitlines():
        found = re.match(r"\s*\*\s+Label:\s+(.+)", line)
        if found:
            label = found.group(1).strip()
            continue
        title = re.match(r"\s*Title:\s+([^,]+)", line)
        if title and label:
            labels[title.group(1).strip()] = label
            label = None
    return labels


def test_softwareupdate_labels():
    for out in _corpus(
        ["* Label: ", "Title: ", " ", "\t", "\n", ",", "macOS", "x", "*", ":"],
        [
            (
                "Software Update Tool\n\nFinding available software\n"
                "* Label: macOS Sequoia 15.6-24G84\n"
                "\tTitle: macOS Sequoia 15.6, Version: 15.6, Size: 1G, Recommended: YES,\n"
            ),
            "* Label:  \n Title:   , x\n",
        ],
        length=16,
    ):
        done = SimpleNamespace(stdout=out)
        with patch.object(uma.subprocess, "run", return_value=done):
            new = uma.MacOSApplyMixin._softwareupdate_labels(None)
        assert new == _old_labels(out), out


def test_softwareupdate_labels_without_the_tool():
    with patch.object(
        uma.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 1)
    ):
        assert not uma.MacOSApplyMixin._softwareupdate_labels(None)


# -- service manager, package cleanup ------------------------------------------


def test_service_state_words():
    old_sc = re.compile(r"STATE\s*:\s*\d+\s+(\w+)")
    old_openrc = re.compile(r"status:\s*(\w+)")
    for text in _corpus(
        ["STATE", "status", " ", "\t", "\n", ":", "4", "1", "RUNNING", "started", "-"],
        ["        STATE              : 4  RUNNING\n", " * status: started"],
    ):
        for old, new in ((old_sc, sm._SC_STATE), (old_openrc, sm._OPENRC_STATE)):
            found_old, found_new = old.search(text), new.search(text)
            assert (found_old and found_old.group(1)) == (
                found_new and found_new.group(1)
            )


def test_version_runs():
    old = re.compile(r"\d[\d.-]*", re.ASCII)
    for text in _corpus(
        ["1", "9", ".", "-", "a", " ", "_", "~", "+"],
        ["linux-image-6.8.0-31-generic", "kernel-5.14.0-427.el9.x86_64"],
    ):
        assert [m.group(0) for m in pc._VERSION_RUN.finditer(text)] == old.findall(text)


# -- release targets -------------------------------------------------------------


def _old_mirror(repositories):
    match = re.search(r"^\s*(https?://\S+?)/v\d+\.\d+/main\s*$", repositories, re.M)
    return match.group(1) if match else rt.ALPINE_MIRROR


def test_alpine_mirror():
    for text in _corpus(
        ["http://m", "https://", "/v3.21", "/v3", ".21", "/main", "/community",
         " ", "\t", "\n", "\r", "#", "x", "/"],  # fmt: skip
        [
            (
                "https://dl-cdn.alpinelinux.org/alpine/v3.21/main\n"
                "https://dl-cdn.alpinelinux.org/alpine/v3.21/community\n"
            ),
            "  \n\n   http://mirror.local/alpine/v3.20/main   \r\n",
            "#http://x/v3.1/main\nhttp://a b/v3.1/main\n",
            "http://x/v1.2/v3.4/main",
        ],
        length=10,
    ):
        assert rt.alpine_mirror(text) == _old_mirror(text), repr(text)


# -- log redaction -------------------------------------------------------------


_OLD_PAIR_KEY = re.compile(
    r"""(?P<key>(?:["']|(?<![\w.-]))[\w.-]+(?:\\?["'])?)(?P<sep>\s*[:=]\s*)""",
    re.IGNORECASE,
)


def _old_redact_pairs(text):
    """The pair scrub as it was with one key pattern (searched from every
    position), before the key was split into a word and what follows it."""
    out, done = [], 0
    found = _OLD_PAIR_KEY.search(text)
    while found:
        key = found.group("key")
        secret = lr._SECRET_WORD.search(key.strip("\"'\\"))
        value = lr._PAIR_VALUE.match(text, found.end()) if secret else None
        if value:
            quote = value.group()[0] if value.group()[:1] in ("'", '"') else ""
            out.append(text[done : found.start()])
            out.append(f"{key}{found.group('sep')}{quote}{lr.REDACTED}{quote}")
            done = value.end()
            found = _OLD_PAIR_KEY.search(text, done)
        else:
            found = _OLD_PAIR_KEY.search(text, found.start() + 1)
    out.append(text[done:])
    return "".join(out)


def test_pair_key():
    for text in _corpus(
        [
            "password",
            "a",
            "_",
            ".",
            "-",
            '"',
            "'",
            "\\",
            " ",
            "\n",
            ":",
            "=",
            ",",
            "token",
            "{",
            "}",
            "[",
            "]",
            "\u00e9",
        ],
        [
            '{"password": "x", \'token\'=y}',
            "a=a=a=a",
            'pass\\": "v"',
            "k :  v",
            'a"password: x',
            "''secret: y",
            'password="x"token=y',
        ],
    ):
        assert lr._redact_pairs(text) == _old_redact_pairs(text), repr(text)
