# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Will a reboot stop at a disk passphrase prompt?  (t14's LUKS, 2026-12-01:
rebooted from the UI, it waited at the console until someone typed it.)"""

import random
import re
import time

import pytest

from src.sysmanage_agent.collection import boot_unlock as bu

T14 = "nvme0n1p5_crypt UUID=be549c54-85af-496a-9ae1-0b71f3ba5ed1 none luks,discard\n"


def _reads(files):
    return files.get


def test_t14s_luks_root_asks_for_its_passphrase():
    out = bu.linux(read=_reads({"/etc/crypttab": T14}), exists=lambda _p: False)
    assert out == {"required": True, "method": "luks", "devices": ["nvme0n1p5_crypt"]}


def test_key_files_tpm_and_noauto_entries_do_not_ask():
    crypttab = (
        "# comment\n"
        "data UUID=1 /etc/keys/data.key luks\n"
        "tpm UUID=2 none luks,tpm2-device=auto\n"
        "fido UUID=3 - luks,fido2-device=auto\n"
        "later UUID=4 none luks,noauto\n"
    )
    out = bu.linux(read=_reads({"/etc/crypttab": crypttab}), exists=lambda _p: False)
    assert out["required"] is False
    assert bu.linux(read=_reads({}), exists=lambda _p: False)["required"] is False


def test_clevis_is_noted_but_still_counted():
    out = bu.linux(read=_reads({"/etc/crypttab": T14}), exists=lambda _p: True)
    assert out["required"] is True and out["note"] == "clevis"


PROTECTORS = """\
Volume C: [Windows]
All Key Protectors

    TPM:
      ID: {00000000-0000-0000-0000-000000000000}
      PCR Validation Profile:
        0, 2, 4, 11

    Numerical Password:
      ID: {11111111-1111-1111-1111-111111111111}
      Password:
        000000-000000-000000-000000-000000-000000-000000-000000
"""


def test_bitlocker_tpm_with_a_recovery_key_boots_unattended():
    # x13s: the recovery key's nested "Password:" is not a boot prompt.
    assert bu.windows(run=lambda _a: PROTECTORS)["required"] is False


def test_bitlocker_with_a_pin_asks():
    pin = PROTECTORS.replace("    TPM:\n", "    TPM And PIN:\n")
    out = bu.windows(run=lambda _a: pin)
    assert out["required"] is True and out["method"] == "bitlocker"


def test_filevault_on_asks_and_off_does_not():
    assert bu.macos(run=lambda _a: "FileVault is On.\n")["method"] == "filevault"
    assert bu.macos(run=lambda _a: "FileVault is Off.\n")["required"] is False
    assert bu.macos(run=lambda _a: None)["required"] is None  # cannot tell


def test_an_openbsd_root_on_softraid_crypto_asks():
    answers = {
        "/sbin/mount": "/dev/sd2a on / type ffs (local)\n",
        "/sbin/bioctl": "Volume      Status               Size Device\n"
        "softraid0 0 Online      255G     sd2     CRYPTO\n",
    }
    out = bu.openbsd(run=lambda argv: answers.get(argv[0]))
    assert out == {"required": True, "method": "softraid_crypto", "devices": ["sd2"]}
    plain = dict(answers, **{"/sbin/bioctl": None})
    assert bu.openbsd(run=lambda argv: plain.get(argv[0]))["required"] is False


def test_a_freebsd_geli_boot_provider_asks_unless_a_key_file_is_loaded():
    geli = "Geom name: ada0p4.eli\nState: ACTIVE\nFlags: BOOT, GELIBOOT\n"
    assert bu.freebsd(run=lambda _a: geli, read=_reads({}))["devices"] == ["ada0p4"]
    keyed = {"/boot/loader.conf": 'geli_ada0p4_keyfile0_load="YES"\n'}
    assert bu.freebsd(run=lambda _a: geli, read=_reads(keyed))["required"] is False


def test_netbsd_cgd_at_boot_asks():
    files = {"/etc/rc.conf": "cgd=YES\n", "/etc/cgd/cgd.conf": "cgd0 /dev/wd0e\n"}
    assert bu.netbsd(read=_reads(files))["method"] == "cgd"
    assert bu.netbsd(read=_reads({"/etc/rc.conf": "sshd=YES\n"}))["required"] is False


def test_an_unknown_platform_or_a_failure_is_unknown():
    assert bu.detect("Plan9")["required"] is None


# --- the regular expressions stay linear (Sonar, 2026-12-03) ----------------------

# What they replaced, kept here to prove the new code matches the same.
_OLD_FLAGS = re.compile(r"^Flags:\s*(.*)$", re.M)
_OLD_KEYFILE = re.compile(r"geli_\w*keyfile\w*_load\s*=\s*\"?YES", re.I)


def _old_flags(block):
    found = _OLD_FLAGS.search(block)
    return found.group(1) if found else None


@pytest.mark.parametrize(
    "block",
    ["Flags: BOOT, GELIBOOT\nx", "Flags:NONE", "Flags:   \n  BOOT\n", "Flags:",
     "a\nFlags: \t BOOT \r\nFlags: x", "no flags here", " Flags: BOOT",
     "Flags:\n\nBOOT"],  # fmt: skip
)
def test_the_flags_line_is_read_as_before(block):
    assert bu._flags_of(block) == _old_flags(block)  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "loader",
    ['geli_ada0p2_keyfile0_load="YES"', "geli_ada0p2_keyfile0_load = YES",
     'xgeli_keyfile_load="yes"', 'GELI_A_KEYFILE_B_LOAD="YES"',
     'geli_keyfile0_load="NO"', 'geli_ada0_load="YES"', 'keyfile_geli_x_load="YES"',
     'geli_keyfile_loads="YES"', 'geli_a_keyfile0_load\n=\n"YES"',
     'geli_a-keyfile0_load="YES"', 'geli_keyfile_load_load="YES"',
     'geli_keyfile0_type="x"\ngeli_ada0p2_keyfile0_load="YES"', ""],  # fmt: skip
)
def test_a_loaded_key_file_is_found_as_before(loader):
    assert bu._keyfile_loaded(loader) == bool(  # pylint: disable=protected-access
        _OLD_KEYFILE.search(loader)
    )


def test_the_same_on_random_text():
    rng = random.Random(20261203)
    pieces = ["geli_", "keyfile", "_load", "_", "=", " ", "\n", '"', "YES", "yes",
              "a", "0", "-", "Flags:", "BOOT", "\t"]  # fmt: skip
    for _ in range(3000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 14)))
        # pylint: disable=protected-access
        assert bu._keyfile_loaded(text) == bool(_OLD_KEYFILE.search(text)), text
        assert bu._flags_of(text) == _old_flags(text), text


def test_long_hostile_input_is_quick():
    hostile = [
        "geli_" + "keyfile" * 20000 + "_x",
        "geli_" + "a" * 100000,
        "Flags:" + " " * 100000 + "x",
        "\n".join(["Flags:" + "\t" * 50] * 2000),
    ]
    started = time.monotonic()
    for text in hostile:
        bu._keyfile_loaded(text)  # pylint: disable=protected-access
        bu._flags_of(text)  # pylint: disable=protected-access
        bu.freebsd(run=lambda _a, t=text: "Geom name: ada0p2.eli\n" + t,
                   read=lambda _p, t=text: t)  # fmt: skip
    assert time.monotonic() - started < 2
