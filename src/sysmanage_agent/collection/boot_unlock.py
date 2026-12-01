# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Does this host need someone at its console to finish booting?

t14, 2026-12-01: rebooted from the UI, it stopped at the LUKS passphrase
prompt and stayed down until Bryan typed it.  The server now hears, with the
reboot status, whether a reboot will wait like that, and asks before it
sends one.

Each platform's own encryption, judged from its configuration:

* Linux -- ``/etc/crypttab``: an entry with no key file (``none`` / ``-``) and
  no TPM2, FIDO2 or PKCS#11 unlock asks for a passphrase (``noauto`` entries
  are not opened at boot).  Clevis can unlock such an entry over the network
  or from a TPM, so it is reported, and the prompt still counted: a false
  "are you sure" costs a click, a missed one costs a trip to the console.
* macOS -- FileVault on: a restart stops at its unlock screen.
* Windows -- BitLocker on the system drive with a PIN, startup key or
  password protector (TPM alone unlocks unattended).
* FreeBSD -- a GELI provider flagged BOOT with no key file loaded for it.
* OpenBSD -- the root file system on a softraid CRYPTO volume.
* NetBSD -- cgd devices configured at boot (``cgd=YES``).

``{"required": bool, "method": str, "devices": [...], "note": str?}``, or
``{"required": None}`` when it cannot be told.
"""

import os
import platform
import re
import subprocess  # nosec B404 - fixed argv lists, no shell
from typing import Any, Callable, Dict, List, Optional

_AUTO_UNLOCK = ("tpm2-device", "fido2-device", "pkcs11-uri", "keyscript")
_NO_KEY = ("", "none", "-")


def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _run(argv: List[str]) -> Optional[str]:
    try:
        done = subprocess.run(  # nosec B603 - fixed argv
            argv, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _result(required, method=None, devices=None, note=None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"required": required, "method": method,
                           "devices": devices or []}  # fmt: skip
    if note:
        out["note"] = note
    return out


def linux(read: Callable = _read, exists: Callable = os.path.exists) -> Dict[str, Any]:
    """LUKS (or plain dm-crypt) volumes that ask for a passphrase at boot."""
    text = read("/etc/crypttab")
    if text is None:
        return _result(False)  # no crypttab: nothing is unlocked at boot
    devices = []
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) < 2:
            continue
        keyfile = fields[2] if len(fields) > 2 else ""
        options = fields[3].split(",") if len(fields) > 3 else []
        if "noauto" in options:
            continue
        if keyfile.lower() not in _NO_KEY:
            continue  # a key file opens it
        if any(opt.startswith(_AUTO_UNLOCK) for opt in options):
            continue
        devices.append(fields[0])
    if not devices:
        return _result(False)
    clevis = exists("/usr/bin/clevis")
    note = "clevis" if clevis else None
    return _result(True, "luks", devices, note)


def macos(run: Callable = _run) -> Dict[str, Any]:
    out = run(["/usr/bin/fdesetup", "status"])
    if out is None:
        return _result(None)
    on = "filevault is on" in out.lower()
    return _result(on, "filevault" if on else None)


# Protector TYPES that stop a boot for someone.  Matched on the type
# headings only: the recovery key is listed as "Numerical Password:" with
# its digits on an indented "Password:" line, which is not a boot prompt
# (x13s, 2026-12-01: TPM alone, wrongly reported as asking).
_ASKING_PROTECTORS = ("tpm and pin", "tpm and startup key",
                      "tpm and pin and startup key", "external key", "password")  # fmt: skip


def windows(run: Callable = _run) -> Dict[str, Any]:
    drive = os.environ.get("SystemDrive", "C:")
    out = run(["manage-bde", "-protectors", "-get", drive])
    if out is None:
        return _result(None)
    kinds = [m.group(1).strip().lower()
             for m in re.finditer(r"^ {4}(\S[^:\n]*):\s*$", out, re.M)]  # fmt: skip
    asks = any(kind in _ASKING_PROTECTORS for kind in kinds)
    return _result(asks, "bitlocker" if asks else None, [drive] if asks else [])


def freebsd(run: Callable = _run, read: Callable = _read) -> Dict[str, Any]:
    out = run(["/sbin/geli", "list"])
    if out is None:
        return _result(False)  # no GELI providers (or geli not loaded)
    loader = read("/boot/loader.conf") or ""
    devices = []
    for block in out.split("Geom name: ")[1:]:
        name = block.split()[0]
        flags = re.search(r"^Flags:\s*(.*)$", block, re.M)
        if not flags or "BOOT" not in flags.group(1).upper():
            continue
        provider = name[: -len(".eli")] if name.endswith(".eli") else name
        if re.search(r"geli_\w*keyfile\w*_load\s*=\s*\"?YES", loader, re.I) and (
            provider.replace("/", "_") in loader
        ):
            continue
        devices.append(provider)
    return _result(bool(devices), "geli" if devices else None, devices)


def openbsd(run: Callable = _run) -> Dict[str, Any]:
    mounts = run(["/sbin/mount"]) or ""
    found = re.search(r"^/dev/([a-z]+\d+)[a-p] on / ", mounts, re.M)
    if not found:
        return _result(None)
    disk = found.group(1)
    out = run(["/sbin/bioctl", disk])
    if out is None:
        return _result(False)  # not a softraid volume
    crypto = "CRYPTO" in out.upper()
    return _result(crypto, "softraid_crypto" if crypto else None,
                   [disk] if crypto else [])  # fmt: skip


def netbsd(read: Callable = _read) -> Dict[str, Any]:
    rc_conf = read("/etc/rc.conf") or ""
    if not re.search(r"^\s*cgd\s*=\s*[\"']?YES", rc_conf, re.M | re.I):
        return _result(False)
    conf = read("/etc/cgd/cgd.conf") or ""
    devices = [line.split()[0] for line in conf.splitlines()
               if line.strip() and not line.lstrip().startswith("#")]  # fmt: skip
    return _result(bool(devices), "cgd" if devices else None, devices)


def detect(system: Optional[str] = None) -> Dict[str, Any]:
    """This host's answer; never raises."""
    system = system or platform.system()
    try:
        handler = {"Linux": linux, "Darwin": macos, "Windows": windows,
                   "FreeBSD": freebsd, "OpenBSD": openbsd,
                   "NetBSD": netbsd}.get(system)  # fmt: skip
        return handler() if handler else _result(None)
    except Exception:  # pylint: disable=broad-except
        return _result(None)
