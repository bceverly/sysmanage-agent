#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Sign the Alpine packages and build the signed FreeBSD pkg repositories of a
# release, on the Linux runner that publishes it.
#
# THE CANONICAL COPY.  Synced to sysmanage by scripts/sync_repo_tooling.py --
# do not hand-edit the copy.
#
# WHY HERE AND NOT AT BUILD TIME: each Alpine package is built in its own
# matrix leg (about twenty of them, several under emulation), and those legs
# sign with a throwaway key (installer/alpine/abuild-key.sh) so a build never
# needs a secret.  The release job, the one place that holds the publish keys
# behind the `release` environment, replaces that signature with the
# project's own.  An apk signature covers only the control stream (which
# names the data stream's hash), so replacing the first gzip stream re-signs
# the package without touching its contents.
#
# Neither format takes an OpenPGP key: apk and pkg check RSA PKCS#1 v1.5
# signatures.  The byte layouts are the ones sysmanage's
# backend/services/airgap_tools_formats.py writes (proven with apk-tools 3.0.6
# on Alpine 3.23 and pkg 2.8.4 on FreeBSD 14.4).
#
# Usage:
#   release_signing.py apk-sign KEY.pem NAME FILE.apk...
#       re-sign each package in place as NAME (apk then looks for
#       /etc/apk/keys/NAME.rsa.pub), then verify it.
#   release_signing.py pkg-repo KEY.pem OUTDIR FILE.pkg...
#       copy each FreeBSD package into OUTDIR/<ABI>/All/ and write that ABI's
#       signed catalog (meta.conf, packagesite.pkg, data.pkg).
#   release_signing.py public KEY.pem OUT
#       write the public half (PEM), what hosts install to trust the key.
"""Re-sign Alpine packages and build signed FreeBSD pkg repositories."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess  # nosec B404
import sys
import tarfile
import zlib
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# A fixed mtime keeps a re-run's output byte-identical.
_MTIME = 0


def load_key(path: str):
    """The RSA private key in ``path`` (PEM, unencrypted)."""
    with open(path, "rb") as handle:
        return serialization.load_pem_private_key(handle.read(), password=None)


def public_pem(key) -> bytes:
    """The public half, as apk and pkg read it."""
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _sign(key, data: bytes) -> bytes:
    # apk and pkg verify only RSA PKCS#1 v1.5 signatures; a PSS signature
    # would be refused by every client.
    # nosemgrep: cryptography-rsa-pkcs1-signature -- the apk/pkg formats mandate it
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def _tar_member(name: str, data: bytes) -> bytes:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = _MTIME
    info.uname = info.gname = "root"
    return info.tobuf(format=tarfile.USTAR_FORMAT) + data + b"\0" * ((-len(data)) % 512)


def _tar(members: List[Tuple[str, bytes]], cut: bool = False) -> bytes:
    body = b"".join(_tar_member(name, data) for name, data in members)
    return body if cut else body + b"\0" * 1024


def _gzip(data: bytes) -> bytes:
    return gzip.compress(data, compresslevel=9, mtime=0)


# --- Alpine -----------------------------------------------------------------


def gzip_members(data: bytes) -> List[bytes]:
    """The compressed bytes of each gzip member of an .apk."""
    found, pos = [], 0
    while pos < len(data):
        stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
        stream.decompress(data[pos:])
        used = len(data) - pos - len(stream.unused_data)
        if used <= 0:
            break
        found.append(data[pos : pos + used])
        pos += used
    return found


def _names(member: bytes) -> List[str]:
    raw = gzip.decompress(member)
    with tarfile.open(fileobj=io.BytesIO(raw + b"\0" * 1024)) as tar:
        return tar.getnames()


def _signature_name(name: str) -> str:
    return f".SIGN.RSA256.{name}.rsa.pub"


def resign_apk(data: bytes, key, name: str) -> bytes:
    """``data`` (an apk v2 package) with its signature stream replaced by one
    made with ``key`` under ``name``."""
    members = gzip_members(data)
    if len(members) < 3 or not all(n.startswith(".SIGN.") for n in _names(members[0])):
        raise ValueError("not a signed apk v2 package (signature, control, data)")
    if ".PKGINFO" not in _names(members[1]):
        raise ValueError("the second stream holds no .PKGINFO")
    signature = _sign(key, members[1])
    head = _gzip(_tar([(_signature_name(name), signature)], cut=True))
    return head + b"".join(members[1:])


def verify_apk(data: bytes, public: bytes, name: str) -> None:
    """Raise unless ``data`` carries a valid ``name`` signature over its
    control stream, as apk checks it."""
    members = gzip_members(data)
    raw = gzip.decompress(members[0])
    with tarfile.open(fileobj=io.BytesIO(raw + b"\0" * 1024)) as tar:
        signature = tar.extractfile(_signature_name(name)).read()
    serialization.load_pem_public_key(public).verify(
        signature, members[1], padding.PKCS1v15(), hashes.SHA256()
    )


def apk_sign(key, name: str, paths: List[str]) -> None:
    """Re-sign each package in place, verifying the result."""
    public = public_pem(key)
    for path in paths:
        with open(path, "rb") as handle:
            signed = resign_apk(handle.read(), key, name)
        verify_apk(signed, public, name)
        with open(path + ".tmp", "wb") as out:
            out.write(signed)
        os.replace(path + ".tmp", path)
        print(f"  signed {os.path.basename(path)} as {name}")


# --- FreeBSD ----------------------------------------------------------------

_PKG_B32 = "ybndrfg8ejkmcpqxot1uwisza345h769"


def pkg_sum(path: str) -> str:
    """pkg's ``sum``: ``2$`` and its base32 of the file's BLAKE2b-512."""
    digest = hashlib.blake2b()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    out, acc, bits = [], 0, 0
    for byte in digest.digest():
        acc |= byte << bits
        bits += 8
        while bits >= 5:
            out.append(_PKG_B32[acc & 31])
            acc >>= 5
            bits -= 5
    if bits:
        out.append(_PKG_B32[acc & 31])
    return "2$" + "".join(out)


# What pkg repo leaves out of a catalog entry: the file lists and the scripts.
_NOT_IN_CATALOG = ("files", "directories", "scripts", "lua_scripts", "config")


def package_manifest(path: str) -> Optional[dict]:
    """A package's manifest as its catalog entry carries it, or None when the
    file is not a FreeBSD package (pkg packs with zstd).  ``+MANIFEST`` when
    there is one: our packages' ``+COMPACT_MANIFEST`` has no ``desc`` (the
    catalog's NOT NULL column, "NOT NULL constraint failed: packages.desc")
    and no ``deps``, without which pkg would not install the dependencies."""
    found: Dict[str, dict] = {}
    with subprocess.Popen(["zstd", "-dcq", path], stdout=subprocess.PIPE,  # nosec B603 B607
                          stderr=subprocess.DEVNULL) as proc:  # fmt: skip
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                for member in tar:
                    name = member.name.lstrip("/")
                    if name in ("+COMPACT_MANIFEST", "+MANIFEST"):
                        found[name] = json.loads(tar.extractfile(member).read())
                    if len(found) == 2 or not name.startswith("+"):
                        break
        except (tarfile.TarError, ValueError):
            return None
        finally:
            proc.kill()
    manifest = found.get("+MANIFEST") or found.get("+COMPACT_MANIFEST")
    if manifest is None:
        return None
    manifest = {k: v for k, v in manifest.items() if k not in _NOT_IN_CATALOG}
    manifest.setdefault("desc", manifest.get("comment", ""))
    return manifest


def abi_of(manifest: dict, filename: str) -> Optional[str]:
    """``FreeBSD:<major>:<arch>`` for the repository the package belongs in:
    the manifest's own, its ``*`` major (a package carrying its own Python)
    taken from the file's ``-freebsd<major>`` name."""
    parts = str(manifest.get("abi") or manifest.get("arch") or "").split(":")
    if len(parts) != 3 or parts[0] != "FreeBSD":
        return None
    major = parts[1]
    if major == "*":
        found = re.search(r"-freebsd(\d+)", filename)
        if not found:
            return None
        major = found.group(1)
    return f"FreeBSD:{major}:{parts[2]}"


_FIRST = ("name", "origin", "version", "comment", "maintainer", "www", "abi", "arch",
          "prefix")  # fmt: skip


def catalog_entry(path: str, manifest: dict, stored: str) -> dict:
    """The catalog line of one package stored at ``stored`` (``All/...``)."""
    entry = {k: manifest[k] for k in _FIRST if k in manifest}
    entry["sum"] = pkg_sum(path)
    entry["flatsize"] = manifest.get("flatsize", 0)
    entry["path"] = entry["repopath"] = stored
    for key, value in manifest.items():
        entry.setdefault(key, value)
    entry["pkgsize"] = os.path.getsize(path)
    return entry


def _signed_archive(key, name: str, catalog: bytes) -> bytes:
    # pkg signs the HEX SHA-256 of the catalog, NUL-terminated.
    signature = _sign(key, hashlib.sha256(catalog).hexdigest().encode()) + b"\0"
    return _gzip(_tar([("signature", signature), (name, catalog)]))


META = ('version = 2;\npacking_format = "tgz";\nmanifests = "packagesite.yaml";\n'
        'data = "data";\nfilesite = "files";\nmanifests_archive = "packagesite";\n'
        'filesite_archive = "files";\n')  # fmt: skip


def write_catalog(key, folder: str, entries: List[dict]) -> None:
    """``folder``'s meta.conf, packagesite.pkg and data.pkg."""
    lines = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in entries)
    data = json.dumps({"groups": [], "expired_packages": [], "packages": entries},
                      separators=(",", ":"))  # fmt: skip
    with open(os.path.join(folder, "packagesite.pkg"), "wb") as out:
        out.write(_signed_archive(key, "packagesite.yaml", lines.encode()))
    with open(os.path.join(folder, "data.pkg"), "wb") as out:
        out.write(_signed_archive(key, "data", data.encode()))
    for name in ("meta.conf", "meta"):
        with open(os.path.join(folder, name), "w", encoding="ascii") as out:
            out.write(META)


def pkg_repo(key, outdir: str, paths: List[str]) -> Dict[str, List[str]]:
    """Copy each FreeBSD package into ``outdir/<ABI>/All/`` and sign each
    ABI's catalog.  ``{abi: [stored names]}``; files that are not FreeBSD
    packages (a macOS .pkg matched by a glob) are skipped."""
    by_abi: Dict[str, List[dict]] = {}
    stored_names: Dict[str, List[str]] = {}
    for path in sorted(paths):
        manifest = package_manifest(path)
        abi = abi_of(manifest, os.path.basename(path)) if manifest else None
        if abi is None:
            print(f"  skipped {os.path.basename(path)}: not a FreeBSD package")
            continue
        stored = f"All/{manifest['name']}-{manifest['version']}.pkg"
        target = os.path.join(outdir, abi, stored)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(path, target)
        by_abi.setdefault(abi, []).append(catalog_entry(target, manifest, stored))
        stored_names.setdefault(abi, []).append(stored)
    for abi, entries in by_abi.items():
        write_catalog(key, os.path.join(outdir, abi), entries)
        print(f"  {abi}: {len(entries)} package(s), catalog signed")
    return stored_names


# --- command line -----------------------------------------------------------


def main(argv: List[str]) -> int:
    """Run one subcommand; see the header."""
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    command, key = argv[0], load_key(argv[1])
    if command == "apk-sign" and len(argv) >= 3:
        apk_sign(key, argv[2], argv[3:])
        return 0
    if command == "pkg-repo" and len(argv) >= 3:
        if not pkg_repo(key, argv[2], argv[3:]):
            print("ERROR: no FreeBSD package to put in the repository", file=sys.stderr)
            return 1
        return 0
    if command == "public" and len(argv) == 3:
        with open(argv[2], "wb") as out:
            out.write(public_pem(key))
        return 0
    print(f"ERROR: unknown command or arguments: {' '.join(argv)}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
