#!/usr/bin/env python3
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Check the repository files a release pulls back from R2 before it
re-indexes and re-signs them (ROADMAP 28.39, "Reused artifacts are
verified, not trusted").

The release jobs pull the published apt pool (and, for the agent, the rpm
repositories) from R2, add this release's packages, regenerate the indexes
and sign them with the release key.  Without a check, whoever could write
the bucket could add a package there and the next release would sign an
index vouching for it (and, before this check, sign an unsigned RPM with
the release key itself).  So, against the release key's PUBLIC half (taken
from the signing secret in the job, never from R2):

  deb   the previous dists/<suite>/InRelease must verify (gpgv); every
        Packages file it lists must match its SHA-256; every .deb under
        pool/ must be listed there with the same SHA-256.
  rpm   every .rpm must carry a signature rpmkeys accepts with that key.

A package that fails is removed from the working copy (so no index lists
it and nothing re-signs it) and named in a warning.  An apt index that
does not verify, with packages in the pool, stops the release: the whole
history would otherwise be dropped or trusted blind.

    verify_pulled_repo.py deb --root repo/agent/deb --keyring pub.gpg [--suite stable]
    verify_pulled_repo.py rpm --root repo/agent/rpm --key pub.asc

Shared: canonical in sysmanage-agent, copied to sysmanage by
scripts/sync_repo_tooling.py.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess  # nosec B404 -- gpgv and rpmkeys with fixed argument lists
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def release_sha256(text: str) -> Dict[str, str]:
    """``{path: sha256}`` from a Release file's SHA256: section."""
    out: Dict[str, str] = {}
    inside = False
    for line in text.splitlines():
        if not line.startswith(" "):
            inside = line.strip() == "SHA256:"
            continue
        parts = line.split()
        if inside and len(parts) == 3:
            out[parts[2]] = parts[0].lower()
    return out


def packages_sha256(text: str) -> Dict[str, str]:
    """``{Filename: SHA256}`` from a Packages file."""
    out: Dict[str, str] = {}
    for stanza in text.split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            key, sep, value = line.partition(":")
            if sep and not line.startswith(" "):
                fields[key.strip()] = value.strip()
        if "Filename" in fields and "SHA256" in fields:
            out[fields["Filename"]] = fields["SHA256"].lower()
    return out


def verified_release(inrelease: Path, keyring: Path) -> Optional[str]:
    """The signed text of InRelease when gpgv accepts it, else None."""
    result = subprocess.run(  # nosec B603
        # An absolute keyring path: gpgv reads a bare name from ~/.gnupg.
        [
            "gpgv",
            "--quiet",
            "--keyring",
            str(keyring.resolve()),
            "--output",
            "-",
            str(inrelease),
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        print(result.stderr.decode("utf-8", "replace").strip())
        return None
    return result.stdout.decode("utf-8", "replace")


def listed_debs(root: Path, release_text: str, suite_dir: Path) -> Dict[str, str]:
    """Every pool file the verified Release (through its Packages) lists."""
    listed: Dict[str, str] = {}
    for rel, sha in release_sha256(release_text).items():
        if not (rel.endswith("/Packages") or rel == "Packages"):
            continue
        packages = suite_dir / rel
        if not packages.is_file():
            continue
        if _sha256(packages) != sha:
            raise SystemExit(
                f"::error::{packages.relative_to(root)} does not match the signed Release:"
                " the pulled apt index was changed after it was signed. Nothing was"
                " published. Tell Bryan: someone other than a release wrote the bucket."
            )
        listed.update(
            packages_sha256(packages.read_text(encoding="utf-8", errors="replace"))
        )
    return listed


def _refuse(path: Path, root: Path, why: str) -> None:
    print(
        f"::warning::Pulled {path.relative_to(root)} refused ({why}): left out of the index."
    )
    path.unlink()


def check_deb(root: Path, keyring: Path, suite: str = "stable") -> List[str]:
    """Remove unvouched pool files; the refused paths."""
    debs = (
        sorted(p for p in (root / "pool").rglob("*.deb"))
        if (root / "pool").is_dir()
        else []
    )
    if not debs:
        return []
    suite_dir = root / "dists" / suite
    text = (
        verified_release(suite_dir / "InRelease", keyring)
        if (suite_dir / "InRelease").is_file()
        else None
    )
    if text is None:
        raise SystemExit(
            f"::error::The pulled apt index {suite_dir.relative_to(root.parent)}/InRelease is"
            " missing or not signed by the release key, but the pool holds"
            f" {len(debs)} package(s). Nothing was published. 1. Check the APT_SIGNING_KEY"
            " secret is the key that signed the last release. 2. If it is, the bucket was"
            " changed outside a release: tell Bryan before publishing."
        )
    listed = listed_debs(root, text, suite_dir)
    refused = []
    for deb in debs:
        rel = deb.relative_to(root).as_posix()
        want = listed.get(rel)
        if want is None:
            _refuse(deb, root, "no signed index lists it")
        elif _sha256(deb) != want:
            _refuse(deb, root, "its bytes differ from the signed index")
        else:
            continue
        refused.append(rel)
    print(
        f"[OK] apt pool: {len(debs) - len(refused)} of {len(debs)} pulled package(s) verified"
    )
    return refused


def rpm_signature_ok(rpm: Path, dbpath: Path) -> bool:
    """rpmkeys accepts every digest and signature with the imported key."""
    result = subprocess.run(  # nosec B603
        # _pkgverify_level signature: a package with digests but no
        # signature fails instead of passing on its digests alone.
        ["rpmkeys", "--dbpath", str(dbpath), "--define", "_pkgverify_level signature",
         "--checksig", "-v", str(rpm)],  # fmt: skip
        capture_output=True,
        text=True,
        check=False,
    )
    out = result.stdout + result.stderr
    has_signature = "Signature" in out or "signature" in out
    return (
        result.returncode == 0
        and has_signature
        and "NOT OK" not in out
        and "NOKEY" not in out
    )


def check_rpm(root: Path, key: Path) -> List[str]:
    """Remove pulled RPMs the release key did not sign; the refused paths."""
    rpms = sorted(root.rglob("*.rpm")) if root.is_dir() else []
    if not rpms:
        return []
    refused = []
    with tempfile.TemporaryDirectory() as db:
        subprocess.run(  # nosec B603
            ["rpmkeys", "--dbpath", db, "--import", str(key)], check=True
        )
        for rpm in rpms:
            if not rpm_signature_ok(rpm, Path(db)):
                _refuse(rpm, root, "not signed by the release key")
                refused.append(rpm.relative_to(root).as_posix())
    print(
        f"[OK] rpm repositories: {len(rpms) - len(refused)} of {len(rpms)} pulled package(s) verified"
    )
    return refused


def main(argv: Optional[List[str]] = None) -> int:
    """Command line: deb or rpm."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    sub = parser.add_subparsers(dest="kind", required=True)
    deb = sub.add_parser("deb")
    deb.add_argument("--root", type=Path, required=True)
    deb.add_argument("--keyring", type=Path, required=True)
    deb.add_argument("--suite", default="stable")
    rpm = sub.add_parser("rpm")
    rpm.add_argument("--root", type=Path, required=True)
    rpm.add_argument("--key", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.kind == "deb":
        check_deb(args.root, args.keyring, args.suite)
    else:
        check_rpm(args.root, args.key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
