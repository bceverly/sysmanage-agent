#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The prebuilt store: slow third-party builds made once, kept in R2, reused.

The same file in sysmanage, sysmanage-agent and sysmanage-professional-plus
(ROADMAP 28.39).  A release used to rebuild the same third-party pieces every
time (foreign-processor wheels, the BSD private Python, sysmanage-nginx ...):
about half of sysmanage's job-minutes and two thirds of the agent's on
2026-12-30, every actions/cache lookup a miss.  Now a build is named by a KEY,
a SHA-256 over everything that goes into it (input files, image digests,
matrix values), and stored once in the R2 bucket sysmanage-prebuilt.

Trust does not live in R2.  Each stored file is recorded in a lock file in
the repository (prebuilt/<group>.lock, one per workflow that makes them, so
two pull requests never touch the same file: item, key, SHA-256, size)
through a pull request whose CI must pass, and
a release uses a file only when its bytes match the lock in the commit being
built.  Objects are addressed by their own digest (ITEM/KEY/SHA256.tar.gz),
so nothing is ever overwritten: whoever holds the write key can only add
files the lock never names.  Where GitHub artifact attestations are
available (public repositories), the file must also carry a build-provenance
attestation from the prebuild workflow on main.  Anything that fails a check
is not used: the job builds the piece itself, as it always did.  The write
key lives only in each repository's `prebuild` environment (main branch
only); every other job gets the read-only key.

    prebuilt.py key   --item I [--file F ...] [--value V ...] [--lock L]
    prebuilt.py fetch --item I --key K --dest DIR --lock L [--signer-workflow W]
    prebuilt.py verify-cache --item I --key K --dest DIR --lock L
    prebuilt.py pack  --src DIR --out FILE
    prebuilt.py store --item I --key K --file FILE [--bundle B]
    prebuilt.py lock-merge --lines FILE --lock L

Credentials come from the environment: PREBUILT_R2_ACCOUNT_ID,
PREBUILT_R2_ACCESS_KEY_ID, PREBUILT_R2_SECRET_ACCESS_KEY (bucket:
PREBUILT_R2_BUCKET, default sysmanage-prebuilt).  fetch and key print
GitHub step outputs (hit=, key=) when GITHUB_OUTPUT is set.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import glob
import hashlib
import hmac
import io
import os
import re
import shutil
import subprocess  # nosec B404 -- runs gh with a fixed argument list
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SCHEME = "prebuilt-v1"
DEFAULT_BUCKET = "sysmanage-prebuilt"
ITEM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,120}\Z")
HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
CHUNK = 1 << 20
LOCK_HEADER = """\
# The files of the prebuilt store (scripts/prebuilt.py) this
# commit may use, one per line: ITEM KEY SHA256 SIZE.  Written by the
# prebuild workflow's pull request; a release uses a stored file only when
# its bytes match a line here.  Do not edit by hand.
"""


# ------------------------------------------------------------------ keys


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def expand_inputs(patterns: list[str]) -> list[str]:
    """Each pattern is a file, or a glob ("installer/bsd-python/**", like
    hashFiles) that must match at least one file; folders are skipped."""
    names: set[str] = set()
    for pattern in patterns:
        if not any(ch in pattern for ch in "*?["):
            if not Path(pattern).is_file():
                raise FileNotFoundError(f"key input {pattern} is not a file")
            names.add(pattern)
            continue
        # glob.glob, not Path.glob: before Python 3.13 Path.glob's "**"
        # matches folders only, so a 3.11 or 3.12 runner found no files
        # (and computed different keys from a 3.13+ one).  Hidden files
        # count, as in hashFiles.
        found = [
            Path(p).as_posix()
            for p in glob.glob(pattern, recursive=True, include_hidden=True)
            if Path(p).is_file()
        ]
        if not found:
            raise FileNotFoundError(f"key input {pattern} matches no file")
        names.update(found)
    return sorted(names)


def _sha256_without(path: Path, pattern: str) -> str:
    """The SHA-256 of a text file less the lines matching pattern (a line
    every release rewrites, such as the APKBUILD's pkgver=)."""
    regex = re.compile(pattern)
    kept = [
        line
        for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
        if not regex.search(line)
    ]
    return hashlib.sha256("".join(kept).encode()).hexdigest()


def compute_key(item: str, files: list[str], values: list[str]) -> str:
    """SHA-256 over the item, each input file (path and content, sorted by
    path; globs expanded) and each value (in the order given: matrix
    values).  An input written PATH!REGEX is one file hashed without the
    lines matching REGEX."""
    digest = hashlib.sha256()
    digest.update(f"{SCHEME}\0item\0{item}\0".encode())
    plain = [f for f in files if "!" not in f]
    filtered = sorted(f for f in files if "!" in f)
    for name in expand_inputs(plain):
        digest.update(f"file\0{name}\0{_sha256_file(Path(name))}\0".encode())
    for spec in filtered:
        name, pattern = spec.split("!", 1)
        if not Path(name).is_file():
            raise FileNotFoundError(f"key input {name} is not a file")
        digest.update(
            f"filtered\0{name}\0{pattern}\0{_sha256_without(Path(name), pattern)}\0".encode()
        )
    for value in values:
        digest.update(f"value\0{value}\0".encode())
    return digest.hexdigest()


# ------------------------------------------------------------------ lock


def read_lock(path: Path) -> dict[tuple[str, str], tuple[str, int]]:
    """{(item, key): (sha256, size)}; a malformed line is an error."""
    entries: dict[tuple[str, str], tuple[str, int]] = {}
    if not path.is_file():
        return entries
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if (
            len(parts) != 4
            or not ITEM_RE.match(parts[0])
            or not HEX64.match(parts[1])
            or not HEX64.match(parts[2])
            or not parts[3].isdigit()
        ):
            raise ValueError(f"{path}:{number}: not 'ITEM KEY SHA256 SIZE': {raw!r}")
        entries[(parts[0], parts[1])] = (parts[2], int(parts[3]))
    return entries


def write_lock(path: Path, entries: dict[tuple[str, str], tuple[str, int]]) -> None:
    lines = [
        f"{item} {key} {sha} {size}"
        for (item, key), (sha, size) in sorted(entries.items())
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(LOCK_HEADER + "\n".join(lines) + ("\n" if lines else ""), "utf-8")


def merge_lock(lock: Path, new_lines: Path) -> int:
    """Add (or replace) the entries of new_lines; returns how many changed."""
    entries = read_lock(lock)
    changed = 0
    for (item, key), value in read_lock(new_lines).items():
        if entries.get((item, key)) != value:
            entries[(item, key)] = value
            changed += 1
    write_lock(lock, entries)
    return changed


# ------------------------------------------------------------- packaging


def _normalize(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    if info.isdir() or (info.isfile() and info.mode & 0o111):
        info.mode = 0o755
    elif info.isfile():
        info.mode = 0o644
    return info


def pack(src: Path, out: Path) -> tuple[str, int]:
    """A reproducible .tar.gz of src's contents (sorted, owners and times
    zeroed, gzip header fixed); returns (sha256, size)."""
    if not src.is_dir():
        raise NotADirectoryError(f"{src} is not a directory")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(src.rglob("*")):
            rel = path.relative_to(src).as_posix()
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise ValueError(f"{rel}: only plain files and folders are packed")
            info = _normalize(tar.gettarinfo(str(path), arcname=rel))
            if path.is_file():
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
            else:
                tar.addfile(info)
    with open(out, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
            gz.write(raw.getvalue())
    return _sha256_file(out), out.stat().st_size


def unpack(archive: Path, dest: Path) -> None:
    """Extract with tarfile's 'data' filter: no absolute paths, no ..,
    no links out of dest, no device files."""
    dest.mkdir(parents=True, exist_ok=True)
    # The "data" filter refuses absolute paths, .. and links out of dest.
    # nosemgrep: trailofbits.python.tarfile-extractall-traversal.tarfile-extractall-traversal
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(dest, filter="data")  # nosec B202 -- data filter


# -------------------------------------------------------------------- R2


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise KeyError(f"{name} is not set")
    return value


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def signed_request(
    method: str,
    object_key: str,
    body: bytes = b"",
    now: datetime.datetime | None = None,
) -> urllib.request.Request:
    """An AWS Signature Version 4 request for R2 (region auto, path style)."""
    account = _env("PREBUILT_R2_ACCOUNT_ID")
    access = _env("PREBUILT_R2_ACCESS_KEY_ID")
    secret = _env("PREBUILT_R2_SECRET_ACCESS_KEY")
    bucket = os.environ.get("PREBUILT_R2_BUCKET") or DEFAULT_BUCKET
    host = f"{account}.r2.cloudflarestorage.com"
    path = "/" + urllib.parse.quote(f"{bucket}/{object_key}", safe="/-_.~")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload = hashlib.sha256(body).hexdigest()
    headers = {"host": host, "x-amz-content-sha256": payload, "x-amz-date": stamp}
    signed = ";".join(sorted(headers))
    canonical = "\n".join(
        [
            method,
            path,
            "",
            *(f"{k}:{headers[k]}" for k in sorted(headers)),
            "",
            signed,
            payload,
        ]
    )
    scope = f"{day}/auto/s3/aws4_request"
    to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            stamp,
            scope,
            hashlib.sha256(canonical.encode()).hexdigest(),
        ]
    )
    key = _sign(
        _sign(_sign(_sign(f"AWS4{secret}".encode(), day), "auto"), "s3"), "aws4_request"
    )
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        f"https://{host}{path}", data=body or None, method=method
    )
    for name, value in headers.items():
        if name != "host":
            request.add_header(name, value)
    request.add_header(
        "Authorization",
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={signature}",
    )
    return request


def object_path(item: str, key: str, sha: str, suffix: str = ".tar.gz") -> str:
    return f"{item}/{key}/{sha}{suffix}"


def download(object_key: str, out: Path) -> bool:
    """True when the object was downloaded; False when R2 has no such object."""
    request = signed_request("GET", object_key)
    try:
        # nosemgrep: dynamic-urllib-use-detected -- https to R2 only
        resp = urllib.request.urlopen(request, timeout=120)  # nosec B310 -- https only
        with resp, open(out, "wb") as fh:
            shutil.copyfileobj(resp, fh, CHUNK)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise
    return True


def upload(object_key: str, data: bytes) -> None:
    request = signed_request("PUT", object_key, data)
    # nosemgrep: dynamic-urllib-use-detected -- https to R2 only
    with urllib.request.urlopen(request, timeout=600) as resp:  # nosec B310
        if resp.status not in (200, 201):
            raise RuntimeError(f"PUT {object_key}: HTTP {resp.status}")


# ------------------------------------------------------------- commands


def _output(**values: str) -> None:
    for name, value in values.items():
        print(f"{name}={value}")
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            for name, value in values.items():
                fh.write(f"{name}={value}\n")


def _check_item(item: str) -> None:
    if not ITEM_RE.match(item):
        raise ValueError(f"item name {item!r} must match {ITEM_RE.pattern}")


def cmd_key(args) -> int:
    """Print key=; with --lock also locked=true|false (already recorded)."""
    _check_item(args.item)
    key = compute_key(args.item, args.file or [], args.value or [])
    if args.lock:
        locked = (args.item, key) in read_lock(Path(args.lock))
        _output(key=key, locked="true" if locked else "false")
    else:
        _output(key=key)
    return 0


def verify_attestation(archive: Path, bundle: Path, signer_workflow: str) -> bool:
    """gh attestation verify against the prebuild workflow on main."""
    repo = signer_workflow.split("/.github/", 1)[0]
    command = [
        "gh",
        "attestation",
        "verify",
        str(archive),
        "--bundle",
        str(bundle),
        "--repo",
        repo,
        "--signer-workflow",
        signer_workflow,
        "--source-ref",
        "refs/heads/main",
    ]
    result = subprocess.run(
        command, capture_output=True, text=True, check=False
    )  # nosec B603
    if result.returncode != 0:
        print(result.stdout + result.stderr)
    return result.returncode == 0


def _attested(args, sha: str, archive: Path, bundle: Path) -> bool:
    bundle_key = object_path(args.item, args.key, sha, ".tar.gz.sigstore.json")
    try:
        if not download(bundle_key, bundle):
            return False
        return verify_attestation(archive, bundle, args.signer_workflow)
    except (OSError, KeyError, urllib.error.URLError) as exc:
        print(f"prebuilt: could not check the attestation ({exc})")
        return False


def _miss(reason: str, warn: bool = False) -> int:
    print(f"::{'warning' if warn else 'notice'}::prebuilt: {reason}; building it here.")
    _output(hit="false")
    return 0


def cmd_fetch(args) -> int:
    """Download, check against the lock (and the attestation), unpack.
    Never fails the job: any problem is a miss, and the job builds."""
    _check_item(args.item)
    entry = read_lock(Path(args.lock)).get((args.item, args.key))
    if entry is None:
        return _miss(f"{args.item} {args.key[:12]} is not in {args.lock}")
    sha, size = entry
    with tempfile.TemporaryDirectory() as tmp:
        archive, bundle = Path(tmp) / "a.tar.gz", Path(tmp) / "a.sigstore.json"
        try:
            found = download(object_path(args.item, args.key, sha), archive)
        except (OSError, KeyError, urllib.error.URLError) as exc:
            return _miss(f"could not download {args.item} ({exc})", warn=True)
        if not found:
            return _miss(
                f"{args.item} {sha[:12]} is in the lock but not in R2", warn=True
            )
        got_sha, got_size = _sha256_file(archive), archive.stat().st_size
        if (got_sha, got_size) != (sha, size):
            return _miss(
                f"{args.item}: R2 served {got_sha[:12]} ({got_size} B), the lock says"
                f" {sha[:12]} ({size} B) -- NOT USED",
                warn=True,
            )
        if args.signer_workflow and not _attested(args, sha, archive, bundle):
            return _miss(
                f"{args.item}: its provenance attestation did not verify -- NOT USED",
                warn=True,
            )
        try:
            unpack(archive, Path(args.dest))
        except tarfile.TarError as exc:
            return _miss(
                f"{args.item}: refused to unpack ({exc}) -- NOT USED", warn=True
            )
    print(
        f"prebuilt: {args.item} {sha[:12]} ({size} B) matches the lock; unpacked into {args.dest}"
    )
    _output(hit="true")
    return 0


def _wipe(dest: Path) -> None:
    """Empty dest (an unverified cache restore), keeping the folder."""
    for child in dest.iterdir() if dest.is_dir() else ():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def cmd_verify_cache(args) -> int:
    """An actions/cache restore in dest is used only when it packs to the
    bytes the lock records for this item and key (the reproducible pack
    the producer stored).  Anything else -- no lock line, other bytes, a
    link or device in the tree -- empties dest and answers hit=false, so
    the job fetches from the store or builds; a poisoned cache costs time,
    never ships.  Never fails the job."""
    _check_item(args.item)
    dest = Path(args.dest)
    entry = read_lock(Path(args.lock)).get((args.item, args.key))
    if entry is None:
        _wipe(dest)
        return _miss(
            f"the cached {args.item} cannot be checked ({args.key[:12]} is not in"
            f" {args.lock}) -- NOT USED"
        )
    with tempfile.TemporaryDirectory() as tmp:
        try:
            got = pack(dest, Path(tmp) / "cache.tar.gz")
        except (OSError, ValueError) as exc:
            _wipe(dest)
            return _miss(
                f"the cached {args.item} cannot be packed ({exc}) -- NOT USED",
                warn=True,
            )
    if got != entry:
        _wipe(dest)
        return _miss(
            f"the cached {args.item} packs to {got[0][:12]} ({got[1]} B), the lock says"
            f" {entry[0][:12]} ({entry[1]} B) -- NOT USED",
            warn=True,
        )
    print(
        f"prebuilt: the cached {args.item} matches the lock ({entry[0][:12]}); using it"
    )
    _output(hit="true")
    return 0


def cmd_pack(args) -> int:
    sha, size = pack(Path(args.src), Path(args.out))
    _output(sha256=sha, size=str(size))
    return 0


def cmd_store(args) -> int:
    """Upload FILE (and its attestation bundle) and print its lock line,
    appended to --lines when given."""
    _check_item(args.item)
    if not HEX64.match(args.key):
        raise ValueError("--key must be 64 hex characters")
    archive = Path(args.file)
    sha, size = _sha256_file(archive), archive.stat().st_size
    upload(object_path(args.item, args.key, sha), archive.read_bytes())
    if args.bundle:
        bundle_key = object_path(args.item, args.key, sha, ".tar.gz.sigstore.json")
        upload(bundle_key, Path(args.bundle).read_bytes())
    line = f"{args.item} {args.key} {sha} {size}"
    print(f"stored: {line}")
    if args.lines:
        with open(args.lines, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    return 0


def cmd_lock_merge(args) -> int:
    changed = merge_lock(Path(args.lock), Path(args.lines))
    print(
        f"{args.lock}: {changed} entr{'y' if changed == 1 else 'ies'} added or changed"
    )
    _output(changed=str(changed))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("key")
    key.add_argument("--item", required=True)
    key.add_argument("--file", action="append")
    key.add_argument("--value", action="append")
    key.add_argument("--lock", default="")
    fetch = sub.add_parser("fetch")
    fetch.add_argument("--item", required=True)
    fetch.add_argument("--key", required=True)
    fetch.add_argument("--dest", required=True)
    fetch.add_argument("--lock", required=True)
    fetch.add_argument("--signer-workflow", default="")
    vc = sub.add_parser("verify-cache")
    vc.add_argument("--item", required=True)
    vc.add_argument("--key", required=True)
    vc.add_argument("--dest", required=True)
    vc.add_argument("--lock", required=True)
    pk = sub.add_parser("pack")
    pk.add_argument("--src", required=True)
    pk.add_argument("--out", required=True)
    store = sub.add_parser("store")
    store.add_argument("--item", required=True)
    store.add_argument("--key", required=True)
    store.add_argument("--file", required=True)
    store.add_argument("--bundle")
    store.add_argument("--lines")
    merge = sub.add_parser("lock-merge")
    merge.add_argument("--lines", required=True)
    merge.add_argument("--lock", required=True)
    args = parser.parse_args(argv)
    handler = {
        "key": cmd_key,
        "fetch": cmd_fetch,
        "verify-cache": cmd_verify_cache,
        "pack": cmd_pack,
        "store": cmd_store,
        "lock-merge": cmd_lock_merge,
    }[args.command]
    try:
        return handler(args)
    except (ValueError, KeyError, OSError, RuntimeError) as exc:
        print(f"prebuilt: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
