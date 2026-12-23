#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""requirements-lock.txt: the runtime dependencies, hash-pinned (ROADMAP 28.28).

requirements-prod.txt is the minimum-version source list (generated from
requirements.txt by scripts/update-requirements-prod.py).  This script locks
it: every runtime dependency at one exact version, for every platform the
releases build for, each distribution file with the SHA-256 PyPI publishes
for it (checked on download) followed by our own SHA-512 of the same bytes
(decided 2026-12-15, the format installer/cross/pip_digests.py reads).

  requirements_lock.py lock             regenerate requirements-lock.txt
  requirements_lock.py check            the lock is current for the source
                                        list and well formed (offline; CI)
  requirements_lock.py verify DIR [LOCK ...] [--unlocked NAME]
                                        every file in DIR against BOTH of
                                        its digests in the LOCKs (default
                                        requirements-lock.txt; pip's
                                        --require-hashes accepts a file
                                        matching either).  The release jobs
                                        pass requirements-lock-pip.txt too,
                                        for the pip wheel they ship
  requirements_lock.py sources DIR PLAIN LOCK... [--skip NAME]
                                        every source archive and pure wheel
                                        the LOCKs pin, from PyPI into DIR,
                                        each held to both digests; PLAIN
                                        gets "name==version ; marker" lines
                                        (the BSD runtimes build from DIR
                                        only: installer/cross/build.sh)
  requirements_lock.py derive OUT --require SPEC... [--cap SPEC]
      [--free NAME] [--python 3.N] [--standalone]
      OUT: the named projects and their dependencies only, at the lock's
      versions (--cap replaces a pin; --standalone: not held to the lock).
      The options are recorded in OUT: ``lock`` remakes it, ``check`` fails
      when it is stale (the Alpine package's modules, the canary)
  requirements_lock.py not-installed OUT [LOCK ...] [--plain] [--report J]
      OUT: the LOCKs less what this Python has installed (OpenBSD: the
      ports), for pip 26+ ``--require-hashes -c OUT``.  With --report (a
      ``pip install --dry-run --report`` made against a --plain OUT) an
      installed project pip would replace keeps its pin
  requirements_lock.py local-lock DIR OUT [LOCK ...] [--unlocked NAME]
                    [--prefer-local]    OUT: the LOCKs (default
                                        requirements-lock.txt) with the
                                        digests of the wheels in DIR that
                                        we built (riscv64-wheels.yml) added,
                                        in the same format.  Each file must
                                        be a locked project at its locked
                                        version, or nothing is written.  The
                                        packages that carry those wheels
                                        install with --require-hashes from it

``lock`` resolves with ``uv pip compile --universal --python-version 3.11``
(one resolution with markers for Linux, macOS, Windows and the BSDs on
Python 3.11-3.14; pip-compile resolves for the machine it runs on only),
from a pinned uv installed with --require-hashes into
~/.cache/sysmanage-lock (requirements-lock-tools.txt).  Files no supported
interpreter can install (PyPy, GraalPy, free-threaded and pre-3.11 CPython
wheels) are left out; the rest are downloaded once into the same cache to
compute their SHA-512.

``check``, ``verify``, ``sources``, ``local-lock`` and ``not-installed``
use the standard library only.
Same file in sysmanage and sysmanage-agent.
"""

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess  # nosec B404  # fixed argv lists, no shell
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "requirements-prod.txt"
LOCK = ROOT / "requirements-lock.txt"
TOOLS = ROOT / "requirements-lock-tools.txt"
CACHE = Path.home() / ".cache" / "sysmanage-lock"
PYPI = "https://pypi.org/pypi/{name}/{version}/json"
DIGEST_LINE = "# source-sha256: "
LENGTH = {"sha256": 64, "sha512": 128}

_ENTRY = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==(\S+?)( ; [^\\]+)? \\\Z")
_HASH = re.compile(r"^\s+--hash=(sha256|sha512):([0-9a-f]+)( \\)?\Z")
_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)")
_CPYTHON = re.compile(r"cp3(\d+)")
# What a failed ``check`` tells the author.  Dependabot changes requirements
# files but cannot run the lock tool, so its pull requests always end here.
STALE_FIX = (
    "run `make lock-requirements` on this branch (for a Dependabot pull"
    " request: check out its branch first), then commit requirements-lock.txt"
    " and the derived locks it rewrites, and push"
)

HEADER = """\
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# AUTO-GENERATED by `make lock-requirements` (scripts/requirements_lock.py)
# from requirements-prod.txt.  DO NOT EDIT: change requirements.txt, then
# run `make lock-requirements` and review the difference.
#
# Every runtime dependency at one version, for every platform the releases
# build for (uv pip compile --universal, Python 3.11 and later): each file's
# SHA-256 as PyPI publishes it, checked on download, followed by our own
# SHA-512 of the same bytes.  pip --require-hashes accepts a file matching
# either; `requirements_lock.py verify DIR` holds downloaded files to both.
"""


class LockError(ValueError):
    """A lock or source list this script cannot vouch for."""


def normalize(name: str) -> str:
    """A project name as pip compares it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def source_lines(text: str) -> list:
    """The requirement lines of a source list: comments, inline comments,
    blank lines and surrounding space dropped (editing a comment does not
    make the lock stale)."""
    lines = []
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


def source_digest(text: str) -> str:
    """SHA-256 of the source list's requirement lines."""
    return hashlib.sha256("\n".join(source_lines(text)).encode()).hexdigest()


def _hash_pairs(lines, start, label):
    """(sha256, sha512) pairs from ``lines[start:]``; the index after them."""
    pairs, pending, index = [], None, start
    while index < len(lines):
        found = _HASH.match(lines[index])
        if not found:
            break
        algorithm, digest, more = found.groups()
        if len(digest) != LENGTH[algorithm]:
            raise LockError(f"{label}: a {algorithm} digest of {len(digest)} digits")
        if (algorithm == "sha256") == (pending is not None):
            raise LockError(f"{label}: each sha256 line needs its sha512 line next")
        if algorithm == "sha256":
            pending = digest
        else:
            pairs.append((pending, digest))
            pending = None
        index += 1
        if not more:
            break
    if pending is not None or not pairs:
        raise LockError(f"{label}: needs sha256 and sha512 lines, in pairs")
    return pairs, index


def parse(text: str) -> dict:
    """{(normalized name, version): {"marker": str, "pairs": [...]}}.

    A name may appear more than once (a universal lock can pin different
    versions under different markers), never twice at one version."""
    lines, entries, index = text.splitlines(), {}, 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line.strip() or line.startswith("#"):
            continue
        found = _ENTRY.match(line)
        if not found:
            raise LockError(f"cannot read: {line}")
        name, version, marker = found.groups()
        pairs, index = _hash_pairs(lines, index, f"{name}=={version}")
        key = (normalize(name), version)
        if key in entries:
            raise LockError(f"{name}=={version} is listed twice")
        entries[key] = {"marker": (marker or "")[3:], "pairs": pairs}
    if not entries:
        raise LockError("no requirements")
    return entries


def merged(parsed: list) -> dict:
    """Several parsed locks as one; a project version pinned in two refuses."""
    entries = {}
    for one in parsed:
        for key, entry in one.items():
            if key in entries:
                raise LockError(f"{key[0]}=={key[1]} is pinned in two lock files")
            entries[key] = entry
    return entries


def recorded_digest(text: str, prefix: str = DIGEST_LINE) -> str:
    """The source digest the lock was generated from ("" when absent), or
    the value of another ``prefix`` header line."""
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return ""


def check(source_text: str, lock_text: str) -> list:
    """Every reason the lock is not current for the source (empty when it is)."""
    try:
        entries = parse(lock_text)
    except LockError as error:
        return [f"requirements-lock.txt: {error}"]
    problems = []
    if recorded_digest(lock_text) != source_digest(source_text):
        problems.append(
            "requirements-lock.txt was not generated from this requirements-prod.txt"
        )
    locked = {name for name, _ in entries}
    for line in source_lines(source_text):
        found = _NAME.match(line)
        if found and normalize(found.group(1)) not in locked:
            problems.append(
                f"{found.group(1)} is in requirements-prod.txt, not the lock"
            )
    return problems


def project_of(filename: str):
    """(normalized name, version) of a wheel or sdist file name."""
    if filename.endswith(".whl"):
        name, version = filename.split("-")[:2]
    else:
        stem = re.sub(r"\.(tar\.gz|zip|tar\.bz2)\Z", "", filename)
        name, _, version = stem.rpartition("-")
    return normalize(name), version


def verify(entries: dict, directory: Path, unlocked=()) -> list:
    """Every problem with the files in ``directory`` against both digests of
    their entry (empty when none); prints each file's result.  Files of the
    ``unlocked`` projects are listed but not checked."""
    files = sorted(p for p in directory.iterdir() if p.is_file())
    if not files:
        return [f"{directory} holds no downloaded file"]
    skip = {normalize(name) for name in unlocked}
    problems = []
    for path in files:
        if project_of(path.name)[0] in skip:
            print(f"{path.name}: not locked (--unlocked), not checked", file=sys.stderr)
            continue
        problems.extend(_verify_file(entries, path))
    return problems


def _verify_file(entries: dict, path: Path) -> list:
    entry = entries.get(project_of(path.name))
    if entry is None:
        return [f"{path.name}: not in the lock"]
    data = path.read_bytes()
    got = (hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest())
    if got in entry["pairs"]:
        print(f"{path.name}: SHA-256 OK, SHA-512 OK", file=sys.stderr)
        return []
    sha256_ok = any(got[0] == pair[0] for pair in entry["pairs"])
    sha512_ok = any(got[1] == pair[1] for pair in entry["pairs"])
    if sha256_ok and sha512_ok:
        return [f"{path.name}: its digests are pinned for two different files"]
    return [
        f"{path.name}: {label} is not the pinned one"
        for label, good in (("SHA-256", sha256_ok), ("SHA-512", sha512_ok))
        if not good
    ]


# --- sources (network) --------------------------------------------------------

_SOURCE_FILE = re.compile(r"(\.tar\.gz|\.zip|\.tar\.bz2|-none-any\.whl)\Z")


def without(entries: dict, skip) -> dict:
    """``entries`` less the projects named in ``skip`` (compared as pip does)."""
    drop = {normalize(name) for name in skip}
    return {key: entry for key, entry in entries.items() if key[0] not in drop}


def plain(entries: dict) -> str:
    """One "name==version ; marker" line per entry: what a build from a
    checked directory installs (``--no-index --find-links DIR``)."""
    lines = []
    for (name, version), entry in sorted(entries.items()):
        marker = entry["marker"]
        lines.append(f"{name}=={version}" + (f" ; {marker}" if marker else ""))
    return "\n".join(lines) + "\n"


def _source_files(name: str, version: str, pairs) -> list:
    """[(filename, url)] of the pinned files a BSD can use: the source
    archive and any pure-Python wheel."""
    pinned = {pair[0] for pair in pairs}
    info = json.loads(_fetch(PYPI.format(name=name, version=version)))
    return sorted(
        (item["filename"], item["url"])
        for item in info["urls"]
        if item["digests"]["sha256"] in pinned and _SOURCE_FILE.search(item["filename"])
    )


def _fetch_sources(entries: dict, directory: Path, key) -> tuple:
    """(problems, kept) for one entry: its files fetched and checked."""
    name, version = key
    found = _source_files(name, version, entries[key]["pairs"])
    if not found:
        if entries[key]["marker"]:
            # A wheel-only project for other platforms (psycopg-binary): left
            # out; if its marker does hold on the target, pip --no-index
            # fails on it by name.
            print(f"{name}=={version}: no source archive pinned, left out"
                  f" (marker: {entries[key]['marker']})", file=sys.stderr)  # fmt: skip
            return [], False
        return [f"{name}=={version}: no source archive or pure wheel is pinned,"
                " so it cannot be built for a BSD"], False  # fmt: skip
    problems = []
    for filename, url in found:
        path = directory / filename
        if not path.exists():
            path.write_bytes(_fetch(url))
        problems.extend(_verify_file(entries, path))
    return problems, True


def sources(entries: dict, directory: Path) -> tuple:
    """(problems, the entries fetched): every pinned source archive and pure
    wheel of ``entries`` downloaded into ``directory`` and held to both of
    its digests."""
    directory.mkdir(parents=True, exist_ok=True)
    keys = sorted(entries)
    with ThreadPoolExecutor(8) as pool:
        results = list(
            pool.map(lambda key: _fetch_sources(entries, directory, key), keys)
        )
    problems = [problem for found, _ in results for problem in found]
    kept = {key: entries[key] for key, (_, ok) in zip(keys, results) if ok}
    return problems, kept


# --- local-lock (offline) -----------------------------------------------------

LOCAL_FIX = (
    "the wheels were not built from requirements-lock.txt: rebuild them at the"
    " locked versions (.github/workflows/riscv64-wheels.yml builds from the"
    " lock), then build the package again"
)

LOCAL_HEADER = """\
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# AUTO-GENERATED when the package was built, by
# `requirements_lock.py local-lock` (scripts/requirements_lock.py): DO NOT EDIT.
# {sources}, with the SHA-256 and our SHA-512 of each wheel in the package
# that was built for its processor (no published digest names those) added
# to its project's pin.  Every wheel is at its locked version.
"""


def _locked_versions(entries: dict, name: str) -> list:
    return sorted(version for project, version in entries if project == name)


def _local_pair(entries: dict, path: Path):
    """(key, pair, problem) for one file of the wheel directory."""
    key = project_of(path.name)
    if key not in entries:
        versions = _locked_versions(entries, key[0])
        if not versions:
            return key, None, f"{path.name}: {key[0]} is not in the lock"
        return (
            key,
            None,
            (
                f"{path.name}: {key[0]} {key[1]} is not the locked version"
                f" ({', '.join(versions)})"
            ),
        )
    data = path.read_bytes()
    pair = (hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest())
    pairs = entries[key]["pairs"]
    if pair not in pairs and any(
        pair[0] == known[0] or pair[1] == known[1] for known in pairs
    ):
        return key, None, f"{path.name}: only one of its digests is the pinned one"
    return key, pair, None


def local_lock(entries: dict, directory: Path, unlocked=(), prefer_local=False):
    """(entries with the digests of the files in ``directory`` added, problems).

    A file already pinned (a wheel PyPI publishes) changes nothing; a wheel
    we built adds its (sha256, sha512) pair to its project's pin.  With
    ``prefer_local`` a project with a built wheel keeps only the built
    wheels' pairs: pip ranks a file whose published digest is allowed above
    a local file (which has none), so it would build the published source
    archive again instead of taking the wheel."""
    skip = {normalize(name) for name in unlocked}
    derived = {
        key: {"marker": entry["marker"], "pairs": list(entry["pairs"])}
        for key, entry in entries.items()
    }
    built, problems = {}, []
    files = sorted(p for p in directory.iterdir() if p.is_file())
    for path in files:
        if project_of(path.name)[0] in skip:
            continue
        key, pair, problem = _local_pair(entries, path)
        if problem:
            problems.append(problem)
        elif pair not in derived[key]["pairs"] and pair not in built.get(key, []):
            built.setdefault(key, []).append(pair)
    for key, pairs in built.items():
        if prefer_local:
            derived[key]["pairs"] = []
        derived[key]["pairs"].extend(pairs)
    return derived, problems


def render_entries(entries: dict, header: str) -> str:
    """Entries (as ``parse`` returns them) in the lock's own format."""
    out = [header.rstrip("\n")]
    for (name, version), entry in entries.items():
        lines = [
            f"{name}=={version}" + (f" ; {entry['marker']}" if entry["marker"] else "")
        ]
        for sha256, sha512 in entry["pairs"]:
            lines.append(f"    --hash=sha256:{sha256}")
            lines.append(f"    --hash=sha512:{sha512}")
        out.append(" \\\n".join(lines))
    return "\n".join(out) + "\n"


NOT_INSTALLED_HEADER = """\
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# AUTO-GENERATED by `requirements_lock.py not-installed`: DO NOT EDIT.
# {sources}, less the {count} projects this
# Python already had installed (the system's own packages): constraints for
# pip --require-hashes.
"""


def installed_names() -> set:
    """The normalized names of every distribution this interpreter sees."""
    names = (dist.metadata["Name"] for dist in metadata.distributions())
    return {normalize(name) for name in names if name}


def replaced_names(report: Path) -> set:
    """The normalized names pip's ``--dry-run --report`` would install."""
    data = json.loads(report.read_text(encoding="utf-8"))
    return {normalize(item["metadata"]["name"]) for item in data.get("install", [])}


def _run_not_installed(args) -> tuple:
    have = installed_names()
    if args.report:
        # An installed project pip has to replace (too old for what needs
        # it) keeps its pin: pip then takes the locked version.
        have -= replaced_names(args.report)
    entries = _parsed(args.lock)
    kept = without(entries, have)
    if args.plain:
        args.out.write_text(plain(kept), encoding="utf-8")
        return [], ""
    names = " and ".join(path.name for path in args.lock)
    header = NOT_INSTALLED_HEADER.format(
        sources=f"The pins of {names}", count=len(entries) - len(kept)
    )
    args.out.write_text(render_entries(kept, header), encoding="utf-8")
    return [], ""


def _run_local_lock(args) -> tuple:
    derived, problems = local_lock(
        _parsed(args.lock), args.directory, args.unlocked, args.prefer_local
    )
    if not problems:
        names = " and ".join(path.name for path in args.lock)
        header = LOCAL_HEADER.format(sources=f"The pins of {names}")
        args.out.write_text(render_entries(derived, header), encoding="utf-8")
    return problems, LOCAL_FIX


# --- lock (network) ------------------------------------------------------------


def installable(filename: str, minimum: int = 11) -> bool:
    """False for a wheel no supported interpreter (CPython 3.``minimum``
    and later) installs."""
    if not filename.endswith(".whl"):
        return True  # an sdist: the BSDs and processors without wheels build it
    python, abi = filename[:-4].split("-")[-3:-1]
    for tag in python.split("."):
        if tag.startswith("py3"):
            return True
        found = _CPYTHON.fullmatch(tag)
        if found and (
            abi == "abi3" or (int(found.group(1)) >= minimum and not abi.endswith("t"))
        ):
            return True
    return False


def _uv() -> Path:
    """uv from requirements-lock-tools.txt, in its own venv under the cache."""
    venv = CACHE / "venv"
    stamp = venv / "requirements-lock-tools.txt"
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if (
        not python.exists()
        or not stamp.exists()
        or stamp.read_bytes() != TOOLS.read_bytes()
    ):
        subprocess.run([sys.executable, "-m", "venv", "--clear", str(venv)], check=True)
        subprocess.run(
            [str(python), "-m", "pip", "install", "--quiet", "--require-hashes",
             "-r", str(TOOLS)],
            check=True,
        )  # fmt: skip
        stamp.write_bytes(TOOLS.read_bytes())
    return venv / ("Scripts/uv.exe" if os.name == "nt" else "bin/uv")


def resolve(source: Path, python: str = "3.11", constraints=None) -> str:
    """uv's universal, hashed resolution of ``source`` (requirements text)
    for Python ``python`` and later, held to ``constraints`` when given."""
    CACHE.mkdir(parents=True, exist_ok=True)
    extra = ["--constraint", str(constraints)] if constraints else []
    with tempfile.TemporaryDirectory(dir=CACHE) as work:
        out = Path(work) / "resolved.txt"
        subprocess.run(
            [str(_uv()), "pip", "compile", "--universal", "--python-version", python,
             "--generate-hashes", "--no-header", "--no-annotate", "--quiet",
             "--index-url", "https://pypi.org/simple", *extra, str(source),
             "-o", str(out)],
            check=True,
            env={**os.environ, "UV_CACHE_DIR": str(CACHE / "uv-cache")},
        )  # fmt: skip
        return out.read_text(encoding="utf-8")


def _resolved_entries(text: str) -> list:
    """[(name, version, marker, {sha256, ...})] from uv's output."""
    joined = re.sub(r" \\\n\s*", " ", text)
    entries = []
    for line in joined.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        spec, _, rest = line.partition(" --hash=")
        hashes = set(re.findall(r"sha256:([0-9a-f]{64})", "--hash=" + rest))
        found = re.match(
            r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==(\S+)\s*(?:;\s*(.+?))?\s*\Z", spec
        )
        if not found or not hashes:
            raise LockError(f"cannot read uv's line: {line[:120]}")
        entries.append((found.group(1), found.group(2), found.group(3) or "", hashes))
    return entries


FETCH_ATTEMPTS = 4
FETCH_BACKOFF_SECONDS = 5


def _fetch(url: str) -> bytes:
    """One file, retried: one dropped TLS connection on a CI runner
    (v3.16.1.25, FreeBSD riscv64: "UNEXPECTED_EOF_WHILE_READING") must not
    fail a release.  A 4xx is not retried; the hash check comes after."""
    if not url.startswith("https://"):
        raise LockError(f"refusing a non-https URL: {url}")
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            return _fetch_once(url)
        except urllib.error.HTTPError as exc:
            if exc.code < 500 or attempt == FETCH_ATTEMPTS:
                raise
        except (urllib.error.URLError, OSError):
            if attempt == FETCH_ATTEMPTS:
                raise
        time.sleep(FETCH_BACKOFF_SECONDS * attempt)
    raise LockError(f"{url}: not fetched")  # unreachable: the loop returns or raises


def _fetch_once(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "sysmanage-lock/1"})
    # https only, checked by _fetch; the URL is PyPI's own file URL.
    response = urllib.request.urlopen(request, timeout=300)  # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected  # fmt: skip
    with response:
        return response.read()


def _sha512_of(item) -> tuple:
    """(sha256, sha512) of one PyPI file, downloaded once into the cache and
    refused unless its SHA-256 is the one PyPI and uv agree on."""
    sha256, url = item
    path = CACHE / "files" / sha256
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == sha256:
        data = path.read_bytes()
    else:
        data = _fetch(url)
        if hashlib.sha256(data).hexdigest() != sha256:
            raise LockError(f"{url}: its SHA-256 is not the published one")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return sha256, hashlib.sha512(data).hexdigest()


def _files(name: str, version: str, hashes: set, minimum: int = 11) -> list:
    """[(filename, sha256, url)] of the files uv listed that a supported
    interpreter (CPython 3.``minimum`` and later) can install, from PyPI's
    JSON API."""
    info = json.loads(_fetch(PYPI.format(name=name, version=version)))
    return sorted(
        (item["filename"], item["digests"]["sha256"], item["url"])
        for item in info["urls"]
        if item["digests"]["sha256"] in hashes
        and installable(item["filename"], minimum)
    )


def render(source_text: str, resolved: str) -> str:
    """The lock file for ``resolved`` (uv's output) with every SHA-512."""
    out = [HEADER + DIGEST_LINE + source_digest(source_text)]
    out.extend(_rendered(resolved))
    return "\n".join(out) + "\n"


def _rendered(resolved: str, minimum: int = 11) -> list:
    """One lock entry per project of ``resolved`` (uv's output), each file
    with its SHA-256 and SHA-512."""
    entries = _resolved_entries(resolved)
    with ThreadPoolExecutor(8) as pool:
        files = list(pool.map(lambda e: _files(e[0], e[1], e[3], minimum), entries))
        wanted = [(sha, url) for group in files for _, sha, url in group]
        sha512 = dict(pool.map(_sha512_of, wanted))
    out = []
    for (name, version, marker, _), group in zip(entries, files):
        if not group:
            raise LockError(f"{name}=={version}: no file a supported Python installs")
        head = f"{name}=={version}" + (f" ; {marker}" if marker else "")
        lines = [head]
        for _, sha, _ in group:
            lines.append(f"    --hash=sha256:{sha}")
            lines.append(f"    --hash=sha512:{sha512[sha]}")
        out.append(" \\\n".join(lines))
    return out


def lock() -> int:
    """Regenerate requirements-lock.txt from requirements-prod.txt."""
    source_text = SOURCE.read_text(encoding="utf-8")
    text = render(source_text, resolve(SOURCE))
    problems = check(source_text, text)
    if problems:
        raise LockError("; ".join(problems))
    LOCK.write_text(text, encoding="utf-8")
    print(f"[OK] wrote {LOCK.name}: {len(parse(text))} pinned projects")
    for path in derived_locks():
        derive(path, parse_spec(recorded_digest(_text(path), DERIVE_LINE)))
    return 0


# --- derived locks (``derive`` and ``lock`` use the network; ``check`` not) ---

DERIVE_LINE = "# derive: "
INPUTS_LINE = "# inputs-sha256: "
DERIVED_HEADER = """\
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# AUTO-GENERATED by `make lock-requirements` (scripts/requirements_lock.py
# derive): DO NOT EDIT.  The projects the derive line below names, with
# their dependencies, for every platform (uv pip compile --universal) on
# Python {python} and later: each file's SHA-256 as PyPI publishes it, then
# our own SHA-512, as in requirements-lock.txt.
# Versions: {versions}.
# `requirements_lock.py check` fails when {stale} changes.
"""
# Option -> spec key.  Lists collect every value; "python" keeps the last;
# a flag (no value) sets its key to True.
_DERIVE_OPTIONS = {
    "--require": "require",
    "--cap": "cap",
    "--free": "free",
    "--python": "python",
}
_DERIVE_FLAGS = {"--standalone": "standalone"}
_DERIVE_GLOBS = (
    "requirements-lock-*.txt",
    "*/requirements-lock*.txt",
    "installer/*/requirements-lock*.txt",
)


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _take_option(spec: dict, token: str, tokens: list) -> None:
    """Apply one derive-line option (and its value, popped from tokens)."""
    if token in _DERIVE_FLAGS:
        spec[_DERIVE_FLAGS[token]] = True
        return
    key = _DERIVE_OPTIONS.get(token)
    if not key or not tokens:
        raise LockError(f"derive: cannot read {token!r}")
    value = tokens.pop(0)
    if isinstance(spec[key], list):
        spec[key].append(value)
    else:
        spec[key] = value


def parse_spec(text: str) -> dict:
    """The options of a derive line (``--require`` at least once)."""
    tokens = shlex.split(text)
    spec = {"require": [], "cap": [], "free": [], "python": "3.11"}
    spec["standalone"] = False
    while tokens:
        _take_option(spec, tokens.pop(0), tokens)
    if not spec["require"]:
        raise LockError("derive: name at least one --require")
    if not re.fullmatch(r"3\.\d+", spec["python"]):
        raise LockError(f"derive: --python {spec['python']} is not 3.N")
    if spec["standalone"] and (spec["cap"] or spec["free"]):
        raise LockError("derive: --cap and --free need requirements-lock.txt's pins")
    return spec


def spec_text(spec: dict) -> str:
    """A derive spec as its one canonical line."""
    parts = [
        f"--{key} {shlex.quote(value)}"
        for key in ("require", "cap", "free")
        for value in spec[key]
    ]
    parts.append(f"--python {spec['python']}")
    if spec["standalone"]:
        parts.append("--standalone")
    return " ".join(parts)


def inputs_digest(spec: dict, main_text: str) -> str:
    """SHA-256 of what a derived lock is made from: its spec and (unless it
    stands alone) requirements-lock.txt."""
    text = spec_text(spec) + "\n" + ("" if spec["standalone"] else main_text)
    return hashlib.sha256(text.encode()).hexdigest()


def derive_constraints(spec: dict, main_entries: dict) -> str:
    """requirements-lock.txt's pins as constraints, less the projects that
    are capped or freed, plus the caps."""
    capped = [_NAME.match(cap) for cap in spec["cap"]]
    if not all(capped):
        raise LockError(f"derive: cannot read the caps {spec['cap']}")
    drop = [found.group(1) for found in capped] + spec["free"]
    kept = without(main_entries, drop)
    return plain(kept) + "".join(f"{cap}\n" for cap in spec["cap"])


def render_derived(spec: dict, resolved: str, main_text: str) -> str:
    """A derived lock for ``resolved`` (uv's output), with its header."""
    versions = (
        "the newest that fit"
        if spec["standalone"]
        else "requirements-lock.txt's"
        + (", but for --cap and --free" if spec["cap"] or spec["free"] else "")
    )
    stale = "the derive line" if spec["standalone"] else "it or requirements-lock.txt"
    header = DERIVED_HEADER.format(
        versions=versions, python=spec["python"], stale=stale
    )
    head = f"{header}{DERIVE_LINE}{spec_text(spec)}\n{INPUTS_LINE}"
    head += inputs_digest(spec, main_text)
    minimum = int(spec["python"].split(".")[1])
    return "\n".join([head, *_rendered(resolved, minimum)]) + "\n"


def derive(path: Path, spec: dict) -> None:
    """Write the derived lock ``path`` for ``spec`` (network)."""
    main_text = _text(LOCK)
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as work:
        source = Path(work) / "derive.in"
        source.write_text("\n".join(spec["require"]) + "\n", encoding="utf-8")
        constraints = None
        if not spec["standalone"]:
            constraints = Path(work) / "constraints.txt"
            constraints.write_text(
                derive_constraints(spec, parse(main_text)), encoding="utf-8"
            )
        resolved = resolve(source, spec["python"], constraints)
    text = render_derived(spec, resolved, main_text)
    path.write_text(text, encoding="utf-8")
    print(f"[OK] wrote {path.name}: {len(parse(text))} pinned projects")


def derived_locks(root: Path = ROOT) -> list:
    """Every derived lock of the repository (a lock with a derive line)."""
    found = set()
    for pattern in _DERIVE_GLOBS:
        for path in root.glob(pattern):
            head = path.read_text(encoding="utf-8", errors="replace")[:4096]
            if f"\n{DERIVE_LINE}" in head:
                found.add(path)
    return sorted(found)


def check_derived(path: Path, main_text: str) -> list:
    """Every reason the derived lock ``path`` is not current (empty when it is)."""
    text = _text(path)
    try:
        parse(text)
        spec = parse_spec(recorded_digest(text, DERIVE_LINE))
    except LockError as error:
        return [f"{path.name}: {error}"]
    if recorded_digest(text, INPUTS_LINE) != inputs_digest(spec, main_text):
        return [
            f"{path.name} was not derived from this requirements-lock.txt"
            " and its derive line"
        ]
    return []


def _arguments(argv):
    parser = argparse.ArgumentParser(
        prog="requirements_lock.py", description=__doc__.split("\n\n", 1)[0]
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("lock", help="regenerate requirements-lock.txt")
    commands.add_parser("check", help="the lock is current (offline)")
    verify_cmd = commands.add_parser("verify", help="files in DIR against both digests")
    verify_cmd.add_argument("directory", type=Path)
    verify_cmd.add_argument("lock", type=Path, nargs="*", default=[LOCK])
    verify_cmd.add_argument(
        "--unlocked",
        action="append",
        default=[],
        metavar="NAME",
        help="a project downloaded beside the locked ones on purpose; its files"
        " are listed, not checked (pip's wheel is pinned in requirements-lock-pip.txt)",
    )
    sources_cmd = commands.add_parser(
        "sources",
        help="fetch the pinned source archives into DIR, both digests checked",
    )
    sources_cmd.add_argument("directory", type=Path)
    sources_cmd.add_argument("plain", type=Path)
    sources_cmd.add_argument("lock", type=Path, nargs="+")
    sources_cmd.add_argument(
        "--skip",
        action="append",
        default=[],
        metavar="NAME",
        help="a project left out of the build (name each one; its own dependencies"
        " are not dropped with it)",
    )
    derive_cmd = commands.add_parser(
        "derive", help="a lock of the named projects only (options: see above)"
    )
    derive_cmd.add_argument("out", type=Path)
    derive_cmd.add_argument("spec", nargs=argparse.REMAINDER)
    missing_cmd = commands.add_parser(
        "not-installed", help="the LOCKs less what this Python has installed"
    )
    missing_cmd.add_argument("out", type=Path)
    missing_cmd.add_argument("lock", type=Path, nargs="*", default=[LOCK])
    missing_cmd.add_argument(
        "--plain", action="store_true", help="name==version lines, no digests"
    )
    missing_cmd.add_argument(
        "--report",
        type=Path,
        help="pip install --dry-run --report JSON: installed projects pip would"
        " replace keep their pins",
    )
    local_cmd = commands.add_parser(
        "local-lock",
        help="the LOCKs plus the digests of the wheels built for this processor",
    )
    local_cmd.add_argument("directory", type=Path)
    local_cmd.add_argument("out", type=Path)
    local_cmd.add_argument("lock", type=Path, nargs="*", default=[LOCK])
    local_cmd.add_argument(
        "--unlocked",
        action="append",
        default=[],
        metavar="NAME",
        help="a project in DIR on purpose that the LOCKs do not pin (pip)",
    )
    local_cmd.add_argument(
        "--prefer-local",
        action="store_true",
        help="a project with a built wheel keeps only the built wheels' digests",
    )
    return parser.parse_args(argv)


def _parsed(paths) -> dict:
    return merged([parse(path.read_text(encoding="utf-8")) for path in paths])


def _run(args) -> tuple:
    """(problems, how to fix them) of one command other than ``lock``."""
    if args.command == "check":
        main_text = _text(LOCK)
        problems = check(_text(SOURCE), main_text)
        for path in derived_locks():
            problems.extend(check_derived(path, main_text))
        return problems, STALE_FIX
    if args.command == "local-lock":
        return _run_local_lock(args)
    if args.command == "not-installed":
        return _run_not_installed(args)
    if args.command == "sources":
        problems, kept = sources(without(_parsed(args.lock), args.skip), args.directory)
        if not problems:
            args.plain.write_text(plain(kept), encoding="utf-8")
        return (
            problems,
            "a pinned source is missing or not the pinned file: do not build",
        )
    problems = verify(_parsed(args.lock), args.directory, args.unlocked)
    return problems, "a downloaded file is not the pinned one: do not install it"


def main(argv=None) -> int:
    """Command line: lock | check | derive OUT --require SPEC... |
    verify DIR [LOCK ...] [--unlocked NAME] |
    sources DIR PLAIN LOCK... [--skip NAME] |
    local-lock DIR OUT [LOCK ...] [--unlocked NAME] [--prefer-local] |
    not-installed OUT [LOCK ...] [--plain] [--report JSON]."""
    args = _arguments(argv)
    try:
        if args.command == "lock":
            return lock()
        if args.command == "derive":
            derive(args.out, parse_spec(shlex.join(args.spec)))
            return 0
        problems, fix = _run(args)
    except (LockError, OSError) as error:
        problems, fix = [str(error)], "see the message above"
    for problem in problems:
        print(f"requirements_lock.py: {problem}", file=sys.stderr)
    if problems:
        print(f"requirements_lock.py: to fix: {fix}", file=sys.stderr)
        if args.command == "check" and os.environ.get("GITHUB_ACTIONS") == "true":
            # An annotation shows on the pull request's checks page, so the
            # author of a Dependabot update sees the fix without opening the log.
            print(f"::error title=requirements-lock.txt is stale::{fix}")
        return 1
    if args.command == "local-lock":
        print(f"[OK] {args.out}: the lock and the wheels in {args.directory}")
        return 0
    if args.command == "not-installed":
        print(f"[OK] {args.out}: the lock less what is installed")
        return 0
    done = {"verify": "verified", "sources": "sources fetched and verified"}
    print(f"[OK] requirements-lock.txt {done.get(args.command, 'is current')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
