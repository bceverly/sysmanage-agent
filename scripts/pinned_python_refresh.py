#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Keep the pinned Pythons current (ROADMAP 28.18): the helper behind
.github/workflows/pinned-python.yml.

The same file in sysmanage-agent and sysmanage (a test keeps them equal).
Each repository bundles python-build-standalone builds; GROUPS below lists
every pin either one has, and a checkout keeps the groups whose files it
holds.  A group is one line of builds -- a Python minor and an archive
flavor -- pinned in one or more files that must move together.  A "source"
group is the BSD private Python's sources instead (installer/bsd-python/pins):
the newest patch of its CPython minor, SHA-256 from python.org's release API,
and of its OpenSSL line, accepted only if OpenSSL's published SHA-256 agrees
and its OpenPGP signature is by a key the pins name (gpgv).  Each tarball is
downloaded and held to its upstream SHA-256, and our own SHA-512 of the same
bytes is pinned beside it (both digests, decided 2026-12-15).

    pinned_python_refresh.py files
        every file holding a pin (to fetch the last release's copies)
    pinned_python_refresh.py plan --out PLAN [--released DIR]
        for every group: the pin on main, and the newest release on its line
        with a build for every platform it pins.  When that is newer than
        main's pin or the last release's (whose pin files are under DIR), it
        is checked -- every pinned archive's SHA-256 taken from the release's
        SHA256SUMS; the Linux x86_64 build of the same Python downloaded,
        checked and run to read its real OpenSSL, refused off the pinned
        OpenSSL line (another line, or another Python minor, is a person's
        change) -- and what moving fixes is rated: OpenSSL's own advisories
        (github.com/openssl/release-metadata), and a CPython patch on a
        security-only minor as high.  Prints pr=0|1, release=0|1,
        severity=WORST (of what a release would fix) and tag=NEWEST, a line
        each (GitHub Actions step outputs).
    pinned_python_refresh.py apply PLAN [--root DIR] [--kind main|release]
        rewrites the pins the plan moves past main's (or past the last
        release's), in the tree at DIR
    pinned_python_refresh.py show PLAN [--kind main|release]
        the plan as Markdown, against main's pins or the last release's
    pinned_python_refresh.py warnings PLAN
        the plan's warnings, as GitHub Actions ::warning:: lines

The BSD cross build's other pins (sudo, libyaml, crossenv, the Rust nightly,
pkg) are watched by scripts/pinned_cross_refresh.py, loaded from
beside this file: its entries join the plan in the same shape.

Standard library only; it runs in CI.  A GitHub token in GH_TOKEN, if set, is
sent to the GitHub API (rate limits).
"""

import argparse
import hashlib
import http.client
import io
import json
import os
import re
import subprocess  # nosec B404  # runs the downloaded interpreter, fixed args
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "astral-sh/python-build-standalone"
DOWNLOAD = f"https://github.com/{REPO}/releases/download"
RELEASES = f"https://api.github.com/repos/{REPO}/releases?per_page=8"
METADATA = "https://codeload.github.com/openssl/release-metadata/tar.gz/refs/heads/main"
# CPython minors whose every patch release is a security release (PEP 602).
SECURITY_ONLY = ("3.10", "3.11", "3.12", "3.13")
RANKS = ("none", "low", "moderate", "high", "critical")
PROBE = "x86_64-unknown-linux-gnu"

# How each kind of file writes a pin: (prefix, value) regexes.  "{t}" is the
# triple; build-msi.ps1 keys its hashes by MSI architecture instead.
PY = {  # installer/python/pinned_python.py
    "tag": r'^(PBS_TAG = )"([^"]*)"',
    "python": r'^(PBS_PYTHON = )"([^"]*)"',
    "openssl": r'^(PBS_OPENSSL = )"([^"]*)"',
    "sum": r'^(\s+"{t}": )"([0-9a-f]{{64}})"',
}
SH = {  # the shell installers' `case` blocks
    "tag": r'^(PBS_TAG=)"([^"]*)"',
    "python": r'^(PBS_PYTHON=)"([^"]*)"',
    "openssl": r'^(PBS_OPENSSL=)"([^"]*)"',
    "sum": r'(TRIPLE="{t}"\n\s+SHA256=)"([0-9a-f]{{64}})"',
}
PS1 = {  # the server's installer/windows/build-msi.ps1
    "tag": r'^(\$PythonRelease = )"([^"]*)"',
    "python": r'^(\$PythonVersion = )"([^"]*)"',
    "openssl": r'^(\$PythonOpenSSL = )"([^"]*)"',
    "sum": r'^(\s+"{t}"\s+= )"([0-9a-f]{{64}})"',
}
MSI_ARCH = {"aarch64-pc-windows-msvc": "arm64", "x86_64-pc-windows-msvc": "x64"}
LINUX = tuple(
    f"{a}-unknown-linux-gnu"
    for a in ("x86_64", "aarch64", "riscv64", "ppc64le", "s390x")
)
MACOS = ("aarch64-apple-darwin", "x86_64-apple-darwin")
SCALARS = ("tag", "python", "openssl")

GROUPS = (
    {
        "name": "agent",
        "flavor": "install_only_stripped",
        "files": (
            # The first file of a group is the one its pin is read from.
            {
                "path": "installer/python/pinned_python.py",
                "fmt": PY,
                "keys": SCALARS,
                "triples": None,
            },
            {
                "path": "installer/macos-python/install-python-macos.sh",
                "fmt": SH,
                "keys": ("tag", "python"),
                "triples": MACOS,
            },
        ),
    },
    {
        "name": "server-linux",
        "flavor": "install_only_stripped",
        "files": (
            {
                "path": "installer/python/install-python-linux.sh",
                "fmt": SH,
                "keys": SCALARS,
                "triples": LINUX,
            },
            # The macOS server package's helper: the same pin (28.18).
            {
                "path": "installer/python/install-python-macos.sh",
                "fmt": SH,
                "keys": SCALARS,
                "triples": MACOS,
            },
        ),
    },
    {
        "name": "bsd-source",
        "kind": "source",
        "files": ({"path": "installer/bsd-python/pins"},),
        # Built from the same CPython source: the agent's flatpak (against
        # its runtime's OpenSSL), so it moves with the pins.  A follower the
        # repository does not have is skipped (this script is shared).
        "followers": ("installer/flatpak/org.sysmanage.Agent.yaml",),
    },
    {
        "name": "server-windows",
        "flavor": "install_only",
        "files": (
            {
                "path": "installer/windows/build-msi.ps1",
                "fmt": PS1,
                "keys": SCALARS,
                "triples": tuple(MSI_ARCH),
            },
        ),
    },
)


def groups(root: Path = ROOT):
    """The groups whose pin this checkout holds (the agent has a
    build-msi.ps1 too, without a Python pin)."""
    held = []
    for group in GROUPS:
        if group.get("kind") == "source":
            if read_source_pin(root, group):
                held.append(group)
            continue
        spec = group["files"][0]
        try:
            text = (root / spec["path"]).read_text(encoding="utf-8")
        except OSError:
            continue
        if _rx(spec, "tag").search(text):
            held.append(group)
    return held


# Network trouble is retried (2026-12-12): one dropped connection or a GitHub
# 502 failed the whole day's run.  A wrong checksum or signature is never
# retried: that is the answer, and it stays a hard failure.
RETRY_DELAYS = (10, 30)  # seconds before the second and the third attempt
TRANSIENT_HTTP = frozenset({408, 425, 429, 500, 502, 503, 504})
EXIT_UNREACHABLE = 75  # EX_TEMPFAIL: the workflow skips to its next slot


class Unreachable(OSError):
    """An upstream that could not be reached, after the retries."""


def transient(error: Exception) -> bool:
    """Worth another try: a timeout, a dropped connection, a rate limit or a
    server error -- not a 404 or any other answer the server meant."""
    if isinstance(error, urllib.error.HTTPError):
        limited = error.code == 403 and (
            (error.headers or {}).get("x-ratelimit-remaining") == "0"
        )
        return error.code in TRANSIENT_HTTP or limited
    return isinstance(
        error,
        (
            urllib.error.URLError,
            TimeoutError,
            ConnectionError,
            http.client.IncompleteRead,
        ),
    )


def _get_once(url: str, api: bool) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"refusing a non-https URL: {url}")
    # Only this script's own https:// constants, checked just above.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    request = urllib.request.Request(url, headers={"User-Agent": "sysmanage-ci"})
    token = os.environ.get("GH_TOKEN")
    if api and token:
        request.add_header("Authorization", f"Bearer {token}")
    # https only (checked above), this script's own URLs:
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=300) as response:  # nosec B310
        return response.read()


def _get(url: str, api: bool = False, once=_get_once, sleep=time.sleep) -> bytes:
    """``url``'s body, retried on network trouble; Unreachable when it lasts."""
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            return once(url, api)
        except Exception as error:  # pylint: disable=broad-exception-caught
            if not transient(error):
                raise
            if attempt == len(RETRY_DELAYS):
                raise Unreachable(f"{url}: {error}") from error
            print(f"pinned_python_refresh: {url}: {error}; retrying", file=sys.stderr)
            sleep(RETRY_DELAYS[attempt])
    raise AssertionError("unreachable")  # pragma: no cover


def version_key(version):
    return tuple(int(part) for part in re.findall(r"\d+", version or ""))


def _minor(python: str) -> str:
    return python.rsplit(".", 1)[0]


def openssl_line(version: str) -> str:
    return ".".join((version or "").split(".")[:2])


def _rx(spec, key, triple=""):
    name = MSI_ARCH.get(triple, triple) if spec["fmt"] is PS1 else triple
    return re.compile(spec["fmt"][key].format(t=re.escape(name)), re.M)


def _triples(spec, text):
    if spec["triples"]:
        return spec["triples"]
    return tuple(
        re.findall(r'^\s+"([a-z0-9_]+-[a-z0-9_-]+)": "[0-9a-f]{64}"', text, re.M)
    )


def read_pin(root: Path, group) -> dict:
    """{tag, python, openssl, sha256: {triple: sum}} of a group; {} if absent."""
    pin = {"sha256": {}}
    for spec in group["files"]:
        try:
            text = (root / spec["path"]).read_text(encoding="utf-8")
        except OSError:
            return {}
        for key in spec["keys"]:
            found = _rx(spec, key).search(text)
            pin.setdefault(key, found.group(2) if found else "")
        for triple in _triples(spec, text):
            found = _rx(spec, "sum", triple).search(text)
            if found:
                pin["sha256"][triple] = found.group(2)
    return pin


def apply_pin(root: Path, group, new: dict) -> None:
    """Rewrite every file of a group to ``new``."""
    for spec in group["files"]:
        file = root / spec["path"]
        text = file.read_text(encoding="utf-8")
        edits = [(key, "", new[key]) for key in spec["keys"]]
        edits += [("sum", t, new["sha256"][t]) for t in _triples(spec, text)]
        for key, triple, value in edits:
            text, count = _rx(spec, key, triple).subn(
                lambda m, v=value: f'{m.group(1)}"{v}"', text
            )
            if count != 1:
                raise ValueError(
                    f"{spec['path']} has no single {key} {triple}".rstrip()
                )
        file.write_text(text, encoding="utf-8")


def archives_in(sums_text: str, triples, minor: str, flavor: str):
    """{python: {triple: sha256}} of complete sets on ``minor`` in a SHA256SUMS."""
    found = {}
    pattern = re.compile(
        rf"^([0-9a-f]{{64}})\s+cpython-({re.escape(minor)}\.\d+)\+\d+-"
        rf"([a-z0-9_]+-[a-z0-9_-]+?)-{re.escape(flavor)}\.tar\.gz$"
    )
    for line in sums_text.splitlines():
        match = pattern.match(line.strip())
        if match and match.group(3) in triples:
            found.setdefault(match.group(2), {})[match.group(3)] = match.group(1)
    return {py: sums for py, sums in found.items() if set(sums) == set(triples)}


def newest(group, pin: dict, releases, sums_of):
    """{tag, python, sha256} of the newest complete release on the pin's line."""
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        complete = archives_in(
            sums_of(release["tag_name"]),
            pin["sha256"],
            _minor(pin["python"]),
            group["flavor"],
        )
        if complete:
            best = max(complete, key=version_key)
            return {
                "tag": release["tag_name"],
                "python": best,
                "sha256": complete[best],
            }
    return None


def probe_openssl(tag: str, python: str, sums_text: str, fetch=_get) -> str:
    """The OpenSSL the Linux x86_64 build of ``python`` in ``tag`` carries."""
    sums = archives_in(
        sums_text, (PROBE,), _minor(python), "install_only_stripped"
    ).get(python)
    if not sums:
        raise ValueError(
            f"{tag} has no {PROBE} build of {python} to read its OpenSSL from"
        )
    name = f"cpython-{python}+{tag}-{PROBE}-install_only_stripped.tar.gz"
    data = fetch(f"{DOWNLOAD}/{tag}/{name}")
    if hashlib.sha256(data).hexdigest() != sums[PROBE]:
        raise ValueError(f"{name} does not match its SHA256SUMS entry")
    with tempfile.TemporaryDirectory() as work:
        if not hasattr(tarfile, "data_filter"):
            # Never extract a downloaded archive without the data filter:
            # it refuses absolute paths, ".." and links that leave ``work``.
            raise ValueError(
                "this Python has no tarfile extraction filters; run the "
                "refresh with Python 3.11.4 or later"
            )
        # Verified digest + the data filter, which refuses absolute paths,
        # ".." and links that leave ``work``.
        # The finding starts on the "with" line:
        # nosemgrep: trailofbits.python.tarfile-extractall-traversal.tarfile-extractall-traversal
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            tar.extractall(work, filter="data")  # nosec B202  # data filter
        done = subprocess.run(  # nosec B603
            [
                os.path.join(work, "python", "bin", "python3"),
                "-I",
                "-c",
                "import ssl; print(ssl.OPENSSL_VERSION)",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
    found = re.match(r"OpenSSL (\d+\.\d+\.\d+)", done.stdout.strip())
    if not found:
        raise ValueError(
            f"the {python} build reports {done.stdout.strip()!r}, not OpenSSL"
        )
    return found.group(1)


def _rating(cna) -> str:
    for metric in cna.get("metrics", []):
        text = metric.get("other", {}).get("content", {}).get("text")
        if text:
            return text.strip()
    return "unrated"


def openssl_fixes(records, old: str, new: str):
    """[(cve, rating)] fixed on OLD's line in (OLD, NEW], from secjson records."""
    line = openssl_line(old) + "."
    fixes = []
    for cve, record in records:
        cna = record.get("containers", {}).get("cna", {})
        fixed = [
            v["lessThan"]
            for a in cna.get("affected", [])
            for v in a.get("versions", [])
            if str(v.get("version", "")).startswith(line) and v.get("lessThan")
        ]
        if fixed and version_key(old) < version_key(fixed[0]) <= version_key(new):
            fixes.append((cve, _rating(cna)))
    return sorted(fixes)


def severity(old: dict, new: dict, records):
    """[lines], worst: what moving from pin ``old`` to ``new`` fixes, rated."""
    lines, worst = [], 0
    if (
        version_key(new["python"]) > version_key(old["python"])
        and _minor(new["python"]) in SECURITY_ONLY
    ):
        lines.append(
            f"CPython {old['python']} -> {new['python']} (security-only branch) high"
        )
        worst = RANKS.index("high")
    if old.get("openssl") and version_key(new["openssl"]) > version_key(old["openssl"]):
        for cve, rating in openssl_fixes(records, old["openssl"], new["openssl"]):
            lines.append(f"{cve} {rating}")
            if rating.lower() in RANKS:
                worst = max(worst, RANKS.index(rating.lower()))
    return lines, RANKS[worst]


def newer(new: dict, old: dict) -> bool:
    """Whether pin ``new`` is a later build than pin ``old``."""
    if not old or not old.get("tag"):
        return False
    return (version_key(new["tag"]), version_key(new["python"])) > (
        version_key(old["tag"]),
        version_key(old["python"]),
    )


def _metadata_records(fetch=_get):
    records = []
    with tarfile.open(fileobj=io.BytesIO(fetch(METADATA)), mode="r:gz") as tar:
        for member in tar.getmembers():
            name = os.path.basename(member.name)
            if (
                "/secjson/" in member.name
                and name.startswith("CVE-")
                and name.endswith(".json")
            ):
                handle = tar.extractfile(member)
                if handle:
                    records.append((name[:-5], json.loads(handle.read())))
    return records


class _Sources:
    """What plan() reads from the network, each fetched once."""

    def __init__(self, fetch):
        self.fetch = fetch
        self.sums = {}
        self.records = None

    def sums_of(self, tag):
        if tag not in self.sums:
            try:
                self.sums[tag] = self.fetch(f"{DOWNLOAD}/{tag}/SHA256SUMS").decode()
            except OSError:
                self.sums[tag] = ""
        return self.sums[tag]

    def advisories(self):
        if self.records is None:
            self.records = _metadata_records(self.fetch)
        return self.records


def _plan_group(root, released, group, releases, sources) -> dict:
    main = read_pin(root, group)
    was = read_pin(released, group) if released else {}
    # A release whose pin predates its OpenSSL field cannot be rated, or
    # patched from its tag: the next normal release carries the pin.
    was = was if was.get("openssl") else {}
    entry = {"name": group["name"], "main": main, "released": was or None, "new": None}
    found = newest(group, main, releases, sources.sums_of)
    if not found or not (newer(found, main) or newer(found, was)):
        return entry
    found["openssl"] = probe_openssl(
        found["tag"], found["python"], sources.sums_of(found["tag"]), sources.fetch
    )
    if openssl_line(found["openssl"]) != openssl_line(main["openssl"]):
        raise ValueError(
            f"{group['name']}: {found['tag']} moves OpenSSL to {found['openssl']}, off the pinned "
            f"{openssl_line(main['openssl'])} line: a person's change, not the workflow's"
        )
    entry["new"] = found
    entry["pr"] = newer(found, main)
    entry["fixes_main"], entry["severity_main"] = severity(
        main, found, sources.advisories()
    )
    entry["release"] = newer(found, was)
    if entry["release"]:
        entry["fixes_release"], entry["severity_release"] = severity(
            was, found, sources.advisories()
        )
    return entry


# The BSD private Python's sources (installer/bsd-python/pins, sourced by
# sh): CPython and OpenSSL tarballs built from source, not a
# python-build-standalone build.  A "source" group moves to the newest patch
# of the pinned CPython minor (python.org's release API, its SHA-256) and of
# the pinned OpenSSL line (OpenSSL's GitHub releases: its published SHA-256
# and an OpenPGP signature by a key the pins name).
PYTHON_RELEASES = "https://www.python.org/api/v2/downloads/release/?is_published=true"
PYTHON_FILES = "https://www.python.org/api/v2/downloads/release_file/?release={id}"
OPENSSL_RELEASES = (
    "https://api.github.com/repos/openssl/openssl/releases?per_page=100&page={page}"
)
OPENSSL_DOWNLOAD = "https://github.com/openssl/openssl/releases/download"
SOURCE_KEYS = ("PY_VERSION", "PY_URL", "PY_SHA256",
               "OPENSSL_VERSION", "OPENSSL_URL", "OPENSSL_SHA256")  # fmt: skip


def _source_fields(text: str) -> dict:
    """NAME=value lines of a pins file (values may be double-quoted)."""
    fields = {}
    for match in re.finditer(r'^([A-Z0-9_]+)="?([^"\n]*)"?$', text, re.M):
        fields[match.group(1)] = match.group(2)
    return fields


def read_source_pin(root: Path, group) -> dict:
    """{tag, python, openssl, sha256, sha512, url, keys, signers} of a source
    group (sha512 values are '' in a tree from before they were pinned)."""
    try:
        text = (root / group["files"][0]["path"]).read_text(encoding="utf-8")
    except OSError:
        return {}
    fields = _source_fields(text)
    if not all(key in fields for key in SOURCE_KEYS):
        return {}
    return {
        "tag": f"cpython-{fields['PY_VERSION']}+openssl-{fields['OPENSSL_VERSION']}",
        "python": fields["PY_VERSION"],
        "openssl": fields["OPENSSL_VERSION"],
        "sha256": {"cpython": fields["PY_SHA256"], "openssl": fields["OPENSSL_SHA256"]},
        "sha512": {"cpython": fields.get("PY_SHA512", ""),
                   "openssl": fields.get("OPENSSL_SHA512", "")},  # fmt: skip
        "url": {"cpython": fields["PY_URL"], "openssl": fields["OPENSSL_URL"]},
        "keys": fields.get("OPENSSL_KEYS", ""),
        "signers": fields.get("OPENSSL_SIGNERS", "").split(),
    }


def apply_source_pin(root: Path, group, new: dict) -> None:
    """Rewrite a pins file's CPython and OpenSSL lines to ``new``."""
    file = root / group["files"][0]["path"]
    text = file.read_text(encoding="utf-8")
    values = {
        "PY_VERSION": new["python"],
        "PY_URL": new["url"]["cpython"],
        "PY_SHA256": new["sha256"]["cpython"],
        "PY_SHA512": new["sha512"]["cpython"],
        "OPENSSL_VERSION": new["openssl"],
        "OPENSSL_URL": new["url"]["openssl"],
        "OPENSSL_SHA256": new["sha256"]["openssl"],
        "OPENSSL_SHA512": new["sha512"]["openssl"],
    }
    for key, value in values.items():
        text, count = re.subn(rf"^{key}=.*$", f"{key}={value}", text, flags=re.M)
        if count != 1:
            raise ValueError(f"{group['files'][0]['path']} has no single {key}")
    file.write_text(text, encoding="utf-8")
    for path in group.get("followers", ()):
        if (root / path).is_file():
            _apply_cpython_source(root / path, new)


# A manifest's CPython source: the url line, then its sha256 line.
_CPYTHON_SOURCE = re.compile(
    r"^(\s+url: )https://www\.python\.org/ftp/python/[^\n]+?\.tar\.xz\n"
    r"(\s+sha256: )[0-9a-f]{64}$",
    re.M,
)


def _apply_cpython_source(file: Path, new: dict) -> None:
    """Point a build manifest's CPython source at ``new`` (url + sha256)."""
    text = file.read_text(encoding="utf-8")
    text, count = _CPYTHON_SOURCE.subn(
        lambda m: f"{m.group(1)}{new['url']['cpython']}\n"
        f"{m.group(2)}{new['sha256']['cpython']}",
        text,
    )
    if count != 1:
        raise ValueError(f"{file} has no single CPython source")
    file.write_text(text, encoding="utf-8")


def newest_cpython(minor: str, fetch=_get):
    """(version, url, sha256) of the newest published patch of ``minor``."""
    releases = json.loads(fetch(PYTHON_RELEASES))
    pattern = re.compile(rf"Python ({re.escape(minor)}\.\d+)")
    found = [
        (pattern.fullmatch(r["name"]).group(1), r["resource_uri"])
        for r in releases
        if pattern.fullmatch(r.get("name", "")) and not r.get("pre_release")
    ]
    if not found:
        raise ValueError(f"python.org lists no Python {minor} release")
    version, uri = max(found, key=lambda item: version_key(item[0]))
    files = json.loads(fetch(PYTHON_FILES.format(id=uri.rstrip("/").rsplit("/", 1)[1])))
    name = f"Python-{version}.tar.xz"
    for item in files:
        if item.get("url", "").endswith("/" + name) and item.get("sha256_sum"):
            return version, item["url"], item["sha256_sum"]
    raise ValueError(f"python.org has no SHA-256 for {name}")


def checked_sha512(url: str, sha256: str, fetch=_get) -> str:
    """Our SHA-512 of ``url``'s bytes, once their SHA-256 is the upstream
    ``sha256``."""
    data = fetch(url)
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise ValueError(f"{url}: SHA-256 {got}, the upstream digest is {sha256}")
    return hashlib.sha512(data).hexdigest()


def newest_openssl(line: str, fetch=_get) -> str:
    """The newest released OpenSSL on ``line`` (3.5 -> 3.5.N)."""
    pattern = re.compile(rf"openssl-({re.escape(line)}\.\d+)")
    found = []
    for page in range(1, 6):
        releases = json.loads(fetch(OPENSSL_RELEASES.format(page=page), api=True))
        if not releases:
            break
        found += [
            pattern.fullmatch(r["tag_name"]).group(1)
            for r in releases
            if pattern.fullmatch(r.get("tag_name", ""))
            and not r.get("draft")
            and not r.get("prerelease")
        ]
    if not found:
        raise ValueError(f"OpenSSL has no {line}.x release")
    return max(found, key=version_key)


def _good_signer(status: str, signers) -> str:
    """The primary fingerprint of a VALIDSIG in gpgv's status output, if it
    is one of ``signers``; else ""."""
    for line in status.splitlines():
        parts = line.split()
        if len(parts) > 2 and parts[1] == "VALIDSIG":
            primary = parts[-1].upper()
            if primary in {s.upper() for s in signers}:
                return primary
    return ""


def verify_openssl(version: str, pin: dict, fetch=_get, run=subprocess.run) -> dict:
    """{url, sha256, sha512} of OpenSSL ``version``, refused unless its
    published SHA-256 agrees and a key ``pin`` names signed it; sha512 is ours,
    of the same bytes."""
    if not pin.get("keys") or not pin.get("signers"):
        raise ValueError("the pins name no OPENSSL_KEYS / OPENSSL_SIGNERS")
    url = f"{OPENSSL_DOWNLOAD}/openssl-{version}/openssl-{version}.tar.gz"
    data = fetch(url)
    digest = hashlib.sha256(data).hexdigest()
    published = re.search(rb"[0-9a-f]{64}", fetch(url + ".sha256"))
    if not published or published.group().decode() != digest:
        raise ValueError(f"{url}: its published SHA-256 is not {digest}")
    with tempfile.TemporaryDirectory() as work:
        paths = {name: os.path.join(work, name) for name in ("tar", "asc", "keys")}
        for name, body in (("tar", data), ("asc", fetch(url + ".asc")),
                           ("keys", fetch(pin["keys"]))):  # fmt: skip
            Path(paths[name]).write_bytes(body)
        keyring = os.path.join(work, "keys.gpg")
        home = {**os.environ, "GNUPGHOME": work}
        run(["gpg", "--batch", "--quiet", "--output", keyring, "--dearmor", paths["keys"]],
            check=True, env=home, timeout=120)  # fmt: skip
        # A key's user ID can be Latin-1: decode leniently (only the
        # fingerprint is read).
        done = run(["gpgv", "--status-fd", "1", "--keyring", keyring, paths["asc"],
                    paths["tar"]], capture_output=True, text=True, check=False,
                   encoding="utf-8", errors="replace",
                   env=home, timeout=120)  # fmt: skip
    if not _good_signer(done.stdout, pin["signers"]):
        raise ValueError(f"{url}: no good signature by a key the pins name")
    return {"url": url, "sha256": digest, "sha512": hashlib.sha512(data).hexdigest()}


def _source_newer(new: dict, old: dict) -> bool:
    if not old or not old.get("python"):
        return False
    return version_key(new["python"]) > version_key(old["python"]) or version_key(
        new["openssl"]
    ) > version_key(old["openssl"])


def _plan_source_group(root, released, group, sources) -> dict:
    main = read_source_pin(root, group)
    was = read_source_pin(released, group) if released else {}
    entry = {"name": group["name"], "main": main, "released": was or None, "new": None}
    python, python_url, python_sum = newest_cpython(
        _minor(main["python"]), sources.fetch
    )
    openssl = newest_openssl(openssl_line(main["openssl"]), sources.fetch)
    found = {"python": max(python, main["python"], key=version_key),
             "openssl": max(openssl, main["openssl"], key=version_key)}  # fmt: skip
    if not (_source_newer(found, main) or _source_newer(found, was)):
        return entry
    new = {**found, "tag": f"cpython-{found['python']}+openssl-{found['openssl']}",
           "sha256": dict(main["sha256"]), "sha512": dict(main["sha512"]),
           "url": dict(main["url"])}  # fmt: skip
    if found["python"] != main["python"]:
        new["sha256"]["cpython"], new["url"]["cpython"] = python_sum, python_url
        new["sha512"]["cpython"] = checked_sha512(python_url, python_sum, sources.fetch)
    if found["openssl"] != main["openssl"]:
        checked = verify_openssl(found["openssl"], main, sources.fetch)
        for key in ("sha256", "sha512", "url"):
            new[key]["openssl"] = checked[key]
    entry["new"] = new
    entry["pr"] = _source_newer(new, main)
    entry["fixes_main"], entry["severity_main"] = severity(
        main, new, sources.advisories()
    )
    entry["release"] = _source_newer(new, was)
    if entry["release"]:
        entry["fixes_release"], entry["severity_release"] = severity(
            was, new, sources.advisories()
        )
    return entry


def cross_module():
    """scripts/pinned_cross_refresh.py, from beside this file; None when it
    is not there (an older tree)."""
    here = Path(__file__).resolve().parent
    if not (here / "pinned_cross_refresh.py").is_file():
        return None
    # A plain import of the file beside this one (its directory is first on
    # the path when this script runs; put it there for an importer, such as
    # the tests), never a loader of an arbitrary path.
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    import pinned_cross_refresh

    if Path(pinned_cross_refresh.__file__).resolve().parent != here:
        raise ImportError(f"pinned_cross_refresh is not the one in {here}")
    return pinned_cross_refresh


def _entries(root, released, fetch, releases, sources):
    for group in groups(root):
        if group.get("kind") == "source":
            yield _plan_source_group(root, released, group, sources)
        else:
            yield _plan_group(root, released, group, releases, sources)
    cross = cross_module()
    if cross:
        yield from cross.plan_entries(root, released, fetch)


def plan(root: Path, released: Path = None, fetch=_get) -> dict:
    """Every group's state and what to do: see the module docstring."""
    sources = _Sources(fetch)
    releases = json.loads(fetch(RELEASES, api=True))
    result = {"groups": [], "pr": False, "release": False, "severity": "none"}
    for entry in _entries(root, released, fetch, releases, sources):
        result["groups"].append(entry)
        result["pr"] |= bool(entry.get("pr"))
        if entry.get("release"):
            result["release"] = True
            worst = max(
                RANKS.index(result["severity"]), RANKS.index(entry["severity_release"])
            )
            result["severity"] = RANKS[worst]
    return result


def _label(pin: dict) -> str:
    if pin.get("label"):
        return pin["label"]
    return f"{pin.get('tag')} (Python {pin.get('python')}, OpenSSL {pin.get('openssl') or '?'})"


def show(result: dict, kind: str = "main") -> str:
    """The plan as Markdown, against main's pins or the last release's."""
    out = []
    for entry in result["groups"]:
        if not entry.get("pr" if kind == "main" else "release"):
            continue
        old = entry["main"] if kind == "main" else entry["released"]
        out.append(f"### {entry['name']}: {_label(old)} -> {_label(entry['new'])}")
        out.append("")
        out.append(f"Highest severity fixed: **{entry[f'severity_{kind}']}**")
        out.append("")
        out.extend(f"- {line}" for line in entry[f"fixes_{kind}"])
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def apply_plan(result: dict, root: Path, kind: str = "main") -> None:
    """Move the pins the plan moves past main's (or the last release's)."""
    by_name = {g["name"]: g for g in groups(root)}
    cross = cross_module()
    for entry in result["groups"]:
        moves = entry.get("pr" if kind == "main" else "release")
        if moves and entry.get("kind") == "cross" and cross:
            cross.apply_entry(root, entry)
            continue
        if moves and entry["name"] in by_name:
            group = by_name[entry["name"]]
            apply = apply_source_pin if group.get("kind") == "source" else apply_pin
            apply(root, group, entry["new"])


def plan_tag(result: dict) -> str:
    """The newest release tag the plan moves any pin to ('' for none)."""
    tags = [entry["new"]["tag"] for entry in result["groups"] if entry.get("new")]
    return max(tags, key=version_key, default="")


# How long a critical or high fix may wait unreleased, or the pins go
# unchecked, before the workflow opens an issue (Bryan, 2026-12-12).
ATTENTION_AFTER = 24 * 3600
URGENT = ("critical", "high")


def attention(
    state: dict,
    result=None,
    done: bool = False,
    released: bool = False,
    now: float = 0.0,
):
    """``(new state, problems)`` after one run.

    ``state`` carries ``checked`` (when the pins were last checked, a plan
    made) and ``waiting`` ({tag: {"since", "severity"}}: an urgent fix the
    last release lacks, and when it was first seen).  ``result`` is this
    run's plan, None when the upstreams could not be reached.  ``done``: an
    earlier run already released it; ``released``: this run did.  Problems
    are what has lasted past ATTENTION_AFTER, as sentences for the issue."""
    checked = state.get("checked")
    if checked is None:
        checked = now  # the clock starts at the first run
    waiting = dict(state.get("waiting") or {})
    if result is not None:
        checked = now
        tag = plan_tag(result)
        urgent = result.get("release") and result.get("severity") in URGENT
        if urgent and tag and not (done or released):
            since = (waiting.get(tag) or {}).get("since", now)
            waiting = {tag: {"since": since, "severity": result["severity"]}}
        else:
            waiting = {}
    problems = []
    for tag, entry in sorted(waiting.items()):
        hours = int((now - entry["since"]) // 3600)
        if now - entry["since"] >= ATTENTION_AFTER:
            problems.append(
                f"A fix rated {entry['severity']} (pinned Pythons at {tag}) was found "
                f"{hours} hours ago and has not been released yet: the builds were "
                "busy at every check since, or the release failed."
            )
    if now - checked >= ATTENTION_AFTER:
        problems.append(
            f"The pinned Pythons have not been checked for {int((now - checked) // 3600)} "
            "hours: the upstream releases could not be reached, or the plan failed."
        )
    return {"checked": checked, "waiting": waiting}, problems


def _attention_command(args) -> int:
    state = {}
    if args.state.exists():
        try:
            state = json.loads(args.state.read_text(encoding="utf-8"))
        except ValueError:
            state = {}  # a damaged state only restarts the clocks
    result = None
    if args.plan and args.plan.exists():
        result = json.loads(args.plan.read_text(encoding="utf-8"))
    new, problems = attention(
        state, result, args.done, args.released, args.now or time.time()
    )
    args.state.parent.mkdir(parents=True, exist_ok=True)
    args.state.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")
    body = ""
    if problems:
        body = "\n".join(f"- {line}" for line in problems)
        if args.run_url:
            body += f"\n\nLast checked by {args.run_url}."
        body += (
            "\n\nOpened by .github/workflows/pinned-python.yml; it closes this "
            "itself once nothing is waiting.\n"
        )
    args.body.write_text(body, encoding="utf-8")
    print(f"issue={'open' if problems else 'close'}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("files")
    plan_cmd = sub.add_parser("plan")
    plan_cmd.add_argument("--out", type=Path, required=True)
    plan_cmd.add_argument("--released", type=Path)
    apply_cmd = sub.add_parser("apply")
    apply_cmd.add_argument("plan", type=Path)
    apply_cmd.add_argument("--root", type=Path, default=ROOT)
    apply_cmd.add_argument("--kind", choices=("main", "release"), default="main")
    attn = sub.add_parser("attention")
    attn.add_argument("--state", type=Path, required=True)
    attn.add_argument("--plan", type=Path)
    attn.add_argument("--done", action="store_true")
    attn.add_argument("--released", action="store_true")
    attn.add_argument("--now", type=float, default=0.0)
    attn.add_argument("--run-url", default="")
    attn.add_argument("--body", type=Path, required=True)
    warn_cmd = sub.add_parser("warnings")
    warn_cmd.add_argument("plan", type=Path)
    show_cmd = sub.add_parser("show")
    show_cmd.add_argument("plan", type=Path)
    show_cmd.add_argument("--kind", choices=("main", "release"), default="main")
    args = parser.parse_args(argv)

    if args.command == "files":
        return _files_command()
    if args.command == "attention":
        return _attention_command(args)
    if args.command == "plan":
        return _plan_command(args)
    result = json.loads(args.plan.read_text(encoding="utf-8"))
    if args.command == "apply":
        apply_plan(result, args.root, args.kind)
    elif args.command == "warnings":
        _print_warnings(result)
    else:
        print(show(result, args.kind), end="")
    return 0


def _files_command() -> int:
    """``files``: every path this refresher rewrites, one per line."""
    paths = [spec["path"] for group in groups() for spec in group["files"]]
    cross = cross_module()
    print("\n".join(paths + (cross.files(ROOT) if cross else [])))
    return 0


def _plan_command(args) -> int:
    """``plan``: write the plan and print its step outputs."""
    try:
        result = plan(ROOT, args.released)
    except Unreachable as error:
        print(f"pinned_python_refresh: unreachable: {error}", file=sys.stderr)
        return EXIT_UNREACHABLE
    except ValueError as error:
        print(f"pinned_python_refresh: {error}", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"pr={int(result['pr'])}\nrelease={int(result['release'])}")
    print(f"severity={result['severity']}\ntag={plan_tag(result)}")
    return 0


def _print_warnings(result) -> None:
    """``warnings``: each group's warnings as GitHub annotations."""
    for entry in result["groups"]:
        for line in entry.get("warnings") or ():
            print(f"::warning::{line}")


if __name__ == "__main__":
    sys.exit(main())
