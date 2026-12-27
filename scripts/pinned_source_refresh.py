#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The remaining source pins of the private BSD runtimes, for
scripts/pinned_cross_refresh.py (which loads this file from beside itself;
.github/workflows/pinned-python.yml copies it).

The same file in sysmanage-agent and sysmanage (both hold these pins; a
checkout keeps the watchers whose file it holds).  Each watcher has
pinned_cross_refresh.Watcher's shape, so its entries join the plan, the pull
request, the release policy and the attention issue like every other pin.
Until 2026-12-26 these were moved by hand:

  sqlite    installer/bsd-python/pins SQLITE_* (the private Python's
            sqlite3): the newest sqlite-autoconf tarball sqlite.org's
            download page lists, checked against the SHA3-256 that page
            publishes (sqlite.org publishes no SHA-256: the pin's SHA-256 is
            ours of the checked bytes).  Rated low: SQLite has no advisory
            feed, and the agent opens only its own databases.  Released.
  libffi    installer/bsd-python/pins LIBFFI_* (ctypes): the newest GitHub
            release of libffi/libffi, its tarball checked against the
            SHA-256 GitHub publishes for it.  Released.
  libjpeg-turbo  installer/cross/pins JPEG_* (Pillow's JPEG support in the
            cross-built server): the same for libjpeg-turbo/libjpeg-turbo,
            on the pinned major version (3.x).  Released.
  c-ares    installer/cross/pins CARES_* (grpcio's resolver in the
            cross-built server): the same for c-ares/c-ares, on the pinned
            major version.  Released.
  postgresql  installer/cross/pins PG_* (libpq, and the PostgreSQL server
            the FreeBSD riscv64 / powerpc64le packages carry): the newest
            minor release of the pinned major version on
            ftp.postgresql.org, checked against the SHA-256 published beside
            it.  Rated high when the release notes of a version after the
            pin name a CVE (PostgreSQL's minor releases are its security
            releases), else low.  Released.

The GitHub sources are rated by the advisories (CVE / GHSA) their release
notes name for a version after the pin: high for c-ares (it parses answers
from the network), moderate for libjpeg-turbo (images an administrator
uploads), low for libffi.  A newer major version (PostgreSQL 19,
libjpeg-turbo 4) is a warning: moving to it is a person's change.

Every pin it writes carries both digests: the upstream one, checked against
the downloaded bytes, and our own SHA-512 of the same bytes.

Standard library only; it runs in CI.
"""

import hashlib
import json
import re

import pinned_cross_refresh as base

# The base module's NAME=value helpers.
# pylint: disable=protected-access
_read = base._read
_assigned = base._assigned
_rewrite = base._rewrite
# pylint: enable=protected-access

BSD_PINS = "installer/bsd-python/pins"
CROSS_PINS = "installer/cross/pins"
GITHUB_RELEASES = "https://api.github.com/repos/{repo}/releases?per_page=50"
ADVISORY = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b", re.I)
SQLITE_SITE = "https://sqlite.org/"
SQLITE_DOWNLOAD = "https://sqlite.org/download.html"
# download.html's machine-readable lines (sqlite.org documents the format):
# PRODUCT,VERSION,RELATIVE-URL,SIZE-IN-BYTES,SHA3-HASH
_SQLITE_ROW = re.compile(
    r"^PRODUCT,(\d+\.\d+\.\d+),(\d{4}/sqlite-autoconf-(\d{7})\.tar\.gz),\d+,"
    r"([0-9a-f]{64})\s*$",
    re.M,
)
PG_SOURCE = "https://ftp.postgresql.org/pub/source/"
PG_NOTES = "https://www.postgresql.org/docs/release/{version}/"


def _major(version):
    return base.version_key(version)[:1]


def _fields(root, path, prefix):
    """The VERSION/URL/SHA256/SHA512 of one source pin ({} when absent)."""
    text = _read(root, path)
    found = {
        key: _assigned(text, f"{prefix}_{key}")
        for key in ("VERSION", "URL", "SHA256", "SHA512")
    }
    if not all(found[k] for k in ("VERSION", "URL", "SHA256")):
        return {}
    return found


def _advisories(notes, old, new):
    """Every advisory id in ``notes`` ({version: text}) after ``old`` up to
    ``new``, sorted."""
    ids = set()
    for version, text in notes.items():
        if (
            base.version_key(old["version"])
            < base.version_key(version)
            <= base.version_key(new["version"])
        ):
            ids.update(i.upper() for i in ADVISORY.findall(text or ""))
    return sorted(ids)


class SourceWatcher(base.Watcher):  # pylint: disable=abstract-method
    """A NAME_VERSION / _URL / _SHA256 / _SHA512 source pin."""

    prefix = ""
    title = ""
    releases = True

    def read(self, root):
        found = _fields(root, self.path, self.prefix)
        if not found:
            return {}
        return self.pin(
            found["VERSION"], found["URL"], found["SHA256"], found["SHA512"]
        )

    def pin(self, version, url, sha256, sha512):
        return {"version": version, "url": url, "sha256": sha256, "sha512": sha512,
                "tag": f"{self.name}-{version}", "label": f"{self.title} {version}"}  # fmt: skip

    def apply(self, root, new):
        _rewrite(root, self.path, {f"{self.prefix}_VERSION": new["version"],
                                   f"{self.prefix}_URL": new["url"],
                                   f"{self.prefix}_SHA256": new["sha256"],
                                   f"{self.prefix}_SHA512": new["sha512"]})  # fmt: skip

    def warnings(self, pin, ctx):
        newer = ctx.notes.get(f"{self.name}-major")
        if not newer:
            return []
        return [
            f"{self.title} {newer} is out, a newer major version than the pinned "
            f"{pin['version']} ({self.path}): moving to it is a person's change."
        ]


class GitHubSourceWatcher(SourceWatcher):
    """A source released on GitHub with the tarball's SHA-256 as the asset
    digest; rated by the advisories its release notes name."""

    repo = ""
    asset = "{name}-{version}.tar.gz"
    same_major = True
    advisory = "low"

    def _releases(self, pin, ctx):
        """[(version, url, sha256)] of the usable releases; the release
        notes go to ctx.notes, a newer major version to its warning."""
        found, notes = [], {}
        url = GITHUB_RELEASES.format(repo=self.repo)
        for release in json.loads(ctx.fetch(url, api=True)):
            if release.get("draft") or release.get("prerelease"):
                continue
            version = release.get("tag_name", "").removeprefix("v")
            want = self.asset.format(name=self.name, version=version)
            for asset in release.get("assets", []):
                digest = asset.get("digest") or ""
                if asset.get("name") == want and digest.startswith("sha256:"):
                    found.append((version, asset["browser_download_url"], digest[7:]))
                    notes[version] = release.get("body") or ""
        if not found:
            raise ValueError(
                f"{self.repo} has no release with a tarball and its SHA-256"
            )
        ctx.notes[self.name] = notes
        return found

    def latest(self, pin, ctx):
        found = self._releases(pin, ctx)
        newest = max(found, key=lambda item: base.version_key(item[0]))
        if self.same_major:
            if _major(newest[0]) > _major(pin["version"]):
                ctx.notes[f"{self.name}-major"] = newest[0]
            found = [f for f in found if _major(f[0]) == _major(pin["version"])] or [
                (pin["version"], pin["url"], pin["sha256"])
            ]
        version, url, digest = max(found, key=lambda item: base.version_key(item[0]))
        if base.version_key(version) <= base.version_key(pin["version"]):
            return dict(pin)
        try:
            sha512 = base.checked_sha512(ctx.fetch(url), digest, url)
        except ValueError as error:
            raise ValueError(
                f"{url} does not match the SHA-256 GitHub publishes for it"
            ) from error
        return self.pin(version, url, digest, sha512)

    def rate(self, old, new, ctx):
        ids = _advisories(ctx.notes.get(self.name, {}), old, new)
        lines = [f"{self.title} {old['version']} -> {new['version']}"]
        lines += [f"{i} ({self.repo} release notes) {self.advisory}" for i in ids]
        return lines, self.advisory if ids else "low"


class LibffiWatcher(GitHubSourceWatcher):
    name = "libffi"
    title = "libffi"
    path = BSD_PINS
    prefix = "LIBFFI"
    repo = "libffi/libffi"


class LibjpegWatcher(GitHubSourceWatcher):
    name = "libjpeg-turbo"
    title = "libjpeg-turbo"
    path = CROSS_PINS
    prefix = "JPEG"
    repo = "libjpeg-turbo/libjpeg-turbo"
    advisory = "moderate"


class CaresWatcher(GitHubSourceWatcher):
    name = "c-ares"
    title = "c-ares"
    path = CROSS_PINS
    prefix = "CARES"
    repo = "c-ares/c-ares"
    advisory = "high"


def sqlite_version(encoded):
    """3550000 -> 3.55.0 (sqlite.org's file names encode X.YY.ZZ)."""
    if not re.fullmatch(r"\d{7}", encoded or ""):
        return ""
    return f"{int(encoded[0])}.{int(encoded[1:3])}.{int(encoded[3:5])}"


class SqliteWatcher(SourceWatcher):
    name = "sqlite"
    title = "SQLite"
    path = BSD_PINS
    prefix = "SQLITE"

    def pin(self, version, url, sha256, sha512):
        # The pin keeps sqlite.org's encoded version (3540100); the label and
        # the comparisons use the dotted one.
        found = super().pin(version, url, sha256, sha512)
        dotted = sqlite_version(version) or version
        found.update(tag=f"sqlite-{dotted}", label=f"SQLite {dotted}", dotted=dotted)
        return found

    def newer(self, new, old):
        return bool(old) and base.version_key(new["dotted"]) > base.version_key(
            old["dotted"]
        )

    def latest(self, pin, ctx):
        page = ctx.fetch(SQLITE_DOWNLOAD).decode("utf-8", errors="replace")
        rows = _SQLITE_ROW.findall(page)
        if not rows:
            raise ValueError(f"{SQLITE_DOWNLOAD} lists no sqlite-autoconf tarball")
        dotted, relative, encoded, sha3 = max(
            rows, key=lambda row: base.version_key(row[0])
        )
        if base.version_key(dotted) <= base.version_key(pin["dotted"]):
            return dict(pin)
        url = SQLITE_SITE + relative
        data = ctx.fetch(url)
        got = hashlib.sha3_256(data).hexdigest()
        if got != sha3:
            raise ValueError(f"{url}: SHA3-256 {got}, sqlite.org publishes {sha3}")
        # sqlite.org's check is the SHA3-256: the SHA-256 and our SHA-512 are
        # both of the checked bytes.
        return self.pin(encoded, url, hashlib.sha256(data).hexdigest(),
                        hashlib.sha512(data).hexdigest())  # fmt: skip

    def rate(self, old, new, ctx):
        return [f"SQLite {old['dotted']} -> {new['dotted']} (no advisory feed)"], "low"


class PostgresWatcher(SourceWatcher):
    name = "postgresql"
    title = "PostgreSQL"
    path = CROSS_PINS
    prefix = "PG"

    def latest(self, pin, ctx):
        listing = ctx.fetch(PG_SOURCE).decode("utf-8", errors="replace")
        versions = set(re.findall(r'href="v(\d+\.\d+)/"', listing))
        if not versions:
            raise ValueError(f"{PG_SOURCE} lists no release")
        newest = max(versions, key=base.version_key)
        if _major(newest) > _major(pin["version"]):
            ctx.notes[f"{self.name}-major"] = newest
        line = [v for v in versions if _major(v) == _major(pin["version"])]
        version = max(line or [pin["version"]], key=base.version_key)
        ctx.notes[self.name] = set(line)
        if base.version_key(version) <= base.version_key(pin["version"]):
            return dict(pin)
        url = f"{PG_SOURCE}v{version}/postgresql-{version}.tar.bz2"
        published = ctx.fetch(url + ".sha256").decode("utf-8", errors="replace")
        digest = re.match(r"\s*([0-9a-f]{64})\b", published)
        if not digest:
            raise ValueError(f"{url}.sha256 holds no SHA-256")
        sha512 = base.checked_sha512(ctx.fetch(url), digest.group(1), url)
        return self.pin(version, url, digest.group(1), sha512)

    def rate(self, old, new, ctx):
        cache = ctx.notes.setdefault(f"{self.name}-notes", {})
        low, high = base.version_key(old["version"]), base.version_key(new["version"])
        for version in ctx.notes.get(self.name, ()):
            if low < base.version_key(version) <= high and version not in cache:
                cache[version] = ctx.fetch(PG_NOTES.format(version=version)).decode(
                    "utf-8", errors="replace"
                )
        ids = _advisories(cache, old, new)
        lines = [f"PostgreSQL {old['version']} -> {new['version']}"]
        lines += [f"{i} (PostgreSQL release notes) high" for i in ids]
        return lines, "high" if ids else "low"


WATCHERS = (
    SqliteWatcher(),
    LibffiWatcher(),
    LibjpegWatcher(),
    CaresWatcher(),
    PostgresWatcher(),
)
