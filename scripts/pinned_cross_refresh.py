#!/usr/bin/env python3
# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The cross-build pins, for scripts/pinned_python_refresh.py (which loads
this file from beside itself; .github/workflows/pinned-python.yml copies
both).

The same file in sysmanage-agent and sysmanage.  The BSD cross build
(installer/cross) pins more than CPython and OpenSSL; each WATCHER below
knows one of those pins, and a checkout keeps the watchers whose file it
holds.  For each, the plan entry has the shape pinned_python_refresh.py's
own groups have (main / released / new, pr / release, fixes and severity),
so its pull request, release policy and attention issue cover these too:

Every source pin carries two digests (decided 2026-12-15): the one the
upstream publishes, checked against the downloaded bytes, and our own
SHA-512 of the same bytes (``checked_sha512``).  A proposal writes both.

  sudo      installer/cross/build-sudo.sh (the setuid sudo the FreeBSD
            riscv64 / powerpc64le packages carry): the newest stable
            release on www.sudo.ws/dist, accepted only with a good OpenPGP
            signature by a key named below; rated high when its NEWS names
            a CVE fixed since the pin, else low.  Released.
  libyaml   installer/cross/pins (linked into the private Python's PyYAML):
            the newest GitHub release of yaml/libyaml, its tarball checked
            against the SHA-256 GitHub publishes for it; rated low (no
            advisory feed).  Released.
  cross-tools  installer/cross/tools.txt (crossenv and what it needs, on the
            build machine only): the newest version on PyPI, its file
            checked against PyPI's SHA-256.  A pull request only: nothing
            of it ships.
  rust      installer/cross/pins RUST_TOOLCHAIN, the pinned nightly: once
            it is older than RUST_STALE_WEEKS a warning, and a pull request
            to the newest nightly of the last RUST_LOOKBACK_DAYS whose
            manifest has rust-src, the build machine's rustc and cargo, and
            the standard library of every "prebuilt" target in
            installer/cross/targets.  Never released by itself.
  pkg       installer/cross/build-pkg.sh (pkg(8), shipped for the FreeBSD
            processors without a package repository): the version FreeBSD's
            ports tree carries (ports-mgmt/pkg Makefile DISTVERSION), its
            GitHub tarball checked against the port's distinfo SHA-256 and
            size; rated high when pkg's NEWS lists a security fix, or FreeBSD
            VuXML an advisory for pkg, fixed since the pin, else low.
            Released.

The nginx pins (sysmanage-nginx's nginx, PCRE2 and zlib; nginx.org's
Windows build) are watched by scripts/pinned_nginx_refresh.py, and the
private runtimes' other sources (SQLite, libffi, libjpeg-turbo, c-ares,
PostgreSQL) by scripts/pinned_source_refresh.py, both loaded from beside
this file (``watchers``): their entries join these.

Standard library only; it runs in CI.
"""

import datetime
import hashlib
import html
import io
import json
import os
import re
import subprocess  # nosec B404  # gpg / gpgv on fixed arguments
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
from pathlib import Path

RANKS = ("none", "low", "moderate", "high", "critical")
CROSS = "installer/cross"


def version_key(version):
    """1.9.17p2 -> (1, 9, 17, 2); a patch letter's number sorts after."""
    return tuple(int(part) for part in re.findall(r"\d+", version or ""))


def _read(root, rel):
    try:
        return (Path(root) / rel).read_text(encoding="utf-8")
    except OSError:
        return ""


def _assigned(text, name):
    """The value of a NAME=value line ('' when there is none)."""
    found = re.search(rf'^{name}="?([^"\n]*)"?$', text, re.M)
    return found.group(1) if found else ""


def _rewrite(root, rel, values):
    """Set NAME=value lines of one file; each must be there exactly once."""
    file = Path(root) / rel
    text = file.read_text(encoding="utf-8")
    for name, value in values.items():
        text, count = re.subn(
            rf"^{name}=.*$", lambda _m, n=name, v=value: f"{n}={v}", text, flags=re.M
        )
        if count != 1:
            raise ValueError(f"{rel} has no single {name}")
    file.write_text(text, encoding="utf-8")


def checked_sha512(data, sha256, what):
    """Our SHA-512 of ``data``, once its SHA-256 is the upstream ``sha256``."""
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise ValueError(f"{what}: SHA-256 {got}, the upstream digest is {sha256}")
    return hashlib.sha512(data).hexdigest()


def signed_by(data, signature, keys, signers, run=subprocess.run):
    """The fingerprint of the key in ``signers`` that made ``signature`` over
    ``data`` ('' for none).  ``keys`` may hold several armored keys."""
    with tempfile.TemporaryDirectory() as work:
        paths = {name: os.path.join(work, name) for name in ("data", "sig", "keys")}
        for name, body in (("data", data), ("sig", signature), ("keys", keys)):
            Path(paths[name]).write_bytes(body)
        home = {**os.environ, "GNUPGHOME": work}
        keyring = os.path.join(work, "keyring.gpg")
        run(["gpg", "--batch", "--quiet", "--import", paths["keys"]],
            check=True, env=home, timeout=120)  # fmt: skip
        exported = run(["gpg", "--batch", "--export"], check=True, env=home,
                       capture_output=True, timeout=120)  # fmt: skip
        Path(keyring).write_bytes(exported.stdout)
        done = run(["gpgv", "--status-fd", "1", "--keyring", keyring, paths["sig"],
                    paths["data"]], capture_output=True, check=False, env=home,
                   timeout=120)  # fmt: skip
    status = done.stdout.decode("utf-8", errors="replace")
    wanted = {s.upper() for s in signers}
    for line in status.splitlines():
        parts = line.split()
        if len(parts) > 2 and parts[1] == "VALIDSIG" and parts[-1].upper() in wanted:
            return parts[-1].upper()
    return ""


class Context:
    """What the watchers share: the network, the signature check, today."""

    def __init__(self, fetch, today=None, check_signature=signed_by):
        self.fetch = fetch
        self.today = today or datetime.date.today()
        self.signed_by = check_signature
        self.notes = {}  # per watcher: text kept out of the plan (NEWS ...)


class Watcher:
    """One pin of the cross build.  Subclasses fill in the methods."""

    name = ""
    path = ""
    releases = False  # whether a bump is released, or only proposed

    def read(self, root):
        """The pin: {"version", "tag", "label", ...}; {} when absent."""
        raise NotImplementedError

    def latest(self, pin, ctx):
        """The newest upstream pin, checked; None for nothing to propose."""
        raise NotImplementedError

    def apply(self, root, new):
        """Rewrite the pin in the tree at ``root``."""
        raise NotImplementedError

    def newer(self, new, old):
        return bool(old) and version_key(new["version"]) > version_key(old["version"])

    def rate(self, old, new, ctx):  # pylint: disable=unused-argument
        """([lines], severity) of moving from ``old`` to ``new``."""
        return [f"{old['label']} -> {new['label']}"], "none"

    def warnings(self, pin, ctx):  # pylint: disable=unused-argument
        return []


# Todd C. Miller's release key (www.sudo.ws/dist/PGPKEYS and keys.openpgp.org
# agreed, 2026-12-15): the only signer a new sudo is accepted from.
SUDO_DIST = "https://www.sudo.ws/dist/"
SUDO_KEYS = "https://www.sudo.ws/dist/PGPKEYS"
SUDO_SIGNERS = ("59D1E9CCBA2B376704FDD35BA9F4C021CEA470FB",)


class SudoWatcher(Watcher):
    name = "sudo"
    path = f"{CROSS}/build-sudo.sh"
    releases = True

    def read(self, root):
        text = _read(root, self.path)
        version, digest = _assigned(text, "SUDO_VERSION"), _assigned(
            text, "SUDO_SHA256"
        )
        if not version or not digest:
            return {}
        return {"version": version, "sha256": digest,
                "sha512": _assigned(text, "SUDO_SHA512"), "tag": f"sudo-{version}",
                "label": f"sudo {version}"}  # fmt: skip

    def latest(self, pin, ctx):
        listing = ctx.fetch(SUDO_DIST).decode("utf-8", errors="replace")
        versions = set(
            re.findall(r'href="sudo-(\d+\.\d+\.\d+(?:p\d+)?)\.tar\.gz"', listing)
        )
        if not versions:
            raise ValueError(f"{SUDO_DIST} lists no sudo release")
        version = max(versions, key=version_key)
        url = f"{SUDO_DIST}sudo-{version}.tar.gz"
        data = ctx.fetch(url)
        if not ctx.signed_by(
            data, ctx.fetch(url + ".sig"), ctx.fetch(SUDO_KEYS), SUDO_SIGNERS
        ):
            raise ValueError(f"{url}: no good signature by {', '.join(SUDO_SIGNERS)}")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            news = tar.extractfile(f"sudo-{version}/NEWS")
            ctx.notes[self.name] = (
                news.read().decode("utf-8", errors="replace") if news else ""
            )
        # The signature is sudo.ws's check (it publishes no checksum): the
        # SHA-256 and our SHA-512 are both of the signed bytes.
        return {"version": version, "sha256": hashlib.sha256(data).hexdigest(),
                "sha512": hashlib.sha512(data).hexdigest(),
                "tag": f"sudo-{version}", "label": f"sudo {version}"}  # fmt: skip

    def rate(self, old, new, ctx):
        """High when NEWS names a CVE fixed after ``old`` up to ``new``."""
        cves = []
        sections = re.split(
            r"^What's new in Sudo (\S+)\s*$", ctx.notes.get(self.name, ""), flags=re.M
        )
        for version, body in zip(sections[1::2], sections[2::2]):
            if (
                version_key(old["version"])
                < version_key(version)
                <= version_key(new["version"])
            ):
                cves += sorted(set(re.findall(r"CVE-\d{4}-\d+", body)))
        lines = [f"sudo {old['version']} -> {new['version']}"]
        lines += [f"{cve} (sudo NEWS) high" for cve in cves]
        return lines, "high" if cves else "low"

    def apply(self, root, new):
        _rewrite(
            root,
            self.path,
            {"SUDO_VERSION": new["version"], "SUDO_SHA256": new["sha256"],
             "SUDO_SHA512": new["sha512"]},  # fmt: skip
        )


LIBYAML_RELEASES = "https://api.github.com/repos/yaml/libyaml/releases?per_page=30"


class LibyamlWatcher(Watcher):
    name = "libyaml"
    path = f"{CROSS}/pins"
    releases = True

    def read(self, root):
        text = _read(root, self.path)
        fields = {
            k: _assigned(text, f"LIBYAML_{k}")
            for k in ("VERSION", "URL", "SHA256", "SHA512")
        }
        if not all(fields[k] for k in ("VERSION", "URL", "SHA256")):
            return {}
        return {"version": fields["VERSION"], "url": fields["URL"], "sha256": fields["SHA256"],
                "sha512": fields["SHA512"],
                "tag": f"libyaml-{fields['VERSION']}", "label": f"libyaml {fields['VERSION']}"}  # fmt: skip

    def latest(self, pin, ctx):
        found = []
        for release in json.loads(ctx.fetch(LIBYAML_RELEASES, api=True)):
            if release.get("draft") or release.get("prerelease"):
                continue
            version = release.get("tag_name", "")
            for asset in release.get("assets", []):
                digest = asset.get("digest") or ""
                if asset.get("name") == f"yaml-{version}.tar.gz" and digest.startswith(
                    "sha256:"
                ):
                    found.append((version, asset["browser_download_url"], digest[7:]))
        if not found:
            raise ValueError(
                "yaml/libyaml has no release with a tarball and its SHA-256"
            )
        version, url, digest = max(found, key=lambda item: version_key(item[0]))
        if version_key(version) <= version_key(pin["version"]):
            return dict(pin)
        try:
            sha512 = checked_sha512(ctx.fetch(url), digest, url)
        except ValueError as error:
            raise ValueError(
                f"{url} does not match the SHA-256 GitHub publishes for it"
            ) from error
        return {"version": version, "url": url, "sha256": digest, "sha512": sha512,
                "tag": f"libyaml-{version}", "label": f"libyaml {version}"}  # fmt: skip

    def rate(self, old, new, ctx):
        return [
            f"libyaml {old['version']} -> {new['version']} (no advisory feed)"
        ], "low"

    def apply(self, root, new):
        _rewrite(root, self.path, {"LIBYAML_VERSION": new["version"],
                                   "LIBYAML_URL": new["url"], "LIBYAML_SHA256": new["sha256"],
                                   "LIBYAML_SHA512": new["sha512"]})  # fmt: skip


PYPI = "https://pypi.org/pypi/{name}/json"
# name==version, its sha256 line and (from 2026-12-15) its sha512 line.
_REQUIREMENT = re.compile(
    r"^([A-Za-z0-9_.-]+)==(\S+) \\\n\s+--hash=sha256:([0-9a-f]{64})"
    r"(?: \\\n\s+--hash=sha512:([0-9a-f]{128}))?$",
    re.M,
)


class ToolsWatcher(Watcher):
    """Every name==version line of tools.txt, moved together."""

    name = "cross-tools"
    path = f"{CROSS}/tools.txt"

    def read(self, root):
        tools = {
            m.group(1): [m.group(2), m.group(3), m.group(4) or ""]
            for m in _REQUIREMENT.finditer(_read(root, self.path))
        }
        if not tools:
            return {}
        return self._pin(tools)

    @staticmethod
    def _pin(tools):
        label = ", ".join(
            f"{name} {values[0]}" for name, values in sorted(tools.items())
        )
        lead = "crossenv" if "crossenv" in tools else sorted(tools)[0]
        return {"tools": tools, "version": tools[lead][0], "tag": f"{lead}-{tools[lead][0]}",
                "label": label}  # fmt: skip

    def newer(self, new, old):
        return bool(old) and any(
            version_key(values[0]) > version_key(old["tools"].get(name, ["0"])[0])
            for name, values in new["tools"].items()
        )

    def latest(self, pin, ctx):
        tools = {}
        for name, values in pin["tools"].items():
            data = json.loads(ctx.fetch(PYPI.format(name=name)))
            newest = data["info"]["version"]
            if version_key(newest) <= version_key(values[0]):
                tools[name] = list(values)
                continue
            files = [f for f in data.get("urls", []) if not f.get("yanked")]
            pure = [f for f in files if f["filename"].endswith("-py3-none-any.whl")]
            # CMake and Ninja ship binaries: the build machine's wheel (x86_64
            # glibc), never the sdist, which would build CMake itself.
            linux = [
                f for f in files
                if "manylinux" in f["filename"] and f["filename"].endswith("x86_64.whl")
            ]  # fmt: skip
            sdist = [f for f in files if f["packagetype"] == "sdist"]
            chosen = (pure or linux or sdist or [None])[0]
            if not chosen:
                raise ValueError(
                    f"PyPI has no usable wheel or sdist of {name} {newest}"
                )
            sha256 = chosen["digests"]["sha256"]
            sha512 = checked_sha512(ctx.fetch(chosen["url"]), sha256, chosen["url"])
            tools[name] = [newest, sha256, sha512]
        return self._pin(tools)

    def apply(self, root, new):
        file = Path(root) / self.path
        text = file.read_text(encoding="utf-8")
        for name, (version, sha256, sha512) in new["tools"].items():
            text, count = re.subn(
                rf"^({re.escape(name)})==\S+ \\\n(\s+)--hash=sha256:[0-9a-f]{{64}}"
                r"(?: \\\n\s+--hash=sha512:[0-9a-f]{128})?$",
                lambda m, v=version, a=sha256, b=sha512: (
                    f"{m.group(1)}=={v} \\\n{m.group(2)}--hash=sha256:{a} \\\n"
                    f"{m.group(2)}--hash=sha512:{b}"
                ),
                text,
                flags=re.M,
            )
            if count != 1:
                raise ValueError(f"{self.path} has no single {name}")
        file.write_text(text, encoding="utf-8")


RUST_MANIFEST = "https://static.rust-lang.org/dist/{date}/channel-rust-nightly.toml"
RUST_STALE_WEEKS = 8
RUST_LOOKBACK_DAYS = 14
RUST_HOST = "x86_64-unknown-linux-gnu"


class RustWatcher(Watcher):
    name = "rust"
    path = f"{CROSS}/pins"
    prebuilt = ()  # rustc targets with a prebuilt std (read() fills it in)

    def read(self, root):
        found = re.fullmatch(
            r"nightly-(\d{4}-\d{2}-\d{2})",
            _assigned(_read(root, self.path), "RUST_TOOLCHAIN"),
        )
        if not found:
            return {}
        self.prebuilt = sorted(set(re.findall(
            r"^target\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+prebuilt\b",
            _read(root, f"{CROSS}/targets"), re.M)))  # fmt: skip
        return {"version": found.group(1), "tag": f"rust-nightly-{found.group(1)}",
                "label": f"Rust nightly-{found.group(1)}"}  # fmt: skip

    def age_days(self, pin, ctx):
        return (ctx.today - datetime.date.fromisoformat(pin["version"])).days

    def usable(self, manifest):
        """Whether a nightly has everything installer/cross asks rustup for."""
        packages = tomllib.loads(manifest).get("pkg", {})

        def available(package, target):
            return bool(
                packages.get(package, {})
                .get("target", {})
                .get(target, {})
                .get("available")
            )

        return (available("rust-src", "*") and available("rustc", RUST_HOST)
                and available("cargo", RUST_HOST)
                and all(available("rust-std", t) for t in self.prebuilt))  # fmt: skip

    def latest(self, pin, ctx):
        if self.age_days(pin, ctx) < RUST_STALE_WEEKS * 7:
            return None
        for back in range(1, RUST_LOOKBACK_DAYS + 1):
            date = (ctx.today - datetime.timedelta(days=back)).isoformat()
            try:
                manifest = ctx.fetch(RUST_MANIFEST.format(date=date)).decode("utf-8")
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    continue
                raise
            if self.usable(manifest):
                return {
                    "version": date,
                    "tag": f"rust-nightly-{date}",
                    "label": f"Rust nightly-{date}",
                }
        ctx.notes[self.name] = (
            f"no nightly of the last {RUST_LOOKBACK_DAYS} days has every component"
        )
        return None

    def warnings(self, pin, ctx):
        days = self.age_days(pin, ctx)
        if days < RUST_STALE_WEEKS * 7:
            return []
        why = ctx.notes.get(self.name)
        return [
            f"The pinned Rust {pin['label']} (installer/cross/pins) is {days // 7} weeks old, "
            f"more than {RUST_STALE_WEEKS}: "
            + (f"{why}; pick one by hand." if why else "the pull request moves it.")
        ]

    def apply(self, root, new):
        _rewrite(root, self.path, {"RUST_TOOLCHAIN": f"nightly-{new['version']}"})


PKG_PORT = (
    "https://raw.githubusercontent.com/freebsd/freebsd-ports/main/ports-mgmt/pkg/"
)
PKG_TARBALL = "https://codeload.github.com/freebsd/pkg/tar.gz/{version}"
VUXML = "https://vuxml.freebsd.org/freebsd/"
_COMPARE = {
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "=": lambda a, b: a == b,
}


def _port_var(makefile, name):
    """The value of a port Makefile's ``NAME=`` line ('' when none)."""
    found = re.search(rf"^{name}\??=\s*(\S+)\s*$", makefile, re.M)
    return found.group(1) if found else ""


def _cells(row):
    return [re.sub(r"<[^>]*>", "", cell).strip()
            for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]  # fmt: skip


def vuxml_ranges(page, package):
    """The affected ranges of ``package`` on a VuXML entry page: one list of
    (operator, version) per row (columns: lower operator, lower version,
    package, upper operator, upper version)."""
    ranges = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", page, re.S):
        cells = _cells(row)
        if len(cells) != 5 or cells[2] != package:
            continue
        bounds = [(html.unescape(cells[i]), cells[i + 1]) for i in (0, 3)]
        ranges.append([(op, ver) for op, ver in bounds if op in _COMPARE and ver])
    return ranges


def affected(version, ranges):
    """Whether ``version`` is in any of the ``ranges``."""
    key = version_key(version)
    return any(
        bounds and all(_COMPARE[op](key, version_key(ver)) for op, ver in bounds)
        for bounds in ranges
    )


class PkgWatcher(Watcher):
    """ports-mgmt/pkg as FreeBSD's ports tree carries it: the version is the
    port Makefile's DISTVERSION, the source GitHub's tarball of that tag,
    held to the port's distinfo SHA-256 and SIZE before our SHA-512 of it
    is taken."""

    name = "pkg"
    path = f"{CROSS}/build-pkg.sh"
    releases = True

    def read(self, root):
        text = _read(root, self.path)
        version, digest = _assigned(text, "PKG_VERSION"), _assigned(text, "PKG_SHA256")
        if not version or not digest:
            return {}
        return {"version": version, "sha256": digest,
                "sha512": _assigned(text, "PKG_SHA512"), "tag": f"pkg-{version}",
                "label": f"pkg {version}"}  # fmt: skip

    def latest(self, pin, ctx):
        makefile = ctx.fetch(PKG_PORT + "Makefile").decode("utf-8", errors="replace")
        version = _port_var(makefile, "DISTVERSION")
        odd = [v for v in ("PORTVERSION", "DISTVERSIONPREFIX", "DISTVERSIONSUFFIX",
                           "GH_TAGNAME", "DISTNAME") if _port_var(makefile, v)]  # fmt: skip
        if not version or odd:
            raise ValueError(
                "ports-mgmt/pkg's Makefile no longer names its source by DISTVERSION"
                f" alone ({', '.join(odd) or 'no DISTVERSION'}): a person's change"
            )
        if version_key(version) <= version_key(pin["version"]):
            return dict(pin)
        distinfo = ctx.fetch(PKG_PORT + "distinfo").decode("utf-8", errors="replace")
        distfile = re.escape(f"freebsd-pkg-{version}_GH0.tar.gz")
        sha256 = re.search(
            rf"^SHA256 \({distfile}\) = ([0-9a-f]{{64}})$", distinfo, re.M
        )
        size = re.search(rf"^SIZE \({distfile}\) = (\d+)$", distinfo, re.M)
        if not sha256 or not size:
            raise ValueError(
                f"ports-mgmt/pkg/distinfo has no SHA256 and SIZE for pkg {version}"
            )
        url = PKG_TARBALL.format(version=version)
        data = ctx.fetch(url)
        if len(data) != int(size.group(1)):
            raise ValueError(
                f"{url}: {len(data)} bytes, the port's distinfo says {size.group(1)}"
            )
        sha512 = checked_sha512(data, sha256.group(1), url)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            try:
                news = tar.extractfile(f"pkg-{version}/NEWS")
            except KeyError:
                news = None
            ctx.notes[self.name] = (
                news.read().decode("utf-8", errors="replace") if news else ""
            )
        return {"version": version, "sha256": sha256.group(1), "sha512": sha512,
                "tag": f"pkg-{version}", "label": f"pkg {version}"}  # fmt: skip

    def advisories(self, ctx):
        """[(VuXML id, topic, ranges)] of every VuXML entry for pkg."""
        if "pkg-vuxml" not in ctx.notes:
            index = ctx.fetch(VUXML + "pkg-pkg.html").decode("utf-8", errors="replace")
            found = []
            for vid in sorted(set(re.findall(r'href="([0-9a-f-]{36})\.html"', index))):
                page = ctx.fetch(f"{VUXML}{vid}.html").decode("utf-8", errors="replace")
                title = re.search(r"<title>(?:VuXML: )?(.*?)</title>", page, re.S)
                topic = html.unescape(title.group(1).strip()) if title else vid
                found.append((vid, topic, vuxml_ranges(page, "pkg")))
            ctx.notes["pkg-vuxml"] = found
        return ctx.notes["pkg-vuxml"]

    def rate(self, old, new, ctx):
        """High when pkg's NEWS lists a security fix after ``old`` up to
        ``new``, or a FreeBSD VuXML entry for pkg covers ``old`` and not
        ``new``; else low."""
        fixes = []
        parts = re.split(
            r"^Changes from \S+ to (\S+)\s*$", ctx.notes.get(self.name, ""), flags=re.M
        )
        for version, body in zip(parts[1::2], parts[2::2]):
            if (
                not version_key(old["version"])
                < version_key(version)
                <= version_key(new["version"])
            ):
                continue
            for line in body.splitlines():
                if re.match(r"^- security\b", line) or re.search(
                    r"CVE-\d{4}-\d+", line
                ):
                    fixes.append(f"pkg {version}: {line[2:].strip()} (pkg NEWS) high")
        for vid, topic, ranges in self.advisories(ctx):
            if affected(old["version"], ranges) and not affected(
                new["version"], ranges
            ):
                fixes.append(f"{topic} (FreeBSD VuXML {vid}) high")
        return [f"pkg {old['version']} -> {new['version']}"] + fixes, (
            "high" if fixes else "low"
        )

    def apply(self, root, new):
        _rewrite(root, self.path, {"PKG_VERSION": new["version"],
                                   "PKG_SHA256": new["sha256"],
                                   "PKG_SHA512": new["sha512"]})  # fmt: skip


WATCHERS = (
    SudoWatcher(),
    LibyamlWatcher(),
    ToolsWatcher(),
    RustWatcher(),
    PkgWatcher(),
)


# The watcher modules loaded from beside this file, in order (absent: an
# older tree, skipped): the nginx pins (sysmanage-nginx, nginx for Windows)
# and the private runtimes' other sources (SQLite, libffi, libjpeg-turbo,
# c-ares, PostgreSQL; 2026-12-26).
SIBLING_MODULES = ("pinned_nginx_refresh", "pinned_source_refresh")


def _sibling(name):
    """The sibling module ``name`` (one of SIBLING_MODULES), by a literal
    import each."""
    # pylint: disable=import-outside-toplevel
    if name == "pinned_nginx_refresh":
        import pinned_nginx_refresh as module
    elif name == "pinned_source_refresh":
        import pinned_source_refresh as module
    else:
        raise ImportError(f"{name} is not one of {SIBLING_MODULES}")
    return module


def watchers():
    """WATCHERS, then those of each of SIBLING_MODULES beside this file.  A
    plain import of a fixed name beside this one, never a loader of an
    arbitrary path."""
    here = Path(__file__).resolve().parent
    found = list(WATCHERS)
    for name in SIBLING_MODULES:
        if not (here / f"{name}.py").is_file():
            continue
        if str(here) not in sys.path:
            sys.path.insert(0, str(here))
        module = _sibling(name)
        if Path(module.__file__).resolve().parent != here:
            raise ImportError(f"{name} is not the one in {here}")
        found += list(module.WATCHERS)
    return found


def files(root):
    """Every file holding a cross pin this checkout has."""
    return sorted({w.path for w in watchers() if w.read(root)})


def plan_entry(watcher, root, released, ctx):
    """A plan entry for one watcher; None when the checkout lacks its pin."""
    main = watcher.read(root)
    if not main:
        return None
    was = watcher.read(released) if released else {}
    entry = {"name": watcher.name, "kind": "cross", "main": main,
             "released": was or None, "new": None}  # fmt: skip
    found = watcher.latest(main, ctx)
    entry["warnings"] = watcher.warnings(main, ctx)
    if not found:
        return entry
    entry["pr"] = watcher.newer(found, main)
    entry["release"] = watcher.releases and watcher.newer(found, was)
    if not (entry["pr"] or entry["release"]):
        return entry
    entry["new"] = found
    entry["fixes_main"], entry["severity_main"] = watcher.rate(main, found, ctx)
    if entry["release"]:
        entry["fixes_release"], entry["severity_release"] = watcher.rate(
            was, found, ctx
        )
    return entry


def plan_entries(root, released, fetch, today=None):
    """Every cross pin's plan entry."""
    ctx = Context(fetch, today)
    entries = (plan_entry(w, root, released, ctx) for w in watchers())
    return [entry for entry in entries if entry]


def apply_entry(root, entry):
    """Move one cross pin to its plan entry's ``new``, where the tree has it."""
    for watcher in watchers():
        if watcher.name == entry["name"] and watcher.read(root):
            watcher.apply(root, entry["new"])
