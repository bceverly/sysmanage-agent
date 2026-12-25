#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The nginx pins, for scripts/pinned_cross_refresh.py (which loads this
file from beside itself; .github/workflows/pinned-python.yml copies it).

The same file in sysmanage-agent and sysmanage (only sysmanage holds these
pins; a checkout keeps the watchers whose file it holds).  Each watcher has
pinned_cross_refresh.Watcher's shape, so its entries join the plan, the pull
request, the release policy and the attention issue like every other pin:

  nginx     installer/nginx-pq/pins NGINX_* (sysmanage-nginx): the newest
            patch of the pinned stable line (1.30 -> 1.30.x) on
            nginx.org/download, accepted only with a good OpenPGP signature
            by one of the signers nginx.org lists (pgp_keys.html).  Rated by
            nginx.org's security advisories: each advisory whose
            "Vulnerable" ranges cover the pin and whose "Not vulnerable"
            list covers the new version, at its stated severity (major =
            high, medium = moderate), high when it states none (every
            advisory since 2025 is memory corruption on the internet-facing
            listener).  A newer stable line (1.32) is a warning: moving to
            it is a person's change.  Released.
  nginx-windows  installer/windows/install-nginx.ps1 $Nginx* and the same
            pin in scripts/buildAirGapBundle.sh NGINX_WIN_* (nginx.org's
            Windows build): the same line and signers, and refused unless
            the nginx.exe inside links OpenSSL 3.5 or newer (post-quantum
            key exchange).  Rated as nginx.  Released.
  pcre2     installer/nginx-pq/pins PCRE2_*: the newest GitHub release of
            PCRE2Project/pcre2, its tarball checked against the SHA-256
            GitHub publishes AND an OpenPGP signature by its release key.
            Moderate when a release's notes name an advisory (CVE / GHSA):
            nginx compiles only the patterns in its own configuration, so
            PCRE2's attacker-controlled-pattern bugs do not reach it
            directly.  Else low.  Released.
  zlib      installer/nginx-pq/pins ZLIB_*: the same for madler/zlib, signed
            by Mark Adler.  Released.

Every pin it writes carries both digests: the upstream SHA-256 (GitHub's,
or for nginx.org, which publishes none, ours of the signature-checked
bytes) and our own SHA-512 of the same bytes.

Standard library only; it runs in CI.
"""

import hashlib
import html
import io
import json
import re
import zipfile
from pathlib import Path

import pinned_cross_refresh as base

# The base module's NAME=value helpers.
# pylint: disable=protected-access
_read = base._read
_assigned = base._assigned
_rewrite = base._rewrite
# pylint: enable=protected-access

NGINX_PINS = "installer/nginx-pq/pins"
NGINX_PS1 = "installer/windows/install-nginx.ps1"
NGINX_AIRGAP = "scripts/buildAirGapBundle.sh"
NGINX_DOWNLOAD = "https://nginx.org/download/"
NGINX_ADVISORIES = "https://nginx.org/en/security_advisories.html"
# nginx.org/en/pgp_keys.html, checked 2026-12-24: the keys its releases are
# signed with, and their primary fingerprints (the only signers accepted).
NGINX_KEYS = tuple(
    f"https://nginx.org/keys/{name}.key"
    for name in ("arut", "pluknet", "sb", "thresh", "sai")
)
NGINX_SIGNERS = (
    "43387825DDB1BB97EC36BA5D007C8D7C15D87369",  # Roman Arutyunyan
    "D6786CE303D9A9022998DC6CC8464D549AF75C0A",  # Sergey Kandaurov
    "7338973069ED3F443F4D37DFA64FD5B17ADB39A8",  # Sergey Budnevitch
    "13C82A63B603576156E30A4EA0EA981B66B0D967",  # Konstantin Pavlov
    "AC50DD4E7CD5D51FD00D1F4C4DB15B66AA75322B",  # Sai Krishna Kumar Reddy
)
# The OpenSSL nginx.org's Windows build must link: post-quantum key exchange.
WINDOWS_OPENSSL_MIN = (3, 5)
_SEVERITY = {
    "low": "low",
    "medium": "moderate",
    "moderate": "moderate",
    "major": "high",
    "high": "high",
    "critical": "critical",
}
KEYSERVER = "https://keys.openpgp.org/vks/v1/by-fingerprint/{fpr}"


def _line(version):
    """1.30.8 -> (1, 30)."""
    return base.version_key(version)[:2]


def _listing(ctx):
    """nginx.org/download, read once per run."""
    if "nginx-listing" not in ctx.notes:
        ctx.notes["nginx-listing"] = ctx.fetch(NGINX_DOWNLOAD).decode(
            "utf-8", errors="replace"
        )
    return ctx.notes["nginx-listing"]


def _keys(ctx, urls):
    return b"\n".join(ctx.fetch(url) for url in urls)


def newest_on_line(ctx, version, suffix):
    """The newest nginx release on ``version``'s line with a ``suffix``
    archive (tar.gz or zip) and its signature on nginx.org/download."""
    found = set(
        re.findall(rf'href="nginx-(\d+\.\d+\.\d+)\.{re.escape(suffix)}"', _listing(ctx))
    )
    signed = set(
        re.findall(
            rf'href="nginx-(\d+\.\d+\.\d+)\.{re.escape(suffix)}\.asc"',
            _listing(ctx),
        )
    )
    same = [v for v in found & signed if _line(v) == _line(version)]
    if not same:
        raise ValueError(
            f"{NGINX_DOWNLOAD} lists no signed nginx {'.'.join(map(str, _line(version)))}.x {suffix}"
        )
    return max(same, key=base.version_key)


def signed_nginx(ctx, url):
    """``url``'s bytes, once nginx.org's signature on them checks out."""
    data = ctx.fetch(url)
    if not ctx.signed_by(
        data, ctx.fetch(url + ".asc"), _keys(ctx, NGINX_KEYS), NGINX_SIGNERS
    ):
        raise ValueError(f"{url}: no good signature by an nginx.org signing key")
    return data


def _ranges(text):
    """'1.31.2-1.31.6, 1.30.0' -> [(low, high), ...]; 'all' covers all."""
    out = []
    for part in (p.strip() for p in text.split(",")):
        if part == "all":
            out.append(("0", "9999"))
        elif re.fullmatch(r"[\d.]+-[\d.]+", part):
            out.append(tuple(part.split("-", 1)))
        elif re.fullmatch(r"[\d.]+", part):
            out.append((part, part))
    return out


def advisories(page):
    """[{title, severity, cves, vulnerable, fixed}] from nginx.org's
    security advisories page."""
    found = []
    for item in re.findall(r"<li><p>(.*?)</p></li>", page, re.S):
        vulnerable = re.search(r"<br>\s*Vulnerable:\s*([^<]*)", item)
        if not vulnerable:
            continue
        fixed = re.search(r"Not vulnerable:\s*([^<]*)", item)
        severity = re.search(r"Severity:\s*(\w+)", item)
        found.append(
            {
                "title": html.unescape(
                    re.sub(r"<[^>]*>", "", item.split("<br>")[0])
                ).strip(),
                "severity": _SEVERITY.get(
                    (severity.group(1) if severity else "").lower(), "high"
                ),
                "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", item))),
                "vulnerable": _ranges(vulnerable.group(1)),
                "fixed": re.findall(
                    r"(\d+\.\d+\.\d+)\+", fixed.group(1) if fixed else ""
                ),
            }
        )
    return found


def affected(version, advisory):
    """Whether nginx ``version`` has the hole ``advisory`` describes."""
    key = base.version_key(version)
    if not any(
        base.version_key(low) <= key <= base.version_key(high)
        for low, high in advisory["vulnerable"]
    ):
        return False
    fixed = [base.version_key(v) for v in advisory["fixed"]]
    return not any(key >= f and (key[:2] == f[:2] or key >= max(fixed)) for f in fixed)


def rate_nginx(old, new, ctx, label):
    """([lines], severity) of moving nginx from ``old`` to ``new``."""
    if "nginx-advisories" not in ctx.notes:
        ctx.notes["nginx-advisories"] = advisories(
            ctx.fetch(NGINX_ADVISORIES).decode("utf-8", errors="replace")
        )
    lines, worst = [f"{label} {old['version']} -> {new['version']}"], "low"
    for advisory in ctx.notes["nginx-advisories"]:
        if affected(old["version"], advisory) and not affected(
            new["version"], advisory
        ):
            names = ", ".join(advisory["cves"]) or "no CVE"
            lines.append(
                f"{advisory['title']} ({names}, nginx.org) {advisory['severity']}"
            )
            if base.RANKS.index(advisory["severity"]) > base.RANKS.index(worst):
                worst = advisory["severity"]
    return lines, worst


class NginxWatcher(base.Watcher):
    """sysmanage-nginx's nginx source."""

    name = "nginx"
    path = NGINX_PINS
    releases = True

    def read(self, root):
        text = _read(root, self.path)
        version = _assigned(text, "NGINX_VERSION")
        digest = _assigned(text, "NGINX_SHA256")
        if not version or not digest:
            return {}
        return {"version": version, "sha256": digest,
                "sha512": _assigned(text, "NGINX_SHA512"),
                "tag": f"nginx-{version}", "label": f"nginx {version}"}  # fmt: skip

    def latest(self, pin, ctx):
        version = newest_on_line(ctx, pin["version"], "tar.gz")
        if base.version_key(version) <= base.version_key(pin["version"]):
            return dict(pin)
        data = signed_nginx(ctx, f"{NGINX_DOWNLOAD}nginx-{version}.tar.gz")
        # nginx.org publishes no checksum: both digests are of signed bytes.
        return {"version": version, "sha256": hashlib.sha256(data).hexdigest(),
                "sha512": hashlib.sha512(data).hexdigest(),
                "tag": f"nginx-{version}", "label": f"nginx {version}"}  # fmt: skip

    def rate(self, old, new, ctx):
        return rate_nginx(old, new, ctx, "nginx")

    def warnings(self, pin, ctx):
        """A newer stable line (an even minor) than the pinned one."""
        listing = ctx.notes.get("nginx-listing", "")
        pinned = _line(pin["version"])
        stable = {
            _line(v)
            for v in re.findall(r'href="nginx-(\d+\.\d+\.\d+)\.tar\.gz"', listing)
            if _line(v)[1] % 2 == 0 and _line(v) > pinned
        }
        if not stable:
            return []
        newest = ".".join(map(str, max(stable)))
        return [
            f"nginx {newest} is a newer stable line than the pinned "
            f"{'.'.join(map(str, pinned))} ({self.path}, {NGINX_PS1}): the "
            "pinned line stops getting security fixes; move both by hand "
            "(the signature, both digests, a lab handshake)."
        ]

    def apply(self, root, new):
        _rewrite(
            root,
            self.path,
            {"NGINX_VERSION": new["version"],
             "NGINX_URL": f"{NGINX_DOWNLOAD}nginx-{new['version']}.tar.gz",
             "NGINX_SHA256": new["sha256"], "NGINX_SHA512": new["sha512"]},  # fmt: skip
        )


def windows_openssl(data):
    """The OpenSSL version nginx.exe in nginx.org's Windows zip names."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        exe = [n for n in archive.namelist() if n.endswith("/nginx.exe")]
        if len(exe) != 1:
            raise ValueError("nginx.org's Windows zip holds no single nginx.exe")
        found = re.findall(rb"OpenSSL (\d+\.\d+\.\d+)", archive.read(exe[0]))
    versions = {v.decode() for v in found}
    if len(versions) != 1:
        raise ValueError(
            f"nginx.exe names {sorted(versions) or 'no'} OpenSSL version(s)"
        )
    return versions.pop()


def _quoted(text, pattern):
    found = re.search(pattern, text, re.M)
    return found.group(1) if found else ""


def _set_quoted(root, rel, values, ps1):
    """Set ``$Name = "value"`` (ps1) or ``NAME="value"`` lines, quotes kept."""
    file = Path(root) / rel
    text = file.read_text(encoding="utf-8")
    for name, value in values.items():
        pattern = rf'^(\${name} = )"[^"\n]*"$' if ps1 else rf'^({name}=)"[^"\n]*"$'
        text, count = re.subn(
            pattern, lambda m, v=value: f'{m.group(1)}"{v}"', text, flags=re.M
        )
        if count != 1:
            raise ValueError(f"{rel} has no single {name}")
    file.write_text(text, encoding="utf-8")


class WindowsNginxWatcher(base.Watcher):
    """nginx.org's Windows build, pinned in the installer and the air-gap
    bundle builder (the two must agree)."""

    name = "nginx-windows"
    path = NGINX_PS1
    releases = True

    def read(self, root):
        text = _read(root, self.path)
        pin = {
            k: _quoted(text, rf'^\$Nginx{k} = "([^"\n]*)"$')
            for k in ("Version", "Sha256", "Sha512")
        }
        if not pin["Version"] or not pin["Sha256"]:
            return {}
        version = pin["Version"]
        return {"version": version, "sha256": pin["Sha256"], "sha512": pin["Sha512"],
                "tag": f"nginx-{version}", "label": f"nginx {version} for Windows"}  # fmt: skip

    def latest(self, pin, ctx):
        version = newest_on_line(ctx, pin["version"], "zip")
        if base.version_key(version) <= base.version_key(pin["version"]):
            return dict(pin)
        data = signed_nginx(ctx, f"{NGINX_DOWNLOAD}nginx-{version}.zip")
        openssl = windows_openssl(data)
        if base.version_key(openssl)[:2] < WINDOWS_OPENSSL_MIN:
            raise ValueError(
                f"nginx {version} for Windows links OpenSSL {openssl}, older than "
                f"{'.'.join(map(str, WINDOWS_OPENSSL_MIN))}: no post-quantum key "
                "exchange; a person's change"
            )
        return {"version": version, "sha256": hashlib.sha256(data).hexdigest(),
                "sha512": hashlib.sha512(data).hexdigest(), "openssl": openssl,
                "tag": f"nginx-{version}",
                "label": f"nginx {version} for Windows (OpenSSL {openssl})"}  # fmt: skip

    def rate(self, old, new, ctx):
        return rate_nginx(old, new, ctx, "nginx for Windows")

    def apply(self, root, new):
        _set_quoted(root, self.path, {"NginxVersion": new["version"],
                                      "NginxSha256": new["sha256"],
                                      "NginxSha512": new["sha512"]}, True)  # fmt: skip
        if (Path(root) / NGINX_AIRGAP).is_file():
            _set_quoted(root, NGINX_AIRGAP, {"NGINX_WIN_VERSION": new["version"],
                                             "NGINX_WIN_SHA256": new["sha256"],
                                             "NGINX_WIN_SHA512": new["sha512"]}, False)  # fmt: skip


class SignedGithubWatcher(base.Watcher):
    """A source whose GitHub releases carry a tarball, the SHA-256 GitHub
    publishes for it, and an OpenPGP signature beside it."""

    prefix = ""  # NAME_ in the pins file
    repo = ""  # owner/name on GitHub
    tag_re = ""  # a release tag, its version in group 1
    asset = ""  # the tarball's name, from {version}
    sig = ""  # the signature's suffix
    signers = ()  # primary fingerprints, each fetched from KEYSERVER
    releases = True

    def read(self, root):
        text = _read(root, self.path)
        fields = {
            k: _assigned(text, f"{self.prefix}{k}")
            for k in ("VERSION", "URL", "SHA256", "SHA512")
        }
        if not all(fields[k] for k in ("VERSION", "URL", "SHA256")):
            return {}
        version = fields["VERSION"]
        return {"version": version, "url": fields["URL"], "sha256": fields["SHA256"],
                "sha512": fields["SHA512"], "tag": f"{self.name}-{version}",
                "label": f"{self.name} {version}"}  # fmt: skip

    def _releases(self, ctx):
        key = f"{self.name}-releases"
        if key not in ctx.notes:
            url = f"https://api.github.com/repos/{self.repo}/releases?per_page=30"
            ctx.notes[key] = [
                r
                for r in json.loads(ctx.fetch(url, api=True))
                if not r.get("draft")
                and not r.get("prerelease")
                and re.fullmatch(self.tag_re, r.get("tag_name", ""))
            ]
        return ctx.notes[key]

    def _version(self, release):
        return re.fullmatch(self.tag_re, release["tag_name"]).group(1)

    def latest(self, pin, ctx):
        found = []
        for release in self._releases(ctx):
            version = self._version(release)
            assets = {a.get("name"): a for a in release.get("assets", [])}
            tarball = assets.get(self.asset.format(version=version))
            signature = assets.get(self.asset.format(version=version) + self.sig)
            digest = (tarball or {}).get("digest") or ""
            if signature and digest.startswith("sha256:"):
                found.append((version, tarball, signature, digest[7:]))
        if not found:
            raise ValueError(
                f"{self.repo} has no release with a tarball, its SHA-256 and a signature"
            )
        version, tarball, signature, digest = max(
            found, key=lambda item: base.version_key(item[0])
        )
        if base.version_key(version) <= base.version_key(pin["version"]):
            return dict(pin)
        url = tarball["browser_download_url"]
        data = ctx.fetch(url)
        sha512 = base.checked_sha512(data, digest, url)
        keys = _keys(ctx, [KEYSERVER.format(fpr=f) for f in self.signers])
        if not ctx.signed_by(
            data, ctx.fetch(signature["browser_download_url"]), keys, self.signers
        ):
            raise ValueError(f"{url}: no good signature by {', '.join(self.signers)}")
        return {"version": version, "url": url, "sha256": digest, "sha512": sha512,
                "tag": f"{self.name}-{version}", "label": f"{self.name} {version}"}  # fmt: skip

    def rate(self, old, new, ctx):
        """Moderate for each release after ``old`` up to ``new`` whose notes
        name an advisory; else low."""
        lines, found = [f"{self.name} {old['version']} -> {new['version']}"], False
        for release in self._releases(ctx):
            version = self._version(release)
            if not (
                base.version_key(old["version"])
                < base.version_key(version)
                <= base.version_key(new["version"])
            ):
                continue
            names = sorted(
                set(
                    re.findall(
                        r"CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}",
                        release.get("body") or "",
                    )
                )
            )
            if names:
                found = True
                lines.append(f"{self.name} {version}: {', '.join(names)} moderate")
        return lines, "moderate" if found else "low"

    def apply(self, root, new):
        _rewrite(
            root,
            self.path,
            {f"{self.prefix}VERSION": new["version"], f"{self.prefix}URL": new["url"],
             f"{self.prefix}SHA256": new["sha256"],
             f"{self.prefix}SHA512": new["sha512"]},  # fmt: skip
        )


class Pcre2Watcher(SignedGithubWatcher):
    name = "pcre2"
    path = NGINX_PINS
    prefix = "PCRE2_"
    repo = "PCRE2Project/pcre2"
    tag_re = r"pcre2-(\d+\.\d+)"
    asset = "pcre2-{version}.tar.gz"
    sig = ".sig"
    # Nicholas Wilson, who signs 10.45 onwards (PCRE2's SECURITY.md); the
    # signing subkey is BACF71F10404D5761C09D392021DE40BFB63B406.
    signers = ("A95536204A3BB489715231282A98E77EB6F24CA8",)


class ZlibWatcher(SignedGithubWatcher):
    name = "zlib"
    path = NGINX_PINS
    prefix = "ZLIB_"
    repo = "madler/zlib"
    tag_re = r"v(\d+\.\d+(?:\.\d+)*)"
    asset = "zlib-{version}.tar.gz"
    sig = ".asc"
    signers = ("5ED46A6721D365587791E2AA783FCD8E58BCAFBA",)  # Mark Adler


WATCHERS = (NginxWatcher(), WindowsNginxWatcher(), Pcre2Watcher(), ZlibWatcher())
