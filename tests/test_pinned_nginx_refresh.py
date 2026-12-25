# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The nginx pin watchers (scripts/pinned_nginx_refresh.py), offline.

The same file in sysmanage-agent and sysmanage; only sysmanage holds the
pins, so every test here builds its own tree.
"""

import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

# pylint: disable=wrong-import-position
import pinned_cross_refresh as cross  # noqa: E402
import pinned_nginx_refresh as ngx  # noqa: E402

# pylint: enable=wrong-import-position

TARBALL = b"nginx source"
PCRE = b"pcre2 source"
ZLIB = b"zlib source"
PINS = f"""# comment
NGINX_VERSION=1.30.8
NGINX_URL=https://nginx.org/download/nginx-1.30.8.tar.gz
NGINX_SHA256={"a" * 64}
NGINX_SHA512={"b" * 128}

PCRE2_VERSION=10.49
PCRE2_URL=https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.49/pcre2-10.49.tar.gz
PCRE2_SHA256={"c" * 64}
PCRE2_SHA512={"d" * 128}

ZLIB_VERSION=1.4
ZLIB_URL=https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz
ZLIB_SHA256={"e" * 64}
ZLIB_SHA512={"f" * 128}
"""
PS1 = f"""$ErrorActionPreference = "Stop"
$NginxVersion = "1.30.8"
$NginxSha256 = "{"1" * 64}"
$NginxSha512 = "{"2" * 128}"
$NginxUrl = "https://nginx.org/download/nginx-$NginxVersion.zip"
"""
AIRGAP = f"""#!/bin/bash
NGINX_WIN_VERSION="1.30.8"
NGINX_WIN_SHA256="{"1" * 64}"
NGINX_WIN_SHA512="{"2" * 128}"
"""


@pytest.fixture(name="tree")
def _tree(tmp_path):
    for rel, text in (
        (ngx.NGINX_PINS, PINS),
        (ngx.NGINX_PS1, PS1),
        (ngx.NGINX_AIRGAP, AIRGAP),
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    return tmp_path


def _ctx(routes, signer=True):
    def fetch(url, api=False):  # pylint: disable=unused-argument
        for prefix in sorted(routes, key=len, reverse=True):
            if url.startswith(prefix):
                return routes[prefix]
        raise AssertionError(url)

    return cross.Context(fetch, None, lambda *_a: "F" * 40 if signer else "")


def _windows_zip(version, openssl=b"OpenSSL 3.5.9 29 Sep 2026", exe=True):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        if exe:
            archive.writestr(f"nginx-{version}/nginx.exe", b"MZ..." + openssl + b"...")
        archive.writestr(f"nginx-{version}/conf/nginx.conf", "events {}")
    return buffer.getvalue()


LISTING = (
    "".join(
        f'<a href="nginx-{v}.{s}">x</a>'
        for v in ("1.30.8", "1.30.10", "1.31.11")
        for s in ("tar.gz", "tar.gz.asc", "zip", "zip.asc")
    )
    + '<a href="nginx-1.30.11.tar.gz">unsigned</a><a href="nginx-1.30.11.zip">x</a>'
)

ADVISORIES = """<ul>
<li><p>Use-after-free in HTTP/2<br><a href="https://my.f5.com/x">Advisory</a><br>
<a href="https://www.cve.org/CVERecord?id=CVE-2026-000001">CVE-2026-000001</a><br>
Not vulnerable: 1.31.11+, 1.30.10+<br>Vulnerable: 0.8.21-1.31.10</p></li>
<li><p>Excessive memory use<br>Severity: medium<br><a href="x">Advisory</a><br>
<a href="y">CVE-2026-000002</a><br>Not vulnerable: 1.31.10+, 1.30.9+<br>
Vulnerable: 1.21.4-1.31.9</p></li>
<li><p>Mainline only<br>Severity: major<br>Not vulnerable: 1.31.9+<br>
Vulnerable: 1.31.4-1.31.8</p></li>
<li><p>Already fixed<br>Severity: major<br>Not vulnerable: 1.30.7+<br>
Vulnerable: 1.30.0-1.30.6</p></li>
<li><p>Low one<br>Severity: low<br>Not vulnerable: 1.30.10+<br>
Vulnerable: 1.30.0-1.30.9, 1.29.1</p></li>
</ul>"""


def _nginx_routes(listing=LISTING, zipfile_bytes=None):
    return {
        ngx.NGINX_DOWNLOAD: listing.encode(),
        f"{ngx.NGINX_DOWNLOAD}nginx-1.30.10.tar.gz": TARBALL,
        f"{ngx.NGINX_DOWNLOAD}nginx-1.30.10.tar.gz.asc": b"sig",
        f"{ngx.NGINX_DOWNLOAD}nginx-1.30.10.zip": zipfile_bytes
        or _windows_zip("1.30.10"),
        f"{ngx.NGINX_DOWNLOAD}nginx-1.30.10.zip.asc": b"sig",
        "https://nginx.org/keys/": b"key",
        ngx.NGINX_ADVISORIES: ADVISORIES.encode(),
    }


def test_the_pins_read_from_their_files(tree):
    assert ngx.NginxWatcher().read(tree)["version"] == "1.30.8"
    assert ngx.WindowsNginxWatcher().read(tree)["sha512"] == "2" * 128
    assert ngx.Pcre2Watcher().read(tree)["url"].endswith("pcre2-10.49.tar.gz")
    assert ngx.ZlibWatcher().read(tree)["tag"] == "zlib-1.4"


def test_a_tree_without_the_pins_has_no_nginx_watcher(tmp_path):
    assert all(not w.read(tmp_path) for w in ngx.WATCHERS)


def test_the_cross_module_loads_these_watchers(tree):
    names = [w.name for w in cross.watchers()]
    assert names[: len(cross.WATCHERS)] == [w.name for w in cross.WATCHERS]
    assert {"nginx", "nginx-windows", "pcre2", "zlib"} <= set(names)
    assert cross.files(tree) == [ngx.NGINX_PINS, ngx.NGINX_PS1]


def test_this_checkout_holds_every_nginx_pin():
    if not (ROOT / ngx.NGINX_PINS).is_file():
        pytest.skip("this repository carries no sysmanage-nginx pins")
    for watcher in ngx.WATCHERS:
        pin = watcher.read(ROOT)
        assert len(pin["sha256"]) == 64 and len(pin["sha512"]) == 128, watcher.name
    airgap = (ROOT / ngx.NGINX_AIRGAP).read_text(encoding="utf-8")
    windows = ngx.WindowsNginxWatcher().read(ROOT)
    for name, key in (
        ("VERSION", "version"),
        ("SHA256", "sha256"),
        ("SHA512", "sha512"),
    ):
        assert f'NGINX_WIN_{name}="{windows[key]}"' in airgap


def test_a_new_nginx_patch_is_proposed_signed_and_rated(tree):
    entry = cross.plan_entry(ngx.NginxWatcher(), tree, tree, _ctx(_nginx_routes()))
    assert entry["pr"] and entry["release"]
    new = entry["new"]
    # 1.30.11 has no signature and 1.31.x is mainline: neither is chosen.
    assert new["version"] == "1.30.10"
    assert new["sha256"] == hashlib.sha256(TARBALL).hexdigest()
    assert new["sha512"] == hashlib.sha512(TARBALL).hexdigest()
    assert entry["severity_main"] == "high"
    lines = entry["fixes_main"]
    assert lines[0] == "nginx 1.30.8 -> 1.30.10"
    assert "Use-after-free in HTTP/2 (CVE-2026-000001, nginx.org) high" in lines
    assert "Excessive memory use (CVE-2026-000002, nginx.org) moderate" in lines
    assert "Low one (no CVE, nginx.org) low" in lines
    assert not any("Mainline only" in line or "Already fixed" in line for line in lines)
    assert entry["warnings"] == []


def test_a_bad_nginx_signature_is_refused(tree):
    with pytest.raises(ValueError, match="no good signature"):
        cross.plan_entry(
            ngx.NginxWatcher(), tree, tree, _ctx(_nginx_routes(), signer=False)
        )


def test_a_current_nginx_proposes_nothing(tree):
    listing = '<a href="nginx-1.30.8.tar.gz"></a><a href="nginx-1.30.8.tar.gz.asc"></a>'
    entry = cross.plan_entry(
        ngx.NginxWatcher(), tree, tree, _ctx(_nginx_routes(listing))
    )
    assert entry["new"] is None and not entry["pr"]


def test_a_newer_stable_line_is_a_warning_not_a_move(tree):
    listing = (
        LISTING
        + '<a href="nginx-1.32.0.tar.gz"></a><a href="nginx-1.32.0.tar.gz.asc"></a>'
    )
    entry = cross.plan_entry(
        ngx.NginxWatcher(), tree, tree, _ctx(_nginx_routes(listing))
    )
    assert entry["new"]["version"] == "1.30.10"
    assert len(entry["warnings"]) == 1 and "nginx 1.32" in entry["warnings"][0]


def test_an_nginx_line_with_nothing_signed_is_refused(tree):
    with pytest.raises(ValueError, match="no signed nginx 1.30.x"):
        cross.plan_entry(
            ngx.NginxWatcher(), tree, tree, _ctx(_nginx_routes('<a href="x">'))
        )


def test_nginx_apply_moves_version_url_and_both_digests(tree):
    watcher = ngx.NginxWatcher()
    watcher.apply(tree, {"version": "1.30.10", "sha256": "9" * 64, "sha512": "8" * 128})
    pin = watcher.read(tree)
    assert (pin["version"], pin["sha256"], pin["sha512"]) == (
        "1.30.10",
        "9" * 64,
        "8" * 128,
    )
    text = (tree / ngx.NGINX_PINS).read_text(encoding="utf-8")
    assert "NGINX_URL=https://nginx.org/download/nginx-1.30.10.tar.gz" in text


@pytest.mark.parametrize(
    "version, expected",
    [("1.30.8", True), ("1.30.10", False), ("1.31.10", True), ("1.31.11", False),
     ("1.32.0", False), ("0.8.20", False)],  # fmt: skip
)
def test_affected_follows_the_ranges_and_the_fixed_lines(version, expected):
    advisory = ngx.advisories(ADVISORIES)[0]
    assert ngx.affected(version, advisory) is expected


def test_an_advisory_with_no_severity_counts_as_high():
    found = ngx.advisories(ADVISORIES)
    assert [a["severity"] for a in found] == ["high", "moderate", "high", "high", "low"]
    assert found[4]["vulnerable"] == [("1.30.0", "1.30.9"), ("1.29.1", "1.29.1")]


def test_windows_moves_both_files_and_reads_openssl(tree):
    watcher = ngx.WindowsNginxWatcher()
    entry = cross.plan_entry(watcher, tree, tree, _ctx(_nginx_routes()))
    new = entry["new"]
    assert new["openssl"] == "3.5.9" and entry["severity_main"] == "high"
    assert new["label"] == "nginx 1.30.10 for Windows (OpenSSL 3.5.9)"
    cross.apply_entry(tree, entry)
    assert watcher.read(tree)["version"] == "1.30.10"
    airgap = (tree / ngx.NGINX_AIRGAP).read_text(encoding="utf-8")
    assert 'NGINX_WIN_VERSION="1.30.10"' in airgap
    assert f'NGINX_WIN_SHA256="{new["sha256"]}"' in airgap
    assert f'NGINX_WIN_SHA512="{new["sha512"]}"' in airgap
    ps1 = (tree / ngx.NGINX_PS1).read_text(encoding="utf-8")
    assert f'$NginxSha512 = "{new["sha512"]}"' in ps1


@pytest.mark.parametrize(
    "archive, needle",
    [
        (_windows_zip("1.30.10", b"OpenSSL 3.0.15 3 Sep 2024"), "older than 3.5"),
        (_windows_zip("1.30.10", exe=False), "no single nginx.exe"),
        (_windows_zip("1.30.10", b"no version"), "no OpenSSL version"),
    ],
)
def test_a_windows_build_without_openssl_3_5_is_refused(tree, archive, needle):
    with pytest.raises(ValueError, match=needle):
        cross.plan_entry(
            ngx.WindowsNginxWatcher(),
            tree,
            tree,
            _ctx(_nginx_routes(zipfile_bytes=archive)),
        )


def _github(watcher, releases, data, digest=None, signature=True):
    stem = watcher.asset.format(version="{v}")
    body = []
    for tag, version, notes, prerelease in releases:
        name = stem.format(v=version)
        url = f"https://github.example/{name}"
        assets = [{"name": name, "browser_download_url": url,
                   "digest": "sha256:" + (digest or hashlib.sha256(data).hexdigest())}]  # fmt: skip
        if signature:
            assets.append(
                {"name": name + watcher.sig, "browser_download_url": url + watcher.sig}
            )
        body.append({"tag_name": tag, "draft": False, "prerelease": prerelease,
                     "body": notes, "assets": assets})  # fmt: skip
    routes = {
        f"https://api.github.com/repos/{watcher.repo}/releases": json.dumps(
            body
        ).encode(),
        "https://github.example/": data,
        "https://keys.openpgp.org/": b"key",
    }
    return routes


PCRE_RELEASES = [
    ("pcre2-10.51-RC1", "10.51-RC1", "", True),
    ("pcre2-10.50", "10.50", "Fixes GHSA-xp6h-2mfg-88g9 and CVE-2026-1234.", False),
    ("pcre2-10.49", "10.49", "GHSA-r9hj-j2rw-4q3m, already in the pin", False),
]


def test_a_new_pcre2_is_checked_twice_and_rated_moderate(tree):
    routes = _github(ngx.Pcre2Watcher(), PCRE_RELEASES, PCRE)
    entry = cross.plan_entry(ngx.Pcre2Watcher(), tree, tree, _ctx(routes))
    new = entry["new"]
    assert (
        new["version"] == "10.50"
        and new["url"] == "https://github.example/pcre2-10.50.tar.gz"
    )
    assert new["sha512"] == hashlib.sha512(PCRE).hexdigest()
    assert entry["severity_main"] == "moderate"
    assert entry["fixes_main"] == [
        "pcre2 10.49 -> 10.50",
        "pcre2 10.50: CVE-2026-1234, GHSA-xp6h-2mfg-88g9 moderate",
    ]
    cross.apply_entry(tree, entry)
    pin = ngx.Pcre2Watcher().read(tree)
    assert (pin["version"], pin["url"], pin["sha256"]) == (
        "10.50", new["url"], hashlib.sha256(PCRE).hexdigest())  # fmt: skip


def test_a_zlib_with_no_advisory_is_low(tree):
    releases = [("v1.4.1", "1.4.1", "Bug fixes.", False), ("v1.4", "1.4", "", False)]
    routes = _github(ngx.ZlibWatcher(), releases, ZLIB)
    entry = cross.plan_entry(ngx.ZlibWatcher(), tree, tree, _ctx(routes))
    assert entry["new"]["version"] == "1.4.1"
    assert entry["severity_main"] == "low"


@pytest.mark.parametrize(
    "change, needle",
    [
        ({"digest": "0" * 64}, "the upstream digest is"),
        (
            {"signature": False},
            "no release with a tarball, its SHA-256 and a signature",
        ),
    ],
)
def test_a_github_source_off_its_digest_or_unsigned_is_refused(tree, change, needle):
    routes = _github(ngx.Pcre2Watcher(), PCRE_RELEASES, PCRE, **change)
    with pytest.raises(ValueError, match=needle):
        cross.plan_entry(ngx.Pcre2Watcher(), tree, tree, _ctx(routes))


def test_a_github_source_with_a_bad_signature_is_refused(tree):
    routes = _github(ngx.ZlibWatcher(), [("v1.5", "1.5", "", False)], ZLIB)
    with pytest.raises(ValueError, match="no good signature by 5ED46A67"):
        cross.plan_entry(ngx.ZlibWatcher(), tree, tree, _ctx(routes, signer=False))


def test_the_workflow_carries_this_module():
    workflow = (ROOT / ".github" / "workflows" / "pinned-python.yml").read_text()
    assert (
        'cp scripts/pinned_nginx_refresh.py "$RUNNER_TEMP/pinned_nginx_refresh.py"'
        in workflow
    )


SIBLINGS = [ROOT.parent / name for name in ("sysmanage", "sysmanage-agent")]


@pytest.mark.parametrize(
    "relative",
    ["scripts/pinned_nginx_refresh.py", "tests/test_pinned_nginx_refresh.py"],
)
def test_both_repositories_carry_the_same_copy(relative):
    copies = [p / relative for p in SIBLINGS if (p / relative).is_file()]
    if len(copies) < 2:
        pytest.skip("the other repository is not checked out beside this one")
    assert copies[0].read_bytes() == copies[1].read_bytes()
