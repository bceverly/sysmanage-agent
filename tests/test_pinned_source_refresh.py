# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The private runtimes' other source pins (scripts/pinned_source_refresh.py),
offline.

The same file in sysmanage-agent and sysmanage; every test but the checkout
ones builds its own tree.
"""

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

# pylint: disable=wrong-import-position
import pinned_cross_refresh as cross  # noqa: E402
import pinned_source_refresh as src  # noqa: E402

# pylint: enable=wrong-import-position

SQLITE = b"sqlite source"
FFI = b"libffi source"
JPEG = b"libjpeg-turbo source"
CARES = b"c-ares source"
PG = b"postgresql source"
BSD_PINS = f"""# comment
PY_VERSION=3.12.16
SQLITE_VERSION=3540100
SQLITE_URL=https://sqlite.org/2026/sqlite-autoconf-3540100.tar.gz
SQLITE_SHA256={"a" * 64}
SQLITE_SHA512={"b" * 128}

LIBFFI_VERSION=3.8.3
LIBFFI_URL=https://github.com/libffi/libffi/releases/download/v3.8.3/libffi-3.8.3.tar.gz
LIBFFI_SHA256={"c" * 64}
LIBFFI_SHA512={"d" * 128}
"""
CROSS_PINS = f"""# comment
PG_VERSION=18.7
PG_URL=https://ftp.postgresql.org/pub/source/v18.7/postgresql-18.7.tar.bz2
PG_SHA256={"1" * 64}
PG_SHA512={"2" * 128}
JPEG_VERSION=3.2.1
JPEG_URL=https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.2.1/libjpeg-turbo-3.2.1.tar.gz
JPEG_SHA256={"3" * 64}
JPEG_SHA512={"4" * 128}
CARES_VERSION=1.34.9
CARES_URL=https://github.com/c-ares/c-ares/releases/download/v1.34.9/c-ares-1.34.9.tar.gz
CARES_SHA256={"5" * 64}
CARES_SHA512={"6" * 128}
"""


@pytest.fixture(name="tree")
def _tree(tmp_path):
    for rel, text in ((src.BSD_PINS, BSD_PINS), (src.CROSS_PINS, CROSS_PINS)):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    return tmp_path


def _ctx(routes):
    def fetch(url, api=False):  # pylint: disable=unused-argument
        if url in routes:
            return routes[url]
        raise AssertionError(url)

    return cross.Context(fetch)


def _release(tag, asset, data, body="", digest=True, prerelease=False):
    return {
        "tag_name": tag,
        "draft": False,
        "prerelease": prerelease,
        "body": body,
        "assets": [
            {
                "name": asset,
                "browser_download_url": f"https://example.test/{asset}",
                "digest": (
                    f"sha256:{hashlib.sha256(data).hexdigest()}" if digest else None
                ),
            }
        ],
    }


def _github(watcher, releases, data):
    routes = {
        src.GITHUB_RELEASES.format(repo=watcher.repo): json.dumps(releases).encode()
    }
    for release in releases:
        for asset in release["assets"]:
            routes[asset["browser_download_url"]] = data
    return routes


SQLITE_PAGE = (
    "<!-- Download product data for scripts to read\n"
    "PRODUCT,VERSION,RELATIVE-URL,SIZE-IN-BYTES,SHA3-HASH\n"
    "PRODUCT,3.55.0,2026/sqlite-src-3550000.zip,1,"
    + "0" * 64
    + "\nPRODUCT,3.55.0,2026/sqlite-autoconf-3550000.tar.gz,13,"
    + hashlib.sha3_256(SQLITE).hexdigest()
    + "\n-->"
)


def test_the_pins_read_from_their_files(tree):
    sqlite = src.SqliteWatcher().read(tree)
    assert (sqlite["version"], sqlite["dotted"], sqlite["label"]) == (
        "3540100",
        "3.54.1",
        "SQLite 3.54.1",
    )
    assert src.LibffiWatcher().read(tree)["sha512"] == "d" * 128
    assert src.LibjpegWatcher().read(tree)["tag"] == "libjpeg-turbo-3.2.1"
    assert src.CaresWatcher().read(tree)["version"] == "1.34.9"
    assert src.PostgresWatcher().read(tree)["url"].endswith("postgresql-18.7.tar.bz2")


def test_a_tree_without_the_pins_has_no_watcher(tmp_path):
    assert all(not w.read(tmp_path) for w in src.WATCHERS)


def test_the_cross_module_loads_these_watchers(tree):
    names = [w.name for w in cross.watchers()]
    assert names[: len(cross.WATCHERS)] == [w.name for w in cross.WATCHERS]
    assert {"sqlite", "libffi", "libjpeg-turbo", "c-ares", "postgresql"} <= set(names)
    assert cross.files(tree) == [src.BSD_PINS, src.CROSS_PINS]


def test_this_checkout_holds_every_source_pin():
    for watcher in src.WATCHERS:
        pin = watcher.read(ROOT)
        assert pin, watcher.name
        assert len(pin["sha256"]) == 64 and len(pin["sha512"]) == 128, watcher.name


@pytest.mark.parametrize(
    "encoded, dotted",
    [("3540100", "3.54.1"), ("3550000", "3.55.0"), ("3061002", "3.6.10"), ("355", "")],
)
def test_sqlite_versions_decode(encoded, dotted):
    assert src.sqlite_version(encoded) == dotted


def test_a_new_sqlite_is_checked_against_its_sha3_and_moved(tree):
    routes = {
        src.SQLITE_DOWNLOAD: SQLITE_PAGE.encode(),
        "https://sqlite.org/2026/sqlite-autoconf-3550000.tar.gz": SQLITE,
    }
    entry = cross.plan_entry(src.SqliteWatcher(), tree, tree, _ctx(routes))
    assert entry["pr"] and entry["release"]
    new = entry["new"]
    assert new["version"] == "3550000" and new["label"] == "SQLite 3.55.0"
    assert new["sha256"] == hashlib.sha256(SQLITE).hexdigest()
    assert new["sha512"] == hashlib.sha512(SQLITE).hexdigest()
    assert entry["severity_main"] == "low"
    cross.apply_entry(tree, entry)
    text = (tree / src.BSD_PINS).read_text(encoding="utf-8")
    assert "SQLITE_VERSION=3550000\n" in text
    assert "SQLITE_URL=https://sqlite.org/2026/sqlite-autoconf-3550000.tar.gz\n" in text
    assert f"SQLITE_SHA512={new['sha512']}\n" in text
    assert "PY_VERSION=3.12.16" in text and "LIBFFI_VERSION=3.8.3" in text


def test_a_sqlite_tarball_with_other_bytes_is_refused(tree):
    routes = {
        src.SQLITE_DOWNLOAD: SQLITE_PAGE.encode(),
        "https://sqlite.org/2026/sqlite-autoconf-3550000.tar.gz": b"tampered",
    }
    with pytest.raises(ValueError, match="SHA3-256"):
        cross.plan_entry(src.SqliteWatcher(), tree, tree, _ctx(routes))


def test_a_current_sqlite_proposes_nothing(tree):
    page = SQLITE_PAGE.replace("3.55.0", "3.54.1").replace("3550000", "3540100")
    entry = cross.plan_entry(
        src.SqliteWatcher(), tree, tree, _ctx({src.SQLITE_DOWNLOAD: page.encode()})
    )
    assert entry["new"] is None and not entry["pr"]


def test_a_download_page_without_the_tarball_is_refused(tree):
    with pytest.raises(ValueError, match="no sqlite-autoconf"):
        cross.plan_entry(
            src.SqliteWatcher(), tree, tree, _ctx({src.SQLITE_DOWNLOAD: b"<html>"})
        )


def test_c_ares_is_rated_by_the_advisories_its_notes_name(tree):
    watcher = src.CaresWatcher()
    releases = [
        _release("v2.0.0", "c-ares-2.0.0.tar.gz", CARES),
        _release("v1.34.11", "c-ares-1.34.11.tar.gz", CARES, "Security: CVE-2026-1111"),
        _release("v1.34.10", "c-ares-1.34.10.tar.gz", CARES, "see ghsa-abcd-1234-wxyz"),
        _release("v1.34.9", "c-ares-1.34.9.tar.gz", CARES, "CVE-2025-0001 old"),
        _release("v1.34.12", "c-ares-1.34.12.tar.gz", CARES, prerelease=True),
    ]
    entry = cross.plan_entry(
        watcher, tree, tree, _ctx(_github(watcher, releases, CARES))
    )
    new = entry["new"]
    # 2.0.0 is another major version and 1.34.12 a prerelease.
    assert new["version"] == "1.34.11"
    assert new["url"] == "https://example.test/c-ares-1.34.11.tar.gz"
    assert new["sha512"] == hashlib.sha512(CARES).hexdigest()
    assert entry["severity_main"] == "high"
    assert entry["fixes_main"] == [
        "c-ares 1.34.9 -> 1.34.11",
        "CVE-2026-1111 (c-ares/c-ares release notes) high",
        "GHSA-ABCD-1234-WXYZ (c-ares/c-ares release notes) high",
    ]
    assert len(entry["warnings"]) == 1 and "c-ares 2.0.0" in entry["warnings"][0]
    cross.apply_entry(tree, entry)
    pin = watcher.read(tree)
    assert (pin["version"], pin["sha256"]) == (
        "1.34.11",
        hashlib.sha256(CARES).hexdigest(),
    )


def test_a_release_without_advisories_is_low(tree):
    watcher = src.LibjpegWatcher()
    releases = [_release("3.2.2", "libjpeg-turbo-3.2.2.tar.gz", JPEG, "bug fixes")]
    entry = cross.plan_entry(
        watcher, tree, tree, _ctx(_github(watcher, releases, JPEG))
    )
    assert entry["new"]["version"] == "3.2.2" and entry["severity_main"] == "low"
    assert entry["warnings"] == []


def test_a_github_tarball_with_other_bytes_is_refused(tree):
    watcher = src.LibffiWatcher()
    routes = _github(watcher, [_release("v3.8.4", "libffi-3.8.4.tar.gz", FFI)], FFI)
    routes["https://example.test/libffi-3.8.4.tar.gz"] = b"tampered"
    with pytest.raises(ValueError, match="does not match the SHA-256 GitHub"):
        cross.plan_entry(watcher, tree, tree, _ctx(routes))


def test_a_github_source_without_a_digest_is_refused(tree):
    watcher = src.LibffiWatcher()
    releases = [_release("v3.8.4", "libffi-3.8.4.tar.gz", FFI, digest=False)]
    with pytest.raises(ValueError, match="no release with a tarball and its SHA-256"):
        cross.plan_entry(watcher, tree, tree, _ctx(_github(watcher, releases, FFI)))


def test_a_current_github_source_proposes_nothing(tree):
    watcher = src.LibffiWatcher()
    releases = [_release("v3.8.3", "libffi-3.8.3.tar.gz", FFI)]
    entry = cross.plan_entry(watcher, tree, tree, _ctx(_github(watcher, releases, FFI)))
    assert entry["new"] is None and not entry["pr"]


def _pg_routes(listing, notes=None):
    base = src.PG_SOURCE
    url = f"{base}v18.9/postgresql-18.9.tar.bz2"
    routes = {
        base: listing.encode(),
        url: PG,
        url
        + ".sha256": f"{hashlib.sha256(PG).hexdigest()}  postgresql-18.9.tar.bz2\n".encode(),
    }
    for version, text in (notes or {}).items():
        routes[src.PG_NOTES.format(version=version)] = text.encode()
    return routes


PG_LISTING = "".join(
    f'<a href="v{v}/">v{v}/</a>'
    for v in ("17.9", "18.6", "18.7", "18.8", "18.9", "19.0")
)


def test_postgresql_moves_within_its_major_and_reads_the_notes(tree):
    notes = {"18.8": "<p>CVE-2026-0042 fixed</p>", "18.9": "<p>bug fixes</p>"}
    entry = cross.plan_entry(
        src.PostgresWatcher(), tree, tree, _ctx(_pg_routes(PG_LISTING, notes))
    )
    new = entry["new"]
    assert new["version"] == "18.9"
    assert new["url"] == f"{src.PG_SOURCE}v18.9/postgresql-18.9.tar.bz2"
    assert new["sha512"] == hashlib.sha512(PG).hexdigest()
    assert entry["severity_main"] == "high"
    assert entry["fixes_main"] == [
        "PostgreSQL 18.7 -> 18.9",
        "CVE-2026-0042 (PostgreSQL release notes) high",
    ]
    assert len(entry["warnings"]) == 1 and "PostgreSQL 19.0" in entry["warnings"][0]
    cross.apply_entry(tree, entry)
    text = (tree / src.CROSS_PINS).read_text(encoding="utf-8")
    assert "PG_VERSION=18.9\n" in text and "JPEG_VERSION=3.2.1\n" in text


def test_postgresql_rates_a_release_from_the_last_release_tag(tree, tmp_path_factory):
    released = tmp_path_factory.mktemp("released")
    (released / src.CROSS_PINS).parent.mkdir(parents=True)
    (released / src.CROSS_PINS).write_text(
        CROSS_PINS.replace("18.7", "18.6"), encoding="utf-8"
    )
    notes = {"18.7": "CVE-2026-0007", "18.8": "", "18.9": ""}
    entry = cross.plan_entry(
        src.PostgresWatcher(), tree, released, _ctx(_pg_routes(PG_LISTING, notes))
    )
    assert entry["severity_main"] == "low"
    assert entry["severity_release"] == "high"
    assert "CVE-2026-0007 (PostgreSQL release notes) high" in entry["fixes_release"]


def test_a_postgresql_digest_file_without_a_digest_is_refused(tree):
    routes = _pg_routes(PG_LISTING)
    routes[f"{src.PG_SOURCE}v18.9/postgresql-18.9.tar.bz2.sha256"] = b"not found"
    with pytest.raises(ValueError, match="holds no SHA-256"):
        cross.plan_entry(src.PostgresWatcher(), tree, tree, _ctx(routes))


def test_a_current_postgresql_proposes_nothing(tree):
    entry = cross.plan_entry(
        src.PostgresWatcher(), tree, tree, _ctx(_pg_routes('<a href="v18.7/">'))
    )
    assert entry["new"] is None and entry["warnings"] == []


def test_the_workflow_carries_this_module():
    workflow = (ROOT / ".github" / "workflows" / "pinned-python.yml").read_text()
    assert (
        'cp scripts/pinned_source_refresh.py "$RUNNER_TEMP/pinned_source_refresh.py"'
        in workflow
    )


SIBLINGS = [ROOT.parent / name for name in ("sysmanage", "sysmanage-agent")]


@pytest.mark.parametrize(
    "relative",
    ["scripts/pinned_source_refresh.py", "tests/test_pinned_source_refresh.py"],
)
def test_both_repositories_carry_the_same_copy(relative):
    copies = [p / relative for p in SIBLINGS if (p / relative).is_file()]
    if len(copies) < 2:
        pytest.skip("the other repository is not checked out beside this one")
    assert copies[0].read_bytes() == copies[1].read_bytes()
