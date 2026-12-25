# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The cross-build pin watchers (scripts/pinned_cross_refresh.py), offline.

The same file in sysmanage-agent and sysmanage.
"""

import datetime
import gzip
import hashlib
import importlib.util
import io
import json
import shutil
import tarfile
import types
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cross = _load("pinned_cross_refresh")
refresh = _load("pinned_python_refresh")
PINNED = ("build-sudo.sh", "build-pkg.sh", "pins", "tools.txt", "targets")


@pytest.fixture(name="tree")
def _tree(tmp_path):
    """A copy of the files the watchers read."""
    for name in PINNED:
        target = tmp_path / "installer" / "cross" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "installer" / "cross" / name, target)
    return tmp_path


def _ctx(routes, today=None, signer="ok"):
    def fetch(url, api=False):  # pylint: disable=unused-argument
        for prefix, body in routes.items():
            if url.startswith(prefix):
                if isinstance(body, Exception):
                    raise body
                return body
        raise AssertionError(url)

    return cross.Context(
        fetch,
        today,
        lambda *_a: "59D1E9CCBA2B376704FDD35BA9F4C021CEA470FB" if signer else "",
    )


def test_this_checkout_holds_every_cross_pin():
    # The nginx pins (scripts/pinned_nginx_refresh.py) have their own tests.
    assert [f for f in cross.files(ROOT) if f.startswith("installer/cross/")] == [
        "installer/cross/build-pkg.sh",
        "installer/cross/build-sudo.sh",
        "installer/cross/pins",
        "installer/cross/tools.txt",
    ]
    for watcher in cross.WATCHERS:
        pin = watcher.read(ROOT)
        assert pin["version"] and pin["tag"] and pin["label"], watcher.name
    # Every source pin carries both digests (decided 2026-12-15).
    for watcher in (cross.SudoWatcher(), cross.LibyamlWatcher(), cross.PkgWatcher()):
        pin = watcher.read(ROOT)
        assert len(pin["sha256"]) == 64 and len(pin["sha512"]) == 128, watcher.name
    for version, sha256, sha512 in cross.ToolsWatcher().read(ROOT)["tools"].values():
        assert version and len(sha256) == 64 and len(sha512) == 128


def test_checked_sha512_needs_the_upstream_sha256():
    data = b"source"
    assert (
        cross.checked_sha512(data, hashlib.sha256(data).hexdigest(), "u")
        == hashlib.sha512(data).hexdigest()
    )
    with pytest.raises(ValueError, match="the upstream digest is"):
        cross.checked_sha512(data, "0" * 64, "u")


def _sudo_tarball(version, news):
    """Pinned gzip time, as _pkg_tarball: the same bytes on every call."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        body = news.encode()
        info = tarfile.TarInfo(f"sudo-{version}/NEWS")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return gzip.compress(buffer.getvalue(), mtime=0)


NEWS = """What's new in Sudo 1.9.99

 * Fixed CVE-2099-0002, a local root.

What's new in Sudo 1.9.98

 * Fixed CVE-2099-0001.

What's new in Sudo 1.9.17p2

 * Fixed CVE-2025-0000, already in the pin.
"""


def _sudo_routes(tarball):
    listing = (
        '<a href="sudo-1.9.17p2.tar.gz">x</a> <a href="sudo-1.9.99.tar.gz">y</a>'
        ' <a href="sudo-1.9.100rc1.tar.gz">rc</a>'
    ).encode()
    return {
        cross.SUDO_KEYS: b"keys",
        f"{cross.SUDO_DIST}sudo-1.9.99.tar.gz.sig": b"sig",
        f"{cross.SUDO_DIST}sudo-1.9.99.tar.gz": tarball,
        cross.SUDO_DIST: listing,
    }


def test_sudo_moves_to_a_signed_release_and_rates_its_cves(tree):
    tarball = _sudo_tarball("1.9.99", NEWS)
    ctx = _ctx(_sudo_routes(tarball))
    watcher = cross.SudoWatcher()
    entry = cross.plan_entry(watcher, tree, tree, ctx)
    assert entry["pr"] and entry["release"]
    assert entry["new"]["sha256"] == hashlib.sha256(tarball).hexdigest()
    assert entry["new"]["sha512"] == hashlib.sha512(tarball).hexdigest()
    assert entry["severity_main"] == "high"
    assert "CVE-2099-0001 (sudo NEWS) high" in entry["fixes_main"]
    assert not any("CVE-2025-0000" in line for line in entry["fixes_main"])
    watcher.apply(tree, entry["new"])
    assert watcher.read(tree)["version"] == "1.9.99"
    assert watcher.read(tree)["sha512"] == hashlib.sha512(tarball).hexdigest()
    # build-sudo.sh still derives its URL from the version.
    assert (
        "SUDO_URL=https://www.sudo.ws/dist/sudo-$SUDO_VERSION.tar.gz"
        in (tree / watcher.path).read_text()
    )


def test_sudo_without_a_named_signature_is_refused(tree):
    ctx = _ctx(_sudo_routes(_sudo_tarball("1.9.99", NEWS)), signer=None)
    with pytest.raises(ValueError, match="no good signature"):
        cross.plan_entry(cross.SudoWatcher(), tree, None, ctx)


def test_a_sudo_release_without_a_cve_is_low():
    ctx = _ctx({})
    ctx.notes["sudo"] = "What's new in Sudo 1.9.18\n\n * A bug fix.\n"
    _, rating = cross.SudoWatcher().rate(
        {"version": "1.9.17p2"}, {"version": "1.9.18"}, ctx
    )
    assert rating == "low"


def _libyaml_routes(tarball, digest):
    releases = [
        {"tag_name": "0.2.9", "prerelease": True, "assets": []},
        {
            "tag_name": "0.2.7",
            "assets": [
                {
                    "name": "yaml-0.2.7.tar.gz",
                    "digest": f"sha256:{digest}",
                    "browser_download_url": "https://github.com/yaml/libyaml/releases/download/0.2.7/yaml-0.2.7.tar.gz",
                }
            ],
        },
    ]
    return {
        cross.LIBYAML_RELEASES: json.dumps(releases).encode(),
        "https://github.com/yaml/libyaml/releases/download/": tarball,
    }


def test_libyaml_takes_githubs_digest_and_rewrites_all_three_lines(tree):
    tarball = b"libyaml source"
    digest = hashlib.sha256(tarball).hexdigest()
    watcher = cross.LibyamlWatcher()
    entry = cross.plan_entry(
        watcher, tree, tree, _ctx(_libyaml_routes(tarball, digest))
    )
    assert entry["pr"] and entry["release"] and entry["severity_release"] == "low"
    assert entry["new"]["sha512"] == hashlib.sha512(tarball).hexdigest()
    watcher.apply(tree, entry["new"])
    assert watcher.read(tree) == {**entry["new"]}
    with pytest.raises(ValueError, match="does not match"):
        watcher.latest({"version": "0.2.5"}, _ctx(_libyaml_routes(b"evil", "0" * 64)))


WHEEL = b"crossenv 99.0 wheel"
WHEEL_URL = "https://files.example/crossenv-99.0-py3-none-any.whl"


def _pypi(name, version, digest):
    return json.dumps(
        {
            "info": {"version": version},
            "urls": [
                {"filename": f"{name}-{version}.tar.gz", "packagetype": "sdist",
                 "digests": {"sha256": "1" * 64}, "url": "https://files.example/sdist"},
                {"filename": f"{name}-{version}-py3-none-any.whl",
                 "packagetype": "bdist_wheel", "digests": {"sha256": digest},
                 "url": WHEEL_URL},
            ],
        }  # fmt: skip
    ).encode()


def _tools_routes(pin, wheel=WHEEL):
    routes = {
        cross.PYPI.format(name=name): _pypi(name, values[0], values[1])
        for name, values in pin["tools"].items()
    }
    routes[cross.PYPI.format(name="crossenv")] = _pypi(
        "crossenv", "99.0", hashlib.sha256(WHEEL).hexdigest()
    )
    routes[WHEEL_URL] = wheel
    return routes


def test_the_cross_tools_move_with_pypis_digest_and_are_never_released(tree):
    watcher = cross.ToolsWatcher()
    pin = watcher.read(tree)
    entry = cross.plan_entry(watcher, tree, tree, _ctx(_tools_routes(pin)))
    assert entry["pr"] and not entry["release"]
    sha256, sha512 = (
        hashlib.sha256(WHEEL).hexdigest(),
        hashlib.sha512(WHEEL).hexdigest(),
    )
    assert entry["new"]["tools"]["crossenv"] == ["99.0", sha256, sha512]
    watcher.apply(tree, entry["new"])
    text = (tree / watcher.path).read_text()
    assert (
        f"crossenv==99.0 \\\n    --hash=sha256:{sha256} \\\n    --hash=sha512:{sha512}\n"
        in text
    )
    assert watcher.read(tree)["tools"] == entry["new"]["tools"]
    # The other entries kept both of their lines.
    assert (
        text.count("--hash=sha256:")
        == text.count("--hash=sha512:")
        == len(pin["tools"])
    )


def test_a_cross_tool_off_pypis_digest_is_refused(tree):
    watcher = cross.ToolsWatcher()
    routes = _tools_routes(watcher.read(tree), wheel=b"tampered")
    with pytest.raises(ValueError, match="the upstream digest is"):
        cross.plan_entry(watcher, tree, tree, _ctx(routes))


def _manifest(rust_src=True, std=True):
    return (
        f'[pkg.rust-src.target."*"]\navailable = {str(rust_src).lower()}\n'
        "[pkg.rustc.target.x86_64-unknown-linux-gnu]\navailable = true\n"
        "[pkg.cargo.target.x86_64-unknown-linux-gnu]\navailable = true\n"
        f"[pkg.rust-std.target.aarch64-unknown-freebsd]\navailable = {str(std).lower()}\n"
    ).encode()


def test_a_fresh_rust_nightly_is_left_alone(tree):
    watcher = cross.RustWatcher()
    pinned = datetime.date.fromisoformat(watcher.read(tree)["version"])
    entry = cross.plan_entry(
        watcher, tree, tree, _ctx({}, pinned + datetime.timedelta(days=10))
    )
    assert entry["new"] is None and entry["warnings"] == []


def test_a_stale_rust_nightly_warns_and_proposes_a_usable_one(tree):
    watcher = cross.RustWatcher()
    pinned = datetime.date.fromisoformat(watcher.read(tree)["version"])
    today = pinned + datetime.timedelta(weeks=cross.RUST_STALE_WEEKS + 1)
    day = [(today - datetime.timedelta(days=n)).isoformat() for n in (1, 2, 3)]
    missing = urllib.error.HTTPError("u", 404, "no", {}, None)
    routes = {
        cross.RUST_MANIFEST.format(date=day[0]): missing,
        cross.RUST_MANIFEST.format(date=day[1]): _manifest(std=False),
        cross.RUST_MANIFEST.format(date=day[2]): _manifest(),
    }
    entry = cross.plan_entry(watcher, tree, tree, _ctx(routes, today))
    missing.close()
    assert entry["pr"] and not entry["release"]
    assert entry["new"]["version"] == day[2]
    assert (
        "weeks old" in entry["warnings"][0] and "pull request" in entry["warnings"][0]
    )
    watcher.apply(tree, entry["new"])
    assert f"RUST_TOOLCHAIN=nightly-{day[2]}" in (tree / watcher.path).read_text()


def test_no_usable_rust_nightly_only_warns(tree):
    watcher = cross.RustWatcher()
    pinned = datetime.date.fromisoformat(watcher.read(tree)["version"])
    today = pinned + datetime.timedelta(weeks=cross.RUST_STALE_WEEKS + 1)
    routes = {"https://static.rust-lang.org/": _manifest(rust_src=False)}
    entry = cross.plan_entry(watcher, tree, tree, _ctx(routes, today))
    assert entry["new"] is None and "pick one by hand" in entry["warnings"][0]


PKG_NEWS = """Changes from 2.9.5 to 2.10.0
- security: bound the repository catalogue size
- upgrade: a bug fix

Changes from 2.9.4 to 2.9.5
- fix CVE-2099-1234 in the fetcher

Changes from 2.9.3 to 2.9.4
- security: already in the pin
"""


def _pkg_tarball(version, news=PKG_NEWS):
    """The same bytes on every call: gzip's header carries the time it was
    made, so "w:gz" gave two calls a second apart different digests (CI,
    2026-12-19)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        body = news.encode()
        info = tarfile.TarInfo(f"pkg-{version}/NEWS")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return gzip.compress(buffer.getvalue(), mtime=0)


def _flipped(data):
    return data[:-1] + bytes([data[-1] ^ 1])


VID = "2af10639-4299-11ea-aab1-98fa9bfec35a"


def _vuxml_entry(upper):
    return (
        "<title>VuXML: pkg -- vulnerability in libfetch</title><table>"
        '<tr valign="top"><td></td><td></td>'
        '<td class="package"><a href="pkg-pkg.html">pkg</a></td>'
        f'<td class="operator">&lt;</td><td class="version">{upper}</td></tr>'
        '<tr valign="top"><td></td><td></td>'
        '<td class="package"><a href="pkg-pkg-devel.html">pkg-devel</a></td>'
        '<td class="operator">&lt;</td><td class="version">9.0</td></tr></table>'
    ).encode()


def _pkg_routes(version="2.10.0", tarball=None, makefile=None, upper="1.12.0_1"):
    tarball = _pkg_tarball(version) if tarball is None else tarball
    distfile = f"freebsd-pkg-{version}_GH0.tar.gz"
    real = _pkg_tarball(version)
    distinfo = (
        f"TIMESTAMP = 1\nSHA256 ({distfile}) = {hashlib.sha256(real).hexdigest()}\n"
        f"SIZE ({distfile}) = {len(real)}\n"
    )
    return {
        cross.PKG_PORT + "Makefile": makefile
        or f"PORTNAME=\tpkg\nDISTVERSION=\t{version}\nUSE_GITHUB=\tyes\n".encode(),
        cross.PKG_PORT + "distinfo": distinfo.encode(),
        cross.PKG_TARBALL.format(version=version): tarball,
        cross.VUXML + "pkg-pkg.html": f'<a href="{VID}.html">x</a>'.encode(),
        f"{cross.VUXML}{VID}.html": _vuxml_entry(upper),
    }


def test_pkg_follows_the_port_with_both_digests_and_rates_its_news(tree):
    watcher = cross.PkgWatcher()
    entry = cross.plan_entry(watcher, tree, tree, _ctx(_pkg_routes()))
    assert entry["pr"] and entry["release"]
    tarball = _pkg_tarball("2.10.0")
    assert entry["new"]["sha256"] == hashlib.sha256(tarball).hexdigest()
    assert entry["new"]["sha512"] == hashlib.sha512(tarball).hexdigest()
    assert entry["severity_main"] == "high"
    fixes = "\n".join(entry["fixes_main"])
    assert "bound the repository catalogue size (pkg NEWS) high" in fixes
    assert "CVE-2099-1234" in fixes and "already in the pin" not in fixes
    assert "VuXML" not in fixes  # 2.9.4 was never below 1.12.0_1
    watcher.apply(tree, entry["new"])
    again = watcher.read(tree)
    assert (again["version"], again["sha512"]) == ("2.10.0", entry["new"]["sha512"])
    # build-pkg.sh still derives its URL from the version.
    text = (tree / watcher.path).read_text()
    assert "PKG_URL=https://codeload.github.com/freebsd/pkg/tar.gz/$PKG_VERSION" in text


def test_a_vuxml_entry_the_pin_is_in_rates_pkg_high():
    ctx = _ctx(_pkg_routes(upper="2.9.5"))
    lines, rating = cross.PkgWatcher().rate(
        {"version": "2.9.4"}, {"version": "2.9.5"}, ctx
    )
    assert rating == "high"
    assert f"pkg -- vulnerability in libfetch (FreeBSD VuXML {VID}) high" in lines


def test_a_pkg_release_without_a_security_fix_is_low():
    ctx = _ctx(_pkg_routes())
    ctx.notes["pkg"] = "Changes from 2.9.4 to 2.9.5\n- upgrade: a bug fix\n"
    assert (
        cross.PkgWatcher().rate({"version": "2.9.4"}, {"version": "2.9.5"}, ctx)[1]
        == "low"
    )


def test_vuxml_ranges_take_both_bounds():
    page = (
        '<tr><td class="operator">&gt;=</td><td class="version">2.0</td>'
        '<td class="package"><a href="pkg-pkg.html">pkg</a></td>'
        '<td class="operator">&lt;</td><td class="version">2.9.5</td></tr>'
    )
    ranges = cross.vuxml_ranges(page, "pkg")
    assert ranges == [[(">=", "2.0"), ("<", "2.9.5")]]
    assert cross.affected("2.9.4", ranges) and not cross.affected("1.9", ranges)
    assert not cross.affected("2.9.5", ranges)


@pytest.mark.parametrize(
    "change,needle",
    [
        ({"tarball": b"tampered"}, "bytes, the port's distinfo says"),
        # The same size, one bit flipped: only the digest can tell.
        ({"tarball": _flipped(_pkg_tarball("2.10.0"))}, "the upstream digest is"),
        (
            {
                "makefile": b"PORTNAME=\\tpkg\\nDISTVERSION=\\t2.10.0\\nGH_TAGNAME=\\tx\\n"
            },
            "a person's change",
        ),
    ],
)
def test_a_pkg_source_off_the_port_is_refused(tree, change, needle):
    with pytest.raises(ValueError, match=needle):
        cross.plan_entry(cross.PkgWatcher(), tree, tree, _ctx(_pkg_routes(**change)))


def test_a_current_pkg_proposes_nothing(tree):
    routes = _pkg_routes(version=cross.PkgWatcher().read(tree)["version"])
    entry = cross.plan_entry(cross.PkgWatcher(), tree, tree, _ctx(routes))
    assert entry["new"] is None and not entry.get("pr")


def test_signed_by_needs_a_validsig_from_a_named_key():
    status = b"[GNUPG:] VALIDSIG AAAA 2025-07-26 1 0 4 0 1 8 00 59D1E9CCBA2B376704FDD35BA9F4C021CEA470FB\n"

    def run(args, **_kwargs):
        return types.SimpleNamespace(stdout=status if args[0] == "gpgv" else b"")

    assert cross.signed_by(b"d", b"s", b"k", cross.SUDO_SIGNERS, run=run)
    assert not cross.signed_by(b"d", b"s", b"k", ("0" * 40,), run=run)


def test_the_helper_plans_shows_applies_and_warns(tree, monkeypatch, capsys):
    """The cross entries ride the helper's own plan, show, apply and
    warnings commands."""
    monkeypatch.setattr(refresh, "GROUPS", ())
    shutil.copy(SCRIPTS / "pinned_cross_refresh.py", tree / "x.py")
    entry = {"name": "rust", "kind": "cross", "pr": True, "release": False,
             "main": {"label": "Rust nightly-2026-01-01"},
             "new": {"version": "2099-01-01", "tag": "rust-nightly-2099-01-01",
                     "label": "Rust nightly-2099-01-01"},
             "fixes_main": ["Rust nightly-2026-01-01 -> Rust nightly-2099-01-01"],
             "severity_main": "none", "warnings": ["too old"]}  # fmt: skip
    monkeypatch.setattr(
        refresh, "plan", lambda *_a, **_k: {"groups": [entry], "pr": True,
                                             "release": False, "severity": "none"}  # fmt: skip
    )
    out = tree / "plan.json"
    assert refresh.main(["plan", "--out", str(out)]) == 0
    assert "tag=rust-nightly-2099-01-01" in capsys.readouterr().out
    assert refresh.main(["show", str(out)]) == 0
    assert (
        "### rust: Rust nightly-2026-01-01 -> Rust nightly-2099-01-01"
        in capsys.readouterr().out
    )
    assert refresh.main(["warnings", str(out)]) == 0
    assert capsys.readouterr().out == "::warning::too old\n"
    assert refresh.main(["apply", str(out), "--root", str(tree)]) == 0
    assert (
        "RUST_TOOLCHAIN=nightly-2099-01-01"
        in (tree / "installer/cross/pins").read_text()
    )


def test_the_workflow_carries_the_watchers_and_their_warnings():
    workflow = (ROOT / ".github" / "workflows" / "pinned-python.yml").read_text()
    assert (
        'cp scripts/pinned_cross_refresh.py "$RUNNER_TEMP/pinned_cross_refresh.py"'
        in workflow
    )
    assert '$H warnings "$RUNNER_TEMP/plan.json"' in workflow


SIBLINGS = [ROOT.parent / name for name in ("sysmanage", "sysmanage-agent")]


@pytest.mark.parametrize(
    "relative",
    ["scripts/pinned_cross_refresh.py", "tests/test_pinned_cross_refresh.py"],
)
def test_both_repositories_carry_the_same_copy(relative):
    copies = [p / relative for p in SIBLINGS if (p / relative).is_file()]
    if len(copies) < 2:
        pytest.skip("the other repository is not checked out beside this one")
    assert copies[0].read_bytes() == copies[1].read_bytes()


def test_a_binary_only_tool_moves_to_the_x86_64_manylinux_wheel(tree):
    """CMake and Ninja publish no pure wheel: the build machine's one, never
    the sdist (which would build CMake itself) or another platform's."""
    watcher = cross.ToolsWatcher()
    pin = watcher.read(tree)
    routes = _tools_routes(pin)
    digest = hashlib.sha256(WHEEL).hexdigest()
    routes[cross.PYPI.format(name="cmake")] = json.dumps(
        {
            "info": {"version": "99.0"},
            "urls": [
                {"filename": "cmake-99.0.tar.gz", "packagetype": "sdist",
                 "digests": {"sha256": "1" * 64}, "url": "https://files.example/sdist"},
                {"filename": "cmake-99.0-py3-none-musllinux_1_2_x86_64.whl",
                 "packagetype": "bdist_wheel", "digests": {"sha256": "2" * 64},
                 "url": "https://files.example/musl"},
                {"filename": "cmake-99.0-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl",
                 "packagetype": "bdist_wheel", "digests": {"sha256": "3" * 64},
                 "url": "https://files.example/arm"},
                {"filename": "cmake-99.0-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
                 "packagetype": "bdist_wheel", "digests": {"sha256": digest}, "url": WHEEL_URL},
            ],
        }  # fmt: skip
    ).encode()
    new = watcher.latest(pin, _ctx(routes))
    assert new["tools"]["cmake"] == ["99.0", digest, hashlib.sha512(WHEEL).hexdigest()]
