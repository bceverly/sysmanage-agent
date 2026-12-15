# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The pinned-Python refresh helper (ROADMAP 28.18), offline.

The same file in sysmanage-agent and sysmanage: it tests whichever pins the
checkout holds.
"""

import hashlib
import importlib.util
import io
import json
import shutil
import sys
import tarfile
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "pinned_python_refresh", ROOT / "scripts" / "pinned_python_refresh.py"
)
refresh = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(refresh)

# The python-build-standalone groups; the BSD source group has its own tests.
GROUPS = [g for g in refresh.groups(ROOT) if g.get("kind") != "source"]


def _copy_tree(tmp_path):
    for group in GROUPS:
        for spec in group["files"]:
            target = tmp_path / spec["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / spec["path"], target)
    return tmp_path


def _bumped(pin):
    major, minor, patch = pin["python"].split(".")
    return f"{major}.{minor}.{int(patch) + 1}"


def test_this_checkout_has_pins_and_each_reads_back_whole():
    assert GROUPS
    for group in GROUPS:
        pin = refresh.read_pin(ROOT, group)
        assert pin["tag"].isdigit(), group["name"]
        assert pin["python"].count(".") == 2, group["name"]
        assert pin["openssl"].startswith("3."), group["name"]
        assert len(pin["sha256"]) >= 2, group["name"]


def test_every_file_of_a_group_agrees():
    for group in GROUPS:
        first = refresh.read_pin(ROOT, group)
        for spec in group["files"][1:]:
            one = refresh.read_pin(ROOT, {**group, "files": (spec,)})
            assert (one["tag"], one["python"]) == (first["tag"], first["python"])


def test_only_complete_sets_on_the_pinned_minor_count():
    triples = ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin")

    def sums(python, which):
        return "\n".join(
            f"{'a' * 64}  cpython-{python}+20270101-{t}-install_only_stripped.tar.gz"
            for t in which
        )

    text = "\n".join(
        [
            sums("3.12.17", triples),
            sums("3.13.9", triples),  # another minor
            sums("3.12.18", triples[:1]),  # incomplete
            "b" * 64
            + "  cpython-3.12.17+20270101-x86_64-unknown-linux-gnu-debug-full.tar.zst",
        ]
    )
    found = refresh.archives_in(text, triples, "3.12", "install_only_stripped")
    assert list(found) == ["3.12.17"]
    assert not refresh.archives_in(text, triples, "3.12", "install_only")


def test_apply_rewrites_every_file_of_every_group(tmp_path):
    root = _copy_tree(tmp_path)
    for group in GROUPS:
        pin = refresh.read_pin(root, group)
        new = {
            "tag": "20991231",
            "python": _bumped(pin),
            "openssl": "3.5.99",
            "sha256": {
                t: hashlib.sha256(t.encode()).hexdigest() for t in pin["sha256"]
            },
        }
        refresh.apply_pin(root, group, new)
        assert refresh.read_pin(root, group) == new
        for spec in group["files"]:
            text = (root / spec["path"]).read_text()
            assert "20991231" in text and _bumped(pin) in text


def _cve(line_prefix, fixed, rating):
    return {
        "containers": {
            "cna": {
                "affected": [
                    {"versions": [{"version": f"{line_prefix}0", "lessThan": fixed}]}
                ],
                "metrics": [{"other": {"content": {"text": rating}}}],
            }
        }
    }


RECORDS = [
    ("CVE-1", _cve("3.5.", "3.5.10", "Low ")),
    ("CVE-2", _cve("3.5.", "3.5.9", "High")),  # already in the old pin
    ("CVE-3", _cve("3.5.", "3.5.12", "High")),  # not yet fixed by the new one
    ("CVE-4", _cve("3.0.", "3.0.20", "Critical")),  # another line
    ("CVE-5", _cve("3.5.", "3.5.11", "Moderate")),
]


def test_openssl_fixes_count_only_this_line_and_this_range():
    assert refresh.openssl_fixes(RECORDS, "3.5.9", "3.5.11") == [
        ("CVE-1", "Low"),
        ("CVE-5", "Moderate"),
    ]
    old = {"python": "3.12.16", "openssl": "3.5.9"}
    lines, worst = refresh.severity(old, {**old, "openssl": "3.5.11"}, RECORDS)
    assert worst == "moderate" and len(lines) == 2


def test_a_cpython_patch_on_a_security_only_minor_is_rated_high():
    old = {"python": "3.12.16", "openssl": "3.5.9"}
    lines, worst = refresh.severity(old, {**old, "python": "3.12.17"}, [])
    assert worst == "high" and "3.12.17" in lines[0]
    assert refresh.severity(old, old, [])[1] == "none"


def _fake_network(openssl):
    """A fetch serving one newer release of every pinned line."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        script = f'#!/bin/sh\necho "OpenSSL {openssl} 1 Jan 2027"\n'.encode()
        info = tarfile.TarInfo("python/bin/python3")
        info.size, info.mode = len(script), 0o755
        tar.addfile(info, io.BytesIO(script))
    archive = buffer.getvalue()
    digest = hashlib.sha256(archive).hexdigest()
    lines = []
    for group in GROUPS:
        pin = refresh.read_pin(ROOT, group)
        python = _bumped(pin)
        for triple in list(pin["sha256"]) + [refresh.PROBE]:
            for flavor in (group["flavor"], "install_only_stripped"):
                lines.append(
                    f"{digest}  cpython-{python}+20991231-{triple}-{flavor}.tar.gz"
                )
    metadata = io.BytesIO()
    with tarfile.open(fileobj=metadata, mode="w:gz") as tar:
        body = json.dumps(_cve("3.5.", "3.5.99", "Moderate")).encode()
        info = tarfile.TarInfo("release-metadata-main/secjson/CVE-2099-1.json")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))

    def fetch(url, api=False):  # pylint: disable=unused-argument
        if url == refresh.RELEASES:
            return json.dumps([{"tag_name": "20991231"}]).encode()
        if url.endswith("SHA256SUMS"):
            return "\n".join(sorted(set(lines))).encode()
        if url == refresh.METADATA:
            return metadata.getvalue()
        return archive

    return fetch


@pytest.fixture(name="pbs_only")
def _pbs_only(monkeypatch):
    """plan() over the python-build-standalone groups alone."""
    monkeypatch.setattr(
        refresh, "GROUPS", tuple(g for g in refresh.GROUPS if g.get("kind") != "source")
    )
    # The cross-build pins have their own tests (test_pinned_cross_refresh.py).
    monkeypatch.setattr(refresh, "cross_module", lambda: None)


@pytest.mark.usefixtures("pbs_only")
@pytest.mark.skipif(sys.platform == "win32", reason="the fake build is a shell script")
def test_plan_finds_the_newer_build_and_rates_it_against_the_release(tmp_path):
    released = _copy_tree(tmp_path)
    result = refresh.plan(ROOT, released, fetch=_fake_network("3.5.99"))
    assert result["pr"] and result["release"]
    # Every group moves a CPython patch on a security-only minor: high.
    assert result["severity"] == "high"
    for entry in result["groups"]:
        assert entry["new"]["tag"] == "20991231"
        assert entry["new"]["openssl"] == "3.5.99"
        assert "CVE-2099-1 Moderate" in entry["fixes_release"]
    assert "20991231" in refresh.show(result, "release")


@pytest.mark.usefixtures("pbs_only")
@pytest.mark.skipif(sys.platform == "win32", reason="the fake build is a shell script")
def test_plan_refuses_a_build_off_the_pinned_openssl_line():
    with pytest.raises(ValueError, match="off the pinned 3.5 line"):
        refresh.plan(ROOT, None, fetch=_fake_network("3.6.0"))


def test_the_workflow_uses_the_helper_and_the_release_policy():
    workflow = (ROOT / ".github" / "workflows" / "pinned-python.yml").read_text()
    for needle in (
        "cp scripts/pinned_python_refresh.py",
        "$H plan --out",
        "$H apply",
        "critical | high) WAIT=0",
        "*) WAIT=7",
        'if [ "$DONE" = no ] && [ "$DAYS" -ge "$WAIT" ]',
        "scripts/release.py",
    ):
        assert needle in workflow, needle
    # Tiered (2026-12-10): critical daily, everything else weekly; no 30 days.
    assert "WAIT=30" not in workflow


def test_the_duplicate_check_matches_the_release_message():
    """A run must recognize a release an earlier run cut for the same pins:
    the text it searches tag messages for is in the message it tags with."""
    workflow = (ROOT / ".github" / "workflows" / "pinned-python.yml").read_text()
    searched = 'grep -qF "the pinned Pythons at $TAG "'
    assert searched in workflow
    assert (
        '--message "Release v$NEXT: $LAST_TAG with the pinned Pythons at $TAG (severity'
        in workflow
    )


def _wait_step():
    import yaml  # pylint: disable=import-outside-toplevel

    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "pinned-python.yml").read_text()
    )
    steps = workflow["jobs"]["refresh"]["steps"]
    plan = next(s for s in steps if s.get("id") == "plan")
    # The plan runs even while builds are busy (it starts none), so a waiting
    # fix is always seen; only what starts builds waits for a quiet slot
    # (2026-12-12).
    assert "if" not in plan
    gated = [
        s for s in steps if s.get("name", "").startswith(("Open or update", "Release"))
    ]
    assert len(gated) == 2
    assert all("steps.builds.outputs.proceed == 'yes'" in s["if"] for s in gated)
    watch = next(s for s in steps if s.get("id") == "watch")
    assert watch["with"]["repositories"] == (
        "sysmanage,sysmanage-agent,sysmanage-professional-plus"
    )
    assert watch["with"]["permission-actions"] == "read"
    return next(s for s in steps if s.get("id") == "builds")["run"]


# By full path: the steps run with a PATH of the fake tools, /usr/bin and
# /bin, and the BSDs keep bash in /usr/local/bin or /usr/pkg/bin
# ("No such file or directory: 'bash'", every BSD CI leg, 2026-12-12).
BASH = shutil.which("bash") or "bash"


# Windows: "bash" is WSL's launcher (no distribution on the runners) and the
# fake gh is a shell script, like the other shell-script tests here.
@pytest.mark.skipif(sys.platform == "win32", reason="the fake gh is a shell script")
@pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="needs bash and jq"
)
@pytest.mark.parametrize(
    "runs, proceed",
    [
        ([], "yes"),
        # The other project's refresh is not a build: no waiting on each other.
        ([(".github/workflows/pinned-python.yml", "sysmanage-agent")], "yes"),
        ([(".github/workflows/ci.yml", "sysmanage-professional-plus")], "no"),
        ([(".github/workflows/build.yml@refs/tags/v1", "sysmanage")], "no"),
    ],
)
def test_no_refresh_while_any_project_builds(tmp_path, runs, proceed):
    """The run goes ahead only when none of the three projects is building
    (2026-12-10: a build killed mid-compile on the shared runner)."""
    import subprocess  # pylint: disable=import-outside-toplevel

    answer = {
        "workflow_runs": [
            {
                "path": path,
                "name": "x",
                "run_number": 1,
                "status": "in_progress",
                "repository": {"full_name": f"o/{repo}"},
            }
            for path, repo in runs
        ]
    }
    (tmp_path / "runs.json").write_text(json.dumps(answer), encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # gh api <url> --jq <filter>: every query answers with the same runs.
    (bin_dir / "gh").write_text(
        f'#!/bin/sh\nexec jq -r "$4" "{tmp_path}/runs.json"\n', encoding="utf-8"
    )
    (bin_dir / "sleep").write_text("#!/bin/sh\n:\n", encoding="utf-8")
    for tool in ("gh", "sleep"):
        (bin_dir / tool).chmod(0o755)
    (tmp_path / "out").write_text("", encoding="utf-8")
    (tmp_path / "summary").write_text("", encoding="utf-8")
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "OWNER": "o",
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "RUNNER_TEMP": str(tmp_path),
    }
    done = subprocess.run(  # nosec B603 B607
        [BASH, "-e", "-c", _wait_step()],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_text(encoding="utf-8") == f"proceed={proceed}\n"


@pytest.mark.skipif(sys.platform == "win32", reason="the fake gh is a shell script")
@pytest.mark.skipif(sys.platform == "win32", reason="the fake gh is a shell script")
@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_github_not_answering_skips_the_slot_green(tmp_path):
    """Three failed tries: a warning and proceed=no, never a failed run
    (2026-12-12: an expired token's 401s failed the whole job)."""
    import subprocess  # pylint: disable=import-outside-toplevel

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "gh").write_text(
        f'#!/bin/sh\necho try >> "{tmp_path}/tries"\n'
        'echo "gh: Bad credentials (HTTP 401)" >&2\nexit 1\n',
        encoding="utf-8",
    )
    (bin_dir / "sleep").write_text("#!/bin/sh\n:\n", encoding="utf-8")
    for tool in ("gh", "sleep"):
        (bin_dir / tool).chmod(0o755)
    (tmp_path / "out").write_text("", encoding="utf-8")
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "OWNER": "o",
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "RUNNER_TEMP": str(tmp_path),
    }
    done = subprocess.run(  # nosec B603 B607
        [BASH, "-e", "-c", _wait_step()],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_text(encoding="utf-8") == "proceed=no\n"
    assert "::warning::Could not read" in done.stdout
    assert (tmp_path / "tries").read_text().count("try") == 3


# --- The BSD private Python's sources (a "source" group) ---------------------

PINS = f"""# a comment
PY_VERSION=3.12.16
PY_URL=https://www.python.org/ftp/python/3.12.16/Python-3.12.16.tar.xz
PY_SHA256={"1" * 64}
PY_SHA512={"a" * 128}
OPENSSL_VERSION=3.5.10
OPENSSL_URL=https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
OPENSSL_SHA256={"2" * 64}
OPENSSL_SHA512={"b" * 128}
OPENSSL_KEYS=https://example.org/pubkeys.asc
OPENSSL_SIGNERS="AAAA BBBB"
SQLITE_VERSION=3540100
"""
SOURCE = {"name": "bsd-source", "kind": "source", "files": ({"path": "pins"},)}


def _pins(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "pins").write_text(PINS, encoding="utf-8")
    return tmp_path


def test_source_pins_read_and_rewrite(tmp_path):
    root = _pins(tmp_path)
    pin = refresh.read_source_pin(root, SOURCE)
    assert (pin["python"], pin["openssl"]) == ("3.12.16", "3.5.10")
    assert pin["signers"] == ["AAAA", "BBBB"]
    new = {
        **pin,
        "python": "3.12.17",
        "openssl": "3.5.11",
        "sha256": {"cpython": "3" * 64, "openssl": "4" * 64},
        "sha512": {"cpython": "c" * 128, "openssl": "d" * 128},
        "url": {"cpython": "https://p/Python-3.12.17.tar.xz", "openssl": "https://o/x"},
    }
    assert pin["sha512"] == {"cpython": "a" * 128, "openssl": "b" * 128}
    refresh.apply_source_pin(root, SOURCE, new)
    again = refresh.read_source_pin(root, SOURCE)
    assert (again["python"], again["openssl"]) == ("3.12.17", "3.5.11")
    assert again["sha256"] == new["sha256"] and again["url"] == new["url"]
    assert again["sha512"] == new["sha512"]
    text = (root / "pins").read_text(encoding="utf-8")
    assert "# a comment" in text and "SQLITE_VERSION=3540100" in text


def test_only_a_named_signer_counts():
    status = "[GNUPG:] VALIDSIG 1234 2026-01-01 0 4 0 1 10 00 AAAA\n"
    assert refresh._good_signer(status, ["aaaa"]) == "AAAA"
    assert not refresh._good_signer(status, ["BBBB"])
    assert not refresh._good_signer("[GNUPG:] BADSIG AAAA x\n", ["AAAA"])


def _openssl_network(tarball, published, status):
    calls = []

    def fetch(url, api=False):  # pylint: disable=unused-argument
        calls.append(url)
        if url.endswith(".sha256"):
            return published.encode()
        return b"sig" if url.endswith(".asc") else tarball

    def run(argv, **kwargs):  # pylint: disable=unused-argument
        return types.SimpleNamespace(stdout=status if argv[0] == "gpgv" else "")

    return fetch, run, calls


def test_openssl_needs_its_published_sum_and_a_named_signer(tmp_path):
    pin = refresh.read_source_pin(_pins(tmp_path), SOURCE)
    good = hashlib.sha256(b"tarball").hexdigest()
    signed = "[GNUPG:] VALIDSIG x 0 0 4 0 1 10 00 AAAA\n"
    fetch, run, _ = _openssl_network(
        b"tarball", f"{good}  openssl-3.5.11.tar.gz", signed
    )
    checked = refresh.verify_openssl("3.5.11", pin, fetch, run)
    assert checked["sha256"] == good and checked["url"].endswith(
        "openssl-3.5.11.tar.gz"
    )
    # Our SHA-512 of the same, checked bytes rides along.
    assert checked["sha512"] == hashlib.sha512(b"tarball").hexdigest()
    fetch, run, _ = _openssl_network(b"tarball", "0" * 64, signed)
    with pytest.raises(ValueError, match="published SHA-256"):
        refresh.verify_openssl("3.5.11", pin, fetch, run)
    fetch, run, _ = _openssl_network(b"tarball", good, signed.replace("AAAA", "CCCC"))
    with pytest.raises(ValueError, match="no good signature"):
        refresh.verify_openssl("3.5.11", pin, fetch, run)


CPYTHON_TARBALL = b"cpython source"


def _source_network(python_patches, openssl_tags, tarball=CPYTHON_TARBALL):
    def fetch(url, api=False):  # pylint: disable=unused-argument
        if url.startswith("https://www.python.org/ftp/python/"):
            return tarball
        if url == refresh.PYTHON_RELEASES:
            return json.dumps(
                [
                    {
                        "name": f"Python {v}",
                        "pre_release": False,
                        "resource_uri": f"https://x/release/{i}/",
                    }
                    for i, v in enumerate(python_patches)
                ]
                + [
                    {
                        "name": "Python 3.13.9",
                        "pre_release": False,
                        "resource_uri": "u/9/",
                    }
                ]
            ).encode()
        if url.startswith("https://www.python.org/api/v2/downloads/release_file/"):
            version = python_patches[int(url.rsplit("=", 1)[1])]
            name = f"Python-{version}.tar.xz"
            return json.dumps(
                [{"url": f"https://www.python.org/ftp/python/{version}/{name}",
                  "sha256_sum": hashlib.sha256(CPYTHON_TARBALL).hexdigest()}]
            ).encode()  # fmt: skip
        if "page=1" in url:
            return json.dumps(
                [
                    {"tag_name": t, "draft": False, "prerelease": False}
                    for t in openssl_tags
                ]
            ).encode()
        if url.startswith(refresh.OPENSSL_RELEASES.split("?")[0]):
            return b"[]"
        if url == refresh.METADATA:
            return _empty_metadata()
        raise AssertionError(url)

    return fetch


def _empty_metadata():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz"):
        pass
    return buffer.getvalue()


def test_source_plan_moves_cpython_and_openssl_and_rates_them(tmp_path, monkeypatch):
    root = _pins(tmp_path / "main")
    released = _pins(tmp_path / "released")
    monkeypatch.setattr(
        refresh,
        "verify_openssl",
        lambda version, pin, fetch: {
            "url": f"https://o/{version}",
            "sha256": "6" * 64,
            "sha512": "7" * 128,
        },
    )
    fetch = _source_network(
        ["3.12.15", "3.12.17", "3.12.16"],
        ["openssl-3.5.11", "openssl-3.6.0", "openssl-3.4.9"],
    )
    entry = refresh._plan_source_group(root, released, SOURCE, refresh._Sources(fetch))
    assert entry["pr"] and entry["release"]
    assert (entry["new"]["python"], entry["new"]["openssl"]) == ("3.12.17", "3.5.11")
    assert entry["new"]["sha256"] == {
        "cpython": hashlib.sha256(CPYTHON_TARBALL).hexdigest(),
        "openssl": "6" * 64,
    }
    # Both digests: python.org's SHA-256 checked against the bytes, then ours.
    assert entry["new"]["sha512"] == {
        "cpython": hashlib.sha512(CPYTHON_TARBALL).hexdigest(),
        "openssl": "7" * 128,
    }
    # A CPython patch on a security-only minor is rated high.
    assert entry["severity_main"] == "high"
    refresh.apply_source_pin(root, SOURCE, entry["new"])
    assert refresh.read_source_pin(root, SOURCE)["openssl"] == "3.5.11"
    assert refresh.read_source_pin(root, SOURCE)["sha512"] == entry["new"]["sha512"]


def test_a_cpython_tarball_off_its_published_sha256_is_refused(tmp_path, monkeypatch):
    root = _pins(tmp_path)
    monkeypatch.setattr(refresh, "verify_openssl", None)  # must not be reached
    fetch = _source_network(["3.12.17"], ["openssl-3.5.10"], tarball=b"tampered")
    with pytest.raises(ValueError, match="the upstream digest is"):
        refresh._plan_source_group(root, root, SOURCE, refresh._Sources(fetch))


def test_source_plan_is_quiet_when_current(tmp_path, monkeypatch):
    root = _pins(tmp_path)
    monkeypatch.setattr(refresh, "verify_openssl", None)  # must not be reached
    fetch = _source_network(["3.12.16"], ["openssl-3.5.10"])
    entry = refresh._plan_source_group(root, root, SOURCE, refresh._Sources(fetch))
    assert entry["new"] is None and not entry.get("pr")


SIBLINGS = [ROOT.parent / name for name in ("sysmanage", "sysmanage-agent")]


@pytest.mark.parametrize(
    "relative",
    [
        "scripts/pinned_python_refresh.py",
        "tests/test_pinned_python_refresh.py",
        ".github/workflows/pinned-python.yml",
    ],
)
def test_both_repositories_carry_the_same_copy(relative):
    copies = [p / relative for p in SIBLINGS if (p / relative).is_file()]
    if len(copies) < 2:
        pytest.skip("the other repository is not checked out beside this one")
    assert copies[0].read_text() == copies[1].read_text()


def test_the_flatpak_follows_the_bsd_cpython_source(tmp_path):
    """The flatpak builds the same CPython source, so it moves with the pins."""
    root = _pins(tmp_path)
    (root / "fp.yaml").write_text(
        "modules:\n  - name: python3\n    sources:\n      - type: archive\n"
        "        url: https://www.python.org/ftp/python/3.12.16/Python-3.12.16.tar.xz\n"
        "        sha256: " + "1" * 64 + "\n",
        encoding="utf-8",
    )
    group = {**SOURCE, "followers": ("fp.yaml",)}
    pin = refresh.read_source_pin(root, group)
    new = {
        **pin,
        "python": "3.12.17",
        "sha256": {"cpython": "3" * 64, "openssl": pin["sha256"]["openssl"]},
        "url": {
            "cpython": "https://www.python.org/ftp/python/3.12.17/Python-3.12.17.tar.xz",
            "openssl": pin["url"]["openssl"],
        },
    }
    refresh.apply_source_pin(root, group, new)
    text = (root / "fp.yaml").read_text(encoding="utf-8")
    assert "Python-3.12.17.tar.xz\n        sha256: " + "3" * 64 in text


def test_the_real_flatpak_manifest_is_followed():
    group = next(g for g in refresh.GROUPS if g["name"] == "bsd-source")
    for path in group["followers"]:
        if not (refresh.ROOT / path).is_file():
            continue  # the server repository has no flatpak
        text = (refresh.ROOT / path).read_text(encoding="utf-8")
        assert len(refresh._CPYTHON_SOURCE.findall(text)) == 1, path


# ---- resilience (2026-12-12) ------------------------------------------------

import urllib.error  # noqa: E402  # pylint: disable=wrong-import-position,wrong-import-order


def _http(code, headers=None):
    error = urllib.error.HTTPError("https://x", code, "x", headers or {}, io.BytesIO())
    _OPENED.append(error)
    return error


_OPENED = []


@pytest.fixture(autouse=True)
def _close_http_errors():
    """HTTPError holds a file; close the fakes so no ResourceWarning."""
    yield
    while _OPENED:
        _OPENED.pop().close()


@pytest.mark.parametrize(
    "error, retried",
    [
        (urllib.error.URLError("connection reset"), True),
        (TimeoutError("timed out"), True),
        (_http(502), True),
        (_http(429), True),
        (_http(403, {"x-ratelimit-remaining": "0"}), True),
        (_http(403), False),
        (_http(404), False),
        (ValueError("bad checksum"), False),
    ],
)
def test_only_network_trouble_is_retried(error, retried):
    assert refresh.transient(error) is retried


def test_a_dropped_connection_is_retried_then_succeeds():
    answers = [urllib.error.URLError("reset"), _http(503), b"body"]
    slept = []

    def once(_url, _api):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    assert refresh._get("https://x", once=once, sleep=slept.append) == b"body"
    assert slept == list(refresh.RETRY_DELAYS)


def test_lasting_trouble_is_unreachable_and_a_real_answer_is_not_retried():
    def down(_url, _api):
        raise urllib.error.URLError("no route")

    with pytest.raises(refresh.Unreachable):
        refresh._get("https://x", once=down, sleep=lambda _s: None)

    slept = []

    def missing(_url, _api):
        raise _http(404)

    with pytest.raises(urllib.error.HTTPError):
        refresh._get("https://x", once=missing, sleep=slept.append)
    assert not slept


def test_an_unreachable_upstream_exits_75_for_the_workflow(
    monkeypatch, tmp_path, capsys
):
    def unreachable(*_a, **_k):
        raise refresh.Unreachable("api.github.com: no route")

    monkeypatch.setattr(refresh, "plan", unreachable)
    assert refresh.main(["plan", "--out", str(tmp_path / "p.json")]) == 75
    assert "unreachable" in capsys.readouterr().err
    assert not (tmp_path / "p.json").exists()


HOUR = 3600.0


def _urgent(tag="20261212", severity="critical", release=True):
    return {"groups": [{"new": {"tag": tag}}], "release": release, "severity": severity}


def test_an_urgent_fix_opens_the_issue_only_after_24_hours():
    state, problems = refresh.attention({}, _urgent(), now=0.0)
    assert state["waiting"]["20261212"]["since"] == 0.0 and not problems
    state, problems = refresh.attention(state, _urgent(), now=23 * HOUR)
    assert not problems
    state, problems = refresh.attention(state, _urgent(), now=25 * HOUR)
    assert (
        len(problems) == 1 and "critical" in problems[0] and "25 hours" in problems[0]
    )


def test_released_or_not_urgent_waits_for_nothing():
    state, _ = refresh.attention({}, _urgent(), now=0.0)
    assert refresh.attention(state, _urgent(), done=True, now=30 * HOUR) == (
        {"checked": 30 * HOUR, "waiting": {}},
        [],
    )
    assert refresh.attention(state, _urgent(), released=True, now=30 * HOUR)[1] == []
    assert (
        refresh.attention(state, _urgent(severity="moderate"), now=30 * HOUR)[1] == []
    )
    assert refresh.attention(state, _urgent(release=False), now=30 * HOUR)[1] == []


def test_a_newer_fix_restarts_the_clock():
    state, _ = refresh.attention({}, _urgent("20261210"), now=0.0)
    state, problems = refresh.attention(state, _urgent("20261212"), now=30 * HOUR)
    assert list(state["waiting"]) == ["20261212"] and not problems


def test_pins_unchecked_for_24_hours_open_the_issue():
    state, _ = refresh.attention({}, _urgent(release=False), now=0.0)
    state, problems = refresh.attention(state, None, now=10 * HOUR)
    assert not problems and state["checked"] == 0.0
    _, problems = refresh.attention(state, None, now=26 * HOUR)
    assert len(problems) == 1 and "not been checked for 26 hours" in problems[0]


def test_an_unreachable_run_keeps_the_waiting_fix():
    state, _ = refresh.attention({}, _urgent(), now=0.0)
    _, problems = refresh.attention(state, None, now=25 * HOUR)
    assert len(problems) == 2  # still waiting, and unchecked


def test_the_attention_command_writes_state_and_body(tmp_path, capsys):
    state = tmp_path / "s" / "state.json"
    state.parent.mkdir()
    state.write_text(
        json.dumps(
            {
                "checked": 0.0,
                "waiting": {"20261212": {"since": 0.0, "severity": "high"}},
            }
        ),
        encoding="utf-8",
    )
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(_urgent(severity="high")), encoding="utf-8")
    body = tmp_path / "issue.md"
    args = [
        "attention",
        "--state",
        str(state),
        "--plan",
        str(plan_file),
        "--body",
        str(body),
        "--now",
        str(30 * HOUR),
        "--run-url",
        "https://run/1",
    ]
    assert refresh.main(args) == 0
    assert capsys.readouterr().out.strip() == "issue=open"
    assert "rated high" in body.read_text() and "https://run/1" in body.read_text()
    assert json.loads(state.read_text())["checked"] == 30 * HOUR
    assert refresh.main(args + ["--released"]) == 0
    assert capsys.readouterr().out.strip() == "issue=close" and body.read_text() == ""


def test_the_workflow_skips_busy_slots_instead_of_waiting():
    path = ROOT / ".github" / "workflows" / "pinned-python.yml"
    if not path.is_file():
        pytest.skip("no workflow in this checkout")
    text = path.read_text(encoding="utf-8")
    assert '- cron: "43 */3 * * *"' in text and '- cron: "13 1-23/3 * * *"' in text
    assert "sleep 120" not in text  # no long wait to outlive the App token
    assert "Open, update or close the attention issue" in text
    assert "steps.builds.outputs.proceed == 'yes'" in text
