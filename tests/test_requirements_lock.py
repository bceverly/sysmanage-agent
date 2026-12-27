# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""scripts/requirements_lock.py and scripts/make_sbom.py (ROADMAP 28.28 / 28.6).

The runtime dependencies are locked with each file's SHA-256 and SHA-512;
``check`` keeps the lock current with requirements-prod.txt, ``verify``
holds downloaded files to both digests, and the release SBOM is built from
the lock.  Same file in sysmanage and sysmanage-agent.
"""

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lock = _load("requirements_lock")
make_sbom = _load("make_sbom")

SOURCE = "# a comment\nalpha>=1.0  # why\n\nbeta[x]>=2; sys_platform == 'win32'\n"


def _pair(data):
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def _entry(name, version, files, marker=""):
    head = f"{name}=={version}" + (f" ; {marker}" if marker else "")
    lines = [head]
    for data in files:
        sha256, sha512 = _pair(data)
        lines += [f"    --hash=sha256:{sha256}", f"    --hash=sha512:{sha512}"]
    return " \\\n".join(lines)


def _lock_text(source=SOURCE, entries=None):
    entries = entries or [
        _entry("alpha", "1.2", [b"alpha wheel", b"alpha sdist"]),
        _entry("beta", "2.0", [b"beta wheel"], "sys_platform == 'win32'"),
    ]
    return (
        lock.HEADER
        + lock.DIGEST_LINE
        + lock.source_digest(source)
        + "\n"
        + "\n".join(entries)
        + "\n"
    )


def test_the_source_digest_ignores_comments_and_spacing():
    edited = "alpha>=1.0   # another reason\n# new comment\nbeta[x]>=2; sys_platform == 'win32'\n"
    assert lock.source_digest(SOURCE) == lock.source_digest(edited)
    assert lock.source_digest(SOURCE) != lock.source_digest(
        SOURCE.replace("1.0", "1.1")
    )


def test_a_current_lock_passes_and_a_stale_one_fails():
    assert not lock.check(SOURCE, _lock_text())
    stale = lock.check(SOURCE + "gamma>=3\n", _lock_text())
    assert any("not generated from" in problem for problem in stale)
    assert any("gamma" in problem for problem in stale)


def test_parse_reads_markers_and_one_name_at_two_versions():
    text = _lock_text(
        entries=[
            _entry("alpha", "1.2", [b"a"], "python_full_version < '3.13'"),
            _entry("alpha", "1.3", [b"b"], "python_full_version >= '3.13'"),
        ]
    )
    entries = lock.parse(text)
    assert entries[("alpha", "1.2")]["marker"] == "python_full_version < '3.13'"
    assert entries[("alpha", "1.3")]["pairs"] == [_pair(b"b")]


@pytest.mark.parametrize(
    "body, reason",
    [
        ("alpha==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n", "in pairs"),
        ("alpha==1.0 \\\n    --hash=sha512:" + "a" * 128 + "\n", "sha512 line next"),
        ("alpha==1.0 \\\n    --hash=sha256:" + "a" * 63 + " \\\n", "63 digits"),
        ("alpha>=1.0\n", "cannot read"),
        ("", "no requirements"),
    ],
)
def test_parse_refuses_what_it_cannot_vouch_for(body, reason):
    with pytest.raises(lock.LockError, match=reason):
        lock.parse(body)


def test_parse_refuses_a_version_listed_twice():
    text = _lock_text(
        entries=[_entry("alpha", "1.2", [b"a"]), _entry("Alpha", "1.2", [b"b"])]
    )
    with pytest.raises(lock.LockError, match="twice"):
        lock.parse(text)


def test_verify_holds_each_file_to_both_digests(tmp_path):
    entries = lock.parse(_lock_text())
    (tmp_path / "alpha-1.2-py3-none-any.whl").write_bytes(b"alpha wheel")
    (tmp_path / "alpha-1.2.tar.gz").write_bytes(b"alpha sdist")
    assert not lock.verify(entries, tmp_path)
    (tmp_path / "alpha-1.2.tar.gz").write_bytes(b"tampered")
    problems = lock.verify(entries, tmp_path)
    assert problems == [
        "alpha-1.2.tar.gz: SHA-256 is not the pinned one",
        "alpha-1.2.tar.gz: SHA-512 is not the pinned one",
    ]


def test_verify_refuses_unpinned_files_unless_named_unlocked(tmp_path):
    entries = lock.parse(_lock_text())
    (tmp_path / "pip-26.0-py3-none-any.whl").write_bytes(b"pip")
    assert lock.verify(entries, tmp_path) == [
        "pip-26.0-py3-none-any.whl: not in the lock"
    ]
    assert not lock.verify(entries, tmp_path, ["pip"])
    (tmp_path / "alpha-9.9-py3-none-any.whl").write_bytes(b"alpha wheel")
    assert lock.verify(entries, tmp_path, ["pip"]) == [
        "alpha-9.9-py3-none-any.whl: not in the lock"
    ]


def test_verify_refuses_an_empty_directory_and_mixed_digests(tmp_path):
    entries = lock.parse(_lock_text())
    assert "holds no downloaded file" in lock.verify(entries, tmp_path)[0]
    # One file's SHA-256 with another file's SHA-512: both "match" something.
    a, b = _pair(b"one"), _pair(b"two")
    crossed = {("alpha", "1.2"): {"marker": "", "pairs": [(a[0], b[1]), (b[0], a[1])]}}
    (tmp_path / "alpha-1.2.tar.gz").write_bytes(b"one")
    assert "pinned for two different files" in lock.verify(crossed, tmp_path)[0]


@pytest.mark.parametrize(
    "name, wanted",
    [
        ("x-1.0.tar.gz", True),
        ("x-1.0-py3-none-any.whl", True),
        ("x-1.0-py2.py3-none-any.whl", True),
        ("x-1.0-cp311-cp311-manylinux_2_17_x86_64.whl", True),
        ("x-1.0-cp314-cp314-win_arm64.whl", True),
        ("x-1.0-cp37-abi3-macosx_11_0_arm64.whl", True),
        ("x-1.0-cp310-cp310-manylinux_2_17_x86_64.whl", False),
        ("x-1.0-cp314-cp314t-manylinux_2_17_x86_64.whl", False),
        ("x-1.0-pp311-pypy311_pp73-manylinux_2_17_x86_64.whl", False),
        ("x-1.0-graalpy311-graalpy242_311_native-manylinux_2_17_x86_64.whl", False),
    ],
)
def test_only_files_a_supported_python_installs_are_locked(name, wanted):
    assert lock.installable(name) is wanted


UV_OUTPUT = """\
alpha==1.2 \\
    --hash=sha256:{a1} \\
    --hash=sha256:{a2}
beta==2.0 ; sys_platform == 'win32' \\
    --hash=sha256:{b1}
"""


def test_render_adds_our_sha512_to_every_file_uv_listed(tmp_path, monkeypatch):
    files = {
        "alpha-1.2-py3-none-any.whl": b"alpha wheel",
        "alpha-1.2-cp39-cp39-win_amd64.whl": b"too old",
        "beta-2.0-py3-none-any.whl": b"beta wheel",
    }
    sha = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    by_url = {f"https://files.example/{name}": data for name, data in files.items()}

    def fetch(url):
        if url in by_url:
            return by_url[url]
        project = url.split("/pypi/")[1].split("/")[0]
        return json.dumps(
            {
                "urls": [
                    {"filename": n, "url": f"https://files.example/{n}",
                     "digests": {"sha256": sha[n]}}
                    for n in files if n.startswith(project)
                ]
            }
        ).encode()  # fmt: skip

    monkeypatch.setattr(lock, "_fetch", fetch)
    monkeypatch.setattr(lock, "CACHE", tmp_path)
    resolved = UV_OUTPUT.format(
        a1=sha["alpha-1.2-py3-none-any.whl"],
        a2=sha["alpha-1.2-cp39-cp39-win_amd64.whl"],
        b1=sha["beta-2.0-py3-none-any.whl"],
    )
    text = lock.render(SOURCE, resolved)
    assert not lock.check(SOURCE, text)
    entries = lock.parse(text)
    assert entries[("alpha", "1.2")]["pairs"] == [
        _pair(b"alpha wheel")
    ]  # cp39 left out
    assert entries[("beta", "2.0")]["marker"] == "sys_platform == 'win32'"
    # A file whose bytes are not the published SHA-256 is refused.
    by_url["https://files.example/beta-2.0-py3-none-any.whl"] = b"swapped"
    (tmp_path / "files" / sha["beta-2.0-py3-none-any.whl"]).unlink()
    with pytest.raises(lock.LockError, match="not the published one"):
        lock.render(SOURCE, resolved)


def test_fetch_refuses_plain_http():
    with pytest.raises(lock.LockError, match="non-https"):
        lock._fetch("http://pypi.org/pypi/x/1/json")  # pylint: disable=protected-access


def test_the_command_line_reports_and_exits_nonzero(tmp_path, capsys):
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    (downloads / "x-1.0.tar.gz").write_bytes(b"x")
    lock_file = tmp_path / "lock.txt"
    lock_file.write_text(_lock_text(), encoding="utf-8")
    assert lock.main(["verify", str(downloads), str(lock_file)]) == 1
    assert "not in the lock" in capsys.readouterr().err
    assert lock.main(["verify", str(downloads), str(lock_file), "--unlocked", "x"]) == 0


def test_a_stale_lock_says_to_relock_on_this_branch(tmp_path, monkeypatch, capsys):
    """Dependabot cannot run the lock tool: the failure names the fix, and in
    GitHub Actions also as an annotation on the pull request."""
    source, lock_file = tmp_path / "prod.txt", tmp_path / "lock.txt"
    source.write_text(SOURCE + "gamma>=3\n", encoding="utf-8")
    lock_file.write_text(_lock_text(), encoding="utf-8")
    monkeypatch.setattr(lock, "SOURCE", source)
    monkeypatch.setattr(lock, "LOCK", lock_file)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert lock.main(["check"]) == 1
    out, err = capsys.readouterr()
    assert "make lock-requirements` on this branch" in err
    assert out.startswith("::error title=requirements-lock.txt is stale::run")
    monkeypatch.delenv("GITHUB_ACTIONS")
    assert lock.main(["check"]) == 1
    assert "::error" not in capsys.readouterr().out


def test_the_committed_lock_is_current():
    if not lock.SOURCE.exists():
        pytest.skip(
            "requirements-prod.txt is generated at build time in this repository"
        )
    assert not lock.check(
        lock.SOURCE.read_text(encoding="utf-8"), lock.LOCK.read_text(encoding="utf-8")
    )


def test_the_sbom_tool_is_hash_pinned():
    text = (ROOT / "requirements-sbom.txt").read_text(encoding="utf-8")
    assert "cyclonedx-bom==" in text
    pinned = [line for line in text.splitlines() if "==" in line]
    assert pinned and all(line.endswith(" \\") for line in pinned)


def test_make_sbom_runs_the_pinned_tool_on_the_lock(tmp_path, monkeypatch):
    output = tmp_path / "sbom.json"
    calls = []

    def run(argv, check):
        calls.append(argv)
        assert check is True
        output.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{}]}))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(make_sbom, "ensure_tool", lambda: Path("/venv/bin/python"))
    monkeypatch.setattr(make_sbom.subprocess, "run", run)
    assert make_sbom.main([str(ROOT / "requirements-lock.txt"), str(output)]) == 0
    assert calls[0][1:4] == ["-m", "cyclonedx_py", "requirements"]
    output.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
    monkeypatch.setattr(make_sbom.subprocess, "run", lambda argv, check: None)
    assert make_sbom.main([str(ROOT / "requirements-lock.txt"), str(output)]) == 1
    assert make_sbom.main([str(tmp_path / "missing.txt"), str(output)]) == 1


def test_verify_takes_several_locks_and_refuses_a_double_pin(tmp_path, capsys):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text(_lock_text(), encoding="utf-8")
    second.write_text(_entry("pip", "26.3.1", [b"pip wheel"]) + "\n", encoding="utf-8")
    files = tmp_path / "files"
    files.mkdir()
    (files / "alpha-1.2-py3-none-any.whl").write_bytes(b"alpha wheel")
    (files / "pip-26.3.1-py3-none-any.whl").write_bytes(b"pip wheel")
    assert lock.main(["verify", str(files), str(first)]) == 1
    assert "pip-26.3.1-py3-none-any.whl: not in the lock" in capsys.readouterr().err
    assert lock.main(["verify", str(files), str(first), str(second)]) == 0
    second.write_text(_entry("alpha", "1.2", [b"other"]) + "\n", encoding="utf-8")
    assert lock.main(["verify", str(files), str(first), str(second)]) == 1
    assert "alpha==1.2 is pinned in two lock files" in capsys.readouterr().err


def _pypi(files):
    """A fake PyPI: JSON for alpha 1.2 and beta 2.0, and each file's bytes."""
    urls = {}
    for name, version, filename, data in files:
        item = {
            "filename": filename,
            "url": f"https://files.example/{filename}",
            "digests": {"sha256": hashlib.sha256(data).hexdigest()},
        }
        key = lock.PYPI.format(name=name, version=version)
        urls.setdefault(key, {"urls": []})["urls"].append(item)
        urls[item["url"]] = data
    return lambda url: (
        urls[url] if isinstance(urls[url], bytes) else json.dumps(urls[url]).encode()
    )


def test_sources_fetches_checks_and_leaves_out_marked_wheel_only(tmp_path, monkeypatch):
    entries = lock.parse(_lock_text())
    fake = _pypi(
        [
            ("alpha", "1.2", "alpha-1.2.tar.gz", b"alpha sdist"),
            ("alpha", "1.2", "alpha-1.2-cp312-cp312-linux_x86_64.whl", b"alpha wheel"),
            ("beta", "2.0", "beta-2.0-cp312-cp312-win_amd64.whl", b"beta wheel"),
        ]
    )
    monkeypatch.setattr(lock, "_fetch", fake)
    problems, kept = lock.sources(entries, tmp_path / "src")
    assert not problems
    # The binary wheel is not a BSD source; beta has only one, under a marker.
    assert sorted(p.name for p in (tmp_path / "src").iterdir()) == ["alpha-1.2.tar.gz"]
    assert list(kept) == [("alpha", "1.2")]
    assert lock.plain(kept) == "alpha==1.2\n"
    assert lock.plain(entries).splitlines()[1] == "beta==2.0 ; sys_platform == 'win32'"
    assert list(lock.without(entries, ["Alpha"])) == [("beta", "2.0")]


def test_sources_refuses_a_tampered_or_missing_source(tmp_path, monkeypatch):
    entries = lock.parse(_lock_text())
    monkeypatch.setattr(
        lock, "_fetch", _pypi([("alpha", "1.2", "alpha-1.2.tar.gz", b"alpha sdist")])
    )
    (tmp_path / "alpha-1.2.tar.gz").write_bytes(b"tampered")
    problems, _ = lock.sources(lock.without(entries, ["beta"]), tmp_path)
    assert problems == [
        "alpha-1.2.tar.gz: SHA-256 is not the pinned one",
        "alpha-1.2.tar.gz: SHA-512 is not the pinned one",
    ]
    unmarked = lock.parse(_lock_text(entries=[_entry("gamma", "1.0", [b"g"])]))
    monkeypatch.setattr(
        lock,
        "_fetch",
        _pypi([("gamma", "1.0", "gamma-1.0-cp312-abi3-linux_x86_64.whl", b"g")]),
    )
    problems, _ = lock.sources(unmarked, tmp_path / "g")
    assert problems == [
        "gamma==1.0: no source archive or pure wheel is pinned, so it cannot be built for a BSD"
    ]


@pytest.mark.parametrize(
    "name", ["requirements-lock-pip.txt", "installer/bsd-python/runtime-extras.txt"]
)
def test_the_side_locks_pin_with_both_digests(name):
    entries = lock.parse((ROOT / name).read_text(encoding="utf-8"))
    assert entries
    for (project, _), entry in entries.items():
        assert entry["pairs"], project
    if name == "requirements-lock-pip.txt":
        assert [project for project, _ in entries] == ["pip"]


def _flaky(monkeypatch, failures):
    """_fetch_once raising each of ``failures`` in turn, then answering."""
    calls = []

    def once(url):
        calls.append(url)
        if len(calls) <= len(failures):
            raise failures[len(calls) - 1]
        return b"data"

    monkeypatch.setattr(lock, "_fetch_once", once)
    monkeypatch.setattr(lock.time, "sleep", lambda _s: None)
    return calls


def test_a_dropped_connection_is_retried(monkeypatch):
    """v3.16.1.25: one TLS EOF on a FreeBSD riscv64 runner failed the job."""
    eof = lock.urllib.error.URLError("[SSL: UNEXPECTED_EOF_WHILE_READING]")
    calls = _flaky(monkeypatch, [eof, ConnectionResetError()])
    assert lock._fetch("https://files.pythonhosted.org/x.whl") == b"data"
    assert len(calls) == 3


def test_a_missing_file_is_not_retried(monkeypatch):
    gone = lock.urllib.error.HTTPError("https://x", 404, "Not Found", {}, None)
    calls = _flaky(monkeypatch, [gone])
    try:
        with pytest.raises(lock.urllib.error.HTTPError):
            lock._fetch("https://files.pythonhosted.org/x.whl")
    finally:
        gone.close()
    assert len(calls) == 1


def test_it_gives_up_after_the_last_attempt(monkeypatch):
    down = lock.urllib.error.URLError("down")
    calls = _flaky(monkeypatch, [down] * lock.FETCH_ATTEMPTS)
    with pytest.raises(lock.urllib.error.URLError):
        lock._fetch("https://files.pythonhosted.org/x.whl")
    assert len(calls) == lock.FETCH_ATTEMPTS


def test_lock_keep_holds_the_locked_versions(tmp_path, monkeypatch):
    """``lock --keep`` (2026-12-26): a dependency removed or added without
    upgrading the rest -- the current lock's pins go to uv as constraints,
    and the standalone derived locks are not remade."""
    current = tmp_path / "requirements-lock.txt"
    digest = "a" * 64
    current.write_text(
        "alpha==1.2 \\\n"
        f"    --hash=sha256:{digest} \\\n"
        f"    --hash=sha512:{'b' * 128}\n"
        "beta==2.0 ; sys_platform == 'win32' \\\n"
        f"    --hash=sha256:{digest[:-1]}c \\\n"
        f"    --hash=sha512:{'d' * 128}\n",
        encoding="utf-8",
    )
    seen = {}

    def resolve(source, python="3.11", constraints=None):
        seen["constraints"] = Path(constraints).read_text(encoding="utf-8")
        return "resolved"

    monkeypatch.setattr(lock, "LOCK", current)
    monkeypatch.setattr(lock, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(lock, "resolve", resolve)
    assert lock._resolve_kept(tmp_path / "source.txt") == "resolved"
    assert seen["constraints"].splitlines() == [
        "alpha==1.2",
        "beta==2.0 ; sys_platform == 'win32'",
    ]
    assert lock._arguments(["lock", "--keep"]).keep
    assert not lock._arguments(["lock"]).keep
