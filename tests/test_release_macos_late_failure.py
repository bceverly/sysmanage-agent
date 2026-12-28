# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A shipped macOS package whose macOS tests fail later (Bryan, 2026-12-27).

The release never waits for the macOS tests, so a package can ship while
they still run.  When they then fail, the failed jobs are rerun once; when
the rerun fails too, the package is deleted from the release and the notes
say so.  release_macos.py late-check does it, called by attach-macos-late
and by macos-late-tests.yml (every completed ci.yml push run on main).
Same file in sysmanage and sysmanage-agent.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
LATE = ROOT / ".github" / "workflows" / "macos-late-tests.yml"
RELEASE = ROOT / ".github" / "workflows" / "build-and-release.yml"


def _load():
    spec = importlib.util.spec_from_file_location(
        "release_macos", ROOT / "scripts" / "release_macos.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rm = _load()

MAC_FAILED = {
    "name": "Backend tests (macos-latest, 3.12)",
    "status": "completed",
    "conclusion": "failure",
    "steps": [{"status": "completed"}],
}
MAC_OK = dict(MAC_FAILED, conclusion="success")
MAC_NO_RUNNER = dict(MAC_FAILED, steps=[])


@pytest.mark.parametrize(
    ("macos", "done", "shipped", "retried", "action"),
    [
        ("failed", True, True, False, "retry"),
        ("failed", True, True, True, "remove"),
        ("failed", False, True, False, "waiting"),
        ("failed", False, True, True, "waiting"),
        ("failed", True, False, False, "none"),
        ("ok", True, True, True, "none"),
        ("no-runner", True, True, True, "none"),
        ("unfinished", False, True, False, "none"),
        ("not-run", True, True, False, "none"),
    ],
)
def test_late_action(macos, done, shipped, retried, action):
    assert rm.late_action(macos, done, shipped, retried) == action


def test_only_the_package_files_are_shipped_assets():
    names = [
        "sysmanage-1.2.3.4-macos.pkg",
        "sysmanage-1.2.3.4-macos.pkg.sha256",
        "sysmanage-1.2.3.4-macos.pkg.sha512",
        "sysmanage-1.2.3.4-macos-provenance.sigstore.json",
        "SHA512SUMS.txt",
        "SHA512SUMS-macos.txt",
        "sysmanage_1.2.3.4_amd64.deb",
        "macos-x86_64-wheels.json",
    ]
    got = [a["name"] for a in rm.shipped_assets([{"name": n} for n in names])]
    assert got == names[:4]


def test_the_retry_mark_is_added_once():
    notes = rm.mark_retried("intro\n", 42)
    assert notes.count("macos-tests-retried: run 42") == 1
    assert rm.mark_retried(notes, 42) == notes


def test_the_removed_block_replaces_the_macos_paragraph():
    notes = "intro\n\n" + rm.notes_block("### macOS package\n\n- signed", "unfinished")
    out = rm.swap_notes(notes, rm.removed_block("2026-12-27"))
    assert "- signed" not in out
    assert "removed from this release on 2026-12-27" in out
    assert "failed again" in out
    assert out.startswith("intro")


class FakeGitHub:
    """The REST calls late-check makes, answered from memory."""

    def __init__(self, jobs, run_status="completed", body="notes"):
        self.calls = []
        self.release = {
            "id": 7,
            "tag_name": "v1.2.3.4",
            "body": body,
            "draft": False,
            "assets": [
                {"id": 1, "name": "sysmanage-1.2.3.4-macos.pkg"},
                {"id": 2, "name": "sysmanage-1.2.3.4-macos.pkg.sha512"},
                {"id": 3, "name": "sysmanage_1.2.3.4_amd64.deb"},
            ],
        }
        self.run = {"id": 99, "status": run_status, "html_url": "u"}
        self.jobs = jobs

    def __call__(self, path, method="GET", data=None, token=None):
        self.calls.append((method, path, data, token))
        if method == "PATCH":
            self.release["body"] = data["body"]
            return {}
        if method in ("POST", "DELETE"):
            return {}
        if path.startswith("repos/o/r/releases/tags/"):
            return self.release
        if "/actions/workflows/ci.yml/runs" in path:
            return {"workflow_runs": [dict(self.run, created_at="1")]}
        if "/jobs" in path:
            return {"jobs": self.jobs}
        raise AssertionError(f"unexpected call {method} {path}")

    def made(self, method):
        return [c[1] for c in self.calls if c[0] == method]


def _late_check(monkeypatch, tmp_path, fake, rerun_token=None):
    monkeypatch.setattr(rm, "_request", fake)
    monkeypatch.setenv("REPO", "o/r")
    monkeypatch.setenv("GH_TOKEN", "t")
    out = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    if rerun_token:
        monkeypatch.setenv("RERUN_TOKEN", rerun_token)
    else:
        monkeypatch.delenv("RERUN_TOKEN", raising=False)
    assert rm.main(["late-check", "--sha", "abc", "--tag", "v1.2.3.4"]) == 0
    return dict(line.split("=", 1) for line in out.read_text().split())


def test_a_first_failure_reruns_once_and_records_it(monkeypatch, tmp_path):
    fake = FakeGitHub([MAC_FAILED])
    out = _late_check(monkeypatch, tmp_path, fake, rerun_token="app")
    assert out["action"] == "retry"
    assert fake.made("POST") == ["repos/o/r/actions/runs/99/rerun-failed-jobs"]
    # The App's token reruns, so the rerun's completion starts the check again.
    assert [c[3] for c in fake.calls if c[0] == "POST"] == ["app"]
    assert "macos-tests-retried: run 99" in fake.release["body"]
    assert not fake.made("DELETE")


def test_a_second_failure_removes_the_package(monkeypatch, tmp_path):
    fake = FakeGitHub([MAC_FAILED], body=rm.mark_retried("notes", 99))
    out = _late_check(monkeypatch, tmp_path, fake)
    assert out["action"] == "remove"
    assert out["version"] == "1.2.3.4"
    assert sorted(fake.made("DELETE")) == [
        "repos/o/r/releases/assets/1",
        "repos/o/r/releases/assets/2",
    ]
    assert not fake.made("POST")
    assert "macOS package was removed from this release" in fake.release["body"]


@pytest.mark.parametrize(
    ("jobs", "status"),
    [
        ([MAC_OK], "completed"),
        ([MAC_NO_RUNNER], "completed"),
        ([MAC_FAILED], "in_progress"),
    ],
)
def test_nothing_is_touched_otherwise(monkeypatch, tmp_path, jobs, status):
    fake = FakeGitHub(jobs, run_status=status, body=rm.mark_retried("n", 99))
    out = _late_check(monkeypatch, tmp_path, fake)
    assert out["action"] in ("none", "waiting")
    assert not fake.made("POST") and not fake.made("DELETE") and not fake.made("PATCH")


def test_find_release_matches_the_tag_commit(monkeypatch):
    answers = {
        "repos/o/r/releases?per_page=10": [
            {"tag_name": "v2", "draft": False},
            {"tag_name": "v1", "draft": False},
        ],
        "repos/o/r/git/ref/tags/v2": {"object": {"type": "commit", "sha": "new"}},
        "repos/o/r/git/ref/tags/v1": {"object": {"type": "tag", "sha": "tagobj"}},
        "repos/o/r/git/tags/tagobj": {"object": {"type": "commit", "sha": "old"}},
    }
    monkeypatch.setattr(rm, "_request", lambda path, *a, **k: answers[path])
    assert rm.find_release("o/r", "old")["tag_name"] == "v1"
    assert rm.find_release("o/r", "none") is None


# ------------------------------------------------------------ the workflows


def _workflow(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_every_completed_push_run_on_main_is_checked():
    wf = _workflow(LATE)
    trigger = wf[True]["workflow_run"]  # PyYAML reads "on" as True
    assert trigger["workflows"] == ["CI/CD Pipeline"]
    assert trigger["types"] == ["completed"]
    check = wf["jobs"]["check"]
    assert "github.event.workflow_run.event == 'push'" in check["if"]
    assert "github.event.workflow_run.head_branch == 'main'" in check["if"]
    assert check["permissions"] == {"contents": "write", "actions": "write"}
    runs = json.dumps(check["steps"])
    assert "scripts/release_macos.py late-check" in runs
    assert "RERUN_TOKEN" in runs


def test_the_r2_copy_goes_too():
    jobs = _workflow(LATE)["jobs"]
    r2 = jobs["remove-r2"]
    assert r2["needs"] == "check"
    assert "needs.check.outputs.action == 'remove'" in r2["if"]
    assert r2["environment"] == "release"
    assert "scripts/release-macos-r2-remove.sh" in json.dumps(r2["steps"])


def test_attach_macos_late_retries_and_removes_too():
    job = _workflow(RELEASE)["jobs"]["attach-macos-late"]
    assert job["permissions"]["actions"] == "write"
    runs = json.dumps(job["steps"])
    assert "scripts/release_macos.py late-check" in runs
    assert "gh release delete-asset" not in runs
    names = [s.get("name", "") for s in job["steps"]]
    late = names.index("Retry or remove a shipped macOS package whose tests failed")
    assert late < names.index("Decide what to attach")
    assert any("R2 copy of a removed macOS package" in n for n in names)
    assert "scripts/release-macos-r2-remove.sh" in runs


# ------------------------------------------------------ the R2 removal script

FAKE_AWS = r"""#!/usr/bin/env bash
# aws s3 ls|rm|cp against the directory $FAKE_R2 (bucket "b").
set -eu
[ "$1" = s3 ] || exit 2
cmd=$2; shift 2
path() { printf '%s/%s' "$FAKE_R2" "${1#s3://b/}"; }
case "$cmd" in
ls)
    p=$(path "$1")
    if [ -d "$p" ]; then for d in "$p"/*/; do [ -d "$d" ] && echo "PRE $(basename "$d")/"; done; exit 0; fi
    [ -f "$p" ] && echo "2026-12-27 00:00:00 1 $(basename "$p")" || exit 1 ;;
rm) rm -f "$(path "$1")" ;;
cp)
    if [ "$2" = - ]; then cat "$(path "$1")"; else mkdir -p "$(dirname "$(path "$2")")"; cp "$1" "$(path "$2")"; fi ;;
esac
"""


def _r2(tmp_path, monkeypatch, files):
    root = tmp_path / "r2"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "aws").write_text(FAKE_AWS, encoding="utf-8")
    (bin_dir / "aws").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_R2", str(root))
    monkeypatch.setenv("R2_BUCKET", "b")
    monkeypatch.setenv("R2_ACCOUNT_ID", "acct")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    return root


def _remove(*args):
    return subprocess.run(
        ["bash", str(ROOT / "scripts" / "release-macos-r2-remove.sh"), *args],
        capture_output=True,
        text=True,
        check=False,
    )


P = "agent/mac/packages"


@pytest.mark.skipif(sys.platform == "win32", reason="bash script")
def test_r2_removal_deletes_the_package_and_rolls_latest_back(tmp_path, monkeypatch):
    root = _r2(
        tmp_path,
        monkeypatch,
        {
            f"{P}/1.0.0.9/a-1.0.0.9-macos.pkg": "new",
            f"{P}/1.0.0.9/a-1.0.0.9-macos.pkg.sha512": "x",
            f"{P}/1.0.0.9/other.txt": "kept",
            f"{P}/1.0.0.8/a-1.0.0.8-macos.pkg": "old",
            f"{P}/1.0.0.10/readme": "no package here",
            "agent/mac/latest.txt": "1.0.0.9\n",
        },
    )
    result = _remove(P, "a", "1.0.0.9", "agent/mac/latest.txt")
    assert result.returncode == 0, result.stderr
    assert not (root / P / "1.0.0.9" / "a-1.0.0.9-macos.pkg").exists()
    assert not (root / P / "1.0.0.9" / "a-1.0.0.9-macos.pkg.sha512").exists()
    assert (root / P / "1.0.0.9" / "other.txt").exists()
    assert (root / "agent/mac/latest.txt").read_text().strip() == "1.0.0.8"


@pytest.mark.skipif(sys.platform == "win32", reason="bash script")
def test_r2_removal_rolls_back_without_a_gnu_sort(tmp_path, monkeypatch):
    """NetBSD's sort has no -V: the list came back empty and latest.txt was
    deleted instead of rolled back (BSD CI, 2026-12-28)."""
    root = _r2(
        tmp_path,
        monkeypatch,
        {
            f"{P}/1.0.0.10/a-1.0.0.10-macos.pkg": "new",
            f"{P}/1.0.0.9/a-1.0.0.9-macos.pkg": "older",
            f"{P}/1.0.0.8/a-1.0.0.8-macos.pkg": "oldest",
            "agent/mac/latest.txt": "1.0.0.10\n",
        },
    )
    real = shutil.which("sort")
    (tmp_path / "bin" / "sort").write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do case $a in -*V*) echo "sort: unknown option -- V" >&2; exit 2 ;; esac; done\n'
        f'exec {real} "$@"\n',
        encoding="utf-8",
    )
    (tmp_path / "bin" / "sort").chmod(0o755)
    result = _remove(P, "a", "1.0.0.10", "agent/mac/latest.txt")
    assert result.returncode == 0, result.stderr
    assert (root / "agent/mac/latest.txt").read_text().strip() == "1.0.0.9"


@pytest.mark.skipif(sys.platform == "win32", reason="bash script")
def test_r2_removal_leaves_a_newer_latest_alone(tmp_path, monkeypatch):
    root = _r2(
        tmp_path,
        monkeypatch,
        {f"{P}/1.0.0.9/a-1.0.0.9-macos.pkg": "x", "agent/mac/latest.txt": "1.0.0.10\n"},
    )
    assert _remove(P, "a", "1.0.0.9", "agent/mac/latest.txt").returncode == 0
    assert (root / "agent/mac/latest.txt").read_text().strip() == "1.0.0.10"


def test_r2_removal_refuses_a_strange_version():
    result = _remove(P, "a", "1.0;rm -rf /")
    assert result.returncode == 2
    assert "not a version" in result.stderr
