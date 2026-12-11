# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``make force-release`` skips `make lint` and git's hooks, and nothing else.

Like restate's force-release: the release commit and both pushes carry
``--no-verify`` (pre-commit and pre-push hooks), the lint gate is not run,
and the same guards and confirmation still apply.  A plain release keeps the
hooks.  Git is never called: the script module's ``subprocess.run`` is a fake.
"""

import importlib.util
import sys
import types
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "release.py"


@pytest.fixture
def release():
    spec = importlib.util.spec_from_file_location("release_force", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Git:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, **_kwargs):
        self.calls.append(argv[1:])
        rc = 1 if argv[1] == "diff" else 0  # a dirty tree: there is a commit
        return types.SimpleNamespace(
            args=argv, returncode=rc, stdout="abc123\n", stderr=""
        )


def _run(release, monkeypatch, *argv):
    fake = _Git()
    linted = []
    monkeypatch.setattr(release.subprocess, "run", fake)
    monkeypatch.setattr(release, "known_tags", lambda: {(3, 16, 0, 9)})
    monkeypatch.setattr(release, "check_guards", lambda *a: None)
    monkeypatch.setattr(release, "bump_markers", lambda *a, **k: 0)
    monkeypatch.setattr(release, "dirty_paths", set)
    monkeypatch.setattr(
        release, "run_lint", lambda version: linted.append(version) or 0
    )
    monkeypatch.setattr(sys, "argv", ["release.py", *argv])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    return release.main(), fake.calls, linted


def _hooked(calls, verb):
    return [call for call in calls if call[0] == verb]


def test_force_skips_lint_and_the_hooks_on_commit_and_both_pushes(release, monkeypatch):
    code, calls, linted = _run(
        release, monkeypatch, "--force", "--version", "3.16.0.20"
    )
    assert code == 0 and linted == []
    assert _hooked(calls, "commit") == [
        ["commit", "--no-verify", "-a", "-m", "Release v3.16.0.20"]
    ]
    assert _hooked(calls, "push") == [
        ["push", "--no-verify"],
        ["push", "--no-verify", "origin", "v3.16.0.20"],
    ]
    assert ["tag", "-a", "v3.16.0.20", "-m", "Release v3.16.0.20"] in calls


def test_force_without_a_version_takes_the_next_one(release, monkeypatch):
    code, calls, _linted = _run(release, monkeypatch, "--force")
    assert code == 0
    assert ["push", "--no-verify", "origin", "v3.16.0.10"] in calls


def test_a_plain_release_keeps_lint_and_the_hooks(release, monkeypatch):
    code, calls, linted = _run(release, monkeypatch, "--version", "3.16.0.20")
    assert code == 0 and linted == ["3.16.0.20"]
    assert not any("--no-verify" in call for call in calls)


def test_force_still_asks_before_it_publishes(release, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    fake = _Git()
    monkeypatch.setattr(release.subprocess, "run", fake)
    monkeypatch.setattr(release, "known_tags", lambda: {(3, 16, 0, 9)})
    monkeypatch.setattr(release, "check_guards", lambda *a: None)
    monkeypatch.setattr(sys, "argv", ["release.py", "--force"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert release.main() == 0
    assert not _hooked(fake.calls, "push") and not _hooked(fake.calls, "tag")
    assert "nothing was changed" in capsys.readouterr().out
