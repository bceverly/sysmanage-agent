# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Tests for the mypy ratchet (scripts/type_ratchet.py, ROADMAP 28.28).

mypy itself is replaced by canned output: these prove the counting, the
comparison and the exit status, not mypy.
"""

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"


def _load():
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(
            "type_ratchet", SCRIPTS / "type_ratchet.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SCRIPTS))


ratchet = _load()

OUTPUT = (
    "pkg/a.py:3: error: Incompatible types in assignment  [assignment]\n"
    "pkg/a.py:9:5: error: Missing return statement  [return]\n"
    "pkg\\b.py:1: error: Name 'x' is not defined  [name-defined]\n"
    "pkg/a.py:4: note: See https://mypy.readthedocs.io\n"
    "Found 3 errors in 2 files (checked 4 source files)\n"
)


def _fake_mypy(monkeypatch, status, output):
    monkeypatch.setattr(ratchet, "run_mypy", lambda args: (status, output))


def test_counts_errors_per_file_and_ignores_notes():
    assert ratchet.count_errors(OUTPUT) == {"pkg/a.py": 2, "pkg/b.py": 1}


def test_baseline_round_trip(tmp_path):
    path = tmp_path / "mypy-baseline.txt"
    ratchet.write_baseline(path, {"pkg/b.py": 1, "pkg/a.py": 2, "pkg/c.py": 0})
    assert ratchet.read_baseline(path) == {"pkg/a.py": 2, "pkg/b.py": 1}
    assert path.read_text().splitlines()[-2:] == ["2 pkg/a.py", "1 pkg/b.py"]


def test_check_passes_at_the_baseline(monkeypatch, tmp_path, capsys):
    path = tmp_path / "base.txt"
    ratchet.write_baseline(path, {"pkg/a.py": 2, "pkg/b.py": 1})
    _fake_mypy(monkeypatch, 1, OUTPUT)
    assert ratchet.check([], path) == 0
    assert "[OK]" in capsys.readouterr().out


def test_check_fails_when_a_file_gains_an_error(monkeypatch, tmp_path, capsys):
    path = tmp_path / "base.txt"
    ratchet.write_baseline(path, {"pkg/a.py": 1, "pkg/b.py": 1})
    _fake_mypy(monkeypatch, 1, OUTPUT)
    assert ratchet.check([], path) == 1
    out = capsys.readouterr().out
    assert "pkg/a.py: 2 error(s), at most 1" in out
    assert "pkg/a.py:9:5: error: Missing return statement" in out


def test_a_new_file_starts_at_zero(monkeypatch, tmp_path):
    path = tmp_path / "base.txt"
    ratchet.write_baseline(path, {"pkg/a.py": 2})
    _fake_mypy(monkeypatch, 1, OUTPUT)
    assert ratchet.check([], path) == 1


def test_fewer_errors_pass_and_suggest_lowering(monkeypatch, tmp_path, capsys):
    path = tmp_path / "base.txt"
    ratchet.write_baseline(path, {"pkg/a.py": 5, "pkg/b.py": 1})
    _fake_mypy(monkeypatch, 1, OUTPUT)
    assert ratchet.check([], path) == 0
    assert "make types-baseline" in capsys.readouterr().out


def test_a_mypy_crash_fails_and_update_writes_nothing(monkeypatch, tmp_path):
    path = tmp_path / "base.txt"
    _fake_mypy(monkeypatch, 2, "mypy: error: unrecognized arguments\n")
    assert ratchet.check([], path) == 1
    assert ratchet.update([], path) == 1
    assert not path.exists()


def test_update_writes_the_current_counts(monkeypatch, tmp_path):
    path = tmp_path / "base.txt"
    _fake_mypy(monkeypatch, 1, OUTPUT)
    assert ratchet.update([], path) == 0
    assert ratchet.read_baseline(path) == {"pkg/a.py": 2, "pkg/b.py": 1}


def test_main_splits_mypy_arguments(monkeypatch, tmp_path):
    seen = {}

    def fake(args):
        seen["args"] = args
        return 0, ""

    monkeypatch.setattr(ratchet, "run_mypy", fake)
    path = tmp_path / "base.txt"
    rc = ratchet.main(["check", "--baseline", str(path), "--", "src", "--strict"])
    assert rc == 0
    assert seen["args"] == ["src", "--strict"]


def test_the_committed_baseline_parses():
    baseline = REPO / "mypy-baseline.txt"
    assert ratchet.read_baseline(baseline), "mypy-baseline.txt is missing or empty"
