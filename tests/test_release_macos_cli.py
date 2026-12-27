# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release workflow calls release_macos.py notes-block and swap-notes:
both must be real subcommands (v3.16.1.49's release job died on it)."""

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "release_macos", ROOT / "scripts" / "release_macos.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_notes_block_subcommand(tmp_path, capsys):
    body = tmp_path / "body.md"
    body.write_text("### macOS packages\n", encoding="utf-8")
    assert _load().main(["notes-block", "--body", str(body), "--tests", "not-run"]) == 0
    out = capsys.readouterr().out
    assert "### macOS packages" in out


def test_swap_notes_subcommand(tmp_path):
    mod = _load()
    notes = tmp_path / "notes.md"
    notes.write_text("intro\n- Intel macOS wheels: later\n", encoding="utf-8")
    block = tmp_path / "block.md"
    block.write_text(
        mod.notes_block("### macOS packages\n", "passed"), encoding="utf-8"
    )
    args = ["swap-notes", "--notes", str(notes), "--block", str(block)]
    args += ["--drop-prefix", "- Intel macOS wheels"]
    assert mod.main(args) == 0
    text = notes.read_text(encoding="utf-8")
    assert "Intel macOS wheels" not in text
    assert "### macOS packages" in text


def test_workflow_subcommands_are_registered():
    workflow = (ROOT / ".github" / "workflows" / "build-and-release.yml").read_text(
        encoding="utf-8"
    )
    source = (ROOT / "scripts" / "release_macos.py").read_text(encoding="utf-8")
    for cmd in ("reuse", "ci-status", "wait-builds", "notes-block", "swap-notes"):
        if f"release_macos.py {cmd}" in workflow:
            assert f'sub.add_parser("{cmd}")' in source, cmd
