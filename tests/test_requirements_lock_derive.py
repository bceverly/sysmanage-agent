# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""scripts/requirements_lock.py ``derive`` and ``not-installed`` (ROADMAP 28.28).

A derived lock pins only the projects an installer needs (the Alpine
package's few modules, the canary's two), at requirements-lock.txt's
versions unless capped, and records how it was made so ``check`` fails when
it is stale.  ``not-installed`` writes the lock less what an interpreter
already has, as constraints for pip --require-hashes (OpenBSD: the ports
stay).  Same file in sysmanage and sysmanage-agent.
"""

import ast
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "requirements_lock_derive", ROOT / "scripts" / "requirements_lock.py"
)
lock = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(lock)


def _entry(name, version, marker=""):
    data = f"{name}-{version}".encode()
    head = f"{name}=={version}" + (f" ; {marker}" if marker else "")
    return " \\\n".join(
        [
            head,
            f"    --hash=sha256:{hashlib.sha256(data).hexdigest()}",
            f"    --hash=sha512:{hashlib.sha512(data).hexdigest()}",
        ]
    )


MAIN = (
    lock.HEADER
    + lock.DIGEST_LINE
    + "0" * 64
    + "\n"
    + "\n".join(
        [
            _entry("fastapi", "1.0"),
            _entry("pydantic", "2.14.4"),
            _entry("pydantic-core", "2.50.5"),
            _entry("colorama", "0.4.6", "sys_platform == 'win32'"),
        ]
    )
    + "\n"
)
SPEC_LINE = "--require fastapi --cap 'pydantic<2.13' --free pydantic-core"


def _fake_rendered(resolved, minimum=11):
    assert minimum in (8, 11)
    return [_entry(*line.split("==")) for line in resolved.split()]


@pytest.fixture(name="offline")
def _offline(monkeypatch):
    monkeypatch.setattr(lock, "_rendered", _fake_rendered)


def test_a_spec_reads_and_prints_back_the_same():
    spec = lock.parse_spec(SPEC_LINE)
    assert spec == {
        "require": ["fastapi"],
        "cap": ["pydantic<2.13"],
        "free": ["pydantic-core"],
        "python": "3.11",
        "standalone": False,
    }
    assert lock.parse_spec(lock.spec_text(spec)) == spec
    assert lock.spec_text(spec) == SPEC_LINE + " --python 3.11"


@pytest.mark.parametrize(
    "text, problem",
    [
        ("--python 3.11", "at least one --require"),
        ("--require x --python three", "is not 3.N"),
        ("--require x --standalone --cap 'x<2'", "need requirements-lock.txt"),
        ("--require x --frob y", "cannot read '--frob'"),
        ("--require", "cannot read '--require'"),
    ],
)
def test_a_bad_spec_is_refused(text, problem):
    with pytest.raises(lock.LockError, match=problem):
        lock.parse_spec(text)


def test_the_constraints_are_the_main_pins_less_the_caps():
    spec = lock.parse_spec(SPEC_LINE)
    text = lock.derive_constraints(spec, lock.parse(MAIN))
    assert text.splitlines() == [
        "colorama==0.4.6 ; sys_platform == 'win32'",
        "fastapi==1.0",
        "pydantic<2.13",
    ]


def test_the_inputs_digest_follows_the_main_lock_unless_standalone():
    spec = lock.parse_spec(SPEC_LINE)
    assert lock.inputs_digest(spec, MAIN) != lock.inputs_digest(spec, MAIN + "\n")
    alone = lock.parse_spec("--require pyyaml --python 3.8 --standalone")
    assert lock.inputs_digest(alone, MAIN) == lock.inputs_digest(alone, "")


def test_a_rendered_derived_lock_is_current_until_an_input_changes(tmp_path, offline):
    del offline
    spec = lock.parse_spec(SPEC_LINE)
    text = lock.render_derived(spec, "fastapi==1.0 pydantic==2.12.5", MAIN)
    assert "\n# derive: " + SPEC_LINE + " --python 3.11\n" in text
    assert "Versions: requirements-lock.txt's, but for --cap and --free." in text
    assert set(lock.parse(text)) == {("fastapi", "1.0"), ("pydantic", "2.12.5")}
    path = tmp_path / "requirements-lock-x.txt"
    path.write_text(text, encoding="utf-8")
    assert not lock.check_derived(path, MAIN)
    assert "was not derived" in lock.check_derived(path, MAIN + "\n")[0]
    path.write_text(text.replace("--free pydantic-core ", ""), encoding="utf-8")
    assert "was not derived" in lock.check_derived(path, MAIN)[0]
    path.write_text(text.replace("--require fastapi", "--frob x"), encoding="utf-8")
    assert "cannot read" in lock.check_derived(path, MAIN)[0]


def test_derive_resolves_with_the_constraints_and_writes_the_lock(
    tmp_path, monkeypatch, offline
):
    del offline
    seen = {}

    def resolve(source, python, constraints):
        seen["source"] = source.read_text(encoding="utf-8")
        seen["python"] = python
        seen["constraints"] = constraints.read_text(encoding="utf-8")
        return "fastapi==1.0 pydantic==2.12.5"

    main = tmp_path / "requirements-lock.txt"
    main.write_text(MAIN, encoding="utf-8")
    monkeypatch.setattr(lock, "LOCK", main)
    monkeypatch.setattr(lock, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(lock, "resolve", resolve)
    out = tmp_path / "installer" / "alpine" / "requirements-lock-alpine.txt"
    out.parent.mkdir(parents=True)
    assert lock.main(["derive", str(out), *SPEC_LINE.replace("'", "").split()]) == 0
    assert seen == {
        "source": "fastapi\n",
        "python": "3.11",
        "constraints": lock.derive_constraints(
            lock.parse_spec(SPEC_LINE), lock.parse(MAIN)
        ),
    }
    assert not lock.check_derived(out, MAIN)
    assert lock.derived_locks(tmp_path) == [out]


def test_a_standalone_lock_has_no_constraints(tmp_path, monkeypatch, offline):
    del offline
    seen = []
    monkeypatch.setattr(lock, "LOCK", tmp_path / "missing-is-fine-standalone.txt")
    (tmp_path / "missing-is-fine-standalone.txt").write_text(MAIN, encoding="utf-8")
    monkeypatch.setattr(lock, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(
        lock, "resolve", lambda s, p, c: seen.append((p, c)) or "pyyaml==6.0.3"
    )
    out = tmp_path / "requirements-lock-canary.txt"
    lock.derive(out, lock.parse_spec("--require pyyaml --python 3.8 --standalone"))
    assert seen == [("3.8", None)]
    assert "Versions: the newest that fit." in out.read_text(encoding="utf-8")
    assert not lock.check_derived(out, "anything")


def test_only_locks_with_a_derive_line_are_derived(tmp_path):
    (tmp_path / "requirements-lock.txt").write_text(MAIN, encoding="utf-8")
    (tmp_path / "requirements-lock-pip.txt").write_text(MAIN, encoding="utf-8")
    derived = tmp_path / "canary" / "requirements-lock-canary.txt"
    derived.parent.mkdir()
    derived.write_text("# x\n# derive: --require a\n", encoding="utf-8")
    assert lock.derived_locks(tmp_path) == [derived]


def test_the_repository_derived_locks_are_current():
    main = (ROOT / "requirements-lock.txt").read_text(encoding="utf-8")
    found = lock.derived_locks()
    assert found, "no derived lock found"
    for path in found:
        assert not lock.check_derived(path, main), path


def test_resolve_passes_the_python_and_the_constraints(tmp_path, monkeypatch):
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv)
        Path(argv[argv.index("-o") + 1]).write_text("x==1\n", encoding="utf-8")

    monkeypatch.setattr(lock, "CACHE", tmp_path)
    monkeypatch.setattr(lock, "_uv", lambda: Path("uv"))
    monkeypatch.setattr(lock.subprocess, "run", run)
    assert lock.resolve(tmp_path / "in.txt", "3.8", tmp_path / "c.txt") == "x==1\n"
    argv = calls[0]
    assert argv[argv.index("--python-version") + 1] == "3.8"
    assert argv[argv.index("--constraint") + 1] == str(tmp_path / "c.txt")


def test_installable_takes_the_lowest_python():
    wheel = "pyyaml-6.0.3-cp39-cp39-macosx_11_0_arm64.whl"
    assert lock.installable(wheel, 8)
    assert not lock.installable(wheel)


def test_not_installed_leaves_out_what_this_python_has(tmp_path, capsys):
    have = sorted(lock.installed_names())
    assert "pytest" in have
    main = tmp_path / "requirements-lock.txt"
    main.write_text(
        MAIN + _entry("pytest", "1.0") + "\n" + _entry("zz-never-installed", "1.0"),
        encoding="utf-8",
    )
    out = tmp_path / "pins.txt"
    assert lock.main(["not-installed", str(out), str(main)]) == 0
    kept = {name for name, _ in lock.parse(out.read_text(encoding="utf-8"))}
    assert "pytest" not in kept
    assert "zz-never-installed" in kept
    assert {"fastapi", "colorama", "pydantic", "pydantic-core"} - set(have) <= kept
    assert "the lock less what is installed" in capsys.readouterr().out


def test_the_script_still_runs_on_python_3_8_syntax():
    """The canary's macOS postinstall runs verify on Apple's Python 3.9
    (and any 3.8+): no newer syntax in the script."""
    source = (ROOT / "scripts" / "requirements_lock.py").read_text(encoding="utf-8")
    ast.parse(source, "requirements_lock.py", feature_version=(3, 8))


def test_an_installed_project_pip_would_replace_keeps_its_pin(tmp_path):
    """OpenBSD: py3-idna is older than the idna floor, so pip replaces it;
    its pin must stay or --require-hashes has no digest for it."""
    main = tmp_path / "requirements-lock.txt"
    main.write_text(MAIN + _entry("pytest", "1.0") + "\n", encoding="utf-8")
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps({"install": [{"metadata": {"name": "PyTest", "version": "1.0"}}]}),
        encoding="utf-8",
    )
    plain_out, pins = tmp_path / "plain.txt", tmp_path / "pins.txt"
    assert lock.main(["not-installed", "--plain", str(plain_out), str(main)]) == 0
    assert "pytest==" not in plain_out.read_text(encoding="utf-8")
    assert "--hash" not in plain_out.read_text(encoding="utf-8")
    assert (
        lock.main(["not-installed", "--report", str(report), str(pins), str(main)]) == 0
    )
    kept = {name for name, _ in lock.parse(pins.read_text(encoding="utf-8"))}
    assert "pytest" in kept
    assert lock.replaced_names(report) == {"pytest"}
