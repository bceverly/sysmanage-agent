# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""requirements_lock.py local-lock (ROADMAP 28.28).

The packages for riscv64, ppc64el and s390x carry wheels CI built for those
processors (.github/workflows/riscv64-wheels.yml), which no published digest
names.  ``local-lock`` derives a lock from requirements-lock.txt that adds
each built wheel's SHA-256 and SHA-512 to its project's pin, and refuses a
wheel that is not a locked project at its locked version, so those packages
install with --require-hashes too.  Same file in sysmanage and sysmanage-agent.
"""

import hashlib
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "requirements_lock_local_under_test", ROOT / "scripts" / "requirements_lock.py"
)
lock = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(lock)

PYPI_WHEEL = b"alpha wheel from PyPI"
PYPI_SDIST = b"alpha sdist from PyPI"
BETA_WHEEL = b"beta pure wheel from PyPI"
PIP_WHEEL = b"pip wheel from PyPI"


def _pair(data):
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def _entry(name, version, files, marker=""):
    lines = [f"{name}=={version}" + (f" ; {marker}" if marker else "")]
    for data in files:
        sha256, sha512 = _pair(data)
        lines += [f"    --hash=sha256:{sha256}", f"    --hash=sha512:{sha512}"]
    return " \\\n".join(lines)


def _lock_file(tmp_path, name="requirements-lock.txt", entries=None):
    entries = entries or [
        _entry("Alpha", "1.2", [PYPI_WHEEL, PYPI_SDIST]),
        _entry("beta", "2.0", [BETA_WHEEL], "python_version >= '3.11'"),
    ]
    path = tmp_path / name
    path.write_text("# a lock\n" + "\n".join(entries) + "\n", encoding="utf-8")
    return path


def _wheels(tmp_path, files):
    directory = tmp_path / "wheels"
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    return directory


def test_a_built_wheel_adds_both_of_its_digests_to_its_pin(tmp_path):
    built = b"alpha wheel built for riscv64"
    wheels = _wheels(
        tmp_path,
        {
            "alpha-1.2-cp312-cp312-linux_riscv64.whl": built,
            "beta-2.0-py3-none-any.whl": BETA_WHEEL,
        },
    )
    entries = lock.parse(_lock_file(tmp_path).read_text(encoding="utf-8"))
    derived, problems = lock.local_lock(entries, wheels)
    assert not problems
    assert derived[("alpha", "1.2")]["pairs"] == [
        _pair(PYPI_WHEEL),
        _pair(PYPI_SDIST),
        _pair(built),
    ]
    # A published wheel copied beside them is already pinned: unchanged.
    assert derived[("beta", "2.0")] == entries[("beta", "2.0")]
    # The input is not changed.
    assert len(entries[("alpha", "1.2")]["pairs"]) == 2


def test_prefer_local_keeps_only_the_built_wheels(tmp_path):
    built = b"alpha wheel built for s390x"
    wheels = _wheels(tmp_path, {"alpha-1.2-cp312-cp312-linux_s390x.whl": built})
    entries = lock.parse(_lock_file(tmp_path).read_text(encoding="utf-8"))
    derived, problems = lock.local_lock(entries, wheels, prefer_local=True)
    assert not problems
    assert derived[("alpha", "1.2")]["pairs"] == [_pair(built)]
    assert derived[("beta", "2.0")] == entries[("beta", "2.0")]


def test_a_wheel_at_another_version_is_refused(tmp_path):
    wheels = _wheels(
        tmp_path,
        {
            "alpha-1.3-cp312-cp312-linux_riscv64.whl": b"newer",
            "gamma-1.0-py3-none-any.whl": b"not locked",
        },
    )
    entries = lock.parse(_lock_file(tmp_path).read_text(encoding="utf-8"))
    _, problems = lock.local_lock(entries, wheels)
    assert problems == [
        (
            "alpha-1.3-cp312-cp312-linux_riscv64.whl: alpha 1.3 is not the locked"
            " version (1.2)"
        ),
        "gamma-1.0-py3-none-any.whl: gamma is not in the lock",
    ]


def test_a_file_with_one_pinned_digest_is_refused(tmp_path, monkeypatch):
    wheels = _wheels(tmp_path, {"alpha-1.2-py3-none-any.whl": b"x"})
    entries = lock.parse(_lock_file(tmp_path).read_text(encoding="utf-8"))
    real = lock.hashlib.sha256

    class _Fake:
        def __init__(self, data):
            self.data = data

        def hexdigest(self):
            if self.data == b"x":
                return _pair(PYPI_WHEEL)[0]
            return real(self.data).hexdigest()

    monkeypatch.setattr(lock.hashlib, "sha256", _Fake)
    _, problems = lock.local_lock(entries, wheels)
    assert problems == [
        "alpha-1.2-py3-none-any.whl: only one of its digests is the pinned one"
    ]


def test_the_command_writes_a_lock_verify_and_parse_accept(tmp_path, capsys):
    built = b"alpha wheel built for ppc64le"
    wheels = _wheels(
        tmp_path,
        {
            "alpha-1.2-cp312-cp312-linux_ppc64le.whl": built,
            "beta-2.0-py3-none-any.whl": BETA_WHEEL,
            "pip-26.3.1-py3-none-any.whl": PIP_WHEEL,
        },
    )
    main_lock = _lock_file(tmp_path)
    out = tmp_path / "requirements-lock-wheels.txt"
    assert (
        lock.main(
            ["local-lock", str(wheels), str(out), str(main_lock), "--unlocked", "pip"]
        )
        == 0
    )
    assert "[OK]" in capsys.readouterr().out
    text = out.read_text(encoding="utf-8")
    assert "DO NOT EDIT" in text
    assert "requirements-lock.txt" in text
    # The lock's own format: the entry line, then sha256 / sha512 pairs.
    sha256, sha512 = _pair(built)
    assert (
        f"    --hash=sha256:{sha256} \\\n    --hash=sha512:{sha512}\nbeta==2.0 ;"
        " python_version >= '3.11' \\\n" in text
    )
    parsed = lock.parse(text)
    assert parsed[("alpha", "1.2")]["pairs"][-1] == (sha256, sha512)
    assert parsed[("beta", "2.0")]["marker"] == "python_version >= '3.11'"
    # verify holds every file in the directory to the derived lock.
    pip_lock = _lock_file(
        tmp_path, "requirements-lock-pip.txt", [_entry("pip", "26.3.1", [PIP_WHEEL])]
    )
    assert lock.main(["verify", str(wheels), str(out), str(pip_lock)]) == 0
    # ...and the original lock alone does not vouch for the built wheel.
    assert lock.main(["verify", str(wheels), str(main_lock), str(pip_lock)]) == 1


def test_the_command_writes_nothing_on_a_mismatch(tmp_path, capsys):
    wheels = _wheels(tmp_path, {"alpha-1.1-cp312-cp312-linux_riscv64.whl": b"old"})
    out = tmp_path / "out.txt"
    assert (
        lock.main(["local-lock", str(wheels), str(out), str(_lock_file(tmp_path))]) == 1
    )
    assert not out.exists()
    err = capsys.readouterr().err
    assert "alpha 1.1 is not the locked version (1.2)" in err
    assert "rebuild them at the locked versions" in err


def test_an_empty_directory_gives_the_lock_itself(tmp_path):
    wheels = _wheels(tmp_path, {})
    main_lock = _lock_file(tmp_path)
    out = tmp_path / "out.txt"
    assert lock.main(["local-lock", str(wheels), str(out), str(main_lock)]) == 0
    assert lock.parse(out.read_text(encoding="utf-8")) == lock.parse(
        main_lock.read_text(encoding="utf-8")
    )


def test_the_committed_lock_round_trips():
    """render_entries writes back exactly what parse read from the real lock."""
    text = (ROOT / "requirements-lock.txt").read_text(encoding="utf-8")
    entries = lock.parse(text)
    assert lock.parse(lock.render_entries(entries, "# header\n")) == entries
