# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""installer/common/ensure-venv.sh (2026-11-24): the .deb / .rpm install
scripts deleted the agent's venv and rebuilt it from PyPI, so on an
air-gapped host an upgrade left no agent.  A complete venv is kept now,
and a rebuild that cannot finish never touches the current one."""

import ensurepip
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parent.parent / "installer" / "common" / "ensure-venv.sh"
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="a POSIX install script",
)


def _app(tmp_path, requirements):
    app = tmp_path / "opt"
    app.mkdir()
    (app / "requirements-prod.txt").write_text(requirements, encoding="utf-8")
    venv.EnvBuilder(with_pip=True).create(app / ".venv")
    (app / ".venv" / "marker").write_text("the old environment", encoding="utf-8")
    return app


def _run(app):
    env = dict(os.environ, PIP_NO_INDEX="1", PIP_FIND_LINKS=str(app / "nowhere"))
    return subprocess.run(["sh", str(SCRIPT), str(app), sys.executable], capture_output=True,
                          text=True, env=env, timeout=600, check=False)  # fmt: skip


def test_a_complete_packaged_venv_is_kept(tmp_path):
    app = _app(tmp_path, "pip>=1\n# a comment\n")
    done = _run(app)
    assert done.returncode == 0 and "kept" in done.stdout
    assert (app / ".venv" / "marker").exists()


def test_a_rebuild_that_cannot_reach_any_index_leaves_the_old_venv(tmp_path):
    app = _app(tmp_path, "websockets-not-installed-anywhere>=1\n")
    done = _run(app)
    assert done.returncode == 0
    assert "current environment is kept" in done.stderr
    assert (app / ".venv" / "marker").read_text(
        encoding="utf-8"
    ) == "the old environment"
    assert not (app / ".venv.new").exists()


def _locks(app):
    """The locks the package ships (ROADMAP 28.28), pinning the pip the venv
    already has: satisfied, so nothing is downloaded or hash-checked."""
    pinned = f"pip=={ensurepip.version()} \\\n    --hash=sha256:{'0' * 64}\n"
    for name in ("requirements-lock.txt", "requirements-lock-pip.txt"):
        (app / name).write_text(pinned, encoding="utf-8")
    return pinned


def _stamp(app, requirements, vendor=()):
    """What ensure-venv.sh writes into a venv it built (ROADMAP 28.35)."""
    if vendor:
        (app / "vendor").mkdir(exist_ok=True)
        for name in vendor:
            (app / "vendor" / name).write_text("", encoding="utf-8")
    listing = "".join(f"{name}\n" for name in sorted(vendor))
    real = os.path.realpath(sys.executable)
    text = f"{requirements}{listing}{real}\n"
    done = subprocess.run(
        ["cksum"], input=text, capture_output=True, text=True, check=True
    )
    (app / ".venv" / ".sysmanage-build").write_text(done.stdout, encoding="utf-8")


def test_a_venv_built_from_the_wheels_it_ships_is_kept(tmp_path):
    requirements = "pip>=1\n"
    app = _app(tmp_path, requirements)
    _stamp(app, requirements + _locks(app), vendor=("pip-1-py3-none-any.whl",))
    done = _run(app)
    assert done.returncode == 0 and "kept" in done.stdout, done.stderr


def test_a_changed_lock_rebuilds_the_venv(tmp_path):
    # Same floors, same wheel names: a new pin in the lock still rebuilds.
    requirements = "pip>=1\n"
    app = _app(tmp_path, requirements)
    _stamp(app, requirements + "old-lock==1\n", vendor=("pip-1-py3-none-any.whl",))
    _locks(app)
    done = _run(app)
    assert "rebuilt" in done.stdout, done.stderr


def test_without_its_locks_nothing_is_installed_unpinned(tmp_path):
    # No lock shipped: no pip install may run without --require-hashes, so
    # the rebuild fails and the current environment is kept.
    requirements = "pip>=1\n"
    app = _app(tmp_path, requirements)
    _stamp(app, "something else\n", vendor=("pip-1-py3-none-any.whl",))
    done = _run(app)
    assert "current environment is kept" in done.stderr
    assert (app / ".venv" / "marker").exists()


def test_the_vendor_lock_is_used_with_the_vendored_wheels():
    text = SCRIPT.read_text(encoding="utf-8")
    assert '--require-hashes -r "$VENDOR_LOCK"' in text
    assert 'VENDOR_LOCK="$APP_DIR/requirements-lock-vendor.txt"' in text


def test_a_venv_built_from_older_wheels_is_rebuilt(tmp_path):
    # Same requirement floors, newer wheels in the package (a security fix):
    # the install-time venv must not be kept with the old ones.
    requirements = "pip>=1\n"
    app = _app(tmp_path, requirements)
    _stamp(app, requirements + _locks(app), vendor=("pip-1-py3-none-any.whl",))
    (app / "vendor" / "pip-1-py3-none-any.whl").rename(
        app / "vendor" / "pip-2-py3-none-any.whl"
    )
    done = _run(app)
    assert "building a new one" in done.stdout and "rebuilt" in done.stdout, done.stderr
    assert not (app / ".venv" / "marker").exists()  # the new venv replaced it
    assert (app / ".venv" / ".sysmanage-build").exists()  # and is stamped
    again = _run(app)
    assert "kept" in again.stdout, again.stderr  # stamped right: no second rebuild
