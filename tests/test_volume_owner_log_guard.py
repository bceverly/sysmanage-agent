# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Guard: a Mac's volume owner password never reaches a logger (2026-12-20).

Walks every module under src/ and fails on a logging call (``logger.*``,
``logging.*``, ``self.logger.*``, ``print``) whose arguments name the
command parameter that carries the credential (``volume_owner``, or
``macos_volume_owner.PARAMETER``) -- in any module -- or, in the modules
that handle the password, any of the names that hold it.  The twin of this
test is in sysmanage (tests/test_volume_owner_log_guard.py).
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"
LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
# The modules that hold the password itself.
HANDLERS = {
    "macos_volume_owner.py",
    "volume_owner_crypto.py",
    "update_detection_macos_apply.py",
    # Hands the still-encrypted envelope from update_system to apply_updates.
    "system_update.py",
}
SECRET_NAMES = {"password", "plaintext", "envelope", "credential", "derived"}


def _is_log_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "print"
    if not isinstance(func, ast.Attribute) or func.attr not in LEVELS:
        return False
    owner = func.value
    name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", "")
    return "log" in name.lower()


def _names(node: ast.AST):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            yield sub.id
        elif isinstance(sub, ast.Attribute):
            yield sub.attr
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            yield sub.value


def _findings(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    handler = path.name in HANDLERS
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_log_call(node):
            continue
        for arg in list(node.args[1:]) + [k.value for k in node.keywords]:
            names = set(_names(arg))
            if "volume_owner" in names or "PARAMETER" in names:
                yield f"{path}:{node.lineno} logs the volume owner parameter"
            if handler and names & SECRET_NAMES:
                yield f"{path}:{node.lineno} logs {sorted(names & SECRET_NAMES)}"


def test_no_logger_call_carries_the_volume_owner_password():
    found = []
    for path in sorted(ROOT.rglob("*.py")):
        found.extend(_findings(path))
    assert not found, "\n".join(found)


def test_the_guard_catches_a_leak(tmp_path):
    leak = tmp_path / "macos_volume_owner.py"
    leak.write_text(
        "def f(logger, parameters, password):\n"
        "    logger.info('x %s', parameters.get('volume_owner'))\n"
        "    logger.error('y %s', password)\n"
        "    logger.info('fine %s', 'host')\n",
        encoding="utf-8",
    )
    assert len(list(_findings(leak))) == 2
