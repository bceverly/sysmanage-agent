# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What the parity matrix must cover, read from the code itself.

* **Commands**: the keys of the dispatcher's handler map
  (``MessageProcessor._get_command_handlers``), plus ``generic_command``, the
  wrapper ``_dispatch_command`` unwraps before it looks a command up.
* **Collectors**: the periodic reports -- every step of
  ``DataCollector._collect_and_send_periodic_data`` and every background task
  ``main.SysManageAgent._run_agent_tasks`` starts.
* **Refusals**: every string in ``src/sysmanage_agent`` that reads like a
  platform refusal ("Unsupported platform: %s", "not supported", "only
  supported on ..."), so a new one cannot land without a matrix entry.

Nothing here is a hand-kept list: a new handler, step, task or refusal shows up
on the next run, and the CI test fails until the matrix covers it.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

REPO = Path(__file__).resolve().parent.parent
AGENT_SRC = REPO / "src" / "sysmanage_agent"
DATA_COLLECTOR = AGENT_SRC / "communication" / "data_collector.py"
MAIN = REPO / "main.py"
AGENT_UTILS = AGENT_SRC / "core" / "agent_utils.py"

# The dispatcher's own wrapper command: not in the handler map, unwrapped first.
WRAPPER_COMMAND = "generic_command"

REFUSAL = re.compile(
    r"unsupported|not supported|not yet supported|not implemented"
    r"|not available on|only (?:on|supported on)",
    re.IGNORECASE,
)


def commands(handlers) -> List[str]:
    """Every command type the agent accepts."""
    found = set(map(str, handlers))
    if f'"{WRAPPER_COMMAND}"' in AGENT_UTILS.read_text(encoding="utf-8"):
        found.add(WRAPPER_COMMAND)
    return sorted(found)


def _function(tree: ast.AST, name: str) -> ast.AST:
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    raise LookupError(f"{name} not found -- the collector walk is blind")


def _steps(func: ast.AST) -> Iterator[str]:
    """Method names in the ``steps = ((send, message), ...)`` tuple."""
    for node in ast.walk(func):
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Tuple)):
            continue
        if not any(getattr(t, "id", None) == "steps" for t in node.targets):
            continue
        for element in node.value.elts:
            first = element.elts[0] if isinstance(element, ast.Tuple) else None
            if isinstance(first, ast.Attribute):
                yield first.attr


def _tasks(func: ast.AST) -> Iterator[str]:
    """``asyncio.create_task(x.method())`` -> ``method``."""
    for node in ast.walk(func):
        if not (
            isinstance(node, ast.Call)
            and getattr(node.func, "attr", "") == "create_task"
        ):
            continue
        inner = node.args[0] if node.args else None
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
            yield inner.func.attr


def collectors() -> List[str]:
    """Every periodic step and background task, in source order."""
    collector_tree = ast.parse(DATA_COLLECTOR.read_text(encoding="utf-8"))
    main_tree = ast.parse(MAIN.read_text(encoding="utf-8"))
    found = list(_steps(_function(collector_tree, "_collect_and_send_periodic_data")))
    found += list(_tasks(_function(main_tree, "_run_agent_tasks")))
    return list(dict.fromkeys(found))


def _docstrings(tree: ast.AST) -> set:
    ids = set()
    for node in ast.walk(tree):
        kinds = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        body = getattr(node, "body", None) if isinstance(node, kinds) else None
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
        ):
            ids.add(id(body[0].value))
    return ids


def refusal_sites() -> Dict[str, List[int]]:
    """``{"<path under src/sysmanage_agent>::<text>": [line, ...]}`` for every
    string that reads like a refusal (docstrings excluded).  Keyed by text,
    not line, so an unrelated edit above it does not move the key."""
    sites: Dict[str, List[int]] = {}
    for path in sorted(AGENT_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skip = _docstrings(tree)
        rel = path.relative_to(AGENT_SRC).as_posix()
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            if id(node) in skip or not REFUSAL.search(node.value):
                continue
            sites.setdefault(f"{rel}::{node.value}", []).append(node.lineno)
    return {key: sorted(lines) for key, lines in sorted(sites.items())}


def split_site(key: str) -> Tuple[str, str]:
    """``(path, text)`` of a refusal key."""
    path, _sep, text = key.partition("::")
    return path, text
