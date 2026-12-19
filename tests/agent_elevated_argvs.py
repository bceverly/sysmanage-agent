# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every argv the agent's own code hands to sudo, read from the code.

ROADMAP 28.3 narrows each sudoers rule to the forms the agent uses; this is
how the tests know those forms without a hand-kept copy.  It reads src/ (the
syntax tree, nothing is run) and yields each argv literal that reaches the
privileged runner:

* the first argument of ``elevate``, ``run_privileged(_async)``,
  ``run_elevated``, ``escalate_service_cmd`` and the per-module wrappers
  that call ``elevate`` (``_privileged``, ``privileged``, ``elevated``,
  ``_elevated``; ``_pkgin_privileged`` adds the program itself, so its
  ``elevate(["pkgin", *args])`` is the site, sampled in the tests);
* a list built as ``[*_sudo_prefix(), <argv>...]`` (the update applicators);
* a ``(argv, True)`` step (clock_resync: True = run it as root).

A word the code computes (a package name, a unit, a path) is a
:class:`Slot`; a module-level string constant is resolved to its value.
"""

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple, Union

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "sysmanage_agent"

WRAPPERS = {
    "elevate",
    "run_privileged",
    "run_privileged_async",
    "run_elevated",
    "escalate_service_cmd",
    "_privileged",
    "privileged",
    "elevated",
    "_elevated",
}
_PREFIXES = {"_sudo_prefix"}


@dataclass(frozen=True)
class Slot:
    """A word the code computes; ``many`` when it may be several words."""

    many: bool = False

    def __repr__(self) -> str:
        return "<*>" if self.many else "<?>"


Word = Union[str, Slot]


@dataclass(frozen=True)
class Site:
    """One argv literal: where it is, its words, the OS the call names."""

    path: str
    line: int
    words: Tuple[Word, ...]
    system: Optional[str]

    @property
    def where(self) -> str:
        return f"{self.path}:{self.line}"


def _constants(tree: ast.Module) -> Dict[str, str]:
    """Module-level ``NAME = "text"`` assignments."""
    return {
        target.id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def _word(node: ast.AST, constants: Dict[str, str]) -> List[Word]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Name) and node.id in constants:
        return [constants[node.id]]
    if isinstance(node, ast.Starred):
        return [Slot(many=True)]
    return [Slot()]


def _words(node: ast.AST, constants: Dict[str, str]) -> Optional[List[Word]]:
    """The words of an argv expression, or None when it is not a literal."""
    if isinstance(node, ast.List):
        out: List[Word] = []
        for element in node.elts:
            if (
                isinstance(element, ast.Starred)
                and isinstance(element.value, ast.Call)
                and _name(element.value.func) in _PREFIXES
            ):
                continue
            out.extend(_word(element, constants))
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _words(node.left, constants)
        right = _words(node.right, constants)
        if left is None:
            return None
        return left + (right if right is not None else [Slot(many=True)])
    return None


def _name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _system(call: ast.Call) -> Optional[str]:
    for arg in call.args[1:2]:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    return None


def _from_prefix(node: ast.List) -> bool:
    first = node.elts[0] if node.elts else None
    return (
        isinstance(first, ast.Starred)
        and isinstance(first.value, ast.Call)
        and _name(first.value.func) in _PREFIXES
    )


def _sites_in(path: Path) -> Iterator[Site]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constants = _constants(tree)
    rel = str(path.relative_to(ROOT))
    for node in ast.walk(tree):
        found = None
        system = None
        if isinstance(node, ast.Call) and _name(node.func) in WRAPPERS and node.args:
            found = _words(node.args[0], constants)
            system = _system(node)
        elif isinstance(node, ast.List) and _from_prefix(node):
            found = _words(node, constants)
        elif (
            isinstance(node, ast.Tuple)
            and len(node.elts) == 2
            and isinstance(node.elts[1], ast.Constant)
            and node.elts[1].value is True
        ):
            found = _words(node.elts[0], constants)
        if found and isinstance(found[0], str):
            yield Site(rel, node.lineno, tuple(found), system)


def sites() -> List[Site]:
    """Every privileged argv literal under src/sysmanage_agent."""
    out: List[Site] = []
    for path in sorted(SRC.rglob("*.py")):
        out.extend(_sites_in(path))
    return out
