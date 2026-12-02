# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The fleet cleanup policy's say in a package cleanup (ROADMAP 27.8 S5).

A policy may name packages that are never removed (``never_remove``:
fnmatch patterns, matched against a package's name and its base name, so
``tcl*`` also holds ``tcl-8.6.16`` on a BSD) and may turn orphan removal off
(``orphans``: old kernels are still removed).  Both are optional: a cleanup
without them plans exactly what it did before.

Each planned package also carries its installed size (``bytes``) where the
package manager reports one, so the plan can say how much it frees; a size
that cannot be read is left out, never a reason to fail the plan.
"""

import re
from fnmatch import fnmatchcase
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.sysmanage_agent.operations import package_cleanup_backends as backends

MAX_PATTERNS = 200
MAX_PATTERN_LENGTH = 128
_UNITS = {"B": 1, "KIB": 1024, "MIB": 1024**2, "GIB": 1024**3, "TIB": 1024**4}


class Policy:
    """``never_remove`` patterns and whether orphans are removed."""

    def __init__(self, never_remove: Iterable[Any] = (), orphans: bool = True):
        self.never_remove = patterns_from(never_remove)
        self.orphans = orphans

    @classmethod
    def from_parameters(cls, parameters: Dict[str, Any]) -> "Policy":
        orphans = parameters.get("orphans")
        return cls(parameters.get("never_remove") or (),
                   True if orphans is None else bool(orphans))  # fmt: skip

    def never(self, name: str) -> bool:
        """Does a ``never_remove`` pattern hold this package?"""
        if not self.never_remove:
            return False
        names = {name, backends.base_name(name)}
        return any(fnmatchcase(n, p) for n in names for p in self.never_remove)

    def kept_reason(self, name: str, kernel: Optional[str]) -> Optional[str]:
        """Why a package that would otherwise be planned is kept, or None.
        ``kernel`` is the ABI of an old kernel's package (None for an orphan)."""
        if self.never(name):
            return "never_remove"
        if kernel is None and not self.orphans:
            return "orphans_off"
        return None


def patterns_from(value: Any) -> Tuple[str, ...]:
    """Strings only, each at most 128 characters, at most 200 of them."""
    if isinstance(value, str) or not isinstance(value, (list, tuple, set)):
        return ()
    found = [
        p for p in value if isinstance(p, str) and p and len(p) <= MAX_PATTERN_LENGTH
    ]
    return tuple(found[:MAX_PATTERNS])


def split_by_policy(
    items: List[Dict[str, Any]], policy: Optional[Policy]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """``(remove, kept)``: planned items the policy keeps move to ``kept``."""
    if policy is None:
        return list(items), []
    remove, kept = [], []
    for item in items:
        reason = policy.kept_reason(item["name"], item.get("kernel"))
        if reason:
            kept.append({"name": item["name"], "kernel": item.get("kernel"),
                         "reason": reason})  # fmt: skip
        else:
            remove.append(item)
    return remove, kept


def add_sizes(items: List[Dict[str, Any]], sizes: Dict[str, int]) -> None:
    """Give each item its installed size in bytes, where one is known."""
    for item in items:
        size = sizes.get(item["name"])
        if isinstance(size, int) and size >= 0:
            item["bytes"] = size


def reclaimable(items: List[Dict[str, Any]]) -> Optional[int]:
    """The known bytes of ``items``: 0 for none, None when no size is known."""
    if not items:
        return 0
    known = [i["bytes"] for i in items if isinstance(i.get("bytes"), int)]
    return sum(known) if known else None


def dpkg_sizes(output: str) -> Dict[str, int]:
    """``Package\\tStatus\\tInstalled-Size`` rows (KiB) to bytes."""
    sizes: Dict[str, int] = {}
    for line in (output or "").splitlines():
        cells = line.split("\t")
        if len(cells) >= 3 and cells[2].strip().isdigit():
            sizes.setdefault(cells[0], int(cells[2].strip()) * 1024)
    return sizes


def rpm_sizes(output: str) -> Dict[str, int]:
    """``NAME\\tNAME-VERSION-RELEASE.ARCH\\tSIZE`` rows: every full ident, and
    a plain name when only one instance of it is installed."""
    sizes: Dict[str, int] = {}
    by_name: Dict[str, List[int]] = {}
    for line in (output or "").splitlines():
        cells = line.split("\t")
        if len(cells) < 3 or not cells[2].strip().isdigit():
            continue
        size = int(cells[2].strip())
        sizes[cells[1]] = size
        by_name.setdefault(cells[0], []).append(size)
    for name, found in by_name.items():
        if len(found) == 1:
            sizes.setdefault(name, found[0])
    return sizes


_PACMAN_SIZE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B)\s*$")


def human_bytes(text: str) -> Optional[int]:
    """``1.50 MiB`` to bytes (pacman's units)."""
    match = _PACMAN_SIZE.match(text or "")
    if not match:
        return None
    factor = _UNITS.get(match.group(2).upper())
    return int(float(match.group(1)) * factor) if factor else None


def pacman_sizes(output: str) -> Dict[str, int]:
    """``Name`` and ``Installed Size`` from ``pacman -Qi`` (LC_ALL=C)."""
    sizes: Dict[str, int] = {}
    name = None
    for line in (output or "").splitlines():
        label, colon, value = line.partition(":")
        if not colon:
            continue
        label = label.strip()
        if label == "Name":
            name = value.strip()
        elif label == "Installed Size" and name:
            size = human_bytes(value)
            if size is not None:
                sizes[name] = size
    return sizes


def pkg_sizes(output: str) -> Dict[str, int]:
    """FreeBSD ``pkg query '%n\\t%sb'`` rows."""
    sizes: Dict[str, int] = {}
    for line in (output or "").splitlines():
        cells = line.split("\t")
        if len(cells) >= 2 and cells[1].strip().isdigit():
            sizes[cells[0]] = int(cells[1].strip())
    return sizes


async def package_sizes(run, kind: str, names: List[str]) -> Dict[str, int]:
    """Installed sizes of ``names`` for a non-apt backend (``kind`` is its
    name); {} where the package manager has none or the lookup fails."""
    if not names:
        return {}
    if kind in ("dnf", "zypper"):
        argv = ["rpm", "-qa", "--qf",
                "%{NAME}\t%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\t%{SIZE}\n"]  # fmt: skip
        parse = rpm_sizes
    elif kind == "pacman":
        argv, parse = ["env", "LC_ALL=C", "pacman", "-Qi"] + list(names), pacman_sizes
    elif kind == "pkg":
        argv, parse = ["pkg", "query", "%n\t%sb"], pkg_sizes
    else:
        return {}
    try:
        _code, out = await run(argv)
    except Exception:  # pylint: disable=broad-except
        return {}
    # Parsed whatever the exit code: pacman -Qi exits 1 when one name is
    # gone but still describes the others; an error message parses to {}.
    return parse(out or "")
