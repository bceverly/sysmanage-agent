# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Package caches, measured and (on request) cleaned (ROADMAP 27.8 S5).

Every cleanup reports how much its package manager's cache holds
(``cache_bytes``) and what was done with it (``cache_status``).  Measuring is
the simulation: the sizes of the cached package files are added up and
nothing is changed.  Cleaning (``clean_caches``) runs only in an apply, only
after the removal succeeded, and never in the same operation as a kernel
removal: the removed kernel's packages stay cached until the newer kernel is
proven, so putting the old one back needs no network.

``cache_status``:

* ``unsupported`` -- no cache handling for this package manager (pacman's
  ``-Sc`` keeps what it likes, the BSDs' pkg_add keeps no cache by default,
  and Windows' cleanup already IS its component store);
* ``not_requested`` -- measured only;
* ``planned`` -- a plan that would clean it;
* ``cleaned`` -- cleaned (``cache_bytes`` is what it held before);
* ``kept_kernel_removed`` -- this apply removed an old kernel, so it stays;
* ``skipped`` -- the removal did not succeed (refused, failed or a broken
  boot path), so nothing more was done;
* ``failed`` -- the clean command failed (``cache_error`` is its output); the
  run's own status stays as the removal left it.
"""

import asyncio
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from src.sysmanage_agent.operations import package_cleanup_backends as backends

# Package manager: (cache directories, cached file suffix, walk subdirectories)
CACHES: Dict[str, Tuple[Tuple[str, ...], str, bool]] = {
    # partial/ holds downloads in progress: not walked.
    "apt": (("/var/cache/apt/archives",), ".deb", False),
    "dnf": (("/var/cache/dnf", "/var/cache/libdnf5"), ".rpm", True),
    "zypper": (("/var/cache/zypp/packages",), ".rpm", True),
    "pkg": (("/var/cache/pkg",), ".pkg", True),
}
_BREW_FREE = re.compile(r"would free approximately (\d+(?:\.\d+)?)\s*(B|KB|MB|GB|TB)\b")
# Homebrew's disk_usage_readable divides by 1024 and prints KB / MB / GB.
_BREW_UNITS = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}


def supported(kind: Optional[str]) -> bool:
    return kind in CACHES or kind == "brew"


def cached_bytes(roots: Tuple[str, ...], suffix: str, recursive: bool) -> Optional[int]:
    """Bytes of the ``suffix`` files under ``roots``; symlinks are not
    counted twice (FreeBSD's cache links name.pkg to name-hash.pkg).  None
    when a directory cannot be read."""

    total = 0
    try:
        for root in roots:
            if os.path.isdir(root):
                for folder, _dirs, files in _listing(root, recursive):
                    total += _suffix_bytes(folder, files, suffix)
    except OSError:
        return None
    return total


def _listing(root: str, recursive: bool):
    """``os.walk``'s triples for ``root`` (only its own level unless
    ``recursive``); an unreadable directory raises."""

    def fail(error):
        raise error

    if recursive:
        return os.walk(root, onerror=fail)
    return [(root, [], os.listdir(root))]


def _suffix_bytes(folder: str, files: List[str], suffix: str) -> int:
    """Bytes of the ``suffix`` files in ``folder``, symlinks left out."""
    total = 0
    for name in files:
        path = os.path.join(folder, name)
        if name.endswith(suffix) and not os.path.islink(path):
            total += os.lstat(path).st_size
    return total


def brew_bytes(output: str) -> int:
    """``This operation would free approximately 1.2GB of disk space``."""
    match = _BREW_FREE.search(output or "")
    if not match:
        return 0  # nothing to free: brew prints no estimate
    return int(float(match.group(1)) * _BREW_UNITS[match.group(2)])


async def measure(kind: str, run, backend) -> Optional[int]:
    """The cache's size now; None when it cannot be told."""
    if kind == "brew":
        try:
            code, out = await run(backend._as_owner(  # pylint: disable=protected-access
                ["cleanup", "-s", "--dry-run"]))  # fmt: skip
        except Exception:  # pylint: disable=broad-except
            return None
        return brew_bytes(out) if code == 0 else None
    return await asyncio.to_thread(cached_bytes, *CACHES[kind])


def clean_argv(kind: str, backend) -> List[str]:
    """The command that empties the package cache (packages only)."""
    if kind == "apt":
        return backends.elevated(["apt-get", "clean"], getattr(backend, "system", None))
    if kind == "brew":
        return backend._as_owner(["cleanup", "-s"])  # pylint: disable=protected-access
    argv = {"dnf": ["dnf", "clean", "packages"], "zypper": ["zypper", "-n", "clean"],
            "pkg": ["pkg", "clean", "-ay"]}[kind]  # fmt: skip
    return backends.elevated(argv, backend.system)


def _status_without_cleaning(
    mode: str, clean: bool, result: Dict[str, Any]
) -> Optional[str]:
    """The status when nothing is to be cleaned now, or None to clean."""
    if mode != "apply":
        return "planned" if clean else "not_requested"
    if not clean:
        return "not_requested"
    if result.get("status") != "done":
        return "skipped"
    if any(p.get("reason") == "old_kernel" for p in result.get("packages") or []):
        return "kept_kernel_removed"
    return None


async def cache_step(kind: Optional[str], run, backend, mode: str, clean: bool,
                     result: Dict[str, Any]) -> Dict[str, Any]:  # fmt: skip
    """``cache_bytes`` / ``cache_status`` (and ``cache_error``) for a result."""
    if not supported(kind):
        return {"cache_bytes": None, "cache_status": "unsupported"}
    size = await measure(kind, run, backend)
    status = _status_without_cleaning(mode, clean, result)
    if status:
        return {"cache_bytes": size, "cache_status": status}
    try:
        code, out = await run(clean_argv(kind, backend))
    except Exception as error:  # pylint: disable=broad-except
        code, out = 1, str(error)
    if code != 0:
        return {"cache_bytes": size, "cache_status": "failed",
                "cache_error": (out or "").strip()[-2000:]}  # fmt: skip
    return {"cache_bytes": size, "cache_status": "cleaned"}
