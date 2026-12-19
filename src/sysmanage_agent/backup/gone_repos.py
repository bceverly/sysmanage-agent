# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups of hosts that are gone (server ROADMAP 28.24): list every restate
repository under a storage path, and remove one whole.

Two ``backup_run`` actions on a storage host, under no policy (the hosts
they belong to are gone):

* ``list_repositories`` -- ``restate --json repos PATH``: every repository
  under PATH (restate looks up to 8 levels down, never into a repository,
  never through a symlink, never into a dot-directory) with its identity,
  snapshots, size, whether ``protect`` guards it, the hosts its summaries
  name and the restate-proxy clients granted it; repositories whose removal
  was cut off (``leftovers``); directories it could not read
  (``unreadable``, exit 3: the list may be incomplete -- passed on as
  ``partial``).  Takes no lock: safe during captures.
* ``destroy_repository`` -- restate ``destroy REPO --confirm ID``: nothing is
  removed unless ID is the repository's own identity (from a listing).  The
  client's grant goes first (and restate-proxy is told), then restate
  removes the repository under the prune lock (exit 5 while a capture,
  restore, prune or proxy session holds it: busy, try again).  A repository
  ``protect`` guards is removed only when the server says SysManage
  protected it (``even_protected``).  A ZFS dataset of its own cannot be
  renamed out of the way (a mount point), so restate checks it under the
  lock (``--dry-run``) and the dataset is destroyed whole; a btrfs subvolume
  restate leaves behind is deleted.  A removal cut off before is finished
  from where it stopped.

The agent never builds a command from anything but checked paths and a
32-hex identity; restate itself refuses a proxy URL and a symlink.  An agent
that elevates through sudo goes through its root helper instead, which takes
the repository, identity and ``even_protected`` from the server's signed
command (gone_repos_mixin).
"""

import json
import posixpath
import re
from typing import Any, Callable, Dict, List, Optional

from src.i18n import _

from src.sysmanage_agent.backup import storage_prepare

LIST_ACTION = "list_repositories"
DESTROY_ACTION = "destroy_repository"
ACTIONS = (LIST_ACTION, DESTROY_ACTION)
# What restate renames a repository to while removing it.
STAGING = ".restate-destroying-"
EXIT_OK, EXIT_REFUSED, EXIT_PARTIAL, EXIT_BUSY = 0, 2, 3, 5
MAX_PATH = 1024
STORAGE_ROLE = "storage"

_ID = re.compile(r"^[0-9a-f]{32}\Z")
# No control character: a newline in the name reached restate's argv (28.2).
_NAME = re.compile(r"^[A-Za-z0-9._-][^/\x00-\x1f\x7f]{0,254}\Z")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")

# restate's listing, field by field: what is passed on and its type.
_BOOLS = ("encrypted", "post_quantum", "protected", "append_only")
_INTS = ("format", "snapshots", "bytes", "files", "protected_snapshots",
         "summaries_unread")  # fmt: skip
_TEXTS = ("oldest", "oldest_time", "newest", "newest_time", "newest_host")


class GoneRefused(Exception):
    """A request refused, or a removal restate would not do: ``code``,
    ``retryable`` (busy) and, when part was removed, ``left_at``."""

    def __init__(
        self,
        code: str,
        message: str,
        retryable: bool = False,
        left_at: Optional[str] = None,
    ):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.left_at = left_at


# --- the requests ------------------------------------------------------------


def check_path(value: Any, depth: int = 1) -> str:
    """An absolute, normalized path at least ``depth`` levels down."""
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or len(value) > MAX_PATH
        or "\x00" in value
    ):
        raise GoneRefused("invalid_request", _("The path must be an absolute path."))
    if posixpath.normpath(value) != value or value.startswith("//"):
        raise GoneRefused("invalid_request", _("The path is not normalized."))
    if value == "/" or value.count("/") < depth:
        raise GoneRefused("invalid_request", _("That path is not a storage path."))
    return value


def check_list(params: Dict[str, Any]) -> Dict[str, Any]:
    return {"path": check_path(params.get("path"))}


def check_destroy(params: Dict[str, Any]) -> Dict[str, Any]:
    """The repository (directly under the target's path when one is sent),
    its identity, the policy it was, and whether a protected one may go."""
    repository = check_path(params.get("repository"), depth=2)
    name = posixpath.basename(repository)
    if not _NAME.match(name) or name in (".", ".."):
        raise GoneRefused("invalid_request", _("That path is not a repository."))
    target_path = params.get("target_path")
    if target_path is not None:
        target_path = posixpath.normpath(check_path(target_path))
        if posixpath.dirname(repository) != target_path:
            raise GoneRefused(
                "invalid_request",
                _("The repository is not directly under the target's storage path."),
            )
    repo_id = params.get("repo_id")
    if not isinstance(repo_id, str) or not _ID.match(repo_id):
        raise GoneRefused(
            "invalid_request", _("The repository's identity must be 32 hex digits.")
        )
    policy_id = params.get("policy_id")
    if policy_id is not None and (
        not isinstance(policy_id, str) or not _UUID.match(policy_id)
    ):
        raise GoneRefused("invalid_request", _("The policy id is not valid."))
    return {
        "repository": repository,
        "repo_id": repo_id,
        "policy_id": policy_id,
        "even_protected": params.get("even_protected") is True,
    }


# --- restate's commands --------------------------------------------------------


def repos_argv(restate: str, root: str) -> List[str]:
    return [restate, "--json", "repos", root]


def destroy_argv(
    restate: str,
    repository: str,
    repo_id: str,
    even_protected: bool = False,
    dry_run: bool = False,
) -> List[str]:
    """Options in one fixed order -- a root agent's own command.  An agent
    that elevates through sudo has no sudoers rule for it: its root helper
    builds the same argv itself (installer/common/agent-helper-repos)."""
    options = ["--json"]
    if dry_run:
        options.append("--dry-run")
    if even_protected:
        options.append("--even-protected")
    return [restate, *options, "destroy", repository, "--confirm", repo_id]


def _texts(value: Any) -> Optional[List[str]]:
    if not isinstance(value, list):
        return None
    return [v for v in value if isinstance(v, str)]


def _entry(raw: Any) -> Optional[Dict[str, Any]]:
    """One listed repository, its known fields only."""
    if not isinstance(raw, dict) or not isinstance(raw.get("path"), str):
        return None
    out: Dict[str, Any] = {"path": raw["path"]}
    out["id"] = raw.get("id") if isinstance(raw.get("id"), str) else ""
    for key in _BOOLS:
        out[key] = raw.get(key) is True
    for key in _INTS:
        value = raw.get(key)
        out[key] = value if isinstance(value, int) and value >= 0 else None
    for key in _TEXTS:
        value = raw.get(key)
        out[key] = value if isinstance(value, str) and value else None
    out["hosts"] = _texts(raw.get("hosts")) or []
    out["grants"] = _texts(raw.get("grants"))
    return out


def _pairs(raw: Any, keys) -> List[Dict[str, str]]:
    found = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict) and all(isinstance(item.get(k), str) for k in keys):
            found.append({k: item[k] for k in keys})
    return found


def parse_listing(code: int, out: str, err: str) -> Dict[str, Any]:
    """``restate --json repos``'s answer: exit 0, or 3 (``partial``: some
    directory could not be read).  Exit 2 is a refusal (the root is not a
    readable directory, a URL or a symlink)."""
    if code == EXIT_REFUSED:
        raise GoneRefused("refused", err or _("restate refused to list that path."))
    if code not in (EXIT_OK, EXIT_PARTIAL):
        raise OSError(err or f"restate repos exited {code}")
    try:
        doc = json.loads(out)
    except ValueError as error:
        raise OSError(f"restate repos: {error}") from error
    if not isinstance(doc, dict) or not isinstance(doc.get("repositories"), list):
        raise OSError("restate repos: no repositories in its answer")
    entries = [_entry(raw) for raw in doc["repositories"]]
    return {
        "root": doc.get("root") if isinstance(doc.get("root"), str) else None,
        "grants": doc.get("grants") if isinstance(doc.get("grants"), str) else None,
        "repositories": [e for e in entries if e is not None],
        "leftovers": _pairs(doc.get("leftovers"), ("path", "id")),
        "unreadable": _pairs(doc.get("unreadable"), ("path", "error")),
        "partial": code == EXIT_PARTIAL,
    }


def parse_destroy(code: int, out: str, err: str) -> Dict[str, Any]:
    """``restate --json destroy``'s answer (its JSON comes only on success)."""
    if code == EXIT_BUSY:
        raise GoneRefused("busy", err or _("The repository is in use."), retryable=True)
    if code == EXIT_REFUSED:
        raise GoneRefused("refused", err or _("restate refused to remove it."))
    if code != EXIT_OK:
        raise OSError(err or f"restate destroy exited {code}")
    try:
        doc = json.loads(out)
    except ValueError as error:
        raise OSError(f"restate destroy: {error}") from error
    if not isinstance(doc, dict):
        raise OSError("restate destroy: no answer")
    return doc


# --- deciding what to do --------------------------------------------------------


def _within(path: str, other: str) -> bool:
    return path == other or path.startswith(other.rstrip("/") + "/")


def leftover_for(listing: Dict[str, Any], repo_id: str) -> Optional[str]:
    """Where a cut-off removal of ``repo_id`` left what remains."""
    for item in listing.get("leftovers") or []:
        if item["id"] == repo_id:
            return item["path"]
    return None


def _resumed_leftover(
    listing: Dict[str, Any], repository: str, repo_id: str
) -> Optional[Dict[str, Any]]:
    """The decision to finish a cut-off removal, when what it left is there."""
    for item in listing.get("leftovers") or []:
        if item["path"] == repository or item["id"] == repo_id:
            if item["id"] != repo_id:
                raise GoneRefused("not_that_repository", _(
                    "That is what is left of another repository; nothing was removed."))  # fmt: skip
            return {"path": item["path"], "resumed": True, "gone": False, "entry": None}
    return None


def decide(listing: Dict[str, Any], request: Dict[str, Any]) -> Dict[str, Any]:
    """``{"path", "resumed", "gone", "entry"}`` from a listing of the
    repository's parent; GoneRefused when it may not go."""
    repository, repo_id = request["repository"], request["repo_id"]
    resumed = _resumed_leftover(listing, repository, repo_id)
    if resumed is not None:
        return resumed
    entry = next((e for e in listing["repositories"] if e["path"] == repository), None)
    if entry is None:
        if any(_within(repository, u["path"]) for u in listing.get("unreadable") or []):
            raise GoneRefused("unreadable", _(
                "restate could not look at the repository's directory; nothing was "
                "removed."))  # fmt: skip
        return {"path": repository, "resumed": False, "gone": True, "entry": None}
    if entry["id"] != repo_id:
        raise GoneRefused("not_that_repository", _(
            "The repository there is not the one named; nothing was removed."))  # fmt: skip
    if (entry["protected"] or entry["append_only"]) and not request["even_protected"]:
        raise GoneRefused("protected", _(
            "protect guards this repository and SysManage did not protect it; "
            "nothing was removed."))  # fmt: skip
    return {"path": repository, "resumed": False, "gone": False, "entry": entry}


def kind_of(
    path: str,
    datasets: Dict[str, str],
    is_subvolume: Callable[[str], bool],
    system: str,
) -> Dict[str, Any]:
    """``{"kind", "dataset"}``: a ZFS dataset of its own (a child, never a
    pool's root), a btrfs subvolume, or a plain directory."""
    dataset = datasets.get(path)
    if dataset and "/" in dataset:
        return {"kind": storage_prepare.ZFS, "dataset": dataset}
    if system == "Linux" and is_subvolume(path):
        return {"kind": storage_prepare.BTRFS, "dataset": None}
    return {"kind": storage_prepare.PLAIN, "dataset": None}


def staged_path(repository: str, repo_id: str) -> str:
    """Where restate moves a repository while removing it."""
    return posixpath.join(posixpath.dirname(repository), STAGING + repo_id)


def in_use(policies: Dict[str, Any], repository: str) -> Optional[str]:
    """A repository a storage policy here still uses that lies inside or
    around ``repository`` (one naming exactly it is forgotten with it)."""
    for entry in policies.values():
        if not isinstance(entry, dict):
            continue
        for path in _policy_paths(entry, repository):
            if _overlaps(path, repository):
                return path
    return None


def _policy_paths(entry: Dict[str, Any], repository: str) -> List[Any]:
    """The repositories a policy uses: its previous one, and its own unless
    it is a storage policy naming exactly ``repository``."""
    paths = [(entry.get("previous") or {}).get("repository")]
    if not (
        entry.get("role") == STORAGE_ROLE and entry.get("repository") == repository
    ):
        paths.append(entry.get("repository"))
    return paths


def _overlaps(path: Any, repository: str) -> bool:
    """True for an absolute path inside or around ``repository``."""
    return (
        isinstance(path, str)
        and path.startswith("/")
        and (_within(repository, path) or _within(path, repository))
    )


def naming(policies: Dict[str, Any], repository: str) -> List[str]:
    """The storage policies here whose repository is exactly this one."""
    return sorted(
        policy_id
        for policy_id, entry in policies.items()
        if isinstance(entry, dict)
        and entry.get("role") == STORAGE_ROLE
        and entry.get("repository") == repository
    )


def result_of(
    done: Dict[str, Any], request: Dict[str, Any], kind: str
) -> Dict[str, Any]:
    """What the server is told of a removal."""
    return {
        "repo_id": request["repo_id"],
        "repository": request["repository"],
        "bytes_freed": done.get("bytes") if isinstance(done.get("bytes"), int) else 0,
        "snapshots": done.get("snapshots"),
        "files": done.get("files"),
        "protected_snapshots": done.get("protected_snapshots"),
        "resumed": done.get("resumed") is True,
        "kind": kind,
        "already_gone": False,
    }
