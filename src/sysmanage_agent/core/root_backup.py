# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backup files and storage the agent makes, owns or protects as root,
through its root helper (server ROADMAP 28.24).

The sudoers files used to grant bare ``install``, ``chown``, ``chmod`` and
``find`` (and ``tee`` into the BSD key directory): the agent's account could
write, give away or open up any file as root.  An agent that elevates
through sudo (doas) now asks its root helper (``sysmanage-agent-helper``,
installer/common/agent-helper-backup) for each by what it is -- a file of a
family it installs (the content in the request), restate-proxy's drop-in and
key owner, the BSD key directory, a storage repository's peek, sweep, owner
and protection (the last two inside the server's signed prepare), a cloud
backup directory -- and the helper does the work itself.  A root agent (and
a test) keeps its direct path, which the callers own.

Each function answers ``None`` (done) or why not, as text for a report,
unless it says otherwise.
"""

from typing import Any, Dict, Optional, Tuple

from src.sysmanage_agent.core import root_helper

# A recursive owner change of a fresh repository is quick; a protect runs
# chattr / setfacl.
STORAGE_TIMEOUT = 600


def use_helper() -> bool:
    """These go through the root helper (sudo / doas, helper installed)."""
    return root_helper.available()


def _outcome(answer: Dict[str, Any]) -> Optional[str]:
    return None if answer.get("ok") else root_helper.reason(answer)


async def put_file(path: str, content: str) -> Optional[str]:
    """``content`` installed root-owned at ``path`` (op ``file_put``): the
    helper picks the mode by the file's family."""
    return _outcome(
        await root_helper.request({"op": "file_put", "path": path, "content": content})
    )


async def proxy_unit_user(account: str) -> Optional[str]:
    """restate-proxy's systemd drop-in: it runs as ``account``."""
    return _outcome(
        await root_helper.request({"op": "proxy_unit_user", "account": account})
    )


async def proxy_key_owner(account: str) -> Optional[str]:
    """restate-proxy's key (/etc/restate/proxy.key) given to ``account``."""
    return _outcome(
        await root_helper.request({"op": "proxy_key_owner", "account": account})
    )


async def key_dir() -> Optional[str]:
    """The BSD key directory made if missing, root's 0755."""
    return _outcome(await root_helper.request({"op": "key_dir_mode"}))


async def storage_peek(repository: str) -> Tuple[int, str, str]:
    """``(code, out, err)`` as ``storage_prepare.peek_argv``'s find answered
    it: a placeholder line when the repository holds anything."""
    answer = await root_helper.request({"op": "storage_peek", "repository": repository})
    if not answer.get("ok"):
        return 1, "", root_helper.reason(answer)
    if not answer.get("exists"):
        return 1, "", f"{repository}: No such file or directory"
    return 0, "" if answer.get("empty") else "entry\n", ""


async def storage_sweep(repository: str) -> Optional[str]:
    """The stale zero-byte pre-flight files at the top of a repository."""
    return _outcome(
        await root_helper.request({"op": "storage_sweep", "repository": repository})
    )


async def storage_init_owner(
    repository: str, account: str, signed: Dict[str, Any]
) -> Optional[str]:
    """What ``restate init`` made, the account's (signed prepare)."""
    payload = {"op": "storage_init_owner", "repository": repository,
               "account": account, **signed}  # fmt: skip
    return _outcome(await root_helper.request(payload, timeout=STORAGE_TIMEOUT))


async def storage_protect(
    repository: str, account: str, signed: Dict[str, Any]
) -> Optional[str]:
    """The repository ``root:<account>`` 0770 and append-only (signed
    prepare)."""
    payload = {"op": "storage_protect", "repository": repository,
               "account": account, **signed}  # fmt: skip
    return _outcome(await root_helper.request(payload, timeout=STORAGE_TIMEOUT))


async def cloud_account_dir(path: str) -> Optional[str]:
    """A cloud backup directory made if missing, the agent's own, 0750."""
    return _outcome(
        await root_helper.request({"op": "cloud_account_file", "path": path})
    )
