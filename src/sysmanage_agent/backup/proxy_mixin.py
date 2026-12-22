# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate-proxy on both sides of a policy (server ROADMAP 25.5).

A mixin for :class:`BackupOperations`; see ``proxy_access`` for what is sent
and why.  The backed-up host makes its tokens and reports their hashes; the
storage host writes and removes the grants that name them, and audits the
proxy.  Nothing here ever logs or reports a token.
"""

import asyncio
import json
import logging
import os
import platform
import shutil
import time
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.backup import host_mount
from src.sysmanage_agent.backup import proxy_access as access
from src.sysmanage_agent.backup import proxy_service as service

logger = logging.getLogger(__name__)
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.core import root_backup

# Alpine: restate's OpenRC script for the proxy (restate packaging/openrc).
OPENRC_SERVICE = "restate-proxy"
OPENRC_INIT = "/etc/init.d/restate-proxy"
PROXY_BINARIES = (
    "/usr/local/sbin/restate-proxy",
    "/usr/local/bin/restate-proxy",
    "/usr/sbin/restate-proxy",
    "/usr/bin/restate-proxy",
)


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def _read_bytes(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def proxy_binary() -> Optional[str]:
    found = shutil.which("restate-proxy")
    return found or next((p for p in PROXY_BINARIES if os.path.exists(p)), None)


def _account_exists(account: str) -> bool:
    """The backup account's user AND group are on this host (POSIX)."""
    try:
        import grp  # pylint: disable=import-outside-toplevel
        import pwd  # pylint: disable=import-outside-toplevel

        pwd.getpwnam(account)
        grp.getgrnam(account)
        return True
    except (ImportError, KeyError):
        return False


class BackupProxyMixin:
    """The proxy's tokens, grants and audit, for BackupOperations."""

    async def _apply_proxy(
        self, policy: Dict[str, Any], features: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Make this side's proxy files match the policy; what the configure
        reply (and the policy's saved state) says of them."""
        if policy["role"] == "host":
            return await self._apply_host_proxy(policy, features)
        if policy["role"] == "storage" and policy.get("proxy") is not None:
            return await self._apply_grants(policy, features)
        return {}

    async def _apply_host_proxy(
        self, policy: Dict[str, Any], features: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Tokens of this host's own for the proxy: made once, kept root's
        alone, reported only as hashes.  Removed when this restate cannot
        read through a proxy (a host policy without one is refused)."""
        policy_id = policy["policy_id"]
        proxy = policy.get("proxy")
        if not proxy or not contract.reads_remote(features):
            await self._remove_root_files(
                access.token_path(policy_id), access.ca_path(policy_id),
                access.token_path(policy_id, previous=True),
            )  # fmt: skip
            self._drop_next_token(policy_id)
            return {}
        saved = self._load("policies.json").get(policy_id) or {}
        tokens: Dict[str, str] = {}
        made = await self._host_current_token(policy_id, proxy, saved, tokens)
        await self._host_previous_token(policy_id, proxy, saved, tokens)
        if proxy.get("ca"):
            await self._install_root_file(proxy["ca"], access.ca_path(policy_id))
        else:
            await self._remove_root_files(access.ca_path(policy_id))
        # ``proxy_token_made`` stays here: saved with the policy, never sent.
        return {"proxy_tokens": tokens, "proxy_token_made": made}

    async def _remove_root_files(self, *paths: str) -> None:
        for path in paths:
            if os.path.exists(path):
                await self._remove_root_file(path)

    async def _host_current_token(
        self,
        policy_id: str,
        proxy: Dict[str, Any],
        saved: Dict[str, Any],
        tokens: Dict[str, str],
    ) -> Optional[float]:
        """The host's current token, kept (and rotated when due) or made:
        its hash into ``tokens``; returns when it was made."""
        path = access.token_path(policy_id, False)
        known = (saved.get("proxy_tokens") or {}).get("current")
        if known and os.path.exists(path):
            tokens["current"] = known
            made = saved.get("proxy_token_made") or int(time.time())
            turned = await self._rotate_token(policy_id, path, proxy, made)
            made = turned.pop("made", made)
            tokens.update(turned)
            return made
        token = access.new_token()
        await self._install_root_file(token, path, mode="600")
        tokens["current"] = access.token_sha256(token)
        self._drop_next_token(policy_id)
        return int(time.time())

    async def _host_previous_token(
        self,
        policy_id: str,
        proxy: Dict[str, Any],
        saved: Dict[str, Any],
        tokens: Dict[str, str],
    ) -> None:
        """The token for the previous target's proxy, while there is one."""
        path = access.token_path(policy_id, True)
        if not proxy.get("previous_url"):
            await self._remove_root_files(path)
            return
        known = (saved.get("proxy_tokens") or {}).get("previous")
        if known and os.path.exists(path):
            tokens["previous"] = known
            return
        token = access.new_token()
        await self._install_root_file(token, path, mode="600")
        tokens["previous"] = access.token_sha256(token)

    # --- token rotation (25.5) ----------------------------------------------
    #
    # A token older than ROTATE_AFTER_SECONDS gets a next one, kept in the
    # agent's own state (0600) and reported only as its hash; the server
    # grants it beside the current one, and once the storage host has
    # acknowledged that grant it says so (``granted``).  Only then does the
    # host install it as its token: it never uses a token the proxy would
    # refuse, so no backup fails in between (2026-11-13: the old way, a
    # token remade at once, was refused for the seconds before the grant).

    def _next_token_path(self, policy_id: str) -> str:
        return os.path.join(self._backup_dir(), "next-tokens", f"{policy_id}.token")

    def _drop_next_token(self, policy_id: str) -> None:
        path = self._next_token_path(policy_id)
        if os.path.exists(path):
            os.unlink(path)

    def _keep_next_token(self, policy_id: str, token: str) -> None:
        path = self._next_token_path(policy_id)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as out:
            out.write(token)

    async def _rotate_token(
        self, policy_id: str, path: str, proxy: Dict[str, Any], made: float
    ) -> Dict[str, Any]:
        """What the rotation adds to this configure's token report:
        ``next`` while one waits for its grant, the new ``current`` once
        granted (with ``made``, when it was, for the agent's own record), or
        nothing.  ``made``: when the current token was made."""
        waiting = (_read_text(self._next_token_path(policy_id)) or "").strip()
        if waiting:
            digest = access.token_sha256(waiting)
            if digest not in (proxy.get("granted") or []):
                return {"next": digest}
            await self._install_root_file(waiting, path, mode="600")
            self._drop_next_token(policy_id)
            return {"current": digest, "made": int(time.time())}
        if (
            not isinstance(made, (int, float))
            or time.time() - made < access.ROTATE_AFTER_SECONDS
        ):
            return {}
        token = access.new_token()
        self._keep_next_token(policy_id, token)
        return {"next": access.token_sha256(token)}

    async def _apply_grants(
        self, policy: Dict[str, Any], features: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Write this host's grants; remove the ones this agent wrote for the
        target whose client the target no longer has.  Bandwidth lines go in
        only when this host's restate-proxy reads them."""
        proxy = policy["proxy"]
        limits = access.limits_supported(features)
        written = []
        for grant in proxy["grants"]:
            text = access.render_grant(
                access.grant_repository(policy, grant), grant, proxy["target_id"],
                limits=limits, rekey=access.rekey_supported(features),
            )  # fmt: skip
            path = access.grant_path(grant["client"])
            if _read_text(path) != text:
                await self._install_root_file(text, path)
            written.append(grant["client"])
        removed = []
        for path in access.stale_grants(
            proxy["target_id"], proxy["clients"], os.listdir, _read_text
        ):
            await self._remove_root_file(path)
            removed.append(os.path.basename(path)[: -len(".conf")])
        return {
            "proxy_grants": {"written": written, "removed": removed},
            **await self._apply_proxy_service(policy),
        }

    # --- the proxy as a service (backup/proxy_service.py) -----------------

    async def _apply_proxy_service(self, policy: Dict[str, Any]) -> Dict[str, Any]:
        """Run restate-proxy as the repositories' account, with its
        certificate; what the configure reply says of it (``proxy_csr`` when
        a certificate is wanted)."""
        proxy = policy["proxy"]
        account = policy.get("service_account") or "restate"
        if proxy_binary() is None:
            return {"proxy_service": "not_installed"}
        if not _account_exists(account):
            # Running it as a user that is not there crash-loops the unit and
            # leaves its key root's (lab, 2026-11-24): set nothing up until
            # the operator has made the account (the storage page says so).
            logger.warning(
                "restate-proxy not set up: the backup account %s does not exist",
                account,
            )
            return {"proxy_service": "no_account"}
        changed = await self._run_proxy_as(account)
        out: Dict[str, Any] = {}
        await self._apply_proxy_conf(proxy.get("post_quantum_tls"))
        if proxy.get("cert"):
            renewed, csr = await self._apply_proxy_cert(proxy["cert"], account)
            changed = changed or renewed
            if csr:
                out["proxy_csr"] = csr
        if os.path.exists(access.PROXY_KEY):
            # Every configure: a key installed while the account was missing,
            # or re-owned by hand, is the account's again (idempotent).
            await self._own_proxy_key(account)
        if os.path.exists(access.PROXY_CERT) and os.path.exists(access.PROXY_KEY):
            await self._start_proxy_service(restart=changed)
            out["proxy_service"] = "started"
        return out

    async def _apply_proxy_conf(self, mode: Optional[str]) -> None:
        """Write restate-proxy's settings file (restate 5.3.0.0) when the
        server sent a mode; the proxy reloads it itself, no restart."""
        if mode is None:
            return
        text = access.render_proxy_conf(mode)
        if _read_text(access.PROXY_CONF) != text:
            await self._install_root_file(text, access.PROXY_CONF)
            logger.info("restate-proxy: post_quantum_tls = %s", mode)

    async def _apply_proxy_cert(self, cert: Dict[str, Any], account: str):
        """Install the certificate the server signed for this host's pending
        key, or ask for one; ``(installed something, request or None)``."""
        pending_path = service.pending_path(self._backup_dir())
        pending = service.load_key(_read_text(pending_path))
        pem = cert["pem"]
        if pem and pending is not None and service.same_key(pending, pem):
            await self._install_root_file(
                service.key_pem(pending), access.PROXY_KEY, mode="600"
            )
            await self._own_proxy_key(account)
            await self._install_root_file(pem, access.PROXY_CERT)
            os.unlink(pending_path)
            return True, None
        installed = _read_text(access.PROXY_CERT)
        if not cert["renew"] and (not pem or installed == pem):
            return False, None
        # Wanted: a new one, or the server holds one this host has no key
        # for (it is issued again for the key this host does hold).
        if pending is None:
            self._ensure_dirs()
            pending = service.new_key()
            service.write_private(pending_path, service.key_pem(pending))
        return False, service.csr_pem(pending, cert["name"])

    async def _own_proxy_key(self, account: str) -> None:
        """restate-proxy's key, the account's: through the root helper where
        there is one (no chown through sudo since 28.24)."""
        if root_backup.use_helper():
            error = await root_backup.proxy_key_owner(account)
            if error:
                logger.warning("restate-proxy key not given to %s: %s", account, error)
            return
        await self._run(self._privileged(
            ["chown", f"{account}:{account}", access.PROXY_KEY]))  # fmt: skip

    async def _install_drop_in(self, account: str, text: str) -> None:
        """restate-proxy's drop-in: the helper builds it from the account
        alone (a unit file of the agent's text would be root)."""
        if root_backup.use_helper():
            error = await root_backup.proxy_unit_user(account)
            if error:
                raise PermissionError(error)
            return
        await self._install_root_file(text, service.DROP_IN)

    def _proxy_systemd(self) -> bool:
        return platform.system() == "Linux" and host_mount.systemd_running()

    async def _run_proxy_as(self, account: str) -> bool:
        """Run the proxy as the repositories' account; True when that changed,
        so a proxy already running (the package starts it as its own user)
        is restarted -- ``start`` leaves a running one as it is, and it then
        cannot read the repositories (lab, 2026-11-20: Permission denied on
        an off-site copy, with an operator's CA and so no certificate change
        to force the restart)."""
        if self._proxy_systemd():
            text = service.drop_in(account)
            if _read_text(service.DROP_IN) != text:
                await self._install_drop_in(account, text)
                await self._run(self._privileged(["systemctl", "daemon-reload"]))
                return True
        elif platform.system() == "FreeBSD":
            code, out, _err = await self._run(["sysrc", "-n", "restate_proxy_user"])
            changed = code != 0 or out.strip() != account
            await self._run(
                self._privileged(["sysrc", *service.freebsd_settings(account)])
            )
            return changed
        return False

    async def _start_proxy_service(self, restart: bool) -> None:
        if self._proxy_systemd():
            await self._run(self._privileged(["systemctl", "enable", service.UNIT]))
            action = "restart" if restart else "start"
            await self._run(self._privileged(["systemctl", action, service.UNIT]))
        elif platform.system() == "FreeBSD":
            await self._run(self._privileged(["sysrc", "restate_proxy_enable=YES"]))
            action = "restart" if restart else "start"
            await self._run_daemon_start(
                self._privileged(["service", service.FREEBSD_SERVICE, action])
            )
        elif self._proxy_openrc():
            # Alpine (28.16 D12).  restate's init script runs the proxy as
            # its own restate-proxy account (command_user is fixed there), so
            # the run-as account cannot be set from here.
            await self._run(self._privileged(["rc-update", "add", OPENRC_SERVICE]))
            action = "restart" if restart else "start"
            await self._run_daemon_start(
                self._privileged(["rc-service", OPENRC_SERVICE, action])
            )

    @staticmethod
    def _proxy_openrc() -> bool:
        return (
            platform.system() == "Linux"
            and not host_mount.systemd_running()
            and os.path.exists(OPENRC_INIT)
        )

    async def _storage_findings(
        self, policy: Dict[str, Any], audited: Optional[Dict[str, Any]] = None
    ) -> Optional[List[Dict[str, Any]]]:
        """The whole storage audit of one repository: the append-only set-up
        and, on a proxy target, the proxy.  Every path that reports an audit
        (configure, each storage job, the daily re-audit) sends this one: the
        later two sent only the first part, so a protect after every capture
        cleared "restate-proxy is not installed" (drill-storage, 2026-11-13).
        None when the audit could not run, so the server keeps what it knew."""
        loop = asyncio.get_running_loop()
        findings = await loop.run_in_executor(
            None, self._audit, audited if audited is not None else policy
        )
        if findings is None:
            return None
        return list(findings) + await self._proxy_audit(policy)

    async def _proxy_audit(self, policy: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The proxy as this host's clients need it: running, its certificate
        good, and each of this host's grants read as the proxy reads it."""
        proxy = policy.get("proxy") or {}
        if not proxy.get("enabled") or not proxy.get("grants"):
            return []
        binary = proxy_binary()
        if binary is None:
            return [{"code": "proxy_running", "level": "error",
                     "params": {"problem": "not_installed"}}]  # fmt: skip
        code, _out, _err = await self._run(["pgrep", "-x", "restate-proxy"])
        findings = [{"code": "proxy_running", "level": "ok" if code == 0 else "error",
                     "params": {} if code == 0 else {"problem": "stopped"}}]  # fmt: skip
        findings.append(access.certificate_finding(_read_bytes(access.PROXY_CERT)))
        code, out, _err = await self._run(
            [binary, "--check-grants", access.GRANTS_DIR, "--json"]
        )
        try:
            checked = json.loads(out) if code in (0, 2) and out else None
        except ValueError:
            checked = None
        findings += access.grant_findings(
            proxy["grants"], checked if isinstance(checked, dict) else None
        )
        return findings
