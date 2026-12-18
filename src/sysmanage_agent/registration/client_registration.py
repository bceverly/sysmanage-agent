# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Client registration module for SysManage Agent.
Handles initial registration and periodic re-registration with the server.
"""

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, Optional

from sqlalchemy import text

from src.database.base import get_db_session
from src.database.host_identity import kept_host_token
from src.database import registration_nonce
from src.database.models import HostApproval
from src.security.certificate_store import default_store
from src.i18n import _
from src.sysmanage_agent.communication import sealed_rest, tls_report
from src.sysmanage_agent.core import backoff
from src.sysmanage_agent.collection.hardware_collection import HardwareCollector
from src.sysmanage_agent.core.agent_privileges import privilege_mode, privilege_report
from src.sysmanage_agent.core.agent_utils import is_running_privileged
from src.sysmanage_agent.core.capabilities import (
    build_capability_report,
    release_upgrade_section,
)
from src.sysmanage_agent.core.capability_probes import (
    build_excluded_from_env,
    detect_suppressed,
    host_properties,
    host_switched_off,
    sandbox_kind,
)
from src.sysmanage_agent.core.version import get_agent_version
from src.sysmanage_agent.collection.os_info_collection import OSInfoCollector
from src.sysmanage_agent.collection.software_inventory_collection import (
    SoftwareInventoryCollector,
)
from src.sysmanage_agent.collection.user_access_collection import UserAccessCollector
from src.sysmanage_agent.communication.network_utils import NetworkUtils
from src.sysmanage_agent.core.server_endpoint import ServerEndpoint

try:
    import aiohttp

    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False
    print(_("⚠️  WARNING: aiohttp not available, registration will be skipped"))


# Registration fields that are secrets: logged as present, never as values.
# Every field used to be logged verbatim -- the registration key and the
# enrollment token included, despite the comments promising otherwise.
SECRET_REGISTRATION_FIELDS = (
    "registration_key",
    "enrollment_token",
    "auto_approve_token",
    "registration_nonce",
    "reenroll_code",
)


def _loggable(registration: Dict[str, Any]) -> Dict[str, Any]:
    """``registration`` with the secret fields' values replaced."""
    return {
        key: ("<redacted>" if key in SECRET_REGISTRATION_FIELDS and value else value)
        for key, value in registration.items()
    }


class ClientRegistration:
    """Handles client registration with the SysManage server."""

    def __init__(self, config_manager):
        self.config = config_manager
        self.logger = logging.getLogger(__name__)
        self.registered = False
        self.registration_data: Optional[Dict[str, Any]] = None
        # Phase 19 capability advertisement.  A callable returning the live
        # command-handler map, wired by the agent AFTER MessageProcessor is
        # constructed (this object is built first, so it cannot be a ctor arg).
        # Left None in tests and for any caller that has no agent -- the field
        # is then simply omitted rather than guessed at, because advertising a
        # capability set we cannot verify is worse than advertising none.
        self.capability_provider = None

        # Initialize component modules
        self.hardware_collector = HardwareCollector()
        self.os_info_collector = OSInfoCollector()
        self.network_utils = NetworkUtils(config_manager)
        self.user_access_collector = UserAccessCollector()
        self.software_inventory_collector = SoftwareInventoryCollector()

        # Load existing authentication data from database
        self._load_stored_auth_data()

    def _get_registration_key_from_config(self) -> Optional[str]:
        """Read the optional Phase 8.1 registration key from config.
        Wraps the config getter so the registration code path doesn't
        couple directly to the YAML key name."""
        try:
            return self.config.get_registration_key()
        except AttributeError:
            # Older config-manager builds don't have the helper.  Treat
            # the absent key as "no registration key configured" rather
            # than crashing -- back-compat with pre-Phase-8.1 deployments.
            return None

    def _get_enrollment_token_from_config(self) -> Optional[str]:
        """Read the optional Phase 13.1 tenant enrollment token from config.
        Wraps the config getter so the registration code path doesn't couple
        directly to the YAML key name, and tolerates older config-manager
        builds that lack the helper (back-compat)."""
        try:
            return self.config.get_enrollment_token()
        except AttributeError:
            return None

    def _create_basic_registration_dict(
        self, hostname: str, ipv4: str, ipv6: str
    ) -> Dict[str, Any]:
        """Create basic registration dictionary structure."""
        return {
            "message_type": "registration_request",
            "message_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": hostname,
            "fqdn": hostname,  # For compatibility with server's Host model
            "ipv4": ipv4,
            "ipv6": ipv6,
            "active": True,  # Mark as active when registering
        }

    def get_capability_report(self) -> Optional[Dict[str, Any]]:
        """Capability report for this build, or None when it cannot be derived.

        Never fabricates: with no provider wired there is no way to know what
        this build routes, and an invented set would defeat the point of the
        feature.  Failure to build one is logged and treated the same way --
        registration must not fail because capability reporting did.
        """
        if self.capability_provider is None:
            return None
        try:
            handlers = self.capability_provider()
            # Advertise what this HOST can deliver, not merely what was built:
            # every build ships initialize_bhyve, including on Linux.
            suppressed = detect_suppressed(
                handlers,
                build_excluded={
                    **build_excluded_from_env(),
                    **host_switched_off(self.config),
                },
                privilege=privilege_mode(),
                sandbox=sandbox_kind(),
            )
            return build_capability_report(
                handlers,
                suppressed,
                self.config,
                host_properties(),
                privilege_report(),
                release_upgrade_section(),
            )
        except Exception:  # pylint: disable=broad-except
            self.logger.warning(
                "Could not build the agent capability report; registering "
                "without it.  The server will treat this host as unknown-"
                "capability rather than limited.",
                exc_info=True,
            )
            return None

    def get_basic_registration_info(self) -> Dict[str, Any]:
        """Get minimal system information for initial registration."""
        hostname = self.network_utils.get_hostname()
        ipv4, ipv6 = self.network_utils.get_ip_addresses()
        basic_info = self._create_basic_registration_dict(hostname, ipv4, ipv6)

        # Add script execution capability
        script_exec_enabled = self.config.is_script_execution_enabled()
        basic_info["script_execution_enabled"] = script_exec_enabled

        # Add privileged status - whether agent is running as root/admin
        is_privileged = is_running_privileged()
        basic_info["is_privileged"] = is_privileged

        # Add enabled shells from configuration
        enabled_shells = self.config.get_allowed_shells()
        basic_info["enabled_shells"] = enabled_shells

        # Add agent version
        basic_info["agent_version"] = get_agent_version()

        # Phase 19: advertise what this build can actually do, derived from the
        # live command-handler map so "advertised" and "dispatchable" cannot
        # drift apart.  The server gates dispatch on it and flags a host whose
        # set is a strict subset of the baseline as limited.
        capabilities = self.get_capability_report()
        if capabilities is not None:
            basic_info["agent_capabilities"] = capabilities

        # Add auto-approve token if configured (used for automatic host approval
        # during child host creation)
        auto_approve_token = self.config.get_auto_approve_token()
        if auto_approve_token:
            basic_info["auto_approve_token"] = auto_approve_token
            self.logger.info("Including auto_approve_token in registration data")

        # Phase 8.1: pre-shared registration key.  When supplied via
        # config (security.registration_key), the server validates it
        # against the RegistrationKey table and enrolls the host into
        # the matching access group with optional auto-approval.
        registration_key = self._get_registration_key_from_config()
        if registration_key:
            basic_info["registration_key"] = registration_key
            # Log presence only -- never the value or its length, both of
            # which leak information about the secret.
            self.logger.info("Including registration_key in registration data")

        # Server Phase 22: the same random value on every attempt, so a retry
        # whose first reply was lost still gets this host's credential.
        basic_info["registration_nonce"] = registration_nonce.get_or_create()

        # Phase 13.1: tenant enrollment token.  When supplied via config
        # (security.enrollment_token), a multi-tenant server validates +
        # consumes it, creates this host's record in the token's tenant
        # database, and binds host->tenant.  Single-tenant servers ignore it.
        enrollment_token = self._get_enrollment_token_from_config()
        if enrollment_token:
            basic_info["enrollment_token"] = enrollment_token
            # Log presence only -- never the value or its length.
            self.logger.info("Including enrollment_token in registration data")

        # 2026-11-24: an administrator's one-time code to take over this
        # host's existing record (a rebuild; its agent database is gone).
        try:
            reenroll_code = self.config.get_reenroll_code()
        except AttributeError:
            reenroll_code = None
        if isinstance(reenroll_code, str) and reenroll_code:
            basic_info["reenroll_code"] = reenroll_code
            self.logger.info("Including reenroll_code in registration data")

        # Debug logging
        logger = logging.getLogger(__name__)
        logger.info("=== AGENT REGISTRATION DEBUG ===")
        logger.info("Script execution enabled from config: %s", script_exec_enabled)
        logger.info(
            "Basic info script_execution_enabled: %s",
            basic_info["script_execution_enabled"],
        )
        logger.info("Is privileged: %s", is_privileged)
        logger.info("Enabled shells: %s", enabled_shells)
        # Safe: the second argument is the boolean ``token is not
        # None``, never the token value itself -- only the presence
        # check is logged.  Semgrep's Pro rule pattern-matches on
        # several keywords ("token", "credential", "secret", etc.) in
        # the format string regardless of what's actually substituted,
        # so suppress here with the fully-qualified rule id.
        # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
        logger.info(
            "Auto-approve credential supplied: %s",
            auto_approve_token is not None,
        )
        logger.info("=================================")

        return basic_info

    def get_os_version_info(self) -> Dict[str, Any]:
        """Get comprehensive OS version information as separate data."""
        return self.os_info_collector.get_os_version_info()

    def get_fips_mode_info(self) -> Dict[str, Any]:
        """Get the host's FIPS compliance-mode posture (Phase 14.4)."""
        return self.os_info_collector.get_fips_mode_info()

    def get_hardware_info(self) -> Dict[str, Any]:
        """Get comprehensive hardware information formatted for database storage."""
        return self.hardware_collector.get_hardware_info()

    def get_user_access_info(self) -> Dict[str, Any]:
        """Get comprehensive user and group access information."""
        return self.user_access_collector.get_access_info()

    def get_software_inventory_info(self) -> Dict[str, Any]:
        """Get comprehensive software inventory information."""
        return self.software_inventory_collector.get_software_inventory()

    def get_system_info(self) -> Dict[str, Any]:
        """Get comprehensive system information (legacy method for compatibility)."""
        basic_info = self.get_basic_registration_info()
        os_info = self.get_os_version_info()

        # Merge basic_info and os_info
        system_info = {**basic_info, **os_info}

        # Explicitly set these fields to ensure they're always present
        system_info["script_execution_enabled"] = (
            self.config.is_script_execution_enabled()
        )
        # Not in the registration POST: the server's registration model
        # forbids fields it does not know, so an older server would refuse
        # the agent (as agent_capabilities once did, 2026-08-11).
        system_info["script_approval_required"] = (
            self.config.is_script_approval_required()
        )
        system_info["is_privileged"] = is_running_privileged()
        system_info["enabled_shells"] = self.config.get_allowed_shells()

        # Add auto-approve token if configured
        auto_approve_token = self.config.get_auto_approve_token()
        if auto_approve_token:
            system_info["auto_approve_token"] = auto_approve_token

        # Phase 13.1: include the stored host_id so a multi-tenant server can
        # route this host's inventory to its TENANT database (the host record
        # was created there at registration).  ``get_host_id`` returns None on
        # the very first registration cycle (no id yet) -- that path is the HTTP
        # /host/register call, which creates the id -- so this only attaches once
        # the host is registered, exactly where tenant routing needs it.
        host_id = self.get_host_id()
        if host_id:
            system_info["host_id"] = host_id

        return system_info

    async def register_with_server(self, send_nonce: bool = True) -> bool:
        """
        Register the client with the SysManage server.

        ``send_nonce``: False on the one retry made when a server older than
        idempotent registration rejects the field (422).

        Returns:
            True if registration successful, False otherwise
        """
        if not AIOHTTP_AVAILABLE:
            self.logger.warning(_("aiohttp not available, skipping registration"))
            self.registered = True  # Pretend we're registered for now
            return True

        # Registration is unauthenticated, like login.
        registration_url = ServerEndpoint(self.config).rest_url("/api/host/register")

        # Use minimal registration data
        basic_info = self.get_basic_registration_info()
        if not send_nonce:
            basic_info.pop("registration_nonce", None)

        self.logger.info("Attempting to register with server at %s", registration_url)
        self.logger.info("=== Minimal Registration Data Being Sent ===")
        for key, value in _loggable(basic_info).items():
            self.logger.info("  %s: %s", key, value)
        self.logger.info("=== End Registration Data ===")

        try:
            # SECURITY: this block used to disable certificate verification
            # UNCONDITIONALLY -- check_hostname=False and verify_mode=CERT_NONE
            # were set regardless of ``verify_ssl``, with a comment claiming it
            # was "for development".  Registration is the agent's FIRST contact
            # with the server and is unauthenticated, so it is the single worst
            # request to leave unverified: anyone in the path could impersonate
            # the server and enroll the host into their own fleet.
            #
            # It now uses the shared context, which verifies by default, honors
            # ca_bundle for TLS-inspecting proxies, and only disables
            # verification when an administrator explicitly asks for it.
            endpoint = ServerEndpoint(self.config)
            async with aiohttp.ClientSession(**endpoint.session_kwargs()) as session:
                # Ask before sending anything: a server that refuses
                # classical key exchange must not receive this host's
                # details over a classical connection (28.18).
                refused = await tls_report.probe(session, endpoint)
                if refused:
                    self.logger.error(refused)
                    return False
                return await self._post_registration(
                    session, endpoint, basic_info, send_nonce
                )

        except (
            Exception
        ) as error:  # Catch all since aiohttp.ClientError might not be available
            self.logger.error(_("Error during registration: %s"), error)
            return False

    async def _post_registration(
        self, session, endpoint, basic_info, send_nonce
    ) -> bool:
        """The registration request itself, on an already-probed session.

        Inside the post-quantum seal where the server can open it: the reply
        carries this host's token, and the request its enrollment token."""
        owner = SimpleNamespace(config=self.config, cert_store=default_store())
        status, response_data = await sealed_rest.call(
            owner, session, endpoint, "/api/host/register", basic_info
        )
        if status in [200, 201] and isinstance(response_data, dict):
            self.registration_data = response_data
            self.registered = True

            # Store authentication data in database
            host_id = response_data.get("id")
            host_token = response_data.get("host_token")
            if host_id:
                self._store_auth_data(
                    host_id,
                    host_token,
                    response_data.get("approval_status") or "pending",
                )

            self.logger.info(
                "Successfully registered with server. Host ID: %s",
                host_id,
            )
            return True
        if status == 409:
            # Host already exists - this is OK
            self.logger.info("Host already registered with server")
            self.registered = True
            return True
        error_text = json.dumps(response_data)
        if status == 422 and send_nonce and "registration_nonce" in error_text:
            # A server older than idempotent registration forbids the
            # unknown field: register without it, as before.
            self.logger.info(
                "Server does not accept registration_nonce; registering without it"
            )
            return await self.register_with_server(send_nonce=False)
        self.logger.error(
            _("Registration failed with status %s: %s"), status, error_text
        )
        return False

    async def register_with_retry(self, forever: bool = False) -> bool:
        """
        Register with server, backing off between attempts.

        Each wait is fully jittered and doubles up to five minutes (server
        Phase 22.1): a flat interval had a fleet that failed together retry
        together.  ``forever`` (the agent's startup) ignores
        ``client.max_registration_retries``: giving up meant exiting into the
        service manager's flat 10 s restart, a fixed-interval retry loop for
        the whole fleet while the server was down.

        Returns:
            True when registration succeeds; False when the configured attempts
            are used up (never with ``forever``).
        """
        retry_interval = self.config.get_registration_retry_interval()
        max_retries = -1 if forever else self.config.get_max_registration_retries()

        attempt = 0
        while max_retries == -1 or attempt < max_retries:
            attempt += 1

            self.logger.info(
                "Registration attempt %s%s",
                attempt,
                # pylint: disable-next=consider-using-f-string
                (" of %s" % max_retries if max_retries != -1 else ""),
            )

            if await self.register_with_server():
                return True

            if max_retries != -1 and attempt >= max_retries:
                self.logger.error(
                    _("Failed to register after %s attempts"), max_retries
                )
                return False

            delay = backoff.full_jitter(retry_interval, attempt - 1)
            self.logger.warning(
                _("Registration failed, retrying in %s seconds..."), round(delay)
            )
            await asyncio.sleep(delay)

        return False

    def is_registered(self) -> bool:
        """Check if client is currently registered."""
        return self.registered

    def get_registration_data(self) -> Optional[Dict[str, Any]]:
        """Get the registration response data."""
        return self.registration_data

    def get_host_id(self) -> Optional[str]:
        """Get the host ID from registration data or stored data."""
        if self.registration_data:
            host_id = self.registration_data.get("id")
            return str(host_id) if host_id is not None else None

        # Try to get from stored authentication data
        return self._get_stored_host_id()

    def get_host_token(self) -> Optional[str]:
        """Get the host token from registration data or stored data."""
        if self.registration_data:
            host_token = self.registration_data.get("host_token")
            return str(host_token) if host_token is not None else None

        # Try to get from stored authentication data
        return self._get_stored_host_token()

    def _load_stored_auth_data(self) -> None:
        """Load stored authentication data from database on startup."""
        try:
            with get_db_session() as session:
                # Identity, whatever the approval (registration_manager
                # get_stored_host_id says why).
                approval = (
                    session.query(HostApproval)
                    .filter(HostApproval.host_id.isnot(None))
                    .first()
                )

                if approval and approval.host_id:
                    # Create registration data from stored authentication
                    self.registration_data = {
                        "id": str(approval.host_id),
                        "host_token": approval.host_token,
                    }
                    self.registered = True
                    self.logger.info(
                        "Loaded stored authentication: Host ID %s", approval.host_id
                    )
                else:
                    self.logger.debug("No stored authentication data found")
        except Exception as error:
            self.logger.error(_("Error loading stored auth data: %s"), error)

    def _store_auth_data(
        self,
        host_id: str,
        host_token: Optional[str],
        approval_status: str = "pending",
    ) -> None:
        """Store authentication data in database, with the approval status
        the server reported (it used to be stored as "approved" whatever the
        server said, so a pending host's agent believed it was approved)."""
        try:
            with get_db_session() as session:
                # Keep the token we already hold for this host when the reply
                # omits it (the server returns it only to the registration
                # that created the host).
                host_token = host_token or kept_host_token(session, host_id)
                # DELETE ALL ROWS - no questions asked
                session.execute(text("DELETE FROM host_approval"))

                # Now insert ONE AND ONLY ONE record
                approval = HostApproval(
                    host_id=host_id,
                    host_token=host_token,
                    approval_status=approval_status,
                )
                session.add(approval)
                session.commit()
                self.logger.info("Stored authentication data for host_id: %s", host_id)
        except Exception as error:
            self.logger.error(_("Error storing auth data: %s"), error)

    def _get_stored_host_id(self) -> Optional[str]:
        """Get host_id from database."""
        try:
            with get_db_session() as session:
                # Identity, whatever the approval (registration_manager
                # get_stored_host_id says why).
                approval = (
                    session.query(HostApproval)
                    .filter(HostApproval.host_id.isnot(None))
                    .first()
                )
                return str(approval.host_id) if approval and approval.host_id else None
        except Exception as error:
            self.logger.error(_("Error getting stored host_id: %s"), error)
            return None

    def _get_stored_host_token(self) -> Optional[str]:
        """Get host_token from database."""
        try:
            with get_db_session() as session:
                # Identity, whatever the approval (registration_manager
                # get_stored_host_id says why).
                approval = (
                    session.query(HostApproval)
                    .filter(HostApproval.host_id.isnot(None))
                    .first()
                )
                return approval.host_token if approval else None
        except Exception as error:
            self.logger.error(
                _("Error retrieving stored approval data: %s"), type(error).__name__
            )
            self.logger.debug("Error details: %s", str(error))
            return None
