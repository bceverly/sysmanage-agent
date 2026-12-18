# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Configuration management for SysManage Agent.
Reads YAML configuration files and provides configuration data.
"""

import logging
import os
from typing import Any, Dict, Optional

import yaml

from src.i18n import _


class ConfigManager:  # pylint: disable=too-many-public-methods
    """Manages configuration for the SysManage Agent."""

    def __init__(self, config_file: str = "sysmanage-agent.yaml"):
        # Initialize logger
        self.logger = logging.getLogger(__name__)

        # Determine config file path with security priority
        self.config_file = self._determine_config_path(config_file)
        self.config_data: Dict[str, Any] = {}
        self.load_config()

    def _determine_config_path(self, default_filename: str) -> str:
        """
        Determine configuration file path with security priority.

        Priority order (security-first):
        1. If absolute path provided (e.g., for tests), use it directly
        2. Platform-specific system config location
        3. ./sysmanage-agent.yaml (local config)
        4. Fallback to provided filename for backward compatibility
        """
        # If absolute path provided (tests, explicit config), use it directly
        if os.path.isabs(default_filename):
            return default_filename

        # Platform-specific system config paths
        if os.name == "nt":  # Windows
            system_config = r"C:\ProgramData\SysManage\sysmanage-agent.yaml"
        else:  # Unix-like (Linux, macOS, BSD)
            system_config = "/etc/sysmanage-agent.yaml"

        local_config = "./sysmanage-agent.yaml"

        # Security-first priority: system config takes precedence over local config
        if os.path.exists(system_config):
            return system_config
        if os.path.exists(local_config):
            return local_config
        if os.path.exists(default_filename):
            # Backward compatibility - warn but allow
            return default_filename
        # Default to system location for error message clarity
        return system_config

    def load_config(self) -> None:
        """Load configuration from YAML file."""
        if not os.path.exists(self.config_file):
            if os.name == "nt":  # Windows
                expected_locations = r"C:\ProgramData\SysManage\sysmanage-agent.yaml or ./sysmanage-agent.yaml"
            else:  # Unix-like
                expected_locations = (
                    "/etc/sysmanage-agent.yaml or ./sysmanage-agent.yaml"
                )

            raise FileNotFoundError(
                _("Configuration file '%s' not found. Expected locations: %s")
                % (self.config_file, expected_locations)
            )

        try:
            with open(self.config_file, "r", encoding="utf-8") as file:
                self.config_data = yaml.safe_load(file) or {}
        except yaml.YAMLError as error:
            raise ValueError(
                _("Invalid YAML in configuration file: %s") % error
            ) from error
        except Exception as error:
            raise RuntimeError(
                _("Failed to load configuration file: %s") % error
            ) from error

    def get(self, key_path: str, default: Any = None) -> Any:
        """
        Get configuration value using dot notation.

        Args:
            key_path: Dot-separated path to the configuration key (e.g., 'server.hostname')
            default: Default value if key is not found

        Returns:
            Configuration value or default
        """
        keys = key_path.split(".")
        value = self.config_data

        try:
            for key in keys:
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default

    def get_server_config(self) -> Dict[str, Any]:
        """Get server configuration section."""
        return self.get("server", {})

    def get_client_config(self) -> Dict[str, Any]:
        """Get client configuration section."""
        return self.get("client", {})

    def get_logging_config(self) -> Dict[str, Any]:
        """Get logging configuration section."""
        return self.get("logging", {})

    def get_websocket_config(self) -> Dict[str, Any]:
        """Get WebSocket configuration section."""
        return self.get("websocket", {})

    def get_i18n_config(self) -> Dict[str, Any]:
        """Get internationalization configuration section."""
        return self.get("i18n", {})

    def get_server_url(self) -> str:
        """Build the complete server WebSocket URL."""
        # Delegated so there is exactly one implementation of "where is the
        # server".  This used to be a fourth hand-rolled copy, complete with its
        # own 8000 default that matched no shipped config.
        from src.sysmanage_agent.core.server_endpoint import (  # noqa: PLC0415
            ServerEndpoint,
        )

        return ServerEndpoint(self).websocket_url()

    def get_server_rest_url(self) -> str:
        """Build the complete server REST API base URL (including /api)."""
        from src.sysmanage_agent.core.server_endpoint import (  # noqa: PLC0415
            ServerEndpoint,
        )

        api_path = self.get_server_config().get("api_path", "/api")
        return ServerEndpoint(self).rest_url(api_path)

    def get_hostname_override(self) -> Optional[str]:
        """Get hostname override if specified."""
        return self.get("client.hostname_override")

    def get_registration_retry_interval(self) -> int:
        """Get registration retry interval in seconds."""
        return self.get("client.registration_retry_interval", 30)

    def get_max_registration_retries(self) -> int:
        """Get maximum registration retry attempts."""
        return self.get("client.max_registration_retries", 10)

    def get_log_level(self) -> str:
        """Get logging level."""
        return self.get("logging.level", "INFO")

    def get_log_file(self) -> Optional[str]:
        """Get log file path if specified."""
        return self.get("logging.file")

    def get_log_format(self) -> str:
        """Get log format string."""
        return self.get(
            "logging.format", "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )

    def get_log_levels(self) -> str:
        """Get pipe-separated logging levels configuration."""
        return self.get("logging.level", "INFO|WARNING|ERROR|CRITICAL")

    def get_log_native(self) -> bool:
        """Whether to also log to the OS-native sink (journald/syslog/eventlog)."""
        return bool(self.get("logging.native", False))

    def get_log_native_target(self) -> str:
        """Native log target: auto|journald|syslog|eventlog|none."""
        return self.get("logging.native_target", "auto")

    def get_log_native_identifier(self) -> str:
        """Identifier/tag used for native log entries."""
        return self.get("logging.native_identifier", "sysmanage-agent")

    def get_log_syslog_host(self) -> Optional[str]:
        """Remote syslog host for native_target=syslog_remote (Phase 14.5)."""
        return self.get("logging.syslog_host", None)

    def get_log_syslog_port(self) -> Optional[int]:
        """Remote syslog port (defaults to 514 in the handler when unset)."""
        return self.get("logging.syslog_port", None)

    def get_log_syslog_facility(self) -> Optional[str]:
        """Remote syslog facility name (e.g. ``local0``); defaults to ``user``."""
        return self.get("logging.syslog_facility", None)

    def get_log_syslog_protocol(self) -> Optional[str]:
        """Remote syslog transport: ``udp`` (default) or ``tcp``."""
        return self.get("logging.syslog_protocol", None)

    def should_auto_reconnect(self) -> bool:
        """Check if WebSocket should auto-reconnect."""
        return self.get("websocket.auto_reconnect", True)

    def get_reconnect_interval(self) -> int:
        """Get WebSocket reconnection interval in seconds."""
        return self.get("websocket.reconnect_interval", 5)

    def get_ping_interval(self) -> int:
        """Get WebSocket ping interval in seconds."""
        return self.get("websocket.ping_interval", 30)

    def get_language(self) -> str:
        """Get configured language/locale."""
        return self.get("i18n.language", "en")

    def should_verify_ssl(self) -> bool:
        """Check if SSL certificates should be verified."""
        return self.get("server.verify_ssl", True)

    def get_update_check_interval(self) -> int:
        """Get update check interval in seconds."""
        return self.get("client.update_check_interval", 3600)  # Default 1 hour

    def get_package_collection_interval(self) -> int:
        """Get package collection interval in seconds."""
        return self.get("client.package_collection_interval", 86400)  # Default 24 hours

    def is_package_collection_enabled(self) -> bool:
        """Check if automatic package collection is enabled."""
        return self.get("client.package_collection_enabled", True)

    def is_package_collection_at_startup_enabled(self) -> bool:
        """Check if package collection should run at startup."""
        return self.get("client.package_collection_at_startup", True)

    def get_script_execution_config(self) -> Dict[str, Any]:
        """Get script execution configuration section."""
        return self.get("script_execution", {})

    def is_script_execution_enabled(self) -> bool:
        """``script_execution.enabled``, as the agent enforces it: only a
        real yes (``true``, or a quoted "true"/"yes"/"on"/"1") is on.  The
        value reported to the server at registration and in heartbeats is
        this one, never the raw text (28.2)."""
        enabled = _real_yes(self.get("script_execution.enabled", False))
        if hasattr(self, "logger"):
            self.logger.debug("Script execution enabled: %s", enabled)
        return enabled

    def get_script_execution_timeout(self) -> int:
        """Get script execution timeout in seconds."""
        return self.get("script_execution.timeout", 300)

    def get_allowed_shells(self) -> list:
        """``script_execution.allowed_shells``: the shells the server offers
        for this host (reported as ``enabled_shells``).  Not a limit the agent
        enforces: it runs a script in any shell of its fixed supported list."""
        return self.get("script_execution.allowed_shells", ["bash", "sh"])

    def get_max_script_timeout(self) -> int:
        """Get maximum allowed script timeout in seconds."""
        return self.get("script_execution.max_timeout", 3600)

    def is_quarantine_of_system_paths_allowed(self) -> bool:
        """``quarantine.allow_system_paths``: this host lets an operator
        quarantine a file under a system location (/etc, /usr, C:\\Windows
        ...).  Read only from this file: no server message sets it."""
        return self.get("quarantine.allow_system_paths", False) is True

    def is_config_management_enabled(self) -> bool:
        """``config_management.enabled``: this host applies configuration
        profiles (Ansible playbooks, DSC documents, Puppet/Salt/Chef specs).
        On when absent, so existing installs keep working; anything but a
        real yes turns it off.  Read only from this file: no server message
        sets it."""
        value = self.get("config_management.enabled", True)
        if isinstance(value, str):
            return value.strip().lower() in ("true", "yes", "on", "1")
        return value is True

    def is_script_approval_required(self) -> bool:
        """``script_execution.security.require_approval``: only a real yes is
        on.  When on, the agent refuses a script that carries no approval."""
        return _real_yes(self.get("script_execution.security.require_approval", False))

    def get_auto_approve_token(self) -> Optional[str]:
        """
        Get auto-approval token if configured.

        This token is used for automatic host approval during child host
        creation. The server generates a UUID and sends it to the agent
        with the create_child_host command. The agent stores it in the
        child host's configuration, and when the child host registers,
        it sends the token back for server-side validation.

        Returns:
            UUID token string if configured, None otherwise
        """
        return self.get("auto_approve.token")

    def get_registration_key(self) -> Optional[str]:
        """
        Get the pre-shared registration key if configured (Phase 8.1).

        When set, the agent includes this key in its initial /host/register
        POST.  The server validates against the RegistrationKey table and
        -- if the key is valid and ``auto_approve=True`` -- skips the manual
        approval gate and enrolls the host into the key's access group.

        Read from ``security.registration_key`` in the YAML config.

        Returns:
            The registration-key string if configured, None otherwise.
        """
        return self.get("security.registration_key")

    def get_reenroll_code(self) -> Optional[str]:
        """The one-time code an administrator issued with "Allow re-enroll"
        (``security.reenroll_code``): it lets this machine take over an
        existing host's record -- a rebuilt or reinstalled host whose agent
        database is gone -- instead of being refused for not holding the
        host's credential.  Single use; harmless once spent."""
        code = self.get("security.reenroll_code")
        return str(code).strip() if code else None

    def get_enrollment_token(self) -> Optional[str]:
        """
        Get the tenant enrollment token if configured (Phase 13.1).

        When set, the agent includes this token in its initial /host/register
        POST.  On a multi-tenant server the token both authorizes the
        registration and selects which tenant the host enrolls into -- the
        server creates the host's record in that tenant's database and binds
        host->tenant.  Ignored by single-tenant (OSS) servers.

        Read from ``security.enrollment_token`` in the YAML config.

        Returns:
            The enrollment-token string if configured, None otherwise.
        """
        token = self.get("security.enrollment_token")
        if token is None:
            for path in _misplaced_keys(self.config_data, "enrollment_token"):
                self.logger.warning(
                    _(
                        "enrollment_token found at '%s' is ignored; it must be "
                        "under the top-level 'security' section"
                    ),
                    path,
                )
        return token


def _real_yes(value: Any) -> bool:
    """True only for a real yes: ``true`` in the YAML, or a quoted
    "true"/"yes"/"on"/"1" (what script_approval enforces)."""
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "on", "1")
    return value is True


def _misplaced_keys(data: Any, key: str, prefix: str = "") -> list:
    """Dotted paths of every ``key`` anywhere in ``data``."""
    found = []
    if isinstance(data, dict):
        for name, value in data.items():
            path = f"{prefix}{name}"
            if name == key:
                found.append(path)
            found.extend(_misplaced_keys(value, key, path + "."))
    return found
