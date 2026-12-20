# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""This host's command policy: which kinds of command it accepts at all.

``command_policy.allow`` in the agent's configuration file is the host
owner's list of command classes the server may use here.  The file is
root's (the agent's account can read it, never write it), the agent reads
it once at startup, and no message from the server writes it: a server, or
anyone holding its keys, cannot widen it.

    command_policy:
      allow: all                      # the default: everything the edition offers
      # allow: [inventory]            # inventory only
      # allow: [inventory, updates]   # inventory and package updates

The classes, from the commands the agent accepts (``MessageProcessor.
_get_command_handlers``, documented one by one in sysmanage's
security/command-inventory.yaml):

    inventory  read-only collection the server needs to work: always
               accepted, listed or not
    updates    packages, updates, release upgrades, package sources and
               signing keys, agent updates, Ubuntu Pro
    system     services, processes, reboot and shutdown, users and groups,
               hostname, files, certificates, deployment plans, FIPS, swap,
               the clock, the virtualization stubs
    security   malware scans, quarantine and restore, network discovery
    scripts    code the server sends to run: scripts, shell commands,
               command sequences, configuration profiles, custom metrics
               and script deployment plans (``script_execution.enabled``
               must also be on for most of them)
    backups    backups, restores, cloud backups and the off-site copy

Anything that is not a list of known class names is not trusted to mean
"everything": an unreadable value falls back to inventory only, and an
unknown name in a list is ignored.  Both are logged.  A missing setting
means the default, ``all``.

A refused command is answered as refused by policy (``refused``:
``command_policy`` in the result), not as a generic failure, so the server
can show it as such.
"""

import datetime
import logging
from typing import Any, Dict, FrozenSet, Optional

from src.i18n import _

ALL = "all"
INVENTORY = "inventory"
REFUSAL_CODE = "command_policy"
UNCLASSIFIED = "unclassified"
# The capability report's reason for a command this host does not accept
# (core/capability_probes.host_switched_off): the server already shows it as
# "turned off in this host's agent configuration file".
REASON_TURNED_OFF_ON_HOST = "turned_off_on_host"

COMMAND_CLASSES: Dict[str, FrozenSet[str]] = {
    INVENTORY: frozenset(
        {
            "get_system_info",
            "update_os_version",
            "update_hardware",
            "update_user_access",
            "check_updates",
            "check_reboot_status",
            "get_capabilities",
            "collect_available_packages",
            "collect_certificates",
            "collect_roles",
            "collect_processes",
            "collect_compliance_evidence",
            "collect_diagnostics",
            "get_service_status",
            "list_third_party_repositories",
            "run_query_pack",
            "check_virtualization_support",
            "list_child_hosts",
            "list_kvm_networks",
            # 28.4: renews the agent's own client certificate with this
            # server; changes nothing else on the host.
            "request_host_certificate",
        }
    ),
    "updates": frozenset(
        {
            "install_package",
            "install_packages",
            "uninstall_packages",
            "update_system",
            "apply_updates",
            "os_release_upgrade",
            "package_cleanup",
            "repair_package_manager",
            "enable_package_manager",
            "add_third_party_repository",
            "delete_third_party_repositories",
            "enable_third_party_repositories",
            "disable_third_party_repositories",
            "install_gpg_key",
            "remove_gpg_key",
            "update_agent",
            "ubuntu_pro_attach",
            "ubuntu_pro_detach",
            "ubuntu_pro_enable_service",
            "ubuntu_pro_disable_service",
        }
    ),
    "system": frozenset(
        {
            "restart_service",
            "service_control",
            "reboot_system",
            "shutdown_system",
            "kill_process",
            "create_host_user",
            "create_host_group",
            "delete_host_user",
            "delete_host_group",
            "change_hostname",
            "deploy_files",
            "refresh_ca_trust",
            "apply_deployment_plan",
            "fips_enable",
            "fips_disable",
            "ensure_swap",
            "remove_swap",
            "resync_clock",
            "create_child_host",
            "start_child_host",
            "stop_child_host",
            "restart_child_host",
            "delete_child_host",
            "update_child_agent",
            "enable_wsl",
            "initialize_lxd",
            "initialize_vmm",
            "initialize_kvm",
            "initialize_bhyve",
            "disable_bhyve",
            "enable_kvm_modules",
            "disable_kvm_modules",
            "setup_kvm_networking",
        }
    ),
    "security": frozenset(
        {
            "run_malware_scan",
            "quarantine_file",
            "restore_file",
            "configure_network_discovery",
            "run_network_sweep",
        }
    ),
    "scripts": frozenset(
        {
            "execute_script",
            "execute_shell",
            "execute_command_sequence",
            "apply_config_profile",
            "sync_custom_metrics",
        }
    ),
    "backups": frozenset(
        {
            "backup_configure",
            "backup_run",
            "backup_restore",
            "equip_backup",
            "check_backup_storage",
            "cloud_backup_enable",
            "cloud_backup_run",
            "cloud_backup_remove",
            "cloud_drive_run",
            "cloud_dav_run",
            "cloud_notes_run",
            "cloud_notes_export",
            "offsite_cloud_run",
        }
    ),
}

_CLASS_OF: Dict[str, str] = {
    command: name for name, commands in COMMAND_CLASSES.items() for command in commands
}

# What else yaml.safe_load can give: never a readable list of classes.
_SCALARS = (bool, int, float, datetime.date)

_LOGGER = logging.getLogger(__name__)
# The last setting a problem was logged for: logged once, not per command.
_warned = {"value": None}


def classify(command_type: Any, parameters: Any = None) -> Optional[str]:
    """The class of ``command_type``, or None for a command no class names.

    A deployment plan the server marks as a script is a script (the same
    mark ``script_approval.check_plan`` holds); any other plan is system."""
    if not isinstance(command_type, str):
        return None
    if command_type == "apply_deployment_plan" and _is_script_plan(parameters):
        return "scripts"
    return _CLASS_OF.get(command_type)


def _is_script_plan(parameters: Any) -> bool:
    if not isinstance(parameters, dict):
        return False
    plan = parameters.get("plan") or parameters
    return isinstance(plan, dict) and plan.get("kind") == "script"


def _yaml_value(value: Any) -> Any:
    """``value`` when a YAML file can hold it, else None (not set): a test
    double's attribute is not a host owner's setting."""
    if value is None or isinstance(value, (str, list, tuple, dict) + _SCALARS):
        return value
    return None


def _setting(config: Any) -> Any:
    """``command_policy.allow`` as written, or None when it is not set.

    ``command_policy: [inventory]`` (the list without ``allow:``) is read as
    the owner meant it."""
    try:
        section = _yaml_value(config.get("command_policy", None))
    except AttributeError:
        return None  # no configuration (a stub agent): the default
    if isinstance(section, dict):
        return _yaml_value(section.get("allow"))
    return section


def _warn_once(value: Any, message: str, *args: Any) -> None:
    key = repr(value)
    if _warned["value"] == key:
        return
    _warned["value"] = key
    _LOGGER.error(message, *args)


def _from_list(value: Any) -> Optional[FrozenSet[str]]:
    names = set()
    for item in value:
        name = item.strip().lower() if isinstance(item, str) else None
        if name == ALL:
            return None
        if name in COMMAND_CLASSES:
            names.add(name)
        else:
            _warn_once(
                value,
                _(
                    "command_policy.allow names an unknown command class (%s); "
                    "it is ignored. Known classes: %s"
                ),
                item,
                ", ".join(sorted(COMMAND_CLASSES)),
            )
    return frozenset(names | {INVENTORY})


def allowed_classes(config: Any) -> Optional[FrozenSet[str]]:
    """The classes this host accepts, or None for all of them.

    Missing: all (the default).  ``all``, a class name, or a list of class
    names: what they say, inventory always included.  Anything else:
    inventory only, logged -- a host owner who wrote something meant to
    narrow it, and an unreadable value must not open it up."""
    value = _setting(config)
    if value is None:
        return None
    if isinstance(value, str):
        value = [value]
    if isinstance(value, (list, tuple)):
        return _from_list(value)
    _warn_once(
        value,
        _(
            "command_policy.allow in the agent configuration is not readable "
            "(%s); this host accepts inventory commands only until it is fixed"
        ),
        type(value).__name__,
    )
    return frozenset({INVENTORY})


def refusal_message(command_class: str) -> str:
    """The error text the server sees for a command refused by policy."""
    return (
        _(
            "Refused by this host's command policy: %s commands are not accepted "
            "here (command_policy.allow in the agent configuration file)."
        )
        % command_class
    )


def check(agent: Any, command_type: Any, parameters: Any) -> Optional[Dict[str, Any]]:
    """The refusal for a command this host does not accept, or None to run it."""
    allowed = allowed_classes(getattr(agent, "config", None))
    if allowed is None:
        return None
    command_class = classify(command_type, parameters)
    if command_class == INVENTORY or command_class in allowed:
        return None
    command_class = command_class or UNCLASSIFIED
    _LOGGER.warning(
        _("Refused %s: this host's command policy does not accept %s commands"),
        command_type,
        command_class,
    )
    return {
        "success": False,
        "error": refusal_message(command_class),
        "refused": REFUSAL_CODE,
        "command_class": command_class,
        "allowed_classes": sorted(allowed),
    }


def is_refusal(result: Any) -> bool:
    """Whether ``result`` is a command refused by this host's policy."""
    return isinstance(result, dict) and result.get("refused") == REFUSAL_CODE


def switched_off(config: Any) -> Dict[str, str]:
    """``{command: reason}`` for every command this host's policy refuses,
    for the capability report (so the server can show the action as off)."""
    allowed = allowed_classes(config)
    if allowed is None:
        return {}
    return {
        command: REASON_TURNED_OFF_ON_HOST
        for command, command_class in _CLASS_OF.items()
        if command_class not in allowed
    }
