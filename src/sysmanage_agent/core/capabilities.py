# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Agent capability advertisement -- ROADMAP Phase 19.

WHY THIS EXISTS
---------------
Not every platform can run the *full* agent.  A native library may have no
build for a given architecture, or a very old target OS may lack a
prerequisite -- alpine/freebsd/openbsd/netbsd already run reduced-capability
agents today.  Without advertisement the server happily dispatches a command
the agent cannot route, and the operator learns about it as a runtime failure
("Unknown command type: ...") long after the fact.

WHERE THE TRUTH COMES FROM
--------------------------
The capability set is DERIVED from the agent's own command-handler map
(``AgentUtils._get_command_handlers``), never hand-maintained.  That is the
same dict ``_dispatch_command`` routes on, so "advertised" and "actually
dispatchable" are the same set by construction.  A hand-written list would
drift the moment a handler is renamed or a build drops one, and a capability
list that lies is worse than none -- it is exactly the silent-degradation this
feature exists to prevent.

WHAT IS SENT
------------
``build_capability_report`` returns both views, because they serve different
consumers and neither substitutes for the other:

* ``commands`` -- the exact command types this build can route.  The SERVER
  gates dispatch on this; precision matters more than legibility.
* ``capabilities`` -- those commands folded into human-meaningful GROUPS
  ("packages", "virtualization", ...).  The UI shows these; 67 raw command
  names is not a thing an operator can read, and groups survive a handler
  being renamed.
* ``unavailable`` -- group -> machine-readable reason CODE, never prose.
  Translation happens server-side where the catalogs live; an agent has no
  business deciding what language an operator reads.

FORWARD COMPATIBILITY
---------------------
``schema_version`` is carried so capabilities can be added later without
breaking an older server, which is expected to ignore groups it does not know
(mirrors how federation ingests a site's ``capabilities`` metadata).  A
baseline agent advertises everything it can route, so nothing regresses for
hosts that already exist.
"""

import platform
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from src.sysmanage_agent.core.capability_probes import INAPPLICABLE_REASONS
from src.sysmanage_agent.core.fact_schema import build_fact_coverage


def _fact_coverage(config) -> Dict[str, Any]:
    """Fact coverage for this host, providers bootstrapped first.

    The bootstrap is imported HERE rather than at module scope on purpose:
    ``collection`` imports ``core``, so a top-level import the other way would
    close the cycle.  It is also the reason the call sits in this function and
    not in the caller -- the report is built on two paths (registration and a
    live query), and an unbootstrapped registry does not fail, it quietly
    advertises a host with no facts at all.
    """
    from src.sysmanage_agent.collection.fact_providers import (  # noqa: PLC0415
        bootstrap_fact_providers,
    )

    bootstrap_fact_providers(config)
    return build_fact_coverage(platform.system().lower())


# Bump when an older server would MISREAD the report -- changed semantics for an
# existing key, or a key it must understand to be correct.  Not when a
# capability is added, which is the normal case.
#
# ``not_applicable`` was added WITHOUT a bump, deliberately.  A server that has
# never heard of it drops the key (normalize_report keeps only known fields)
# and computes ``limited = unavailable or partial`` exactly as before -- and
# that answer is now CORRECT, because inapplicable groups have already been
# removed from those two by the time they are sent.  Bumping would have been
# actively worse: MAX_SUPPORTED_SCHEMA_VERSION rejects a newer report outright,
# so every host would read as unknown-capability until the server caught up.
CAPABILITY_SCHEMA_VERSION = 1

# Advertised so the server can require this host's token from now on (its
# Phase 22.0 ratchet): this agent keeps its credential (database/host_identity.py).
PERSISTENT_TOKEN_CAPABILITY = "persistent_host_token"

# Reason codes for an unavailable group.  Codes, not sentences: the server
# owns the translation (see the module docstring).
REASON_NO_HANDLER = "no_handler"

# group -> the command types that implement it.
#
# Grouping is deliberate.  The gate needs exact command types, but an operator
# staring at a host-detail screen needs to know "this agent can't do
# virtualization", not that eleven specific command strings are absent.
CAPABILITY_GROUPS: Dict[str, tuple] = {
    "inventory": (
        "get_system_info",
        "update_os_version",
        "update_hardware",
        "update_user_access",
        "collect_roles",
    ),
    "packages": (
        "install_package",
        "install_packages",
        "uninstall_packages",
        "collect_available_packages",
        "enable_package_manager",
    ),
    "os_updates": (
        "update_system",
        "check_updates",
        "apply_updates",
        "check_reboot_status",
    ),
    "os_upgrade": ("os_release_upgrade",),
    "repositories": (
        "list_third_party_repositories",
        "add_third_party_repository",
        "delete_third_party_repositories",
        "enable_third_party_repositories",
        "disable_third_party_repositories",
    ),
    "gpg_keys": ("install_gpg_key", "remove_gpg_key"),
    "services": ("restart_service", "service_control", "get_service_status"),
    "power": ("reboot_system", "shutdown_system"),
    "processes": ("collect_processes", "kill_process"),
    "scripts": ("execute_script",),
    # Phase 20.1.  Its own group rather than folded into "deployment":
    # a host can be perfectly able to apply a deployment plan while having no
    # config-management executor at all, and merging them would report the
    # whole group degraded for the wrong reason.
    "config_management": ("apply_config_profile",),
    # Phase 21.1 S4.  Its own group, and deliberately NOT folded into
    # "inventory": a host serves fact tables (inventory) whether or not it can
    # run a PACK over them, and merging the two would report the whole
    # inventory group degraded on a build that simply predates query packs.
    "query_packs": ("run_query_pack",),
    "shell": ("execute_shell",),
    # ``get_capabilities`` answers a live "what can you do?" query over the
    # existing server-initiated channel.  Grouped under diagnostics because
    # that is what it is for -- an operator asking why an action is
    # unavailable -- and because every build that can be asked can answer, so
    # it never narrows a host's reported set.
    "diagnostics": ("collect_diagnostics", "get_capabilities"),
    "certificates": ("collect_certificates",),
    "users_groups": (
        "create_host_user",
        "create_host_group",
        "delete_host_user",
        "delete_host_group",
    ),
    "hostname": ("change_hostname",),
    "fips": ("fips_enable", "fips_disable"),
    "ubuntu_pro": (
        "ubuntu_pro_attach",
        "ubuntu_pro_detach",
        "ubuntu_pro_enable_service",
        "ubuntu_pro_disable_service",
    ),
    "custom_metrics": ("sync_custom_metrics",),
    # Phase 21.6: passive discovery of the devices on this host's segments.
    "network_discovery": ("configure_network_discovery", "run_network_sweep"),
    # Phase 21.3: malware scanning with the host's own ClamAV.  Its own group:
    # a host can inventory and patch perfectly well with no scanner installed.
    "malware": ("run_malware_scan", "quarantine_file", "restore_file"),
    # Phase 23.3 S5: step the clock through the host's own time service.
    "time_sync": ("resync_clock",),
    # 28.4: renew this host's client certificate when the server asks.
    "host_certificate": ("request_host_certificate",),
    # Fresh compliance evidence on request, for the server's Run scan.
    "compliance_evidence": ("collect_compliance_evidence",),
    # Phase 24: backups with restate.  Its own group: a host is fully
    # manageable without it, so a missing restate is an optional tool.
    "backup": ("backup_configure", "backup_run", "backup_restore"),
    # Installing restate ("Equip for backup").  Its own group because it is
    # needed exactly when "backup" is unavailable (restate missing or old);
    # not applicable where restate has no package the agent can install.
    "backup_equip": ("equip_backup",),
    # Repair a package manager left broken (an interrupted dpkg), 2026-11-13.
    "package_manager_repair": ("repair_package_manager",),
    # Can this host reach its backup storage (a TCP connection and a TLS
    # handshake with restate-proxy)?  Its own group: asked before restate is
    # installed, and on every agent that could back up.
    "backup_reach": ("check_backup_storage",),
    # 24.12 iCloud Photos to local, on the backup storage host.  Enabling
    # (and forgetting an account) wherever icloudpd can be installed; runs
    # once Enable has installed it -- a missing tool is the host's to fix.
    "cloud_backup_enable": ("cloud_backup_enable", "cloud_backup_remove"),
    "cloud_backup": ("cloud_backup_run",),
    # 27.5 the rest of iCloud: Drive (rclone) and Contacts / Calendars
    # (vdirsyncer) and Notes from iCloud (pyicloud, reads only) on the storage
    # host once Enable installed them; Notes from a Mac signed into the
    # Apple ID, the fallback.
    "cloud_drive": ("cloud_drive_run",),
    "cloud_dav": ("cloud_dav_run",),
    "cloud_notes_icloud": ("cloud_notes_run",),
    "cloud_notes": ("cloud_notes_export",),
    # 27.3 the off-site cloud copy (S3 Glacier Deep Archive) on the storage
    # host: check, upload and the Community restore.
    "offsite_cloud": ("offsite_cloud_run",),
    # 27.8 old kernels and unneeded packages (apt today).
    "package_cleanup": ("package_cleanup",),
    "deployment": (
        "deploy_files",
        "execute_command_sequence",
        "apply_deployment_plan",
        # A swap file so ClamAV clears its memory floor (Linux and the BSDs).
        "ensure_swap",
        "remove_swap",
        # 28.2: trust deployed CA anchors without a shell step.
        "refresh_ca_trust",
    ),
    "agent_update": ("update_agent",),
    "virtualization": (
        "check_virtualization_support",
        "enable_wsl",
        "initialize_lxd",
        "initialize_vmm",
        "initialize_kvm",
        "initialize_bhyve",
        "disable_bhyve",
        "enable_kvm_modules",
        "disable_kvm_modules",
        "setup_kvm_networking",
        "list_kvm_networks",
    ),
    "child_hosts": (
        "list_child_hosts",
        "create_child_host",
        "start_child_host",
        "stop_child_host",
        "restart_child_host",
        "delete_child_host",
        "update_child_agent",
    ),
}


def release_upgrade_section() -> Optional[Dict[str, Any]]:
    """``release_upgrade_probe.report()``, or None when the probe fails (a
    report without the section beats no report)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import release_upgrade_probe

    try:
        return release_upgrade_probe.report()
    except Exception:  # pylint: disable=broad-except
        return None


def command_to_group() -> Dict[str, str]:
    """Reverse index: command type -> the group that owns it."""
    index: Dict[str, str] = {}
    for group, commands in CAPABILITY_GROUPS.items():
        for command in commands:
            index[command] = group
    return index


def ungrouped_commands(available: Iterable[str]) -> List[str]:
    """Command types this build routes that no group claims.

    Not an error -- a new handler simply has not been grouped yet, and it is
    still gated correctly because gating reads ``commands``.  Surfaced so the
    drift is visible instead of silent; a test asserts it stays empty.
    """
    index = command_to_group()
    return sorted(c for c in available if c not in index)


def _one_reason(reasons: set) -> str:
    """The shared reason, or the generic one when they differ."""
    return reasons.pop() if len(reasons) == 1 else REASON_NO_HANDLER


def _classify_group(
    commands: Iterable[str], suppressed: Mapping[str, str], available: set
) -> Tuple[str, Any]:
    """One group's standing: ``("not_applicable", reason)``,
    ``("unavailable", reason)`` or ``("supported", sorted missing)``."""
    inapplicable = [c for c in commands if suppressed.get(c) in INAPPLICABLE_REASONS]
    # Hoisted out of the comprehension: rebuilding the set on every
    # iteration made this O(n^2) over the command list for no reason.
    inapplicable_set = set(inapplicable)
    applicable = [c for c in commands if c not in inapplicable_set]
    if not applicable:
        # Nothing in this group can exist on this OS.  Reported so the UI
        # can say "not applicable" instead of going silent, but kept OUT of
        # unavailable/partial so it never reads as a limitation.
        return "not_applicable", _one_reason({suppressed[c] for c in inapplicable})
    if not any(c in available for c in applicable):
        # Prefer a specific reason over the generic one: if every command
        # in the group was suppressed for the same reason, say that.
        return "unavailable", _one_reason(
            {suppressed[c] for c in applicable if c in suppressed}
        )
    return "supported", sorted(c for c in applicable if c not in available)


def build_capability_report(  # pylint: disable=too-many-arguments
    handlers: Mapping[str, Any],
    suppressed: Optional[Mapping[str, str]] = None,
    config: Optional[Any] = None,
    properties: Optional[List[str]] = None,
    privilege: Optional[Dict[str, Any]] = None,
    release_upgrade: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Describe what this agent build can actually do.

    ``handlers`` is the live command-handler map -- pass
    ``MessageProcessor._get_command_handlers()``.  Deriving from it is the
    whole point: see the module docstring.

    ``config`` is the agent's ConfigManager, used only for the Phase 21.1 fact
    section -- it decides whether this host has opted into the osquery fact
    provider.  Optional, and its absence means the floor provider rather than
    an error: a report built before config is available is still a correct
    report, it simply advertises native coverage.

    ``suppressed`` is ``{command: reason_code}`` for commands this build routes
    but this HOST cannot deliver -- see ``capability_probes.detect_suppressed``.
    Shipping a handler answers "was this code built?"; it does not answer "will
    it work here".  Every build carries ``initialize_bhyve``, including on
    Linux.  Suppressed commands are removed from ``commands`` (so the dispatch
    gate refuses them) and their reason is preferred over the generic
    "no_handler" when a whole group goes away, so the host-detail screen can
    say WHY rather than merely that something is missing.

    A group counts as supported when AT LEAST ONE of its commands is routable.
    Partial support is reported rather than hidden, because a build missing one
    of eleven virtualization commands still does virtualization, and claiming
    otherwise would be as wrong as claiming full support.  Per-command
    precision is preserved in ``commands`` for the dispatch gate.

    APPLICABILITY comes first, though.  A command suppressed for a reason in
    ``INAPPLICABLE_REASONS`` is not a gap in this agent, it is not part of the
    taxonomy on this OS, and it is excluded from the group before any of the
    above is computed.  Without that, every Linux host reported virtualization
    as PARTIAL for lacking bhyve, vmm and WSL -- three hypervisors it could
    never run -- and every non-Ubuntu host was flagged limited for lacking
    Ubuntu Pro.  A group with nothing applicable left goes to
    ``not_applicable`` rather than ``unavailable``, so the server's
    ``limited = unavailable or partial`` rule stops counting it.

    ``privilege`` is ``core.agent_privileges.privilege_report()`` -- how this
    agent reaches root (``root`` / ``sudo`` / ``none``).  Sent as its own key
    when given; like ``facts``, additive (a server that does not know it
    drops it), so no schema bump.

    ``release_upgrade`` is ``operations.release_upgrade_probe.report()`` --
    the release-upgrade method this host runs, whether it can here (with the
    reason code when not), its version and the targets it can tell.
    Additive, like ``privilege``.
    """
    suppressed = dict(suppressed or {})
    routed = {str(name) for name in handlers}
    # A suppressed command is not routable, so it must leave ``commands`` too:
    # the gate reads that list, and advertising a command we would refuse is
    # the runtime failure this feature exists to prevent.
    available = routed - set(suppressed)
    supported: List[str] = []
    partial: Dict[str, List[str]] = {}
    unavailable: Dict[str, str] = {}
    not_applicable: Dict[str, str] = {}

    for group, commands in CAPABILITY_GROUPS.items():
        verdict, detail = _classify_group(commands, suppressed, available)
        if verdict == "not_applicable":
            not_applicable[group] = detail
        elif verdict == "unavailable":
            unavailable[group] = detail
        else:
            supported.append(group)
            if detail:
                partial[group] = detail

    # Not a command group: a property of this agent the server acts on (it
    # requires this host's token from now on -- the Phase 22.0 ratchet).
    supported.append(PERSISTENT_TOKEN_CAPABILITY)
    # Properties of this host the caller probed (capability_probes.
    # host_properties): a Linux host that backs up through restate-proxy
    # alone, say.  Only beside the group they qualify.
    if "backup" in supported:
        supported.extend(p for p in properties or () if p not in supported)
    report = {
        "schema_version": CAPABILITY_SCHEMA_VERSION,
        "capabilities": sorted(supported),
        "commands": sorted(available),
        "unavailable": dict(sorted(unavailable.items())),
        "partial": dict(sorted(partial.items())),
        "not_applicable": dict(sorted(not_applicable.items())),
        # Phase 21.1 S1.  Added WITHOUT bumping CAPABILITY_SCHEMA_VERSION, and
        # that is the correct call rather than an oversight: the version gates
        # whether an older server can still READ the report, and this key is
        # purely additive -- normalize_report keeps only fields it knows, so a
        # server that has never heard of "facts" drops it and computes
        # ``limited`` exactly as before.  Bumping would be actively harmful:
        # MAX_SUPPORTED_SCHEMA_VERSION REJECTS a newer report outright, so
        # every host would read as unknown-capability until the server caught
        # up -- the same reasoning recorded for ``not_applicable`` above.
        #
        # Fact coverage also stays OUT of the ``limited`` rule.  An agent that
        # serves no fact tables is not a degraded agent; it is an agent whose
        # providers have not shipped yet.
        "facts": _fact_coverage(config),
    }
    if privilege is not None:
        # ROADMAP 28.16: root, sudo through the package's allowlist, or none
        # (the privileged commands are then in ``unavailable`` as
        # ``not_privileged``).  Additive, like ``facts``.
        report["privilege"] = dict(privilege)
    if release_upgrade is not None:
        report["release_upgrade"] = dict(release_upgrade)
    # ROADMAP 28.17: on a Mac, whether the agent's interpreter has Full Disk
    # Access (a read-only probe), so the server can say so before the first
    # capture.  Additive, like ``privilege``; outside the limited rule.
    access = full_disk_access_section()
    if access is not None:
        report["full_disk_access"] = access
    return report


def full_disk_access_section() -> Optional[Dict[str, str]]:
    """``core.full_disk_access.section()``, or None when the probe fails (a
    report without the block beats no report)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import full_disk_access

    try:
        return full_disk_access.section()
    except Exception:  # pylint: disable=broad-except
        return None
