# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Clone a host's snapshot to a virtual machine (server ROADMAP 27.2).

The STORAGE host does this half, because it holds the repository: it writes a
restate-proxy grant good for that one snapshot and one restore, and runs two
restate jobs -- ``buildsheet --target vm`` for the VM's size (its
``virt-install`` line) and ``autoinstall --target vm --image-from`` for the
installer's seed -- then sends both back.  Nothing is exported and no image is
hosted: the new VM's installer reads the snapshot through the proxy itself.

The copy gets an identity of its own: the seed is a file of one copy
(``--clones``, name and the VM's new MAC), so its restore is made with
``--as NAME`` -- the source's machine-id, SSH host keys and SysManage agent
database and settings are left out -- and its first boot enrolls it as a NEW
host with the enrollment token the server made for it.  The source host is
never touched.

Everything the server sends is checked here first, as for any job: the run
id, the snapshot name, the copy's name and MAC, the proxy URL (whose client
must be this run's) and its trust, and the tokens the first boot writes.
"""

import json
import posixpath
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.backup import clone_vm_spec as spec
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract

ACTION = "clone"
# The first of the clone's two jobs: the build sheet, for the VM's size.
SHEET_ACTION = "clone_sheet"
CLONE_DIR = "/etc/restate/clone"
LABEL_PREFIX = "sysmanage-agent clone "
DEFAULT_HOURS = 6
MAX_HOURS = 24
# restate 6.0.0.1's seed carries restate itself for the installer: 6 MB
# (27.2 C5 lab, 2026-12-23), so room to grow.
MAX_SEED_BYTES = 16 * 1024 * 1024
MAX_SHEET_BYTES = 4 * 1024 * 1024

# \Z, not $: "$" also matches before a final newline, and these values
# land in clones.csv and the first-boot script (28.2).
_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# A locally administered address in QEMU's own range: the VM's new MAC.
_MAC = re.compile(r"^52:54:00(?::[0-9a-f]{2}){3}\Z")
# A machine's own (unicast) MAC: the one that boots the installer over PXE.
_METAL_MAC = re.compile(r"^[0-9a-f][02468ace](?::[0-9a-f]{2}){5}\Z")
TARGETS = ("vm", "metal")
# ``new``: a copy with an identity of its own (``--as`` its name), enrolled as
# a NEW host.  ``keep``: a dead host rebuilt as itself on other hardware -- no
# copies file, so the restore keeps the host's identity, and the first boot
# takes over the host's own record with a one-time re-enroll code.
IDENTITIES = ("new", "keep")
_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{16,256}\Z")
_SERVER_URL = re.compile(
    r"^https?://[A-Za-z0-9.\-\[\]:]{1,300}(?:/[A-Za-z0-9._~/-]*)?\Z"
)


class CloneRefused(v.PolicyError):
    """A clone this storage host will not start; ``reason`` is its code."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def client_for(run_id: str) -> str:
    """The proxy client a clone's installer reads as: one per run."""
    return f"clone-{run_id}"


def label(run_id: str) -> str:
    return LABEL_PREFIX + run_id


def work_dir(run_id: str) -> str:
    return posixpath.join(CLONE_DIR, run_id)


def paths(run_id: str) -> Dict[str, str]:
    """Where one clone's files go on the storage host (root's)."""
    base = work_dir(run_id)
    return {
        "token": posixpath.join(base, "token"),
        "ca": posixpath.join(base, "proxy-ca.pem"),
        "clones": posixpath.join(base, "clones.csv"),
        "first_boot": posixpath.join(base, "first-boot.sh"),
        "grant": proxy_access.grant_path(client_for(run_id)),
    }


def output_path(state_dir: str, policy_id: str, action: str) -> str:
    """What a clone job writes: readable by the agent (report_group)."""
    suffix = "seed.yaml" if action == ACTION else "sheet.txt"
    return posixpath.join(state_dir, "backup", f"{policy_id}.{action}.{suffix}")


# --- what this restate must do ----------------------------------------------


def unsupported(features: Optional[Dict[str, Any]]) -> Optional[str]:
    """Why this storage host's restate cannot make a clone, or None."""
    if contract.clone_ready(features):
        return None
    return _("This restate cannot make a virtual machine from a snapshot; "
             "upgrade restate to 3.5.0.2 or later.")  # fmt: skip


# --- the request ------------------------------------------------------------


def _check_server(value: Any) -> Dict[str, Any]:
    """Where the copy's agent reports: the server's URL, as this storage
    host's own agent reaches it, and whether to verify its certificate."""
    if not isinstance(value, dict) or not set(value) <= {"url", "verify_ssl"}:
        raise v.PolicyError("server must have url and optionally verify_ssl")
    url = value.get("url")
    if not isinstance(url, str) or not _SERVER_URL.match(url):
        raise v.PolicyError("server url must be http(s)://HOST[:PORT]")
    verify = value.get("verify_ssl", True)
    if not isinstance(verify, bool):
        raise v.PolicyError("server verify_ssl must be true or false")
    return {"url": url, "verify_ssl": verify}


_ENROLL_KEYS = ("enrollment_token", "auto_approve_token", "reenroll_code")


def _check_enroll(
    value: Any, identity: str = "new", target: str = "vm"
) -> Dict[str, str]:
    """The copy's enrollment token (its tenant) and auto-approve token; for
    a rebuild that keeps the host's identity, its one-time re-enroll code."""
    if not isinstance(value, dict) or set(value) - set(_ENROLL_KEYS):
        raise v.PolicyError("enroll must have enrollment_token and auto_approve_token")
    out = {}
    for key in _ENROLL_KEYS:
        token = value.get(key)
        if token in (None, ""):
            continue
        if not isinstance(token, str) or not _TOKEN.match(token):
            raise v.PolicyError(f"enroll {key} is not a token")
        out[key] = token
    if identity == "keep":
        if "reenroll_code" not in out:
            raise v.PolicyError(
                "a rebuild that keeps the identity needs a reenroll_code"
            )
    elif "reenroll_code" in out:
        raise v.PolicyError(
            "only a rebuild that keeps the identity takes a reenroll_code"
        )
    elif target == "vm" and "auto_approve_token" not in out:
        raise v.PolicyError("enroll needs an auto_approve_token")
    return out


def _check_target(params: Dict[str, Any]) -> Tuple[str, str]:
    target = params.get("target", "vm")
    identity = params.get("identity", "new")
    if target not in TARGETS:
        raise v.PolicyError("target must be vm or metal")
    if identity not in IDENTITIES:
        raise v.PolicyError("identity must be new or keep")
    if identity == "keep" and target != "metal":
        # A VM copy of a host is a new host; only a rebuild is the host itself.
        raise v.PolicyError("only a rebuild on metal keeps the host's identity")
    return target, identity


def _check_hours(value: Any) -> int:
    if value is None:
        return DEFAULT_HOURS
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= MAX_HOURS
    ):
        raise v.PolicyError(f"hours must be between 1 and {MAX_HOURS}")
    return value


def check_request(params: Any, run_id: str) -> Dict[str, Any]:
    """The server's clone request, checked; nothing written yet."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    name = params.get("name")
    if not isinstance(name, str) or not _NAME.match(name):
        raise v.PolicyError("name must be a host name (letters, digits, hyphens)")
    target, identity = _check_target(params)
    mac = params.get("mac")
    if not isinstance(mac, str) or not (_MAC if target == "vm" else _METAL_MAC).match(
        mac
    ):
        raise v.PolicyError("mac must be a 52:54:00:xx:xx:xx address" if target == "vm"
                            else "mac must be a machine's unicast MAC address")  # fmt: skip
    proxy = proxy_access.check_host_proxy(params.get("proxy"))
    if proxy is None or set(proxy) - {"url", "pin_sha256", "ca"}:
        raise v.PolicyError("proxy must have url, and optionally pin_sha256 or ca")
    if not proxy["url"].endswith("/v1/" + client_for(run_id)):
        raise v.PolicyError("proxy url must name this run's client")
    return {
        "snapshot": v.check_snapshot(params.get("snapshot")),
        "name": name,
        "mac": mac,
        "proxy": proxy,
        "server": _check_server(params.get("server")),
        "enroll": _check_enroll(params.get("enroll"), identity, target),
        "hours": _check_hours(params.get("hours")),
        "target": target,
        "identity": identity,
        # The operator's network, memory and CPUs: restate's job keys when it
        # gives the VM as data (clone_vm_spec), the plan's sizes either way.
        "vm": spec.check_choices(params.get("vm")),
    }


# --- the files --------------------------------------------------------------


def _yaml_str(value: str) -> str:
    """A YAML double-quoted scalar of a value already held to a pattern:
    JSON's string form (a subset of YAML's), so a control character or a
    line break is an escape, never a new line of the script (28.2)."""
    return json.dumps(value)


def first_boot(request: Dict[str, Any]) -> str:
    """The copy's first boot, run by restate-firstboot after the restore:
    its own agent settings, then the agent started.  The restore left the
    source's settings and agent database out (restate's identity rules)."""
    server, enroll = request["server"], request["enroll"]
    lines = [
        "server:",
        f"  url: {_yaml_str(server['url'])}",
        f"  verify_ssl: {'true' if server['verify_ssl'] else 'false'}",
    ]
    if enroll.get("auto_approve_token"):
        lines += [
            "auto_approve:",
            f"  token: {_yaml_str(enroll['auto_approve_token'])}",
        ]
    security = [(key, enroll[key]) for key in ("enrollment_token", "reenroll_code")
                if enroll.get(key)]  # fmt: skip
    if security:
        lines.append("security:")
        lines += [f"  {key}: {_yaml_str(value)}" for key, value in security]
    config = "\n".join(lines)
    return (
        "#!/bin/sh\n"
        "# Written by sysmanage-agent: a SysManage clone's first boot.  It enrolls\n"
        "# this copy as a new host; the source's agent settings were not restored.\n"
        "set -u\n"
        "systemctl stop sysmanage-agent 2>/dev/null || true\n"
        "rm -f /var/lib/sysmanage-agent/agent.db /var/lib/sysmanage-agent/agent.db-*\n"
        "umask 077\n"
        "cat > /etc/sysmanage-agent.yaml <<'SYSMANAGE_CLONE_EOF'\n"
        f"{config}\n"
        "SYSMANAGE_CLONE_EOF\n"
        "if ! dpkg-query -W -f '${Status}' sysmanage-agent 2>/dev/null"
        " | grep -q 'install ok installed'; then\n"
        # The restore put the source's apt sources back (the SysManage PPA
        # among them), but the installer only fetched the archive's lists:
        # without an update apt cannot find the agent (autoupd-lab3 drill,
        # 2026-12-03).  Retried, since the copy's network may still be
        # coming up.
        "  for try in 1 2 3; do\n"
        "    apt-get update && DEBIAN_FRONTEND=noninteractive"
        " apt-get install -y sysmanage-agent && break\n"
        "    sleep 20\n"
        "  done\n"
        "fi\n"
        # Root's, read by the agent's group: the agent never writes its own
        # configuration (28.3).
        "if getent group sysmanage-agent >/dev/null; then\n"
        "  chown root:sysmanage-agent /etc/sysmanage-agent.yaml\n"
        "  chmod 0640 /etc/sysmanage-agent.yaml\n"
        "fi\n"
        "systemctl enable sysmanage-agent\n"
        "systemctl restart sysmanage-agent\n"
    )


def clones_csv(request: Dict[str, Any]) -> str:
    """One copy, found by its new MAC; DHCP (no address)."""
    return (
        "name,mac,serial,address,gateway,dns\n"
        f"{request['name']},{request['mac']},,,,\n"
    )


def expires_at(hours: int, now: Optional[datetime] = None) -> str:
    when = (now or datetime.now(timezone.utc)) + timedelta(hours=hours)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def render_grant(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    repository: str, snapshot: str, token_hash: str, run_id: str, expires: str,
    max_sessions: bool,
) -> str:  # fmt: skip
    """The installer's grant: read only, that snapshot alone, one restore,
    for hours (restate-proxy --restore-grant writes the same keys)."""
    lines = [
        "# Written by sysmanage-agent for one clone. Do not edit: the agent",
        "# removes it once it has expired.",
        f"repository = {repository}",
        "operations = read",
        f"snapshot = {snapshot}",
        "once = true",
    ]
    if max_sessions:
        lines.append("max_sessions = 2")
    lines += [
        f"token_sha256 = {token_hash}",
        f"expires = {expires}",
        f"label = {label(run_id)}",
    ]
    return proxy_access.grant_text(lines)


# --- the jobs ---------------------------------------------------------------


def _first_job(
    request: Dict[str, Any], ref: str, output: str, clones: str, vm_spec: bool
) -> Dict[str, Any]:
    """The VM's size: restate's ``machine --target vm`` description when it
    gives the VM as data (``vm_spec``), else the build sheet's line."""
    target = request.get("target", "vm")
    if not (vm_spec and target == "vm"):
        return {"command": "buildsheet", "snapshot": ref, "target": target,
                "output": output}  # fmt: skip
    job = {"command": "machine", "snapshot": ref, "target": "vm", "output": output}
    job.update(spec.job_keys(request.get("vm") or {}, request["name"]))
    job["clones"] = clones
    return job


def jobs(  # pylint: disable=too-many-arguments
    run_id: str, policy_id: str, request: Dict[str, Any], *, repository: str,
    state_dir: str, group: str, keys: List[str], trusted_key: Optional[str],
    vm_spec: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:  # fmt: skip
    """``(build sheet or machine job, autoinstall job)``; with ``vm_spec``
    both carry the VM's name, new MAC and the operator's choices."""
    files = paths(run_id)
    ref = f"{repository}::{request['snapshot']}"
    target = request.get("target", "vm")
    sheet = _first_job(request, ref, output_path(state_dir, policy_id, SHEET_ACTION),
                       files["clones"], vm_spec)  # fmt: skip
    sheet.update(job_builder._reports(  # pylint: disable=protected-access
        state_dir, policy_id, SHEET_ACTION, group))  # fmt: skip
    auto = {
        "command": "autoinstall",
        "snapshot": ref,
        "target": target,
        "first_boot": [files["first_boot"]],
        "image_from": request["proxy"]["url"],
        "image_token_file": files["token"],
        "output": output_path(state_dir, policy_id, ACTION),
    }
    if request.get("identity", "new") == "new":
        # One copy, by its MAC: restored ``--as`` its name.
        auto["clones"] = files["clones"]
    if sheet["command"] == "machine":
        auto.update(spec.job_keys(request.get("vm") or {}, request["name"]))
    if request["proxy"].get("ca"):
        auto["image_ca_file"] = files["ca"]
    if request["proxy"].get("pin_sha256"):
        auto["image_pin_sha256"] = [
            proxy_access.pin_base64(request["proxy"]["pin_sha256"])
        ]
    if keys:
        # The snapshot read where it is, and the key the installer decrypts
        # the export with (a run's key file has no passphrase).
        sheet["decrypt_with"] = auto["decrypt_with"] = list(keys)
        auto["image_decrypt_with"] = keys[0]
    if trusted_key:
        # restate's machine job takes no trusted_key (it verifies nothing).
        auto["trusted_key"] = [trusted_key]
        if sheet["command"] == "buildsheet":
            sheet["trusted_key"] = [trusted_key]
    auto.update(job_builder._reports(  # pylint: disable=protected-access
        state_dir, policy_id, ACTION, group))  # fmt: skip
    return sheet, auto


# --- what comes back --------------------------------------------------------

_VIRT = re.compile(r"^\s*virt-install --name ")
_MEMORY = re.compile(r"--memory (\d+) --vcpus (\d+)")
_DISK = re.compile(r"--disk size=(\d+),")
_MACHINE = re.compile(r"--machine (\S+)")


def vm_shape_or_why(text: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """``(the VM, None)`` from the clone's first output -- restate's
    machine description when it is one (``clone_vm_spec``), else the build
    sheet's ``virt-install`` line -- or ``(None, why)``."""
    if spec.is_spec(text):
        try:
            return spec.spec_shape(text), None
        except spec.SpecRefused as refused:
            return None, str(refused)
    shape = _sheet_shape(text or "")
    return shape, None if shape else "the build sheet has no virt-install line"


def vm_shape(text: str) -> Optional[Dict[str, Any]]:
    """The clone's VM (``vm_shape_or_why``), or None."""
    return vm_shape_or_why(text)[0]


def _sheet_shape(sheet: str) -> Optional[Dict[str, Any]]:
    """The VM the build sheet's ``virt-install`` line describes: memory
    (MiB), vCPUs, each disk's size (GiB), its machine type and whether it
    boots by UEFI -- capped as restate caps them.  None without the line.
    Only for a restate without ``vm_spec``."""
    lines = sheet.splitlines()
    start = next((i for i, line in enumerate(lines) if _VIRT.match(line)), None)
    if start is None:
        return None
    block = []
    for line in lines[start:]:
        block.append(line)
        if not line.rstrip().endswith("\\"):
            break
    text = " ".join(block)
    memory = _MEMORY.search(text)
    machine = _MACHINE.search(text)
    disks = [int(size) for size in _DISK.findall(text)]
    if not memory or not disks:
        return None
    return {
        "memory_mib": int(memory.group(1)),
        "vcpus": int(memory.group(2)),
        "disks_gib": disks,
        "machine": machine.group(1) if machine else None,
        "uefi": "--boot uefi" in text,
        "spec": spec.FROM_SHEET,
    }


def _grant_expires(text: Optional[str]) -> Optional[datetime]:
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "expires":
            try:
                return datetime.strptime(value.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                return None
    return None


def expired_grants(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    listdir: Callable[[str], List[str]],
    read_text: Callable[[str], Optional[str]],
    now: Optional[datetime] = None,
    prefix: str = "clone-",
    label_prefix: str = LABEL_PREFIX,
) -> List[str]:
    """This agent's clone grants (or, with ``prefix`` and ``label_prefix``,
    its transfer grants) that have expired: spent or not, they open nothing
    now, and are removed."""
    now = now or datetime.now(timezone.utc)
    try:
        names = listdir(proxy_access.GRANTS_DIR)
    except OSError:
        return []
    stale = []
    for name in sorted(names):
        if not (name.startswith(prefix) and name.endswith(".conf")):
            continue
        path = posixpath.join(proxy_access.GRANTS_DIR, name)
        text = read_text(path)
        if not (proxy_access.grant_label(text) or "").startswith(label_prefix):
            continue
        expires = _grant_expires(text)
        if expires is None or expires <= now:
            stale.append(path)
    return stale
