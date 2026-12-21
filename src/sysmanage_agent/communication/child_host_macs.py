# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The MAC addresses of a parent's VMs, for the child-host list (28.5).

The server links a reported VM to an approved host only when one of the
VM's MAC addresses, as the hypervisor sees it, is one of the host's own
interfaces (Bryan's decision 2026-12-20; a name alone proves nothing).
What each hypervisor gives:

* KVM / libvirt: ``virsh domiflist <domain>`` (section ``KVM_MACS``);
* LXD: ``volatile.<nic>.hwaddr`` and the running state's ``hwaddr``, in the
  ``lxc list --format json`` the listing already reads;
* bhyve (vm-bhyve): ``network<N>_mac`` in ``/vm/<name>/<name>.conf``
  (section ``BHYVE_MACS``);
* VirtualBox (macOS): ``NIC <n>: MAC: ...`` in ``VBoxManage list -l vms``.

vmm (``vmctl status``) and WSL report none: the server never claims those
on the parent's word.
"""

import re
from typing import Any, Dict, Iterable, List

MAX_MACS = 16
_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\Z|^[0-9A-Fa-f]{12}\Z")

# One "name mac" line per interface.  {virsh_names} and {virsh_iflist} are
# filled with the elevated ``virsh list --all --name`` / ``virsh domiflist``.
KVM_MACS_SHELL = (
    "echo '===KVM_MACS==='\n"
    "if command -v virsh >/dev/null 2>&1; then\n"
    "  for d in $({virsh_names} 2>/dev/null); do\n"
    '    {virsh_iflist} "$d" 2>/dev/null'
    " | awk -v n=\"$d\" 'NF>=5 && $NF ~ /:/ {{print n, $NF}}'\n"
    "  done\n"
    "fi\n"
)
BHYVE_MACS_SHELL = (
    "echo '===BHYVE_MACS==='\n"
    "for f in /vm/*/*.conf; do\n"
    '  [ -f "$f" ] || continue\n'
    '  n=$(basename "$f" .conf)\n'
    '  [ "$(basename "$(dirname "$f")")" = "$n" ] || continue\n'
    '  sed -n \'s/^network[0-9]*_mac="*\\([0-9A-Fa-f:]*\\)"*$/\\1/p\' "$f"'
    ' | while read -r m; do echo "$n $m"; done\n'
    "done\n"
)


def _plain_macs(values: Iterable[Any]) -> List[str]:
    out: List[str] = []
    for value in values:
        if isinstance(value, str) and _MAC.match(value.strip()):
            mac = value.strip().lower()
            if mac not in out:
                out.append(mac)
        if len(out) >= MAX_MACS:
            break
    return out


def parse_name_macs(text: str) -> Dict[str, List[str]]:
    """``{vm name: [macs]}`` from ``name mac`` lines."""
    found: Dict[str, List[str]] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        name, mac = parts
        macs = found.setdefault(name, [])
        if len(macs) < MAX_MACS:
            macs.extend(m for m in _plain_macs([mac]) if m not in macs)
    return {name: macs for name, macs in found.items() if macs}


def lxd_macs(item: Dict[str, Any]) -> List[str]:
    """The MACs of one ``lxc list --format json`` entry."""
    values: List[Any] = []
    config = item.get("config")
    if isinstance(config, dict):
        values += [
            v
            for k, v in config.items()
            if isinstance(k, str)
            and k.startswith("volatile.")
            and k.endswith(".hwaddr")
        ]
    state = item.get("state")
    network = state.get("network") if isinstance(state, dict) else None
    if isinstance(network, dict):
        values += [
            nic.get("hwaddr")
            for name, nic in network.items()
            if name != "lo" and isinstance(nic, dict)
        ]
    return _plain_macs(values)


def vbox_long_macs(text: str) -> Dict[str, List[str]]:
    """``{vm name: [macs]}`` from ``VBoxManage list -l vms``."""
    found: Dict[str, List[str]] = {}
    name = None
    for line in (text or "").splitlines():
        # A VM's own "Name:" line is padded into a column; a shared folder's
        # is "Name: 'x', Host path: ..." (one space).
        header = re.match(r"^Name:\s{2,}(\S.*)\Z", line)
        if header:
            name = header.group(1).strip()
            continue
        match = re.match(r"^NIC \d+:\s+MAC:\s*([0-9A-Fa-f]{12})\b", line)
        if name and match:
            found.setdefault(name, []).extend(_plain_macs([match.group(1)]))
    return {n: m[:MAX_MACS] for n, m in found.items() if m}


def attach(children: List[Dict[str, Any]], macs: Dict[str, List[str]]) -> None:
    """Put each VM's MACs on its listing row."""
    for child in children:
        found = macs.get(child.get("child_name"))
        if found:
            child["mac_addresses"] = found
