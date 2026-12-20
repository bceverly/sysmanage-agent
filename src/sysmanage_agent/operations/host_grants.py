# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A role's sudo grant, given or taken away by the server's signed plan
(server ROADMAP 28.3, Bryan's decision 2026-12-20).

virsh, virt-install, qemu-img, the ISO builders and ``usermod -aG
libvirt|kvm|lxd`` take whatever arguments the KVM and LXD plans hand them,
so the agent's account could become root through any of them.  No base
sudoers file grants them any more: a host has them only while it is a
virtualization host.  A deployment plan holding ``"grants":
{"virtualization": true}`` (the KVM and LXD set-up plans) has the root
helper put its own copy of the rules in /etc/sudoers.d before the plan's
steps run (op ``grant``, which checks the server's signature on the plan);
``false`` (KVM turned off) takes it away once the plan has succeeded.

A root agent needs no grant, and nothing is done for it.
"""

from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import is_root
from src.sysmanage_agent.core.sudo_allowlist import GRANT_DROPINS
from src.sysmanage_agent.operations import plan_steps


def wanted(plan: Dict[str, Any], state: bool) -> List[str]:
    """The known grants ``plan`` turns on (``state`` True) or off."""
    grants = plan.get("grants")
    if not isinstance(grants, dict):
        return []
    return sorted(
        name
        for name, value in grants.items()
        if name in GRANT_DROPINS and value is state
    )


async def apply(plan: Dict[str, Any], state: bool) -> Optional[str]:
    """Each of the plan's grants turned on or off through the root helper;
    an error message, or None.  Nothing to do as root."""
    names = wanted(plan, state)
    if not names or is_root():
        return None
    if not plan_steps.uses_helper():
        return _("This host has no SysManage root helper to change its sudo grants.")
    for name in names:
        payload = {"op": "grant", "grant": name, "state": "on" if state else "off",
                   **root_helper.signed_fields()}  # fmt: skip
        answer = await root_helper.request(payload)
        if not answer.get("ok"):
            message = (
                _("The virtualization grant could not be put in place: %s")
                if state
                else _("The virtualization grant could not be removed: %s")
            )
            return message % root_helper.reason(answer)
    return None
