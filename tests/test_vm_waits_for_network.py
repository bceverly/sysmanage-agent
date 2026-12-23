# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Every CI BSD VM waits for its network before its first package call.

A freshly booted cross-platform-actions VM can resolve nothing for a while;
every pkg call after it then failed with "Transient resolver failure"
(3.16.1.34 release, 2026-12-23).  The step right after each "Start ... VM"
runs scripts/vm-wait-network.sh, under the same condition as the start.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
VM_ACTION = "cross-platform-actions/action@"
WAIT = "sh scripts/vm-wait-network.sh"


def _missing():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, job in (data.get("jobs") or {}).items():
            steps = job.get("steps") or []
            for index, step in enumerate(steps):
                if VM_ACTION not in str(step.get("uses", "")):
                    continue
                after = steps[index + 1] if index + 1 < len(steps) else {}
                if after.get("run", "").strip() != WAIT or after.get("if") != step.get(
                    "if"
                ):
                    yield f"{path.name}:{name} step {index + 1} ({step.get('name')})"


def test_every_bsd_vm_waits_for_its_network():
    missing = list(_missing())
    assert not missing, (
        "These VM start steps are not followed by the network wait.  Add right after each, "
        "with the start step's own if: -- name: Wait for the VM's network; shell: cpa.sh {0}; "
        f"run: {WAIT}.  Missing: " + ", ".join(missing)
    )


def test_the_wait_script_is_there():
    assert (ROOT / "scripts" / "vm-wait-network.sh").is_file()
