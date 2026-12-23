# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent takes frames as large as the plans the server sends.

websockets' default limit is 1 MiB.  A clone's plan carries restate's
autoinstall seed (up to 16 MiB, the virtualization engine's own cap); restate
6.0.0.1's seed was 6 MB, and the plan closed the connection with 1009 every
time it was sent (27.2 C5 lab, 2026-12-23)."""

import inspect

import main
from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.communication import pq_link


def test_the_frame_limit_holds_a_clone_plan_with_its_largest_seed():
    # The seed rides in JSON (and the channel's encryption) inside the plan.
    assert pq_link.MAX_FRAME_BYTES >= 2 * clone.MAX_SEED_BYTES


def test_the_connection_is_opened_with_that_limit():
    source = inspect.getsource(main)
    assert '"max_size": pq_link.MAX_FRAME_BYTES' in source
