# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""An estimate reads the live host and no repository, so it never needs
restate-proxy: it is started as remote whatever the policy's remote jobs,
and only a job that names the repository goes through the proxy (or is
refused, since 28.10)."""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import asyncio

import pytest

from tests.backup_ops_support import (  # noqa: F401
    PID,
    RID,
    _touch_jobs,
    agent,
    job_files,
    ops,
)


@pytest.mark.parametrize(
    "action,remote_jobs,remote",
    [
        ("estimate", [], True),
        ("estimate", ["capture", "snapshots"], True),
        ("capture", [], False),
        ("capture", ["capture", "snapshots"], True),
    ],
)
def test_only_repository_jobs_need_the_proxy(
    ops, job_files, monkeypatch, action, remote_jobs, remote
):
    _touch_jobs(job_files, action)
    seen = {}

    async def start(run_id, policy_id, act, **kwargs):
        seen.update(kwargs, action=act)
        return {"success": True}

    async def nothing(*_args, **_kwargs):
        return None

    monkeypatch.setattr(ops, "_start_job", start)
    monkeypatch.setattr(ops, "_refresh_self_rules", nothing)
    monkeypatch.setattr(ops, "_refresh_network_rules", nothing)
    policy = {"policy_id": PID, "role": "host", "remote_jobs": remote_jobs}
    asyncio.run(ops._start_configured(RID, PID, policy, action))
    assert seen == {"action": action, "remote": remote}
