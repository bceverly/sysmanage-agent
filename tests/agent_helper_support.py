# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Loading the root helper (installer/common/agent-helper) in a test: from a
private copy, because a checkout may be group-writable and the helper rightly
refuses to read its own signature checks from such a place."""

import importlib.machinery
import importlib.util
import os
from pathlib import Path

import pytest

HELPER = (
    Path(__file__).resolve().parent.parent / "installer" / "common" / "agent-helper"
)


def load_helper(where=None):
    """The helper as a module, copied into ``where`` when it is given."""
    path = HELPER
    if where is not None:
        where.mkdir(mode=0o700, exist_ok=True)
        for name in (
            "agent-helper",
            "agent-helper-crypto",
            "agent-helper-repos",
            "agent-helper-files",
            "agent-helper-plan",
            "agent-helper-run",
            "agent-helper-ops",
            "agent-helper-backup",
        ):
            target = where / name
            target.write_bytes((HELPER.parent / name).read_bytes())
            target.chmod(0o644)
        path = where / "agent-helper"
    loader = importlib.machinery.SourceFileLoader("agent_helper_under_test", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(name="helper")
def _helper(monkeypatch, tmp_path):
    """The helper, trusting files this test's user owns as it trusts root's."""
    module = load_helper(tmp_path / "helper")
    monkeypatch.setattr(module, "TRUSTED_UID", os.getuid())
    return module
