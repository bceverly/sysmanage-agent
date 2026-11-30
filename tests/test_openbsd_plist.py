# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The OpenBSD port's PLIST is the package's file list.

A file missing from it is silently left out of the package: 3.15.0.23's
OpenBSD package carried 94 of the agent's 249 modules and no ``backup/`` at
all, because the committed PLIST had not been regenerated (2026-11-30)."""

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GENERATOR = REPO / "installer" / "openbsd" / "generate-plist.py"
PLIST = REPO / "installer" / "openbsd" / "pkg" / "PLIST"


def _generated():
    spec = importlib.util.spec_from_file_location("generate_plist", GENERATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_plist()


def test_every_agent_module_is_in_the_plist():
    listed = set(PLIST.read_text(encoding="utf-8").splitlines())
    missing = [
        str(path.relative_to(REPO))
        for path in sorted((REPO / "src").rglob("*.py"))
        if "__pycache__" not in path.parts
        and f"libexec/sysmanage-agent/{path.relative_to(REPO)}" not in listed
    ]
    assert not missing, (
        f"{len(missing)} module(s) missing from installer/openbsd/pkg/PLIST, "
        f"e.g. {missing[:3]}; run: python3 installer/openbsd/generate-plist.py"
    )


def test_the_committed_plist_is_the_generators():
    committed = PLIST.read_text(encoding="utf-8").splitlines()
    assert committed == _generated(), (
        "installer/openbsd/pkg/PLIST is stale; run: "
        "python3 installer/openbsd/generate-plist.py"
    )
