# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The RPMs ship no /usr/lib/.build-id links.

The server and agent packages each bundle a virtualenv holding the same PyPI
wheels, so both claimed the same build-id paths and the second refused to
install beside the first on one EL9 host (found 2026-12-10, pq-rocky9).
"""

import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPECS = [
    ROOT / "installer" / "centos" / "sysmanage-agent.spec",
    ROOT / "installer" / "opensuse" / "sysmanage-agent.spec",
]


@pytest.mark.parametrize("spec", SPECS, ids=lambda p: p.parent.name)
def test_no_build_id_links(spec):
    lines = [line.strip() for line in spec.read_text(encoding="utf-8").splitlines()]
    assert "%global _build_id_links none" in lines
