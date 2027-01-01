# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""scripts/lock_changes.py: the rating python-lock.yml's pull request
carries (ROADMAP 28.28).  Same file in sysmanage and sysmanage-agent."""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _module():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        spec = importlib.util.spec_from_file_location(
            "lock_changes", ROOT / "scripts" / "lock_changes.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


A, B = "a" * 64, "b" * 128


def _lock(*pins):
    return "".join(
        f"{pin} \\\n    --hash=sha256:{A} \\\n    --hash=sha512:{B}\n" for pin in pins
    )


OLD = _lock("alpha==1.2.3", "beta==2.0.0", "gamma==0.9", "gone==1.0")
NEW = _lock("alpha==1.2.4", "beta==3.0.0", "gamma==0.10", "fresh==1.0")


def test_each_change_is_rated_by_version():
    module = _module()
    rated = module.rate(module.changes(OLD, NEW))
    assert [(row[0], row[1]) for row in rated] == [
        ("major", "beta"),
        ("added", "fresh"),
        ("removed", "gone"),
        ("minor", "gamma"),
        ("patch", "alpha"),
    ]


def test_an_advisory_the_new_version_lacks_rates_it_security():
    module = _module()
    asked = []

    def post(queries):
        asked.extend(queries)
        return [
            (
                {"vulns": [{"id": "GHSA-old"}]}
                if q["package"]["name"] == "alpha" and q["version"] == "1.2.3"
                else {}
            )
            for q in queries
        ]

    text = module.report(OLD, NEW, post=post)
    assert "| security | alpha | 1.2.3 | 1.2.4 | GHSA-old |" in text
    assert text.index("security") < text.index("major")
    assert "Advisories from OSV" in text
    # Only versions present on both sides are asked about.
    assert {q["package"]["name"] for q in asked} == {"alpha", "beta", "gamma"}


def test_osv_down_still_reports_by_version():
    module = _module()

    def post(_queries):
        raise OSError("no network")

    text = module.report(OLD, NEW, post=post)
    assert "rated by version only" in text
    assert "| patch | alpha |" in text


def test_nothing_moved():
    module = _module()
    assert module.report(OLD, OLD, offline=True) == "No locked project changed.\n"


def test_the_refresh_workflow_rates_and_proposes_the_lock():
    text = (ROOT / ".github/workflows/python-lock.yml").read_text(encoding="utf-8")
    assert "make lock-requirements" in text
    assert "scripts/lock_changes.py" in text
    assert "gh pr create" in text
    assert "UV_EXCLUDE_NEWER" in text
