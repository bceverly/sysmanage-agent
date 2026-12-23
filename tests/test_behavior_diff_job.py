# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release's behavior diff covers the source as well (ROADMAP 28.28).

The behavior-diff job runs only on a tag push; these hold its script to what
a local run proved on 2026-12-23 (two real tags, the pinned malcontent image,
a planted reverse shell reported CRITICAL).
"""

from pathlib import Path

import yaml

WORKFLOW = (
    Path(__file__).resolve().parents[1] / ".github/workflows/build-and-release.yml"
)


def _fetch_script():
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    steps = [s for s in jobs["behavior-diff"]["steps"] if "run" in s]
    return steps[0]["run"]


def test_the_tag_source_is_downloaded_and_unpacked_without_its_version():
    script = _fetch_script()
    assert '"https://github.com/$REPO/archive/refs/tags/$tag.tar.gz"' in script
    # Packed (or under its versioned top directory) every file would show as
    # deleted and added, and nothing would be compared.
    assert '--strip-components=1 -C "$base/$side/source"' in script


def test_the_rename_skips_the_source_and_unversioned_names():
    script = _fetch_script()
    assert '[ -f "$f" ] || continue' in script
    assert '[ "$new" = "$name" ] || mv "$f" "$base/$side/$new"' in script
