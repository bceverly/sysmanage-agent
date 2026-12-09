# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The flatpak's Python: post-quantum capable, from the pinned source."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = (ROOT / "installer/flatpak/org.sysmanage.Agent.yaml").read_text(
    encoding="utf-8"
)


def _pins():
    text = (ROOT / "installer/bsd-python/pins").read_text(encoding="utf-8")
    return dict(re.findall(r"^(PY_[A-Z0-9]+)=(\S+)", text, re.M))


def test_the_runtime_carries_openssl_3_5():
    # Freedesktop 24.08 has OpenSSL 3.3.7, 25.08 has 3.5.9 (read 2026-12-09).
    found = re.search(r"^runtime-version: '(\d+)\.(\d+)'", MANIFEST, re.M)
    assert found and (int(found.group(1)), int(found.group(2))) >= (25, 8)
    for path in ("Makefile", ".github/workflows/build-and-release.yml"):
        assert "24.08" not in (ROOT / path).read_text(encoding="utf-8"), path


def test_python_is_built_from_the_pinned_source():
    pins = _pins()
    assert f"url: {pins['PY_URL']}" in MANIFEST
    assert f"sha256: {pins['PY_SHA256']}" in MANIFEST
