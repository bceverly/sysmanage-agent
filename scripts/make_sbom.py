#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Python SBOM of a release (CycloneDX JSON; ROADMAP 28.6).

  make_sbom.py REQUIREMENTS OUTPUT

REQUIREMENTS is the hash-pinned requirements-lock.txt (every runtime
dependency at its exact version, with its files' digests), so the SBOM lists
what the packages install, not version ranges and not the development tools
of requirements.txt.  The generator is cyclonedx-bom at the exact versions
and SHA-256s of requirements-sbom.txt, installed with --require-hashes into
its own venv (~/.cache/sysmanage-sbom/venv, rebuilt when that file changes),
never into the application venv or the checkout.  The SBOM is refused unless
it parses and lists at least one component.

The output is reproducible (``--output-reproducible``): no random serial
number, and the timestamp is SOURCE_DATE_EPOCH when it is set, so two builds
of one commit ship the same SBOM and the same packages (ROADMAP 28.28,
reproducible builds; it was the only difference between two agent .deb
builds on 2026-12-23).

Standard library only.  Same file in sysmanage and sysmanage-agent.
"""

import json
import os
import subprocess  # nosec B404  # fixed argv lists, no shell
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "requirements-sbom.txt"
# Outside the checkout: a venv inside it would ride along into the source
# tarballs the release builds from the working tree.
VENV = Path.home() / ".cache" / "sysmanage-sbom" / "venv"


def _venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def ensure_tool() -> Path:
    """The tool venv's interpreter, (re)built from requirements-sbom.txt."""
    stamp = VENV / "requirements-sbom.txt"
    python = _venv_python()
    if python.exists() and stamp.exists() and stamp.read_bytes() == TOOLS.read_bytes():
        return python
    subprocess.run([sys.executable, "-m", "venv", "--clear", str(VENV)], check=True)
    subprocess.run(
        [str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
         "--require-hashes", "-r", str(TOOLS)],
        check=True,
    )  # fmt: skip
    stamp.write_bytes(TOOLS.read_bytes())
    return python


def component_count(path: Path) -> int:
    """How many components a CycloneDX JSON document lists (ValueError when
    it is not one)."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path} is not a CycloneDX document")
    return len(document.get("components") or [])


def main(argv=None) -> int:
    """Command line: REQUIREMENTS OUTPUT."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    requirements, output = Path(args[0]), Path(args[1])
    if not requirements.is_file():
        print(f"make_sbom.py: {requirements} is missing", file=sys.stderr)
        return 1
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(ensure_tool()), "-m", "cyclonedx_py", "requirements", str(requirements),
         "--of", "JSON", "--output-reproducible", "-o", str(output)],
        check=True,
    )  # fmt: skip
    try:
        count = component_count(output)
    except (OSError, ValueError) as error:
        print(f"make_sbom.py: {error}", file=sys.stderr)
        return 1
    if count == 0:
        print(f"make_sbom.py: {output} lists no component", file=sys.stderr)
        return 1
    print(f"[OK] {output}: {count} components from {requirements.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
