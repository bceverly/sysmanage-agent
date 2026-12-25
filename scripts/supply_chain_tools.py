#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Install and run the supply-chain analysis tools, pinned and verified.

Two kinds of tool, neither ever installed into the application venv (a
scanner must not decide the application's dependency versions; semgrep's
PyJWT pin is why that rule exists):

  * **Python tools** (zizmor, deptry, vulture, mypy) go into their own venv,
    ``.venv-supplychain``, from ``requirements-supplychain.txt`` (exact
    pins).  The venv is rebuilt when that file changes.
  * **Go binaries** (actionlint, osv-scanner) are downloaded from their
    GitHub releases into ``.tools/bin`` and REFUSED unless their sha256
    matches the table below -- a pinned version is not enough on its own,
    since a release asset can be replaced.

Subcommands (all run from the repo root):

  lint-workflows       zizmor + actionlint over .github/ (gating; files
                       listed in supply-chain-workflows-pending.txt are
                       linted and counted but do not fail yet)
  osv                  OSV-Scanner over the lockfiles and requirements
  deptry PATH...       unused / missing / transitive dependency check
  vulture PATH...      dead code
  mypy PATH...         type errors (counted; advisory)
  run TOOL [ARGS...]   any of the above tools, with your own arguments

``--advisory`` prints the result and a finding count but exits 0: how a new
check runs until its findings are worked down.  Where a tool cannot be
installed (no wheel or binary for this OS), the step says so and is
skipped; set ``SUPPLY_CHAIN_REQUIRED=1`` (CI does) to make that a failure.

This file is identical in all four repositories except for its license
header; the master copy is ``sysmanage/scripts/supply_chain_tools.py``.
"""

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess  # nosec B404  # fixed argv: pinned tools, no shell
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

VENV = Path(".venv-supplychain")
REQUIREMENTS = Path("requirements-supplychain.txt")
TOOLS = Path(".tools/bin")
WINDOWS = os.name == "nt"

PYTHON_TOOLS = {"zizmor", "deptry", "vulture", "mypy"}

# (os, arch) -> (asset name, sha256).  Hashes copied from each release's own
# checksum file (actionlint_<v>_checksums.txt, osv-scanner_SHA256SUMS) and
# re-checked against a download when the pin was set.  To move a pin: change
# the version, replace every hash from the new release's checksum file, run
# `python3 scripts/supply_chain_tools.py run <tool> --version`.
BINARIES = {
    "actionlint": {
        "version": "1.7.12",
        "url": "https://github.com/rhysd/actionlint/releases/download/v{v}/{asset}",
        "member": "actionlint",
        "assets": {
            ("linux", "amd64"): (
                "actionlint_{v}_linux_amd64.tar.gz",
                "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
            ),
            ("linux", "arm64"): (
                "actionlint_{v}_linux_arm64.tar.gz",
                "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
            ),
            ("darwin", "amd64"): (
                "actionlint_{v}_darwin_amd64.tar.gz",
                "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644",
            ),
            ("darwin", "arm64"): (
                "actionlint_{v}_darwin_arm64.tar.gz",
                "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f",
            ),
            ("freebsd", "amd64"): (
                "actionlint_{v}_freebsd_amd64.tar.gz",
                "3de1b027d0b749e81d6d972cbf5d14dc708a275248da1ba4eed4a9af707d1339",
            ),
            ("windows", "amd64"): (
                "actionlint_{v}_windows_amd64.zip",
                "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9",
            ),
            ("windows", "arm64"): (
                "actionlint_{v}_windows_arm64.zip",
                "cadcf7ea4efe3a68728893813643cebe1185e5b1d4be5b96245f65c9a4d5ea41",
            ),
        },
    },
    "osv-scanner": {
        "version": "2.8.1",
        "url": "https://github.com/google/osv-scanner/releases/download/v{v}/{asset}",
        "member": None,  # the asset IS the binary
        "assets": {
            ("linux", "amd64"): (
                "osv-scanner_linux_amd64",
                "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
            ),
            ("linux", "arm64"): (
                "osv-scanner_linux_arm64",
                "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
            ),
            ("darwin", "amd64"): (
                "osv-scanner_darwin_amd64",
                "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
            ),
            ("darwin", "arm64"): (
                "osv-scanner_darwin_arm64",
                "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
            ),
            ("windows", "amd64"): (
                "osv-scanner_windows_amd64.exe",
                "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
            ),
            ("windows", "arm64"): (
                "osv-scanner_windows_arm64.exe",
                "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9",
            ),
        },
    },
}

# How each tool states its finding count: a summary line where it prints one,
# otherwise one line per finding.
_OSV_SUMMARY = r"affected by (\d+) known (?:vulnerability|vulnerabilities)"
SUMMARY = {
    "osv-scanner": re.compile(_OSV_SUMMARY),
    "mypy": re.compile(r"Found (\d+) errors?"),
    "deptry": re.compile(r"Found (\d+) dependency issues?"),
}
FINDING_LINE = {
    "vulture": re.compile(r"% confidence\)"),
}
# The application venv deptry should read installed-package metadata from (to
# map a distribution to the module names it provides).
APP_VENVS = (Path(".venv"),)


class ToolUnavailable(Exception):
    """The tool has no build for this platform, or could not be installed."""


def platform_key():
    """(os, arch) in the release assets' spelling."""
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64"}.get(
        machine, machine
    )
    return system, arch


def sha256_of(path):
    """Hex sha256 of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def binary_path(name):
    """Where the pinned binary lives once installed."""
    return TOOLS / (name + (".exe" if WINDOWS else ""))


def _download(url, dest):
    """Fetch ``url`` (a fixed https release URL from BINARIES) to ``dest``."""
    if not url.startswith("https://github.com/"):
        raise ToolUnavailable(f"refusing a non-GitHub download URL: {url}")
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(url, timeout=120) as response:  # nosec B310
        with open(dest, "wb") as handle:
            shutil.copyfileobj(response, handle)


def _extract(archive, member, dest):
    """Copy ``member`` out of a .tar.gz or .zip ``archive`` to ``dest``."""
    wanted = member + (".exe" if WINDOWS else "")
    if str(archive).endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            dest.write_bytes(bundle.read(wanted))
        return
    with tarfile.open(archive, "r:gz") as bundle:
        source = bundle.extractfile(wanted)
        if source is None:
            raise ToolUnavailable(f"{wanted} is not in {archive}")
        dest.write_bytes(source.read())


def install_binary(name):
    """Download, verify and install a pinned binary; returns its path."""
    spec = BINARIES[name]
    target = binary_path(name)
    stamp = target.with_name(target.name + ".version")
    if target.exists() and stamp.is_file() and stamp.read_text() == spec["version"]:
        return target
    key = platform_key()
    if key not in spec["assets"]:
        raise ToolUnavailable(f"{name} publishes no build for {key[0]}/{key[1]}")
    asset, expected = spec["assets"][key]
    asset = asset.format(v=spec["version"])
    TOOLS.mkdir(parents=True, exist_ok=True)
    download = TOOLS / asset
    _download(spec["url"].format(v=spec["version"], asset=asset), download)
    actual = sha256_of(download)
    if actual != expected:
        download.unlink()
        raise SystemExit(
            f"REFUSED: {asset} has sha256 {actual}, but the pin says {expected}.\n"
            "The release asset changed after it was pinned.  Do not work around"
            " this.\nTo fix it:\n"
            "  1. Compare with the checksum file published in that release.\n"
            "  2. If the release was re-published on purpose, update the hash in"
            " scripts/supply_chain_tools.py\n"
            "     (sysmanage master copy) and run"
            " python3 scripts/sync_supply_chain_tooling.py."
        )
    if spec["member"]:
        _extract(download, spec["member"], target)
        download.unlink()
    else:
        download.replace(target)
    target.chmod(0o755)
    stamp.write_text(spec["version"])
    return target


def venv_bin(name):
    """Path of an executable inside the tool venv."""
    sub = "Scripts" if WINDOWS else "bin"
    return VENV / sub / (name + (".exe" if WINDOWS else ""))


def ensure_venv():
    """Create or refresh the tool venv when the requirements changed."""
    if not REQUIREMENTS.is_file():
        raise ToolUnavailable(f"{REQUIREMENTS} is missing")
    stamp = VENV / ".requirements.sha256"
    want = sha256_of(REQUIREMENTS)
    if stamp.is_file() and stamp.read_text() == want:
        return
    print(f"Building the supply-chain tool venv ({VENV})...", flush=True)
    subprocess.run([sys.executable, "-m", "venv", str(VENV)], check=True)
    pip = [str(venv_bin("python")), "-m", "pip", "install", "--quiet"]
    result = subprocess.run(pip + ["-r", str(REQUIREMENTS)], check=False)
    if result.returncode != 0:
        raise ToolUnavailable("pip could not install requirements-supplychain.txt")
    stamp.write_text(want)


def tool_path(name):
    """Installed path of ``name``, installing it first if needed."""
    if name in BINARIES:
        return install_binary(name)
    if name in PYTHON_TOOLS:
        ensure_venv()
        path = venv_bin(name)
        if not path.exists():
            raise ToolUnavailable(f"{name} did not install into {VENV}")
        return path
    raise SystemExit(f"unknown tool {name!r}")


def app_site_packages():
    """The application venv's site-packages, or None."""
    for venv in APP_VENVS:
        python = venv / ("Scripts/python.exe" if WINDOWS else "bin/python")
        if python.exists():
            result = subprocess.run(  # nosec B603  # the repo's own venv python
                [
                    str(python),
                    "-c",
                    "import sysconfig;print(sysconfig.get_path('purelib'))",
                ],
                check=False,
                text=True,
                capture_output=True,
            )
            if result.returncode == 0:
                return result.stdout.strip()
    return None


def tool_env(name):
    """Environment for a tool: deptry also sees the application's packages."""
    env = dict(os.environ)
    site = app_site_packages() if name == "deptry" else None
    if site:
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [site, env.get("PYTHONPATH")]))
    return env


def run_tool(name, args, capture=False):
    """Run a tool; returns (exit status, output or None)."""
    argv = [str(tool_path(name))] + list(args)
    result = subprocess.run(  # nosec B603  # pinned tool, fixed argv
        argv, check=False, text=True, capture_output=capture, env=tool_env(name)
    )
    if capture:
        output = (result.stdout or "") + (result.stderr or "")
        print(output, end="")
        return result.returncode, output
    return result.returncode, None


def unavailable(error):
    """Report a tool that cannot run here; returns the exit status."""
    required = os.environ.get("SUPPLY_CHAIN_REQUIRED") == "1"
    print(
        f"SKIPPED: {error}.\n"
        "This is not a problem in your change: the tool has no build for this"
        " machine.\nCI runs it on Linux; nothing to do here."
        + (
            "\n(SUPPLY_CHAIN_REQUIRED=1 is set, so this counts as a failure.)"
            if required
            else ""
        )
    )
    return 1 if required else 0


PENDING = Path("supply-chain-workflows-pending.txt")


def workflow_files():
    """Every file zizmor audits under .github, as sorted posix paths."""
    github = Path(".github")
    found = set()
    for pattern in ("workflows/*.yml", "workflows/*.yaml"):
        found.update(github.glob(pattern))
    for name in ("action.yml", "action.yaml"):
        found.update(github.glob(f"actions/**/{name}"))
    found.update(p for p in (github / "dependabot.yml",) if p.is_file())
    return sorted(p.as_posix() for p in found)


def pending_workflows():
    """{path: reason} from supply-chain-workflows-pending.txt (may be absent)."""
    pending = {}
    if not PENDING.is_file():
        return pending
    for raw in PENDING.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            path, _, reason = line.partition(" ")
            pending[path] = reason.strip()
    return pending


def _lint(files):
    """zizmor + actionlint over files; returns (status, output)."""
    if not files:
        return 0, ""
    status, out = run_tool("zizmor", ["--offline", "--no-progress"] + files, True)
    workflows = [f for f in files if f.startswith(".github/workflows/")]
    lint_status, lint_out = (0, "")
    if workflows:
        print("Running actionlint...")
        lint_status, lint_out = run_tool("actionlint", workflows, True)
    return status or lint_status, (out or "") + (lint_out or "")


def _report_pending(pending, present):
    """Lint the pending files without gating; returns the files that pass."""
    clean = []
    for path in sorted(pending):
        if path not in present:
            continue
        print(f"\n[PENDING] {path} ({pending[path]}): not gating yet")
        status, output = _lint([path])
        count = len(
            re.findall(
                r"^(?:error|warning|help|info)\[|\[shellcheck\]$", output, re.MULTILINE
            )
        )
        print(f"[PENDING] {path}: {count} finding(s)")
        if status == 0:
            clean.append(path)
    return clean


def lint_workflows():
    """zizmor then actionlint over every workflow; returns the exit status."""
    if not Path(".github").is_dir():
        print("No .github directory: nothing to check")
        return 0
    present = workflow_files()
    pending = pending_workflows()
    status, _ = _lint([f for f in present if f not in pending])
    clean = _report_pending(pending, present)
    stale = sorted(set(pending) - set(present)) + clean
    if stale:
        print(
            f"\nPENDING LIST OUT OF DATE: {', '.join(stale)} no longer need to be"
            f" in {PENDING}.\nTo fix it:\n"
            f"  1. Delete those lines from {PENDING} (they pass now, or the file"
            " is gone),\n     so the gate covers them from here on.\n"
            "  2. Re-run: make lint-workflows",
            file=sys.stderr,
        )
    if status:
        print(
            "\nWORKFLOW FINDINGS: zizmor and/or actionlint reported the problems"
            " above.\nTo fix it:\n"
            "  1. Fix each one in the workflow file it names (zizmor prints a"
            " link to the audit's\n     documentation with the fix).\n"
            "  2. If a finding is a deliberate, safe choice, put"
            " '# zizmor: ignore[<audit>]' and the\n     reason on that line;"
            " for actionlint's shellcheck, fix the shell instead.\n"
            "  3. Re-run: make lint-workflows",
            file=sys.stderr,
        )
    if status or stale:
        return 1
    print("[OK] workflows pass zizmor and actionlint")
    return 0


def finding_count(name, output, status):
    """The tool's own count of findings, as text."""
    if name in SUMMARY:
        match = SUMMARY[name].search(output)
        return match.group(1) if match else ("0" if status == 0 else "unknown")
    if name in FINDING_LINE:
        return str(len(FINDING_LINE[name].findall(output)))
    return "unknown"


def advisory(name, args):
    """Run a tool, print a finding count, and never fail."""
    status, output = run_tool(name, args, capture=True)
    shown = finding_count(name, output or "", status)
    print(f"\n[ADVISORY] {name}: exit {status}, {shown} finding(s); not gating yet")
    return 0


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--advisory", action="store_true", help="never fail")
    parser.add_argument("command")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        if args.command == "lint-workflows":
            return lint_workflows()
        if args.command == "osv":
            tool, rest = "osv-scanner", ["scan", "source", "-r", "."] + args.args
        elif args.command == "run":
            tool, rest = args.args[0], args.args[1:]
        else:
            tool, rest = args.command, args.args
        if args.advisory:
            return advisory(tool, rest)
        return run_tool(tool, rest)[0]
    except ToolUnavailable as error:
        return unavailable(error)


if __name__ == "__main__":
    sys.exit(main())
