# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The pinned tools for the rest of iCloud (server ROADMAP 27.5).

As icloudpd's (``tool``): the versions and every checksum are pinned HERE,
the server sends only "enable"; each is checked against its SHA-256 before
it is kept, and lives in the agent's own state directory, owned by the
agent's account.

* **rclone** (MIT) for iCloud Drive -- the release's own executable for this
  OS and processor, from rclone's zip, on the backup storage host;
* **vdirsyncer** (BSD) for Contacts and Calendars -- a venv of its own from
  the release wheel, its dependencies held to the exact versions below, on
  the backup storage host;
* **apple-notes-parser** (MIT) for Notes -- a venv of its own on a managed
  Mac only, installed the first time a Notes export runs there.

None of them starts a network listener.
"""

import io
import json
import os
import platform
import posixpath
import shutil
import sys
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.cloud_backup import tool

RCLONE_VERSION = "1.76.0"
RCLONE_URL = f"https://downloads.rclone.org/v{RCLONE_VERSION}/"
# (system, processor) -> (zip, its SHA-256), from that release's SHA256SUMS.
RCLONE_ZIPS = {
    ("Linux", "x86_64"): (
        f"rclone-v{RCLONE_VERSION}-linux-amd64.zip",
        "b00f00b3266c3764413afe599d3ec316f6f43b3e0ea8a0bc1d186d2133e46df7",
    ),
    ("Linux", "aarch64"): (
        f"rclone-v{RCLONE_VERSION}-linux-arm64.zip",
        "ee169016675e23a69d77240565133ff7dbc9b33d16fa8f7053d4af39f1eaeb78",
    ),
    ("FreeBSD", "x86_64"): (
        f"rclone-v{RCLONE_VERSION}-freebsd-amd64.zip",
        "7458bfd24c51f705565d29b7e29598e9ef527b41d0944fa3142633dbd84d6ab1",
    ),
    ("OpenBSD", "x86_64"): (
        f"rclone-v{RCLONE_VERSION}-openbsd-amd64.zip",
        "2746209d29d33f1d68898e14aee10ed8d52054b3696df40c648afbb65e77e686",
    ),
    ("NetBSD", "x86_64"): (
        f"rclone-v{RCLONE_VERSION}-netbsd-amd64.zip",
        "cd1f3def306101874c6cfe08f36db8ba64ddacd76735f77077897347de876b0f",
    ),
}
RCLONE_MAX = 96 * 1024 * 1024

PYPI = "https://files.pythonhosted.org/packages/py3/"
VDIRSYNCER_VERSION = "0.21.0"
VDIRSYNCER_WHEEL = (
    f"vdirsyncer-{VDIRSYNCER_VERSION}-py3-none-any.whl",
    "0f7320b0872c7ed804d146454107247f19f9e832815492aeb64fa8d2d09f4b6e",
)
# vdirsyncer does not pin its dependencies: these do, so every storage host
# runs the same set (resolved 2026-12-01; multidict needs Python 3.11).
VDIRSYNCER_PINS = (
    "aiohappyeyeballs==2.7.1", "aiohttp==3.14.5", "aiosignal==1.4.0",
    "aiostream==0.7.2", "attrs==26.1.0", "certifi==2026.11.20",
    "charset-normalizer==3.5.3", "click==8.5.1", "click-log==0.4.0",
    "frozenlist==1.8.0", "idna==3.20", "multidict==7.2.1", "propcache==0.5.4",
    "requests==2.34.2", "tenacity==9.2.1", "typing_extensions==4.16.0",
    "urllib3==2.8.0", "yarl==1.25.1",
)  # fmt: skip
NOTES_VERSION = "0.2.0"
NOTES_WHEEL = (
    f"apple_notes_parser-{NOTES_VERSION}-py3-none-any.whl",
    "0817af295f49d3561e50bd4a92c7fa8fa53663e4c40c352dd179133b1e27b937",
)
NOTES_PINS = ("protobuf==7.36.2",)
STORAGE_SYSTEMS = ("Linux", "FreeBSD", "OpenBSD", "NetBSD")

RCLONE, VDIRSYNCER, NOTES = "rclone", "vdirsyncer", "notes"
_VENVS = {
    VDIRSYNCER: (VDIRSYNCER_VERSION, VDIRSYNCER_WHEEL, VDIRSYNCER_PINS, "vdirsyncer"),
    NOTES: (NOTES_VERSION, NOTES_WHEEL, NOTES_PINS, "python"),
}


def _marker_path(state_dir: str, name: str) -> str:
    return posixpath.join(tool.tool_dir(state_dir), f"{name}.json")


def rclone_zip(
    system: Optional[str] = None, machine: Optional[str] = None
) -> Optional[Tuple[str, str]]:
    # pylint: disable-next=protected-access
    return RCLONE_ZIPS.get((system or platform.system(), tool._machine(machine)))


def installed(
    state_dir: str, name: str, read_text: Callable[[str], Optional[str]]
) -> Optional[Dict[str, Any]]:
    """What was installed for ``name`` (its marker), when it is still there."""
    text = read_text(_marker_path(state_dir, name))
    try:
        found = json.loads(text) if text else None
    except ValueError:
        return None
    if not isinstance(found, dict):
        return None
    path = found.get("path")
    if not isinstance(path, str) or not os.access(path, os.X_OK):
        return None
    return found


def drive_unavailable_reason(
    state_dir: str,
    read_text: Callable[[str], Optional[str]],
    system: Optional[str] = None,
) -> Optional[str]:
    """For the capability report: Drive runs once Enable installed rclone."""
    if rclone_zip(system) is None:
        return tool.REASON_WRONG_PLATFORM
    found = installed(state_dir, RCLONE, read_text)
    return None if found else tool.REASON_MISSING_TOOL


def dav_unavailable_reason(
    state_dir: str,
    read_text: Callable[[str], Optional[str]],
    system: Optional[str] = None,
) -> Optional[str]:
    """For the capability report: Contacts / Calendars once vdirsyncer is."""
    if (system or platform.system()) not in STORAGE_SYSTEMS:
        return tool.REASON_WRONG_PLATFORM
    found = installed(state_dir, VDIRSYNCER, read_text)
    return None if found else tool.REASON_MISSING_TOOL


def notes_unavailable_reason(
    _lookup: Optional[Callable] = None, system: Optional[str] = None
) -> Optional[str]:
    """Notes are exported on a Mac only (installed at the first export)."""
    return (
        None
        if (system or platform.system()) == "Darwin"
        else (tool.REASON_WRONG_PLATFORM)
    )


def fetch(url: str, limit: int) -> bytes:
    """One pinned file (bounded): only the https URLs built in this module."""
    # pylint: disable=import-outside-toplevel
    import urllib.request

    request = urllib.request.Request(url, headers={"User-Agent": "sysmanage-agent"})
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(  # nosec B310
        request, timeout=tool.DOWNLOAD_SECONDS
    ) as answer:
        body = answer.read(limit + 1)
    if len(body) > limit:
        raise tool.ToolError("download_failed", f"{url} is larger than {limit} bytes")
    return body


def _write_marker(state_dir: str, name: str, found: Dict[str, Any]) -> None:
    path = _marker_path(state_dir, name)
    # pylint: disable-next=protected-access
    tool._write(path + ".tmp", json.dumps(found, sort_keys=True).encode(), 0o600)
    os.replace(path + ".tmp", path)


def _base(state_dir: str) -> str:
    base = tool.tool_dir(state_dir)
    os.makedirs(base, mode=0o700, exist_ok=True)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(base, 0o700)
    return base


def rclone_member(archive: zipfile.ZipFile, zip_name: str) -> str:
    """The executable inside rclone's zip: exactly ``<zip stem>/rclone``."""
    wanted = zip_name[: -len(".zip")] + "/rclone"
    if wanted not in archive.namelist():
        raise tool.ToolError("tool_broken", f"{zip_name} holds no {wanted}")
    return wanted


def install_rclone(
    state_dir: str,
    run: Callable[[List[str], int], Tuple[int, str]],
    get: Callable[[str, int], bytes] = fetch,
    system: Optional[str] = None,
    machine: Optional[str] = None,
) -> Dict[str, Any]:
    """Install the pinned rclone; its marker.  Raises ToolError."""
    pinned = rclone_zip(system, machine)
    if pinned is None:
        raise tool.ToolError(
            tool.REASON_WRONG_PLATFORM, "rclone is not offered on this system"
        )
    zip_name, digest = pinned
    body = tool.checked(get(RCLONE_URL + zip_name, RCLONE_MAX), zip_name, digest)
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        executable = archive.read(rclone_member(archive, zip_name))
    path = posixpath.join(_base(state_dir), f"rclone-{RCLONE_VERSION}")
    tool._write(path, executable, 0o700)  # pylint: disable=protected-access
    code, output = run([path, "version"], 60)
    if code != 0 or f"rclone v{RCLONE_VERSION}" not in output:
        raise tool.ToolError("tool_broken", f"rclone version answered {code}: "
                             f"{output[-500:]}")  # fmt: skip
    found = {"version": RCLONE_VERSION, "method": tool.BINARY, "path": path}
    _write_marker(state_dir, RCLONE, found)
    _remove_older(state_dir, "rclone-", path)
    return found


def find_python(which: Callable[[str], Optional[str]] = shutil.which) -> Optional[str]:
    """A Python 3.11 to 3.15 (the pinned sets need one)."""
    return tool.find_python(which)


def install_venv(
    state_dir: str,
    name: str,
    run: Callable[[List[str], int], Tuple[int, str]],
    get: Callable[[str, int], bytes] = fetch,
    which: Callable[[str], Optional[str]] = shutil.which,
) -> Dict[str, Any]:
    """Install vdirsyncer or the Notes parser in a venv of its own."""
    version, (wheel_name, digest), pins, executable = _VENVS[name]
    python = find_python(which)
    if python is None:
        raise tool.ToolError(
            "no_python",
            f"{name} needs Python 3.11 to 3.15 on this host; install one, "
            "then try again",
        )
    base = _base(state_dir)
    letter = wheel_name[0]
    project = wheel_name.split("-", 1)[0].replace("_", "-")
    body = tool.checked(
        get(f"{PYPI}{letter}/{project}/{wheel_name}", tool.MAX_DOWNLOAD),
        wheel_name,
        digest,
    )
    wheel = posixpath.join(base, wheel_name)
    pins_file = posixpath.join(base, f"{name}-pins.txt")
    tool._write(wheel, body, 0o600)  # pylint: disable=protected-access
    tool._write(
        pins_file, ("\n".join(pins) + "\n").encode(), 0o600
    )  # pylint: disable=protected-access
    venv = posixpath.join(base, f"{name}-{version}")
    pip = posixpath.join(venv, "bin", "pip")
    try:
        for argv in (
            [python, "-m", "venv", "--clear", venv],
            [pip, "install", "--disable-pip-version-check", "--no-input",
             "--quiet", "--constraint", pins_file, wheel],
        ):  # fmt: skip
            code, output = run(argv, tool.PIP_SECONDS)
            if code != 0:
                raise tool.ToolError("install_failed", output[-2000:] or f"exit {code}")
    finally:
        for path in (wheel, pins_file):
            if os.path.exists(path):
                os.unlink(path)
    path = posixpath.join(venv, "bin", executable)
    found = {
        "version": version,
        "method": tool.VENV,
        "path": path,
        "python": posixpath.join(venv, "bin", "python"),
    }
    _write_marker(state_dir, name, found)
    _remove_older(state_dir, f"{name}-", venv)
    return found


def _remove_older(state_dir: str, prefix: str, keep: str) -> None:
    base = tool.tool_dir(state_dir)
    for entry in os.listdir(base):
        path = posixpath.join(base, entry)
        if path == keep or not entry.startswith(prefix) or entry.endswith(".json"):
            continue
        if entry.endswith("-pins.txt"):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                os.unlink(path)
            except OSError:
                pass


def install_storage_tools(
    state_dir: str,
    run: Callable[[List[str], int], Tuple[int, str]],
    get: Callable[[str, int], bytes] = fetch,
) -> Dict[str, Dict[str, Any]]:
    """Enable's second half (27.5): rclone and vdirsyncer, each on its own --
    one that cannot be installed leaves the others usable, and says why."""
    tools: Dict[str, Dict[str, Any]] = {}
    for name, install in (
        (RCLONE, lambda: install_rclone(state_dir, run, get)),
        (VDIRSYNCER, lambda: install_venv(state_dir, VDIRSYNCER, run, get)),
    ):
        try:
            found = install()
            tools[name] = {"version": found["version"], "method": found["method"]}
        except tool.ToolError as error:
            tools[name] = {"reason": error.reason, "message": str(error)[:500]}
        except (OSError, zipfile.BadZipFile) as error:
            tools[name] = {"reason": "install_failed", "message": str(error)[:500]}
    return tools


def current(found: Optional[Dict[str, Any]], name: str) -> bool:
    """Whether an install is this agent's pin."""
    pinned = {RCLONE: RCLONE_VERSION, VDIRSYNCER: VDIRSYNCER_VERSION,
              NOTES: NOTES_VERSION}[name]  # fmt: skip
    return bool(found) and found.get("version") == pinned


def python_ok() -> bool:
    return tool.PYTHON_RANGE[0] <= sys.version_info[:2] <= tool.PYTHON_RANGE[1]
