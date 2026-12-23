#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Windows and macOS wheel sets the air-gap media carry (ROADMAP 28.35).

The agent's Windows MSI and both products' macOS .pkg install their Python
dependencies with pip at install time, from PyPI unless a wheel folder is
there.  The media carry that folder: exactly the files of the release's
requirements-lock.txt that the target's pip would choose, downloaded on the
build host for a platform that is not the build host's.

pip cannot do that from the lock directly: ``pip download --platform``
evaluates environment markers (``sys_platform == 'win32'``) against the
build host, not the target.  So the lock is first cut down here to the
entries whose markers hold on the target (``select``), markers dropped and
both digests kept, and that is what pip downloads, ``--no-deps`` (the lock
is already the whole closure), ``--only-binary=:all:``, ``--require-hashes``.
Every file is then held to both digests by requirements_lock.py's verify.

    airgap_wheels.py download LOCK DEST --target windows-x64 --python 3.12

A locked project with no wheel for the target is reported (``MISSING``
lines, and DEST/MISSING.txt) rather than failing the whole set: on Intel
Macs a few projects publish only their source, which needs build tools the
air-gapped host does not have.

Intel Macs (ROADMAP 28.35): PyPI has no x86_64 macOS wheel for bcrypt,
cryptography, argon2-cffi-bindings and cbor2 at the locked versions, so the
releases build them (installer/macos-wheels/build.sh, on the arm64 macOS
runner) and publish them with a SHA-256, a SHA-512 and SELFBUILT_RECORD,
which names the locked source archive each was built from.

    airgap_wheels.py missing LOCK... OUT --target macos-x86_64 --python 3.12.16
        OUT: a marker-free lock of the entries with no wheel for the target
        (what build.sh builds); --keep DIR keeps the wheels that exist
    airgap_wheels.py selfbuilt LOCK... DEST --from DIR
        the media build: the self-built wheels in DIR for what DEST/MISSING.txt
        names, each held to its published digests and to a record whose source
        archive is the locked one, copied into DEST with SELFBUILT_LOCK (their
        digests) and taken off MISSING.txt
    airgap_wheels.py extend LOCK EXTRA OUT
        the .pkg's postinstall: OUT is LOCK with EXTRA's digests added, every
        EXTRA entry a project LOCK pins at the same version
"""

import argparse
import hashlib
import json
import shutil
import subprocess  # nosec B404  # fixed argv lists, no shell
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import requirements_lock as rl  # noqa: E402  # pylint: disable=wrong-import-position

try:  # pragma: no cover - which one is there depends on the build host
    from packaging.markers import Marker
    from packaging.tags import mac_platforms
except ImportError:  # pragma: no cover
    from pip._vendor.packaging.markers import Marker
    from pip._vendor.packaging.tags import mac_platforms

# The oldest macOS the releases build for (build-targets.yaml: macos 15).
MACOS_FLOOR = (15, 0)

TARGETS = {
    "windows-x64": {"os": "windows", "machine": "AMD64"},
    "windows-arm64": {"os": "windows", "machine": "ARM64"},
    "macos-arm64": {"os": "macos", "machine": "arm64"},
    "macos-x86_64": {"os": "macos", "machine": "x86_64"},
}

_OS = {
    "windows": {"os_name": "nt", "sys_platform": "win32", "platform_system": "Windows"},
    "macos": {
        "os_name": "posix",
        "sys_platform": "darwin",
        "platform_system": "Darwin",
    },
}


def environment(target: str, python: str) -> dict:
    """The marker environment of ``target`` running CPython ``python``."""
    spec = TARGETS[target]
    major_minor = ".".join(python.split(".")[:2])
    env = dict(_OS[spec["os"]])
    env.update(
        {
            "platform_machine": spec["machine"],
            "platform_release": "",
            "platform_version": "",
            "implementation_name": "cpython",
            "implementation_version": python,
            "platform_python_implementation": "CPython",
            "python_version": major_minor,
            "python_full_version": python,
        }
    )
    return env


def select(entries: dict, env: dict) -> dict:
    """The lock entries whose marker holds in ``env`` (all without one)."""
    return {
        key: entry
        for key, entry in entries.items()
        if not entry["marker"] or Marker(entry["marker"]).evaluate(env)
    }


def platform_tags(target: str) -> list:
    """The platform tags the target's pip accepts, most specific first."""
    spec = TARGETS[target]
    if spec["os"] == "windows":
        return ["win_amd64" if spec["machine"] == "AMD64" else "win_arm64"]
    return list(mac_platforms(MACOS_FLOOR, spec["machine"]))


def lock_text(entries: dict) -> str:
    """A marker-free lock of ``entries``, both digests of every file kept."""
    out = []
    for (name, version), entry in sorted(entries.items()):
        hashes = []
        for sha256, sha512 in entry["pairs"]:
            hashes.append(f"    --hash=sha256:{sha256}")
            hashes.append(f"    --hash=sha512:{sha512}")
        out.append(f"{name}=={version} \\\n" + " \\\n".join(hashes))
    return "\n".join(out) + "\n"


def pip_command(lock: Path, dest: Path, target: str, python: str) -> list:
    """The pip download argv for ``lock`` on ``target``."""
    nodot = "".join(python.split(".")[:2])
    argv = [sys.executable, "-m", "pip", "download", "--quiet"]
    argv += ["--disable-pip-version-check", "--no-deps", "--require-hashes"]
    argv += ["--only-binary=:all:", "--implementation", "cp"]
    argv += ["--python-version", ".".join(python.split(".")[:2])]
    for abi in (f"cp{nodot}", "abi3", "none"):
        argv += ["--abi", abi]
    for tag in platform_tags(target):
        argv += ["--platform", tag]
    return argv + ["-d", str(dest), "-r", str(lock)]


def _run(argv) -> bool:
    return subprocess.run(argv, check=False).returncode == 0  # nosec B603


def download(entries: dict, dest: Path, target: str, python: str, run=_run) -> list:
    """Download the target's files of ``entries`` into ``dest``; returns the
    "name==version" of every entry no wheel could be found for.  All at once
    first; when pip refuses (one project without a wheel stops the lot),
    one entry at a time."""
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        whole = Path(work) / "lock.txt"
        whole.write_text(lock_text(entries), encoding="utf-8")
        if run(pip_command(whole, dest, target, python)):
            return []
        missing = []
        for key, entry in sorted(entries.items()):
            one = Path(work) / "one.txt"
            one.write_text(lock_text({key: entry}), encoding="utf-8")
            if not run(pip_command(one, dest, target, python)):
                missing.append(f"{key[0]}=={key[1]}")
        return missing


def _download(args) -> int:
    entries = rl.merged(
        [rl.parse(path.read_text(encoding="utf-8")) for path in args.lock]
    )
    wanted = select(entries, environment(args.target, args.python))
    args.dest.mkdir(parents=True, exist_ok=True)
    (args.dest / "MISSING.txt").unlink(missing_ok=True)
    missing = download(wanted, args.dest, args.target, args.python)
    files = [p for p in args.dest.iterdir() if p.suffix == ".whl"]
    if not files:
        print(f"no wheel downloaded for {args.target}", file=sys.stderr)
        return 1
    problems = rl.verify(entries, args.dest)
    if missing:
        (args.dest / "MISSING.txt").write_text(
            "\n".join(missing) + "\n", encoding="utf-8"
        )
        for item in missing:
            print(f"MISSING {item}")
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{args.target}: {len(files)} wheels, {len(missing)} without a wheel")
    return 1 if problems else 0


# --- wheels we build (Intel Macs) ---------------------------------------------

# The record build.sh writes beside the wheels and the release publishes.
SELFBUILT_RECORD = "macos-x86_64-wheels.json"
# Their digests, in the lock's format, in the media's wheel folder; the
# postinstall extends requirements-lock.txt with it (``extend``).
SELFBUILT_LOCK = "requirements-lock-selfbuilt.txt"
SELFBUILT_HEADER = """\
# The wheels in this folder that SysManage built (PyPI publishes none for this
# processor at the locked version), each from the locked source archive named
# in macos-x86_64-wheels.json: their SHA-256 and SHA-512 as the release
# publishes them.  The .pkg's postinstall adds them to requirements-lock.txt
# (airgap_wheels.py extend), for projects that lock pins at these versions only.
"""


def missing(entries: dict, keep: Path, target: str, python: str, run=_run) -> dict:
    """The entries no wheel for ``target`` exists for (their wheels that do
    exist are left in ``keep``)."""
    names = set(download(entries, keep, target, python, run))
    return {
        key: entry for key, entry in entries.items() if f"{key[0]}=={key[1]}" in names
    }


def _sidecar(directory: Path, name: str, algorithm: str) -> str:
    """The digest a release's NAME.sha256 / NAME.sha512 publishes ("" if none)."""
    path = directory / f"{name}.{algorithm}"
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8").split()[0].lower()


def _published_pair(directory: Path, name: str) -> list:
    """Problems with NAME against both of its published digests."""
    path = directory / name
    if not path.is_file():
        return [f"{name}: not in {directory}"]
    data = path.read_bytes()
    problems = []
    for algorithm, digest in (
        ("sha256", hashlib.sha256(data).hexdigest()),
        ("sha512", hashlib.sha512(data).hexdigest()),
    ):
        if _sidecar(directory, name, algorithm) != digest:
            problems.append(f"{name}: its {algorithm.upper()} is not the published one")
    return problems


def wheel_fits(filename: str, target: str, python: str) -> bool:
    """Whether the target's pip would install the wheel ``filename``."""
    if not filename.endswith(".whl"):
        return False
    _pyver, abi, plats = filename[:-4].split("-")[-3:]
    nodot = "".join(python.split(".")[:2])
    tags = set(platform_tags(target))
    return abi in (f"cp{nodot}", "abi3", "none") and any(
        plat in tags for plat in plats.split(".")
    )


def _check_built(item: dict, entries: dict, directory: Path, target, python) -> list:
    """Problems with one wheel of the record (empty when it may be used)."""
    name = item.get("file", "")
    key = rl.project_of(name) if name.endswith(".whl") else None
    if key is None or key not in entries:
        return [
            f"{name or 'a record entry'}: not a project the lock pins at that version"
        ]
    problems = _published_pair(directory, name)
    if not wheel_fits(name, target, python):
        problems.append(f"{name}: not a wheel for {target} on CPython {python}")
    data = (directory / name).read_bytes() if (directory / name).is_file() else b""
    if (item.get("sha256"), item.get("sha512")) != (
        hashlib.sha256(data).hexdigest(),
        hashlib.sha512(data).hexdigest(),
    ):
        problems.append(f"{name}: the record's digests are not the file's")
    if (item.get("sdist_sha256"), item.get("sdist_sha512")) not in entries[key][
        "pairs"
    ]:
        problems.append(f"{name}: built from a source archive the lock does not pin")
    return problems


def selfbuilt(entries: dict, dest: Path, source: Path, target: str, python: str):
    """(manifest lines, problems): the self-built wheels of ``source`` for the
    projects DEST/MISSING.txt names, checked, copied into ``dest``."""
    wanted_path = dest / "MISSING.txt"
    wanted = (
        wanted_path.read_text(encoding="utf-8").split() if wanted_path.is_file() else []
    )
    problems = _published_pair(source, SELFBUILT_RECORD)
    if problems or not wanted:
        return [], problems
    record = json.loads((source / SELFBUILT_RECORD).read_text(encoding="utf-8"))
    chosen = {}
    for item in record.get("wheels", []):
        key = rl.project_of(item.get("file", "x-0.whl"))
        if f"{key[0]}=={key[1]}" not in wanted:
            continue
        found = _check_built(item, entries, source, target, python)
        problems.extend(found)
        if not found:
            chosen[key] = item
    if problems:
        return [], problems
    lines, lock = [], {}
    for key, item in sorted(chosen.items()):
        shutil.copyfile(source / item["file"], dest / item["file"])
        lock[key] = {"marker": "", "pairs": [(item["sha256"], item["sha512"])]}
        lines.append(
            f"{item['file']} (built by SysManage from {item['sdist']},"
            f" sha256 {item['sdist_sha256']})"
        )
    if lock:
        (dest / SELFBUILT_LOCK).write_text(
            SELFBUILT_HEADER + lock_text(lock), encoding="utf-8"
        )
    left = [item for item in wanted if tuple(item.split("==", 1)) not in chosen]
    if left:
        wanted_path.write_text("\n".join(left) + "\n", encoding="utf-8")
    else:
        wanted_path.unlink()
    return lines, []


def extend(entries: dict, extra: dict) -> tuple:
    """(``entries`` with ``extra``'s digest pairs added, problems)."""
    out = {
        key: {"marker": entry["marker"], "pairs": list(entry["pairs"])}
        for key, entry in entries.items()
    }
    problems = []
    for key, entry in extra.items():
        if key not in out:
            problems.append(
                f"{key[0]}=={key[1]}: not pinned at that version by the lock"
            )
            continue
        out[key]["pairs"].extend(
            p for p in entry["pairs"] if p not in out[key]["pairs"]
        )
    return out, problems


def _read_locks(paths) -> dict:
    return rl.merged([rl.parse(path.read_text(encoding="utf-8")) for path in paths])


def _missing(args) -> int:
    entries = select(_read_locks(args.lock), environment(args.target, args.python))
    keep = args.keep or Path(tempfile.mkdtemp())
    found = missing(entries, keep, args.target, args.python)
    args.out.write_text(lock_text(found) if found else "", encoding="utf-8")
    for key in sorted(found):
        print(f"MISSING {key[0]}=={key[1]}")
    return 0


def _selfbuilt(args) -> int:
    lines, problems = selfbuilt(
        _read_locks(args.lock), args.dest, args.source, args.target, args.python
    )
    for problem in problems:
        print(f"airgap_wheels.py: {problem}", file=sys.stderr)
    for line in lines:
        print(f"SELFBUILT {line}")
    return 1 if problems else 0


def _extend(args) -> int:
    text = args.lock.read_text(encoding="utf-8")
    out, problems = extend(
        rl.parse(text), rl.parse(args.extra.read_text(encoding="utf-8"))
    )
    for problem in problems:
        print(f"airgap_wheels.py: {problem}", file=sys.stderr)
    if problems:
        return 1
    header = "".join(line + "\n" for line in text.splitlines() if line.startswith("#"))
    args.out.write_text(rl.render_entries(out, header), encoding="utf-8")
    return 0


def _target_options(command) -> None:
    command.add_argument("--target", choices=sorted(TARGETS), required=True)
    command.add_argument(
        "--python", required=True, help="the target's CPython, e.g. 3.12.16"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    get = commands.add_parser("download", help="the target's wheels of LOCK into DEST")
    get.add_argument("lock", type=Path, nargs="+")
    get.add_argument("dest", type=Path)
    _target_options(get)
    gap = commands.add_parser(
        "missing", help="a lock of what has no wheel for the target"
    )
    gap.add_argument("lock", type=Path, nargs="+")
    gap.add_argument("out", type=Path)
    gap.add_argument("--keep", type=Path, help="keep the wheels that exist here")
    _target_options(gap)
    built = commands.add_parser("selfbuilt", help="our wheels for DEST/MISSING.txt")
    built.add_argument("lock", type=Path, nargs="+")
    built.add_argument("dest", type=Path)
    built.add_argument("--from", dest="source", type=Path, required=True)
    _target_options(built)
    more = commands.add_parser("extend", help="LOCK with EXTRA's digests added")
    more.add_argument("lock", type=Path)
    more.add_argument("extra", type=Path)
    more.add_argument("out", type=Path)
    args = parser.parse_args(argv)
    run = {"download": _download, "missing": _missing, "selfbuilt": _selfbuilt}
    return run.get(args.command, _extend)(args)


if __name__ == "__main__":
    sys.exit(main())
