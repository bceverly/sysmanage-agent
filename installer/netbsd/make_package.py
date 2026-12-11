#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Build the NetBSD binary package (``sysmanage-agent-VERSION.tgz``).

One builder for CI (which runs on Linux, without ``pkg_create``) and for
``make installer-netbsd``.  It writes the archive NetBSD's ``pkg_add``
expects (2026-11-30: 3.15.0.23's was refused as "misordered package"):

* ``+CONTENTS`` is the FIRST member, then the other ``+`` files, then the
  payload in exactly the order ``+CONTENTS`` lists it;
* ``+CONTENTS`` starts with ``@name``, lists every runtime dependency
  (``@pkgdep``), sets ``@cwd /usr/pkg`` and lists files relative to it --
  never put through ``sort`` as a whole, which scrambled the old one;
* the payload carries the sudoers file (the agent runs unprivileged and is
  useless without it), installed by ``+INSTALL``;
* the payload carries the agent's own Python (``--runtime``, made by
  ``installer/bsd-python/build-runtime.sh``) under
  ``lib/sysmanage-agent/python``: pkgsrc's Python 3.12 links OpenSSL 3.0,
  which cannot negotiate post-quantum key exchange (ROADMAP 28.18).  That
  runtime carries every Python dependency, so the package depends on no
  pkgsrc Python packages.
"""

import argparse
import io
import shutil
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PREFIX = "/usr/pkg"
METADATA = ("+CONTENTS", "+COMMENT", "+DESC", "+INSTALL", "+BUILD_INFO")
# +BUILD_INFO carries PKGTOOLS_VERSION (without it pkg_add warns "lacks
# pkg_install version data").  It must never be newer than the oldest
# supported release's pkg_install (NetBSD 10.0 and 10.1: 20210410), or
# pkg_add refuses the package.

# The runtime archive's members, as build-runtime.sh writes them (rooted at
# /, without the leading slash).
RUNTIME_MEMBER_PREFIX = "usr/pkg/lib/sysmanage-agent/python/"

# pkgsrc packages the agent needs at run time.  None: the private runtime
# carries Python and every module requirements-prod.txt names.
DEPENDS = ()


def stage_runtime(root: Path, runtime: Path) -> None:
    """Unpack the private Python (a build-runtime.sh archive) under ``root``.

    Refuses an archive with anything outside the runtime's own directory
    (or a link out of it), so a wrong archive cannot put files elsewhere in
    /usr/pkg."""
    with tarfile.open(runtime) as tar:
        members = [
            m
            for m in tar.getmembers()
            if m.name.rstrip("/") + "/" != RUNTIME_MEMBER_PREFIX
        ]
        for member in members:
            if not member.name.startswith(
                RUNTIME_MEMBER_PREFIX
            ) or ".." in member.name.split("/"):
                raise ValueError(
                    f"{runtime}: {member.name} is outside {RUNTIME_MEMBER_PREFIX}"
                )
            if not (member.isfile() or member.isdir() or member.issym()):
                raise ValueError(
                    f"{runtime}: {member.name} is not a file, directory or symlink"
                )
            member.name = member.name[len("usr/pkg/") :]
        tar.extractall(root, members=members, filter="data")
    if not (
        root / "lib" / "sysmanage-agent" / "python" / "bin" / "python3.12"
    ).is_file():
        raise ValueError(
            f"{runtime}: no bin/python3.12 -- not a build-runtime.sh archive"
        )


def stage(root: Path, runtime: Path) -> None:
    """Lay the payload out under ``root`` (which stands for /usr/pkg)."""
    lib = root / "lib" / "sysmanage-agent"
    lib.mkdir(parents=True)
    stage_runtime(root, runtime)
    shutil.copytree(
        REPO / "src", lib / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )  # fmt: skip
    for name in ("main.py", "requirements.txt", "alembic.ini"):
        shutil.copy2(REPO / name, lib / name)
    shutil.copy2(
        HERE / "sysmanage-agent-wrapper.sh", lib / "sysmanage-agent-wrapper.sh"
    )
    (lib / "sysmanage-agent-wrapper.sh").chmod(0o755)
    etc = root / "etc" / "sysmanage-agent"
    etc.mkdir(parents=True)
    shutil.copy2(HERE / "config.yaml.example", etc / "config.yaml.example")
    examples = root / "share" / "examples"
    (examples / "rc.d").mkdir(parents=True)
    shutil.copy2(HERE / "sysmanage_agent.rc", examples / "rc.d" / "sysmanage_agent")
    (examples / "rc.d" / "sysmanage_agent").chmod(0o755)
    (examples / "sudoers.d").mkdir()
    shutil.copy2(
        HERE / "sysmanage_agent.sudoers", examples / "sudoers.d" / "sysmanage-agent"
    )
    (examples / "sudoers.d" / "sysmanage-agent").chmod(0o440)
    (root / "sbin").mkdir()
    shutil.copy2(
        REPO / "installer" / "common" / "malware-scan",
        root / "sbin" / "sysmanage-malware-scan",
    )
    (root / "sbin" / "sysmanage-malware-scan").chmod(0o755)
    sbom = REPO / "sbom" / "sysmanage-agent-sbom.json"
    if sbom.is_file():
        doc = root / "share" / "doc" / "sysmanage-agent" / "sbom"
        doc.mkdir(parents=True)
        shutil.copy2(sbom, doc / sbom.name)


def payload(root: Path) -> list:
    """Every file and symlink under ``root``, relative, in a stable order --
    with forward slashes, as +CONTENTS and the archive need, wherever it is
    built (Windows CI wrote backslashes, 2026-11-30)."""
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() or p.is_symlink()
    )


def contents(version: str, files: list) -> str:
    lines = [f"@name sysmanage-agent-{version}"]
    lines += [f"@pkgdep {dep}" for dep in DEPENDS]
    lines.append(f"@cwd {PREFIX}")
    lines += files
    return "\n".join(lines) + "\n"


def _root_owned(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Every payload file as root:wheel: tar kept the build user's uid/gid
    (1001), which pkg_add restored (lab, NetBSD 10.0, 2026-12-11)."""
    info.uid, info.gid = 0, 0
    info.uname, info.gname = "root", "wheel"
    return info


def build(version: str, out_dir: Path, runtime: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"sysmanage-agent-{version}.tgz"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        stage(root, runtime)
        files = payload(root)
        meta = {"+CONTENTS": contents(version, files).encode()}
        for name in METADATA[1:]:
            meta[name] = (HERE / name).read_bytes()
        with tarfile.open(target, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name in METADATA:
                info = tarfile.TarInfo(name)
                info.size = len(meta[name])
                info.mode = 0o755 if name == "+INSTALL" else 0o644
                tar.addfile(info, io.BytesIO(meta[name]))
            for rel in files:
                tar.add(root / rel, arcname=rel, recursive=False, filter=_root_owned)
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--out", default=str(REPO / "installer" / "dist"))
    parser.add_argument(
        "--runtime",
        required=True,
        help="the private Python archive from installer/bsd-python/build-runtime.sh "
        "(CI's bsd-runtime job, artifact sysmanage-python-netbsd10-amd64)",
    )
    args = parser.parse_args()
    print(build(args.version.lstrip("v"), Path(args.out), Path(args.runtime)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
