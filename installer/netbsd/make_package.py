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
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PREFIX = "/usr/pkg"
METADATA = ("+CONTENTS", "+COMMENT", "+DESC", "+INSTALL", "+BUILD_INFO")
# +BUILD_INFO is what pkg_create records from the build (pkgsrc's
# mk/pkgformat/pkg/metadata.mk): the platform pkg_add compares with the host
# (OPSYS, MACHINE_ARCH, OS_VERSION -- the bsd-runtime job builds the private
# Python on NetBSD 10.1), the pkg_install version (PKGTOOLS_VERSION; without
# it pkg_add warns "lacks pkg_install version data"), the layout (LOCALBASE,
# PKG_SYSCONFDIR, ...) and the package's own pkgsrc data.  PKGTOOLS_VERSION
# must never be newer than the oldest supported release's pkg_install
# (NetBSD 10.0 and 10.1: 20210410), or pkg_add refuses the package.
# BUILD_DATE is added when the package is built.
BUILD_INFO_REQUIRED = (
    "MACHINE_ARCH",
    "OPSYS",
    "OS_VERSION",
    "PKGTOOLS_VERSION",
    "LOCALBASE",
    "PKG_SYSCONFDIR",
    "PKGPATH",
)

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
    helper = root / "sbin" / "sysmanage-agent-helper"
    helper.write_text(netbsd_helper(), encoding="utf-8")
    helper.chmod(0o755)
    for part in ("crypto", "repos", "files", "plan", "run", "ops", "backup"):
        shutil.copy2(
            REPO / "installer" / "common" / f"agent-helper-{part}",
            root / "sbin" / f"sysmanage-agent-helper-{part}",
        )
        (root / "sbin" / f"sysmanage-agent-helper-{part}").chmod(0o644)
    shutil.copy2(
        REPO / "installer" / "common" / "agent-helper.json",
        examples / "sysmanage-agent-helper.json",
    )
    sbom = REPO / "sbom" / "sysmanage-agent-sbom.json"
    if sbom.is_file():
        doc = root / "share" / "doc" / "sysmanage-agent" / "sbom"
        doc.mkdir(parents=True)
        shutil.copy2(sbom, doc / sbom.name)


# The package's own Python lives under /usr/pkg/lib/sysmanage-agent, which
# +INSTALL gives to the agent's user: a root helper must never run on an
# interpreter that user could replace.  So the helper starts on pkgsrc's
# root-owned Python instead -- a shell line Python reads as a string.
NETBSD_HELPER_HEAD = r"""#!/bin/sh
''':'
for py in /usr/pkg/bin/python3.14 /usr/pkg/bin/python3.13 /usr/pkg/bin/python3.12 \
          /usr/pkg/bin/python3.11; do
    [ -x "$py" ] && exec "$py" -IS "$0" "$@"
done
echo '{"ok": false, "code": "no_python", "detail": "install pkgsrc python3"}'
exit 69
'''
"""


def netbsd_helper() -> str:
    """installer/common/agent-helper with the NetBSD start (above)."""
    text = (REPO / "installer" / "common" / "agent-helper").read_text(encoding="utf-8")
    return NETBSD_HELPER_HEAD + text.split("\n", 1)[1]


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


# The processors NetBSD packages are built for, by pkgsrc's MACHINE_ARCH
# (28.25): x86_64 (the checked-in +BUILD_INFO), aarch64, riscv64.
MACHINE_ARCHS = ("x86_64", "aarch64", "riscv64")


def build_info(
    now: Optional[datetime] = None,
    os_version: Optional[str] = None,
    machine_arch: Optional[str] = None,
) -> bytes:
    """``+BUILD_INFO``: the checked-in fields plus the build's date, in the
    form pkg_create writes (``YYYY-MM-DD HH:MM:SS +0000``).  ``os_version``
    replaces OS_VERSION for a build whose runtime came from another release
    (NetBSD 11's package records 11.0), ``machine_arch`` MACHINE_ARCH for
    one built on another processor."""
    text = (HERE / "+BUILD_INFO").read_text(encoding="utf-8")
    fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    if os_version:
        fields["OS_VERSION"] = os_version
    if machine_arch:
        if machine_arch not in MACHINE_ARCHS:
            raise ValueError(
                f"MACHINE_ARCH {machine_arch!r} is not one of {', '.join(MACHINE_ARCHS)}"
            )
        fields["MACHINE_ARCH"] = machine_arch
    missing = [key for key in BUILD_INFO_REQUIRED if not fields.get(key)]
    if missing:
        raise ValueError(f"+BUILD_INFO lacks {', '.join(missing)}")
    when = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S +0000")
    fields["BUILD_DATE"] = when
    return "".join(f"{key}={fields[key]}\n" for key in sorted(fields)).encode()


def _root_owned(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Every payload file as root:wheel: tar kept the build user's uid/gid
    (1001), which pkg_add restored (lab, NetBSD 10.0, 2026-12-11)."""
    info.uid, info.gid = 0, 0
    info.uname, info.gname = "root", "wheel"
    return info


def build(
    version: str,
    out_dir: Path,
    runtime: Path,
    os_version: Optional[str] = None,
    suffix: str = "",
    machine_arch: Optional[str] = None,
) -> Path:
    """The package file.  ``suffix`` names a release's own build
    (``-netbsd11``); NetBSD 10's keeps the plain name the agent's
    self-upgrade and older install notes use."""
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"sysmanage-agent-{version}{suffix}.tgz"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        stage(root, runtime)
        files = payload(root)
        meta = {"+CONTENTS": contents(version, files).encode()}
        for name in METADATA[1:]:
            meta[name] = (HERE / name).read_bytes()
        meta["+BUILD_INFO"] = build_info(
            os_version=os_version, machine_arch=machine_arch
        )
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
        "(CI's bsd-runtime job, artifact sysmanage-python-netbsd<major>-amd64)",
    )
    parser.add_argument(
        "--os-version",
        help="OS_VERSION for +BUILD_INFO (default: the checked-in one, 10.1)",
    )
    parser.add_argument("--suffix", default="", help="file name suffix, e.g. -netbsd11")
    parser.add_argument(
        "--machine-arch",
        help="MACHINE_ARCH for +BUILD_INFO: x86_64 (default), aarch64, riscv64",
    )
    args = parser.parse_args()
    print(
        build(
            args.version.lstrip("v"),
            Path(args.out),
            Path(args.runtime),
            os_version=args.os_version,
            suffix=args.suffix,
            machine_arch=args.machine_arch,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
