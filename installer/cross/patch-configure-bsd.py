#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Teach CPython 3.12's generated `configure` to cross-compile for the BSDs.

Upstream limits cross builds to Linux/Android/Cygwin/VxWorks/WASI.  For
*-*-freebsdX.Y / netbsdX.Y / openbsdX.Y this sets ac_sys_system and
ac_sys_release exactly as a native build gets them from `uname -s` /
`uname -r`, so every later "case $ac_sys_system/$ac_sys_release" branch takes
the native path and MACHDEP comes out as freebsd14 / netbsd10 / openbsd7.

Usage: python3 -I patch-configure-bsd.py path/to/configure

Used by installer/cross/python.sh.
Same file in sysmanage and sysmanage-agent.
"""

import sys
from pathlib import Path

MARKER = "_cross_bsd_release"

# configure's refusal, in both the text replaced and its replacement.  Its
# host variable is the shell variable configure sets, not nginx's (one line, so the
# suppression sits on the line the rule matches).
REFUSE = '\t\tas_fn_error $? "cross build not supported for $host" "$LINENO" 5\n'  # nosemgrep: generic.nginx.security.request-host-used.request-host-used

SYSTEM_OLD = (
    """\t*-*-wasi)
\t    ac_sys_system=WASI
\t    ;;
\t*)
\t\t# for now, limit cross builds to known configurations
\t\tMACHDEP="unknown"
"""
    + REFUSE
    + """\tesac
\tac_sys_release="""
)
SYSTEM_NEW = (
    """\t*-*-wasi)
\t    ac_sys_system=WASI
\t    ;;
\t*-*-freebsd*|*-*-netbsd*|*-*-openbsd*)
\t    _cross_bsd_os=`echo "$host_os" | sed 's/[0-9.]*$//'`
\t    case "$_cross_bsd_os" in
\t    freebsd) ac_sys_system=FreeBSD ;;
\t    netbsd) ac_sys_system=NetBSD ;;
\t    openbsd) ac_sys_system=OpenBSD ;;
\t    esac
\t    _cross_bsd_release=`echo "$host_os" | sed 's/^[a-z]*//'`
\t    ;;
\t*)
\t\t# for now, limit cross builds to known configurations
\t\tMACHDEP="unknown"
"""
    + REFUSE
    + """\tesac
\tac_sys_release=${_cross_bsd_release:-}"""
)
CPU_OLD = """\t*-*-vxworks*)
\t\t_host_cpu=$host_cpu
\t\t;;
\twasm32-*-* | wasm64-*-*)"""
CPU_NEW = """\t*-*-vxworks*)
\t\t_host_cpu=$host_cpu
\t\t;;
\t*-*-freebsd*|*-*-netbsd*|*-*-openbsd*)
\t\t_host_cpu=$host_cpu
\t\t;;
\twasm32-*-* | wasm64-*-*)"""


def patch(text: str) -> str:
    """The configure script with BSD cross builds allowed (idempotent)."""
    if MARKER in text:
        return text
    for old, new in ((SYSTEM_OLD, SYSTEM_NEW), (CPU_OLD, CPU_NEW)):
        if text.count(old) != 1:
            raise ValueError("an anchor is not in configure exactly once")
        text = text.replace(old, new)
    return text


def main(argv=None) -> int:
    """Patch the configure script named on the command line in place."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__.split("\n\n", maxsplit=4)[3], file=sys.stderr)
        return 2
    path = Path(args[0])
    try:
        path.write_text(patch(path.read_text(encoding="utf-8")), encoding="utf-8")
    except ValueError as error:
        print(f"patch-configure-bsd.py: {path}: {error}", file=sys.stderr)
        return 1
    print("patched", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
