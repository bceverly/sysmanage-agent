#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Run inside a freshly booted CI BSD VM (cross-platform-actions), as the
# step right after "Start ... VM": wait until the VM resolves and reaches
# its own package site, then (FreeBSD) refresh the pkg catalogue.  The VM's
# resolver can lag its boot, and every later pkg call then failed with
# "Transient resolver failure" for pkg.freebsd.org (3.16.1.34, 2026-12-23).
#
#   sh scripts/vm-wait-network.sh        (6 tries, 10..60 s apart)
set -u

case "$(uname -s)" in
    FreeBSD) site=pkg.freebsd.org ;;
    OpenBSD) site=cdn.openbsd.org ;;
    NetBSD) site=cdn.NetBSD.org ;;
    *) echo "vm-wait-network: $(uname -s) needs no wait"; exit 0 ;;
esac

reachable() {
    if command -v nc >/dev/null 2>&1; then
        nc -z -w 10 "$site" 443 >/dev/null 2>&1
    else
        ping -c 1 "$site" >/dev/null 2>&1
    fi
}

attempt=1
while :; do
    if reachable; then
        if [ "$(uname -s)" != FreeBSD ] || sudo pkg update; then
            echo "vm-wait-network: $site reachable (attempt $attempt)"
            exit 0
        fi
    fi
    if [ "$attempt" -ge 6 ]; then
        echo "::error::The VM still cannot reach $site after 6 tries: its network or DNS is not working."
        exit 1
    fi
    echo "vm-wait-network: $site not reachable yet (attempt $attempt of 6); retrying in $((attempt * 10)) s"
    sleep $((attempt * 10))
    attempt=$((attempt + 1))
done
