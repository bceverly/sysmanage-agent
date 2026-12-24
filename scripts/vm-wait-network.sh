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
#   sh scripts/vm-wait-network.sh        (6 tries, 10..60 s apart; public
#                                        resolvers from the 2nd if names fail)
set -u

case "$(uname -s)" in
    FreeBSD) site=pkg.freebsd.org ;;
    OpenBSD) site=cdn.openbsd.org ;;
    NetBSD) site=cdn.NetBSD.org ;;
    *) echo "vm-wait-network: $(uname -s) needs no wait"; exit 0 ;;
esac

# What the job needs, tested as the job does it.  FreeBSD: "pkg update"
# itself.  Others: a TCP connection to the site on 443 or 80, IPv4 only (the
# VM has no IPv6 and the sites publish AAAA records).  A bare "nc site 443"
# failed on FreeBSD 14.5 while names resolved and 1.1.1.1:443 answered
# (3.16.1.37, 2026-12-24), so a port probe never decides FreeBSD's wait.
port_open() {
    nc -4 -z -w 10 "$site" 443 >/dev/null 2>&1 || nc -4 -z -w 10 "$site" 80 >/dev/null 2>&1
}

reachable() {
    if [ "$(uname -s)" = FreeBSD ]; then
        # The log is the CI user's own file, written as that user.
        # shellcheck disable=SC2024
        sudo pkg update -q >"$pkg_log" 2>&1
    elif command -v nc >/dev/null 2>&1; then
        port_open
    else
        ping -c 1 "$site" >/dev/null 2>&1
    fi
}

# The network is up when names resolve and the internet answers.
network_up() {
    getent hosts "$site" >/dev/null 2>&1 || return 1
    nc -4 -z -w 5 1.1.1.1 443 >/dev/null 2>&1 || nc -4 -z -w 5 8.8.8.8 443 >/dev/null 2>&1
}

# What the VM sees, printed once when giving up, so the log says why.
diagnose() {
    echo "--- vm-wait-network diagnostics ---"
    cat /etc/resolv.conf 2>/dev/null
    getent hosts "$site" 2>&1
    for port in 443 80; do
        nc -4 -z -w 5 "$site" "$port" >/dev/null 2>&1 && echo "$site:$port reachable" || echo "$site:$port NOT reachable"
    done
    nc -4 -z -w 5 1.1.1.1 443 >/dev/null 2>&1 && echo "1.1.1.1:443 reachable" || echo "1.1.1.1:443 NOT reachable"
    [ -s "$pkg_log" ] && { echo "--- last pkg update ---"; tail -15 "$pkg_log"; }
    netstat -rn 2>/dev/null | head -8
}

# Names can fail while the network works: the VM's DNS is forwarded through
# the runner, whose own DNS Harden-Runner replaces with a local proxy that the
# forwarding does not always reach (FreeBSD 14.5, 3.16.1.35: ntpd could not
# resolve anything for the VM's whole life).  Then use public resolvers.
public_dns() {
    nc -z -w 5 1.1.1.1 53 >/dev/null 2>&1 || nc -z -w 5 8.8.8.8 53 >/dev/null 2>&1 || return 1
    echo "::warning::The VM reaches the internet but cannot resolve names through the runner; using public resolvers 1.1.1.1 and 8.8.8.8."
    printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' | sudo tee /etc/resolv.conf >/dev/null
}

pkg_log="${TMPDIR:-/tmp}/vm-wait-network-pkg.log"
attempt=1
switched=no
while :; do
    ok=no
    reachable && ok=yes
    if [ "$ok" = no ] && [ "$attempt" -ge 2 ] && [ "$switched" = no ] && public_dns; then
        switched=yes
        reachable && ok=yes
    fi
    if [ "$ok" = yes ]; then
        echo "vm-wait-network: $site reachable (attempt $attempt)"
        exit 0
    fi
    if [ "$attempt" -ge 6 ]; then
        diagnose
        # Names resolve and the internet answers: the network is up, and only
        # this probe is unsure.  Warn and let the job's own steps decide --
        # failing here would fail a job that may well have worked.
        if network_up; then
            echo "::warning::The VM's network is up (names resolve, the internet answers) but $site did not answer this check; carrying on."
            exit 0
        fi
        echo "::error::The VM still cannot reach $site after 6 tries: its network or DNS is not working."
        exit 1
    fi
    echo "vm-wait-network: $site not reachable yet (attempt $attempt of 6); retrying in $((attempt * 10)) s"
    sleep $((attempt * 10))
    attempt=$((attempt + 1))
done
